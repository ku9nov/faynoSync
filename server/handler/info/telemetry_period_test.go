package info

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/go-redis/redis/v8"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	day1 = "2026-01-01"
	day2 = "2026-01-02"
	day3 = "2026-01-03"
)

// state is "latest", "outdated", or "" when checkVersion could not tell which. app and platform default to "a" and "linux".
type telemetryCheck struct {
	app, day, device, version, channel, platform, state string
}

// Writes the keys trackClientTelemetry writes, for a chosen day. Tracking keeps only a device's last
// version, channel and state within a day, so tests seed at most one of each per device per day.
func seedTelemetry(t *testing.T, mr *miniredis.Miniredis, checks ...telemetryCheck) {
	t.Helper()
	must := func(_ int, err error) { require.NoError(t, err) }
	for _, c := range checks {
		app := c.app
		if app == "" {
			app = "a"
		}
		platform := c.platform
		if platform == "" {
			platform = "linux"
		}
		base := fmt.Sprintf("stats:o:%s", app)
		must(mr.Incr(fmt.Sprintf("%s:requests:%s", base, c.day), 1))
		must(mr.SAdd(fmt.Sprintf("%s:unique_clients:%s", base, c.day), c.device))
		must(mr.SAdd(base+":known_channels", c.channel))
		must(mr.SAdd(fmt.Sprintf("%s:channels:%s:%s", base, c.day, c.channel), c.device))
		must(mr.SAdd(fmt.Sprintf("%s:platforms:%s:%s", base, c.day, platform), c.device))
		must(mr.SAdd(fmt.Sprintf("%s:architectures:%s:x64", base, c.day), c.device))
		must(mr.SAdd(base+":known_versions", c.version))
		must(mr.SAdd(fmt.Sprintf("%s:version_usage:%s:%s", base, c.day, c.version), c.device))
		switch c.state {
		case "latest":
			must(mr.SAdd(fmt.Sprintf("%s:clients_using_latest_version:%s", base, c.day), c.device))
		case "outdated":
			must(mr.SAdd(fmt.Sprintf("%s:clients_outdated:%s", base, c.day), c.device))
		}
	}
}

func runTelemetry(t *testing.T, mr *miniredis.Miniredis, days []string) TelemetryResponse {
	t.Helper()
	return runTelemetryFiltered(t, mr, days, nil, nil)
}

// Runs the aggregation and the merge the way GetTelemetry does for "all apps".
func runTelemetryFiltered(t *testing.T, mr *miniredis.Miniredis, days, channels, platforms []string) TelemetryResponse {
	t.Helper()
	return runTelemetryApps(t, mr, days, nil, channels, platforms)
}

// Runs the aggregation and the merge the way GetTelemetry does; no apps means all apps.
func runTelemetryApps(t *testing.T, mr *miniredis.Miniredis, days, apps, channels, platforms []string) TelemetryResponse {
	t.Helper()
	return runTelemetryQuery(t, mr, telemetryQuery{
		admin:     "o",
		dates:     days,
		apps:      apps,
		channels:  cleanEmptyStrings(channels),
		platforms: cleanEmptyStrings(platforms),
	})
}

func runTelemetryQuery(t *testing.T, mr *miniredis.Miniredis, q telemetryQuery) TelemetryResponse {
	t.Helper()
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	ctx := context.Background()
	keys, err := scanTelemetryKeys(ctx, rdb, "o")
	require.NoError(t, err)
	raw, err := aggregateTelemetry(ctx, rdb, keys, q)
	require.NoError(t, err)
	var parsed map[string]interface{}
	require.NoError(t, json.Unmarshal([]byte(raw), &parsed))
	var resp TelemetryResponse
	mergeResults(&resp, parsed)
	return resp
}

func versionCounts(r TelemetryResponse) map[string]int64 {
	m := map[string]int64{}
	for _, u := range r.Versions.Usage {
		m[u.Version] = u.ClientCount
	}
	return m
}

func channelCounts(r TelemetryResponse) map[string]int64 {
	m := map[string]int64{}
	for _, c := range r.Channels {
		m[c.Channel] = c.ClientCount
	}
	return m
}

func platformCounts(r TelemetryResponse) map[string]int64 {
	m := map[string]int64{}
	for _, p := range r.Platforms {
		m[p.Platform] = p.ClientCount
	}
	return m
}

func archCounts(r TelemetryResponse) map[string]int64 {
	m := map[string]int64{}
	for _, a := range r.Architectures {
		m[a.Arch] = a.ClientCount
	}
	return m
}

// a upgrades on day 2, b on day 3, c first shows up on day 3.
var upgradePeriod = []telemetryCheck{
	{day: day1, device: "a", version: "1.0.0", channel: "stable", state: "outdated"},
	{day: day1, device: "b", version: "1.0.0", channel: "stable", state: "outdated"},
	{day: day2, device: "a", version: "1.1.0", channel: "stable", state: "latest"},
	{day: day2, device: "b", version: "1.0.0", channel: "stable", state: "outdated"},
	{day: day3, device: "a", version: "1.1.0", channel: "stable", state: "latest"},
	{day: day3, device: "b", version: "1.1.0", channel: "stable", state: "latest"},
	{day: day3, device: "c", version: "1.1.0", channel: "stable", state: "latest"},
}

func TestTelemetryPeriod_DaysKeepTheirOwnCounts(t *testing.T) {
	mr := miniredis.RunT(t)
	seedTelemetry(t, mr, upgradePeriod...)

	r := runTelemetry(t, mr, []string{day1, day2, day3})

	assert.Equal(t, []DailyStats{
		{Date: day1, TotalRequests: 2, UniqueClients: 2, ClientsUsingLatestVersion: 0, ClientsOutdated: 2},
		{Date: day2, TotalRequests: 2, UniqueClients: 2, ClientsUsingLatestVersion: 1, ClientsOutdated: 1},
		{Date: day3, TotalRequests: 3, UniqueClients: 3, ClientsUsingLatestVersion: 3, ClientsOutdated: 0},
	}, r.DailyStats)
	// Requests are a counter and add up across days; clients are devices: 7 device-days, 3 devices.
	assert.EqualValues(t, 7, r.Summary.TotalRequests)
	assert.EqualValues(t, 3, r.Summary.UniqueClients)
}

func TestTelemetryPeriod_UpgradedDeviceCountsOnceAtItsLastVersion(t *testing.T) {
	mr := miniredis.RunT(t)
	seedTelemetry(t, mr, upgradePeriod...)

	r := runTelemetry(t, mr, []string{day1, day2, day3})

	assert.EqualValues(t, 3, r.Summary.ClientsUsingLatestVersion)
	assert.EqualValues(t, 0, r.Summary.ClientsOutdated)
	assert.Equal(t, map[string]int64{"1.1.0": 3}, versionCounts(r))
}

func TestTelemetryPeriod_ReleaseDuringPeriodLeavesIdleDeviceOutdated(t *testing.T) {
	mr := miniredis.RunT(t)
	// 1.2.0 ships on day 2 and the device stays on 1.1.0, which stops being the latest.
	seedTelemetry(t, mr,
		telemetryCheck{day: day1, device: "a", version: "1.1.0", channel: "stable", state: "latest"},
		telemetryCheck{day: day2, device: "a", version: "1.1.0", channel: "stable", state: "outdated"},
	)

	r := runTelemetry(t, mr, []string{day1, day2})

	assert.EqualValues(t, 1, r.Summary.UniqueClients)
	assert.EqualValues(t, 0, r.Summary.ClientsUsingLatestVersion)
	assert.EqualValues(t, 1, r.Summary.ClientsOutdated)
}

func TestTelemetryPeriod_UnknownStateKeepsLastKnownState(t *testing.T) {
	mr := miniredis.RunT(t)
	// On day 2 checkVersion could not tell latest from outdated, so day 1 still describes the device.
	seedTelemetry(t, mr,
		telemetryCheck{day: day1, device: "a", version: "1.1.0", channel: "stable", state: "latest"},
		telemetryCheck{day: day2, device: "a", version: "1.1.0", channel: "stable", state: ""},
	)

	r := runTelemetry(t, mr, []string{day1, day2})

	assert.EqualValues(t, 1, r.Summary.ClientsUsingLatestVersion)
	assert.EqualValues(t, 0, r.Summary.ClientsOutdated)
}

func TestTelemetryPeriod_ChannelSwitchCountsLastChannel(t *testing.T) {
	mr := miniredis.RunT(t)
	seedTelemetry(t, mr,
		telemetryCheck{day: day1, device: "a", version: "1.0.0", channel: "stable", state: "latest"},
		telemetryCheck{day: day1, device: "b", version: "1.0.0", channel: "stable", state: "latest"},
		telemetryCheck{day: day2, device: "a", version: "1.1.0", channel: "beta", state: "latest"},
		telemetryCheck{day: day2, device: "b", version: "1.0.0", channel: "stable", state: "latest"},
	)

	r := runTelemetry(t, mr, []string{day1, day2})

	assert.Equal(t, map[string]int64{"stable": 1, "beta": 1}, channelCounts(r))
}

func TestTelemetryPeriod_ChannelFilterUsesLastChannel(t *testing.T) {
	mr := miniredis.RunT(t)
	seedTelemetry(t, mr,
		telemetryCheck{day: day1, device: "a", version: "1.0.0", channel: "stable", state: "outdated"},
		telemetryCheck{day: day1, device: "b", version: "1.0.0", channel: "stable", state: "outdated"},
		telemetryCheck{day: day2, device: "a", version: "1.1.0", channel: "beta", state: "latest"},
		telemetryCheck{day: day2, device: "b", version: "1.1.0", channel: "stable", state: "latest"},
	)

	r := runTelemetryFiltered(t, mr, []string{day1, day2}, []string{"stable"}, nil)

	// a moved to beta, so the period counts only b under stable.
	assert.EqualValues(t, 1, r.Summary.UniqueClients)
	assert.EqualValues(t, 1, r.Summary.ClientsUsingLatestVersion)
	assert.EqualValues(t, 0, r.Summary.ClientsOutdated)
	assert.Equal(t, map[string]int64{"1.1.0": 1}, versionCounts(r))
	assert.Equal(t, map[string]int64{"stable": 1}, channelCounts(r))

	// Each day still counts who was on stable that day.
	require.Len(t, r.DailyStats, 2)
	assert.EqualValues(t, 2, r.DailyStats[0].UniqueClients)
	assert.EqualValues(t, 2, r.DailyStats[0].ClientsOutdated)
	assert.EqualValues(t, 1, r.DailyStats[1].UniqueClients)
	assert.EqualValues(t, 1, r.DailyStats[1].ClientsUsingLatestVersion)
}

func TestTelemetryPeriod_BreakdownsAddUpToUniqueClients(t *testing.T) {
	mr := miniredis.RunT(t)
	seedTelemetry(t, mr,
		// a upgrades twice and moves to beta.
		telemetryCheck{day: day1, device: "a", version: "1.0.0", channel: "stable", state: "outdated"},
		telemetryCheck{day: day2, device: "a", version: "1.1.0", channel: "stable", state: "latest"},
		telemetryCheck{day: day3, device: "a", version: "1.2.0", channel: "beta", state: "latest"},
		// b checks once and goes quiet.
		telemetryCheck{day: day1, device: "b", version: "1.0.0", channel: "stable", state: "outdated"},
		// c falls behind when 1.2.0 ships on beta.
		telemetryCheck{day: day2, device: "c", version: "1.1.0", channel: "beta", state: "latest"},
		telemetryCheck{day: day3, device: "c", version: "1.1.0", channel: "beta", state: "outdated"},
		// d stays current on stable.
		telemetryCheck{day: day1, device: "d", version: "1.1.0", channel: "stable", state: "latest"},
		telemetryCheck{day: day3, device: "d", version: "1.1.0", channel: "stable", state: "latest"},
	)

	r := runTelemetry(t, mr, []string{day1, day2, day3})

	assert.EqualValues(t, 4, r.Summary.UniqueClients)
	assert.EqualValues(t, 2, r.Summary.ClientsUsingLatestVersion)
	assert.EqualValues(t, 2, r.Summary.ClientsOutdated)
	assert.Equal(t, map[string]int64{"1.0.0": 1, "1.1.0": 2, "1.2.0": 1}, versionCounts(r))
	assert.Equal(t, map[string]int64{"stable": 2, "beta": 2}, channelCounts(r))
	assert.Equal(t, map[string]int64{"linux": 4}, platformCounts(r))
	assert.Equal(t, map[string]int64{"x64": 4}, archCounts(r))
}

func TestTelemetryPeriod_AllAppsKeepsEachAppsVersion(t *testing.T) {
	mr := miniredis.RunT(t)
	// One device ID can report to two apps; its version in one app must not replace the other.
	seedTelemetry(t, mr,
		telemetryCheck{app: "a", day: day1, device: "x", version: "1.0.0", channel: "stable", state: "latest"},
		telemetryCheck{app: "b", day: day2, device: "x", version: "2.0.0", channel: "stable", state: "latest"},
	)

	r := runTelemetry(t, mr, []string{day1, day2})

	assert.Equal(t, map[string]int64{"1.0.0": 1, "2.0.0": 1}, versionCounts(r))
}

func TestTelemetryPeriod_DateOrderDoesNotChangeLastState(t *testing.T) {
	mr := miniredis.RunT(t)
	seedTelemetry(t, mr, upgradePeriod...)

	r := runTelemetry(t, mr, []string{day3, day1, day2})

	assert.EqualValues(t, 3, r.Summary.ClientsUsingLatestVersion)
	assert.EqualValues(t, 0, r.Summary.ClientsOutdated)
	assert.Equal(t, map[string]int64{"1.1.0": 3}, versionCounts(r))
}

func TestTelemetryPeriod_SameDayPlatformsCountUnderEach(t *testing.T) {
	mr := miniredis.RunT(t)
	// Tracking does not clear a device's platform within a day, so one day can hold two.
	seedTelemetry(t, mr,
		telemetryCheck{day: day1, device: "a", version: "1.0.0", channel: "stable", platform: "linux", state: "latest"},
		telemetryCheck{day: day1, device: "a", version: "1.0.0", channel: "stable", platform: "darwin", state: "latest"},
	)

	r := runTelemetry(t, mr, []string{day1, day2})
	assert.EqualValues(t, 1, r.Summary.UniqueClients)
	assert.Equal(t, map[string]int64{"linux": 1, "darwin": 1}, platformCounts(r))

	r = runTelemetryFiltered(t, mr, []string{day1, day2}, nil, []string{"darwin"})
	assert.EqualValues(t, 1, r.Summary.UniqueClients)
	assert.Equal(t, map[string]int64{"darwin": 1}, platformCounts(r))
}

func TestTelemetryPeriod_PlatformChangeCountsLastPlatform(t *testing.T) {
	mr := miniredis.RunT(t)
	seedTelemetry(t, mr,
		telemetryCheck{day: day1, device: "a", version: "1.0.0", channel: "stable", platform: "linux", state: "latest"},
		telemetryCheck{day: day2, device: "a", version: "1.0.0", channel: "stable", platform: "darwin", state: "latest"},
	)

	r := runTelemetry(t, mr, []string{day1, day2})
	assert.Equal(t, map[string]int64{"darwin": 1}, platformCounts(r))

	r = runTelemetryFiltered(t, mr, []string{day1, day2}, nil, []string{"linux"})
	assert.EqualValues(t, 0, r.Summary.UniqueClients)
}

func TestTelemetryPeriod_DeviceInSeveralAppsCountsOncePerValue(t *testing.T) {
	mr := miniredis.RunT(t)
	seedTelemetry(t, mr,
		telemetryCheck{app: "a", day: day1, device: "x", version: "1.0.0", channel: "stable", state: "latest"},
		telemetryCheck{app: "b", day: day1, device: "x", version: "1.0.0", channel: "stable", state: "latest"},
	)

	r := runTelemetry(t, mr, []string{day1})

	assert.EqualValues(t, 1, r.Summary.UniqueClients)
	assert.EqualValues(t, 1, r.Summary.ClientsUsingLatestVersion)
	assert.Equal(t, map[string]int64{"1.0.0": 1}, versionCounts(r))
	assert.Equal(t, map[string]int64{"stable": 1}, channelCounts(r))
	assert.Equal(t, map[string]int64{"linux": 1}, platformCounts(r))
	assert.Equal(t, map[string]int64{"x64": 1}, archCounts(r))
}

func TestResolveExclusiveSets_KeepsWhatOneReadFinds(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	const latestKey, outdatedKey = "stats:o:a:clients_using_latest_version:" + day1, "stats:o:a:clients_outdated:" + day1
	// Now: x has moved to outdated, y is between the SREM and the SADD, z stayed latest.
	_, err := mr.SAdd(latestKey, "z")
	require.NoError(t, err)
	_, err = mr.SAdd(outdatedKey, "x")
	require.NoError(t, err)
	// What two reads taken apart saw.
	members := map[string][]string{
		latestKey:   {"x", "y", "z"},
		outdatedKey: {"x", "y"},
	}

	require.NoError(t, resolveExclusiveSets(context.Background(), rdb, members, []string{latestKey, outdatedKey}))

	assert.Equal(t, []string{"z"}, members[latestKey])
	assert.Equal(t, []string{"x"}, members[outdatedKey])
}

func TestResolveExclusiveSets_VersionAndChannelMovedDuringReads(t *testing.T) {
	mr := miniredis.RunT(t)
	seedTelemetry(t, mr, telemetryCheck{day: day1, device: "x", version: "2.0.0", channel: "beta", state: "latest"})
	_, err := mr.SAdd("stats:o:a:known_versions", "1.0.0")
	require.NoError(t, err)
	_, err = mr.SAdd("stats:o:a:known_channels", "stable")
	require.NoError(t, err)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	v1, v2 := "stats:o:a:version_usage:"+day1+":1.0.0", "stats:o:a:version_usage:"+day1+":2.0.0"
	stable, beta := "stats:o:a:channels:"+day1+":stable", "stats:o:a:channels:"+day1+":beta"
	// x was read in 1.0.0/stable before it moved and in 2.0.0/beta after.
	members := map[string][]string{v1: {"x"}, v2: {"x"}, stable: {"x"}, beta: {"x"}}

	require.NoError(t, resolveExclusiveSets(context.Background(), rdb, members, []string{v1, v2}))
	require.NoError(t, resolveExclusiveSets(context.Background(), rdb, members, []string{stable, beta}))

	assert.Empty(t, members[v1])
	assert.Equal(t, []string{"x"}, members[v2])
	assert.Empty(t, members[stable])
	assert.Equal(t, []string{"x"}, members[beta])
}

func TestResolveExclusiveSets_KeepsDeviceThatMovedToASetReadBeforeIt(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	v1, v2, v3 := "stats:o:a:version_usage:"+day1+":1.0.0", "stats:o:a:version_usage:"+day1+":2.0.0", "stats:o:a:version_usage:"+day1+":3.0.0"
	// Now: x has moved on to 3.0.0, w stayed there.
	_, err := mr.SAdd(v3, "w", "x")
	require.NoError(t, err)
	// 3.0.0 was read before x reached it, 1.0.0 and 2.0.0 while it passed through them.
	members := map[string][]string{v1: {"x"}, v2: {"x"}, v3: {"w"}}

	require.NoError(t, resolveExclusiveSets(context.Background(), rdb, members, []string{v1, v2, v3}))

	assert.Empty(t, members[v1])
	assert.Empty(t, members[v2])
	assert.Equal(t, []string{"w", "x"}, members[v3])
}

func TestTelemetry_SelectedAppsCountADeviceOnce(t *testing.T) {
	mr := miniredis.RunT(t)
	seedTelemetry(t, mr,
		telemetryCheck{app: "a", day: day1, device: "x", version: "1.0.0", channel: "stable", state: "latest"},
		telemetryCheck{app: "b", day: day1, device: "x", version: "1.0.0", channel: "stable", state: "latest"},
		telemetryCheck{app: "b", day: day1, device: "y", version: "1.0.0", channel: "stable", state: "outdated"},
	)

	all := runTelemetry(t, mr, []string{day1})
	selected := runTelemetryApps(t, mr, []string{day1}, []string{"b", "a"}, nil, nil)

	assert.EqualValues(t, 2, selected.Summary.UniqueClients)
	assert.EqualValues(t, 2, selected.Summary.TotalApps)
	assert.Equal(t, all.Summary, selected.Summary)
	assert.Equal(t, all.DailyStats, selected.DailyStats)
}

func TestTelemetryPeriod_ActiveAppsListUniqueClientsPerApp(t *testing.T) {
	mr := miniredis.RunT(t)
	seedTelemetry(t, mr,
		telemetryCheck{app: "a", day: day1, device: "x", version: "1.0.0", channel: "stable", state: "latest"},
		telemetryCheck{app: "a", day: day1, device: "y", version: "1.0.0", channel: "beta", state: "latest"},
		telemetryCheck{app: "a", day: day2, device: "x", version: "1.1.0", channel: "stable", state: "latest"},
		// x reports to b as well: it counts once in the summary and once in each app.
		telemetryCheck{app: "b", day: day1, device: "x", version: "2.0.0", channel: "beta", state: "outdated"},
	)
	// Requests without a device ID still make an app active.
	_, err := mr.Incr("stats:o:c:requests:"+day1, 3)
	require.NoError(t, err)

	r := runTelemetry(t, mr, []string{day1, day2})

	assert.EqualValues(t, 2, r.Summary.UniqueClients)
	assert.Equal(t, 3, r.Summary.TotalApps)
	assert.Equal(t, []ActiveAppUsage{
		{AppName: "a", UniqueClients: 2},
		{AppName: "b", UniqueClients: 1},
		{AppName: "c", UniqueClients: 0},
	}, r.Summary.ActiveApps)

	filtered := runTelemetryFiltered(t, mr, []string{day1, day2}, []string{"beta"}, nil)

	assert.Equal(t, 3, filtered.Summary.TotalApps)
	assert.Equal(t, []ActiveAppUsage{
		{AppName: "a", UniqueClients: 1},
		{AppName: "b", UniqueClients: 1},
		{AppName: "c", UniqueClients: 0},
	}, filtered.Summary.ActiveApps)
}
