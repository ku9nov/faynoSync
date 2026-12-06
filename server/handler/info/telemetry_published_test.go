package info

import (
	"context"
	"errors"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/hashicorp/go-version"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/bson/primitive"
)

func newestOf(t *testing.T, entries map[publishedKey]string) newestVersions {
	t.Helper()
	newest := newestVersions{}
	for key, raw := range entries {
		v, err := version.NewVersion(raw)
		require.NoError(t, err)
		newest[key] = v
	}
	return newest
}

func publishedQuery(days []string, newest newestVersions, err error) telemetryQuery {
	return telemetryQuery{
		admin: "o",
		dates: days,
		newestPublished: func(context.Context, []string) (newestVersions, error) {
			return newest, err
		},
	}
}

func TestTelemetryPeriod_StatusComparesLastVersionWithNewestPublished(t *testing.T) {
	mr := miniredis.RunT(t)
	seedTelemetry(t, mr,
		// Last told latest, but 1.13.0 is out since.
		telemetryCheck{day: day1, device: "a", version: "1.3.0", channel: "stable", state: "latest"},
		telemetryCheck{day: day1, device: "s", version: "1.12.0", channel: "stable", state: "latest"},
		telemetryCheck{day: day2, device: "b", version: "1.13.0", channel: "stable", state: "latest"},
		// A build ahead of the published one.
		telemetryCheck{day: day1, device: "c", version: "2.0.0", channel: "stable", state: "latest"},
		// Outdated against a release that was pulled since.
		telemetryCheck{day: day1, device: "p", version: "1.13.0", channel: "stable", state: "outdated"},
		telemetryCheck{day: day1, device: "n", version: "1.12.0", channel: "nightly", state: "latest"},
	)
	newest := newestOf(t, map[publishedKey]string{
		{app: "a", channel: "stable", platform: "linux", arch: "x64"}:  "1.13.0",
		{app: "a", channel: "nightly", platform: "linux", arch: "x64"}: "1.12.0",
	})

	r := runTelemetryQuery(t, mr, publishedQuery([]string{day1, day2}, newest, nil))

	assert.EqualValues(t, 6, r.Summary.UniqueClients)
	assert.EqualValues(t, 4, r.Summary.ClientsUsingLatestVersion)
	assert.EqualValues(t, 2, r.Summary.ClientsOutdated)
	// Days keep what each check answered then.
	assert.Equal(t, []DailyStats{
		{Date: day1, TotalRequests: 5, UniqueClients: 5, ClientsUsingLatestVersion: 4, ClientsOutdated: 1},
		{Date: day2, TotalRequests: 1, UniqueClients: 1, ClientsUsingLatestVersion: 1, ClientsOutdated: 0},
	}, r.DailyStats)
}

func TestTelemetryPeriod_PublishedStatusUsesTheDevicesChannelPlatformAndArch(t *testing.T) {
	mr := miniredis.RunT(t)
	seedTelemetry(t, mr,
		telemetryCheck{day: day1, device: "w", version: "1.2.0", channel: "stable", platform: "windows", state: "latest"},
		telemetryCheck{day: day1, device: "l", version: "1.2.0", channel: "stable", platform: "linux", state: "latest"},
		// Checked without a channel, so compared with every channel.
		telemetryCheck{day: day1, device: "e", version: "1.5.0", channel: "", platform: "linux", state: "latest"},
	)
	newest := newestOf(t, map[publishedKey]string{
		{app: "a", channel: "stable", platform: "windows", arch: "x64"}: "1.2.0",
		{app: "a", channel: "stable", platform: "linux", arch: "x64"}:   "1.5.0",
		{app: "a", channel: "", platform: "linux", arch: "x64"}:         "1.6.0",
	})

	r := runTelemetryQuery(t, mr, publishedQuery([]string{day1}, newest, nil))

	assert.EqualValues(t, 1, r.Summary.ClientsUsingLatestVersion)
	assert.EqualValues(t, 2, r.Summary.ClientsOutdated)
}

func TestTelemetryPeriod_KeepsReportedStatusWhenPublishedCannotTell(t *testing.T) {
	stableLinux := publishedKey{app: "a", channel: "stable", platform: "linux", arch: "x64"}
	cases := map[string]struct {
		checks           []telemetryCheck
		newest           map[publishedKey]string
		err              error
		latest, outdated int64
	}{
		"nothing published for its arch": {
			checks: []telemetryCheck{{day: day1, device: "x", version: "1.0.0", channel: "stable", state: "latest"}},
			newest: map[publishedKey]string{{app: "a", channel: "stable", platform: "linux", arch: "arm64"}: "2.0.0"},
			latest: 1,
		},
		"nothing published for its app": {
			checks: []telemetryCheck{{day: day1, device: "x", version: "1.0.0", channel: "stable", state: "latest"}},
			newest: map[publishedKey]string{{app: "other", channel: "stable", platform: "linux", arch: "x64"}: "2.0.0"},
			latest: 1,
		},
		"version that does not parse": {
			checks: []telemetryCheck{{day: day1, device: "x", version: "nightly", channel: "stable", state: "latest"}},
			newest: map[publishedKey]string{stableLinux: "2.0.0"},
			latest: 1,
		},
		"two platforms on its last day": {
			checks: []telemetryCheck{
				{day: day1, device: "x", version: "1.0.0", channel: "stable", platform: "linux", state: "latest"},
				{day: day1, device: "x", version: "1.0.0", channel: "stable", platform: "windows", state: "latest"},
			},
			newest: map[publishedKey]string{
				stableLinux: "2.0.0",
				{app: "a", channel: "stable", platform: "windows", arch: "x64"}: "2.0.0",
			},
			latest: 1,
		},
		"state never reported": {
			checks: []telemetryCheck{{day: day1, device: "x", version: "1.0.0", channel: "stable", state: ""}},
			newest: map[publishedKey]string{stableLinux: "2.0.0"},
		},
		"published versions failed to load": {
			checks:   []telemetryCheck{{day: day1, device: "x", version: "1.0.0", channel: "stable", state: "outdated"}},
			err:      errors.New("mongo down"),
			outdated: 1,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			mr := miniredis.RunT(t)
			seedTelemetry(t, mr, tc.checks...)

			r := runTelemetryQuery(t, mr, publishedQuery([]string{day1}, newestOf(t, tc.newest), tc.err))

			assert.EqualValues(t, tc.latest, r.Summary.ClientsUsingLatestVersion)
			assert.EqualValues(t, tc.outdated, r.Summary.ClientsOutdated)
		})
	}
}

func TestTelemetryPeriod_PublishedVersionsLoadedForAggregatedApps(t *testing.T) {
	mr := miniredis.RunT(t)
	seedTelemetry(t, mr,
		telemetryCheck{app: "b", day: day1, device: "x", version: "1.0.0", channel: "stable", state: "latest"},
		telemetryCheck{app: "a", day: day1, device: "y", version: "1.0.0", channel: "stable", state: "latest"},
	)
	load := func(q telemetryQuery) []string {
		var got []string
		q.newestPublished = func(_ context.Context, apps []string) (newestVersions, error) {
			got = apps
			return nil, nil
		}
		runTelemetryQuery(t, mr, q)
		return got
	}

	assert.Equal(t, []string{"a", "b"}, load(telemetryQuery{admin: "o", dates: []string{day1}}))
	assert.Equal(t, []string{"b"}, load(telemetryQuery{admin: "o", dates: []string{day1}, apps: []string{"b"}}))
}

func TestFoldNewestPublished_EmptyChannelTakesTheNewestOfAllChannels(t *testing.T) {
	app, stable, nightly := primitive.NewObjectID(), primitive.NewObjectID(), primitive.NewObjectID()
	linux, windows, x64, gone := primitive.NewObjectID(), primitive.NewObjectID(), primitive.NewObjectID(), primitive.NewObjectID()
	groups := []publishedGroup{
		{ID: publishedGroupID{App: app, Channel: stable, Platform: linux, Arch: x64}, Version: "1.10.0"},
		// Older than 1.10.0, though it sorts after it as a string.
		{ID: publishedGroupID{App: app, Channel: nightly, Platform: linux, Arch: x64}, Version: "1.9.0"},
		{ID: publishedGroupID{App: app, Channel: nightly, Platform: windows, Arch: x64}, Version: "1.11.0"},
		{ID: publishedGroupID{App: app, Channel: stable, Platform: windows, Arch: x64}, Version: "not-a-version"},
		// A version without a channel.
		{ID: publishedGroupID{App: app, Platform: windows, Arch: x64}, Version: "0.5.0"},
		// A platform whose meta document is gone.
		{ID: publishedGroupID{App: app, Channel: stable, Platform: gone, Arch: x64}, Version: "9.9.9"},
	}
	names := map[primitive.ObjectID]string{stable: "stable", nightly: "nightly", linux: "linux", windows: "windows", x64: "x64"}

	newest := foldNewestPublished(groups, map[primitive.ObjectID]string{app: "a"}, names)

	got := map[publishedKey]string{}
	for key, v := range newest {
		got[key] = v.Original()
	}
	assert.Equal(t, map[publishedKey]string{
		{app: "a", channel: "stable", platform: "linux", arch: "x64"}:    "1.10.0",
		{app: "a", channel: "nightly", platform: "linux", arch: "x64"}:   "1.9.0",
		{app: "a", channel: "", platform: "linux", arch: "x64"}:          "1.10.0",
		{app: "a", channel: "nightly", platform: "windows", arch: "x64"}: "1.11.0",
		{app: "a", channel: "", platform: "windows", arch: "x64"}:        "1.11.0",
	}, got)
}
