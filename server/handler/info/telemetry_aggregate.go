package info

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/go-redis/redis/v8"
	"github.com/sirupsen/logrus"
)

// Redis runs one command at a time, so reads stay small: O(1) commands go in pipelines of
// telemetryCommandBatch, set members in round trips of about telemetryMembersBatch (~2 ms of Redis
// time), and a set larger than that is read with SSCAN.
const (
	telemetryScanCount    = 1000
	telemetryCommandBatch = 1000
	telemetryMembersBatch = 10000
	telemetrySScanCount   = 5000
)

const (
	fieldVersion = iota
	fieldChannel
	fieldPlatform
	fieldArch
	fieldStatus
	fieldCount
)

var telemetryFieldKinds = map[string]int{
	"version_usage": fieldVersion,
	"channels":      fieldChannel,
	"platforms":     fieldPlatform,
	"architectures": fieldArch,
}

type telemetryQuery struct {
	admin         string
	dates         []string
	apps          []string
	channels      []string
	platforms     []string
	architectures []string
	debug         bool
	// Set when the period ends today; nil keeps the status each device last reported.
	newestPublished func(ctx context.Context, apps []string) (newestVersions, error)
}

// The value a device reported on the last day it reported this field. extra holds further values
// from that same day, which only platform and arch can have, because tracking does not clear them
// within a day.
type lastValue struct {
	set   bool
	value string
	date  string
	extra []string
}

func (f *lastValue) remember(value, date string) {
	if !f.set || f.date != date {
		*f = lastValue{set: true, value: value, date: date}
		return
	}
	if f.value != value && !slices.Contains(f.extra, value) {
		f.extra = append(f.extra, value)
	}
}

func (f *lastValue) matches(filter []string) bool {
	if len(filter) == 0 {
		return true
	}
	if !f.set {
		return false
	}
	if slices.Contains(filter, f.value) {
		return true
	}
	for _, other := range f.extra {
		if slices.Contains(filter, other) {
			return true
		}
	}
	return false
}

func (f *lastValue) addTo(bucket periodBucket, id string, filter []string) {
	if !f.set {
		return
	}
	if inFilter(filter, f.value) {
		bucket.add(f.value, id)
	}
	for _, other := range f.extra {
		if inFilter(filter, other) {
			bucket.add(other, id)
		}
	}
}

// Device IDs per value, so a device that reports the same value to several apps counts once.
type periodBucket map[string]map[string]struct{}

func (b periodBucket) add(value, id string) {
	if b[value] == nil {
		b[value] = map[string]struct{}{}
	}
	b[value][id] = struct{}{}
}

func (b periodBucket) counts() map[string]int64 {
	counts := make(map[string]int64, len(b))
	for value, ids := range b {
		counts[value] = int64(len(ids))
	}
	return counts
}

func inFilter(filter []string, value string) bool {
	return len(filter) == 0 || slices.Contains(filter, value)
}

// One device in one app, because one device ID can report to several apps. inScope is the last day
// the device passed that day's filters.
type deviceState struct {
	seen    bool
	inScope string
	fields  [fieldCount]lastValue
}

type appPeriod map[string]*deviceState

func (p appPeriod) device(id string) *deviceState {
	d := p[id]
	if d == nil {
		d = &deviceState{}
		p[id] = d
	}
	return d
}

// One device ID across apps: the last day it was counted in each daily bucket, and whether the
// period counted it, so a device that reports to several apps counts once.
type deviceCounted struct {
	clients, latest, outdated string
	period                    bool
}

type countedDevices map[string]*deviceCounted

func (c countedDevices) device(id string) *deviceCounted {
	d := c[id]
	if d == nil {
		d = &deviceCounted{}
		c[id] = d
	}
	return d
}

type telemetrySetKey struct {
	field int
	value string
	key   string
}

type telemetryDay struct {
	requests, clients, latest, outdated int64
}

type telemetryAppResult struct {
	TotalRequests             int64               `json:"total_requests"`
	UniqueClients             int64               `json:"unique_clients"`
	ClientsUsingLatestVersion int64               `json:"clients_using_latest_version"`
	ClientsOutdated           int64               `json:"clients_outdated"`
	TotalActiveApps           int                 `json:"total_active_apps"`
	ActiveApps                []ActiveAppUsage    `json:"active_apps"`
	DailyStats                []DailyStats        `json:"daily_stats"`
	Versions                  TelemetryVersions   `json:"versions"`
	Platforms                 []PlatformUsage     `json:"platforms"`
	Architectures             []ArchitectureUsage `json:"architectures"`
	Channels                  []ChannelUsage      `json:"channels"`
}

func escapeGlob(s string) string {
	var b strings.Builder
	for _, r := range s {
		if strings.ContainsRune(`\*?[]`, r) {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

// One pass over the keyspace replaces the KEYS calls, and each SCAN step is short.
func scanTelemetryKeys(ctx context.Context, rdb *redis.Client, admin string) ([]string, error) {
	match := "stats:" + escapeGlob(admin) + ":*"
	var keys []string
	var cursor uint64
	for {
		page, next, err := rdb.Scan(ctx, cursor, match, telemetryScanCount).Result()
		if err != nil {
			return nil, err
		}
		keys = append(keys, page...)
		if next == 0 {
			break
		}
		cursor = next
	}
	sort.Strings(keys)
	return slices.Compact(keys), nil
}

func execPipeline(ctx context.Context, rdb *redis.Client, cmds []redis.Cmder) error {
	for start := 0; start < len(cmds); start += telemetryCommandBatch {
		chunk := cmds[start:min(start+telemetryCommandBatch, len(cmds))]
		pipe := rdb.Pipeline()
		for _, cmd := range chunk {
			_ = pipe.Process(ctx, cmd)
		}
		_, _ = pipe.Exec(ctx)
		for _, cmd := range chunk {
			if err := cmd.Err(); err != nil && err != redis.Nil {
				return err
			}
		}
	}
	return nil
}

func scanSet(ctx context.Context, rdb *redis.Client, key string) ([]string, error) {
	var members []string
	var cursor uint64
	for {
		page, next, err := rdb.SScan(ctx, key, cursor, "", telemetrySScanCount).Result()
		if err != nil {
			return nil, err
		}
		members = append(members, page...)
		if next == 0 {
			// SSCAN can return a member twice; SMEMBERS never does.
			sort.Strings(members)
			return slices.Compact(members), nil
		}
		cursor = next
	}
}

// readSets returns the members of each key, sized with SCARD first so no round trip reads more than
// about telemetryMembersBatch members.
func readSets(ctx context.Context, rdb *redis.Client, keys []string) (map[string][]string, error) {
	cards := make([]*redis.IntCmd, len(keys))
	cmds := make([]redis.Cmder, len(keys))
	for i, key := range keys {
		cards[i] = redis.NewIntCmd(ctx, "scard", key)
		cmds[i] = cards[i]
	}
	if err := execPipeline(ctx, rdb, cmds); err != nil {
		return nil, err
	}

	members := make(map[string][]string, len(keys))
	var batchKeys []string
	var batch []redis.Cmder
	var batchSize int64
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		if err := execPipeline(ctx, rdb, batch); err != nil {
			return err
		}
		for i, key := range batchKeys {
			members[key] = batch[i].(*redis.StringSliceCmd).Val()
		}
		batchKeys, batch, batchSize = nil, nil, 0
		return nil
	}
	for i, key := range keys {
		size := cards[i].Val()
		switch {
		case size == 0:
		case size > telemetryMembersBatch:
			all, err := scanSet(ctx, rdb, key)
			if err != nil {
				return nil, err
			}
			members[key] = all
		default:
			if batchSize+size > telemetryMembersBatch {
				if err := flush(); err != nil {
					return nil, err
				}
			}
			batchKeys = append(batchKeys, key)
			batch = append(batch, redis.NewStringSliceCmd(ctx, "smembers", key))
			batchSize += size
		}
	}
	if err := flush(); err != nil {
		return nil, err
	}
	return members, nil
}

// Tracking keeps a device in at most one set of a group (latest/outdated, a day's versions, a day's
// channels), moving it in one transaction. The sets are read apart, so a device that moves during the
// reads can show up in two of them; such devices are read again, each in one transaction, and keep
// what that read finds, also a set of the group read before they reached it. In none of them means
// unknown for the day.
func resolveExclusiveSets(ctx context.Context, rdb *redis.Client, members map[string][]string, keys []string) error {
	if len(keys) < 2 {
		return nil
	}
	seen := map[string]int{}
	var conflicts []string
	for _, key := range keys {
		for _, id := range members[key] {
			seen[id]++
			if seen[id] == 2 {
				conflicts = append(conflicts, id)
			}
		}
	}
	if len(conflicts) == 0 {
		return nil
	}

	found := make(map[string][]string, len(keys))
	chunkSize := max(1, telemetryCommandBatch/len(keys))
	for start := 0; start < len(conflicts); start += chunkSize {
		chunk := conflicts[start:min(start+chunkSize, len(conflicts))]
		cmds := make([][]*redis.BoolCmd, len(chunk))
		if _, err := rdb.TxPipelined(ctx, func(pipe redis.Pipeliner) error {
			for i, id := range chunk {
				cmds[i] = make([]*redis.BoolCmd, len(keys))
				for j, key := range keys {
					cmds[i][j] = pipe.SIsMember(ctx, key, id)
				}
			}
			return nil
		}); err != nil {
			return err
		}
		for i, id := range chunk {
			for j, key := range keys {
				if cmds[i][j].Val() {
					found[key] = append(found[key], id)
				}
			}
		}
	}
	isConflict := make(map[string]bool, len(conflicts))
	for _, id := range conflicts {
		isConflict[id] = true
	}
	for _, key := range keys {
		members[key] = append(slices.DeleteFunc(members[key], func(id string) bool { return isConflict[id] }), found[key]...)
	}
	return nil
}

func memberSet(members map[string][]string, prefix string, values []string) map[string]struct{} {
	set := map[string]struct{}{}
	for _, value := range values {
		for _, id := range members[prefix+value] {
			set[id] = struct{}{}
		}
	}
	return set
}

// aggregateTelemetry returns the JSON document telemetry.lua used to return, for the apps in q.apps, or
// every app with requests in the period when q.apps is empty. All apps go through one pass, so a device
// that reports to several of them counts once. Period breakdowns take each (app, device) at its last known
// value per field; daily buckets use that day's state. With q.newestPublished, period latest and outdated
// compare each device's last version with the newest one published now, because a device that stopped
// checking stays latest in its last report after newer releases ship.
func aggregateTelemetry(ctx context.Context, rdb *redis.Client, keys []string, q telemetryQuery) (string, error) {
	appName := "*"
	if len(q.apps) > 0 {
		appName = strings.Join(q.apps, ",")
	}
	logrus.Debugf("Telemetry input params: admin=%s date_range=%v app=%s channels=%v platforms=%v architectures=%v",
		q.admin, q.dates, appName, q.channels, q.platforms, q.architectures)

	// Oldest day first, so the last day a device was seen sets its period-level state.
	dates := slices.Clone(q.dates)
	sort.Strings(dates)
	dates = slices.Compact(dates)
	statsPrefix := "stats:" + q.admin + ":"

	var apps []string
	if len(q.apps) == 0 {
		logrus.Debugf("Telemetry working date range: %v", dates)
		inRange := map[string]bool{}
		for _, date := range dates {
			inRange[date] = true
		}
		found := map[string]bool{}
		for _, key := range keys {
			at := strings.LastIndex(key, ":requests:")
			if at < len(statsPrefix) || !inRange[key[at+len(":requests:"):]] {
				continue
			}
			rest := key[len(statsPrefix):]
			if i := strings.IndexByte(rest, ':'); i > 0 {
				found[rest[:i]] = true
			}
		}
		for app := range found {
			apps = append(apps, app)
		}
		sort.Strings(apps)
	} else {
		apps = slices.Clone(q.apps)
		sort.Strings(apps)
		apps = slices.Compact(apps)
	}
	logrus.Debugf("Telemetry found apps: %v", apps)

	// Mongo is read while Redis is, so the published versions add no time unless they take longer.
	newestLoaded := make(chan newestVersions, 1)
	if q.newestPublished != nil && len(apps) > 0 {
		go func() {
			loaded, loadErr := q.newestPublished(ctx, apps)
			if loadErr != nil {
				logrus.Errorf("Error loading newest published versions for telemetry apps %v, keeping reported statuses: %v", apps, loadErr)
				loaded = nil
			}
			newestLoaded <- loaded
		}()
	} else {
		newestLoaded <- nil
	}

	knownKeys := make([]string, len(apps))
	for i, app := range apps {
		knownKeys[i] = statsPrefix + app + ":known_versions"
	}
	knownMembers, err := readSets(ctx, rdb, knownKeys)
	if err != nil {
		return "", err
	}
	knownSet := map[string]bool{}
	var knownVersions []string
	for i, app := range apps {
		key := knownKeys[i]
		logrus.Debugf("Telemetry known versions for app %s: %v", app, knownMembers[key])
		logrus.Debugf("Telemetry checking key for app %s: %s", app, key)
		logrus.Debugf("Telemetry versions count for app %s: %d", app, len(knownMembers[key]))
		for _, version := range knownMembers[key] {
			if !knownSet[version] {
				knownSet[version] = true
				knownVersions = append(knownVersions, version)
			}
		}
	}
	logrus.Debugf("Telemetry all versions before sort: %v", knownVersions)
	sort.Strings(knownVersions)
	logrus.Debugf("Telemetry collected known versions: %v", knownVersions)

	// The keys the old KEYS patterns matched, by date and app. A value is the last key segment, as the
	// patterns read it; a version is everything after the date, and only known versions are read.
	type prefixTarget struct {
		date, app string
		field     int
	}
	prefixes := map[string]prefixTarget{}
	for _, app := range apps {
		for kind, field := range telemetryFieldKinds {
			for _, date := range dates {
				prefixes[statsPrefix+app+":"+kind+":"+date+":"] = prefixTarget{date: date, app: app, field: field}
			}
		}
	}
	setKeys := map[string]map[string][]telemetrySetKey{}
	for _, key := range keys {
		for i := len(statsPrefix); i < len(key); i++ {
			if key[i] != ':' {
				continue
			}
			target, ok := prefixes[key[:i+1]]
			if !ok {
				continue
			}
			value := key[strings.LastIndexByte(key, ':')+1:]
			if target.field == fieldVersion {
				value = key[i+1:]
				if !knownSet[value] {
					continue
				}
			}
			if value == "" {
				continue
			}
			if setKeys[target.date] == nil {
				setKeys[target.date] = map[string][]telemetrySetKey{}
			}
			setKeys[target.date][target.app] = append(setKeys[target.date][target.app], telemetrySetKey{field: target.field, value: value, key: key})
		}
	}
	for _, byApp := range setKeys {
		for _, list := range byApp {
			sort.Slice(list, func(i, j int) bool { return list[i].key < list[j].key })
		}
	}

	hasFilters := len(q.channels) > 0 || len(q.platforms) > 0 || len(q.architectures) > 0
	periods := map[string]appPeriod{}
	for _, app := range apps {
		periods[app] = appPeriod{}
		logrus.Debugf("Telemetry processing app %s: date_range=%v", app, dates)
	}
	activeApps := map[string]bool{}
	counted := countedDevices{}
	var dailyStats []DailyStats
	// Running unions per breakdown; they only feed debug logs, so they are built in debug mode only.
	debugUnions := map[int]map[string]map[string]struct{}{}
	debugFilters := map[int][]string{fieldVersion: nil, fieldChannel: q.channels, fieldPlatform: q.platforms, fieldArch: q.architectures}
	debugNames := map[int]string{fieldVersion: "version", fieldChannel: "channel", fieldPlatform: "platform", fieldArch: "arch"}
	var totalRequests int64

	for _, date := range dates {
		var requestCmds []*redis.StringCmd
		var cmds []redis.Cmder
		var readKeys []string
		for _, app := range apps {
			base := statsPrefix + app
			cmd := redis.NewStringCmd(ctx, "get", base+":requests:"+date)
			requestCmds = append(requestCmds, cmd)
			cmds = append(cmds, cmd)
			readKeys = append(readKeys, base+":unique_clients:"+date, base+":clients_using_latest_version:"+date, base+":clients_outdated:"+date)
			for _, sk := range setKeys[date][app] {
				readKeys = append(readKeys, sk.key)
			}
		}
		if err := execPipeline(ctx, rdb, cmds); err != nil {
			return "", err
		}
		members, err := readSets(ctx, rdb, readKeys)
		if err != nil {
			return "", err
		}

		var day telemetryDay
		for i, app := range apps {
			base := statsPrefix + app
			logrus.Debugf("Telemetry processing date %s for app %s: base_pattern=%s", date, app, base)
			period := periods[app]
			latestKey := base + ":clients_using_latest_version:" + date
			outdatedKey := base + ":clients_outdated:" + date
			var versionKeys, channelKeys []string
			for _, sk := range setKeys[date][app] {
				switch sk.field {
				case fieldVersion:
					versionKeys = append(versionKeys, sk.key)
				case fieldChannel:
					channelKeys = append(channelKeys, sk.key)
				}
			}
			for _, group := range [][]string{{latestKey, outdatedKey}, versionKeys, channelKeys} {
				if err := resolveExclusiveSets(ctx, rdb, members, group); err != nil {
					return "", err
				}
			}

			var channelSet, platformSet, archSet map[string]struct{}
			if hasFilters {
				channelSet = memberSet(members, base+":channels:"+date+":", q.channels)
				platformSet = memberSet(members, base+":platforms:"+date+":", q.platforms)
				archSet = memberSet(members, base+":architectures:"+date+":", q.architectures)
			}
			unique := members[base+":unique_clients:"+date]
			uniqueInScope := 0
			for _, id := range unique {
				d := period.device(id)
				d.seen = true
				if _, ok := channelSet[id]; len(q.channels) > 0 && !ok {
					continue
				}
				if _, ok := platformSet[id]; len(q.platforms) > 0 && !ok {
					continue
				}
				if _, ok := archSet[id]; len(q.architectures) > 0 && !ok {
					continue
				}
				d.inScope = date
				uniqueInScope++
				if c := counted.device(id); c.clients != date {
					c.clients = date
					day.clients++
				}
			}

			raw, err := requestCmds[i].Result()
			if err != nil && err != redis.Nil {
				return "", err
			}
			requests, _ := strconv.ParseInt(raw, 10, 64)
			totalRequests += requests
			if requests > 0 || len(unique) > 0 {
				activeApps[app] = true
			}

			day.requests += requests
			latestCount, outdatedCount := 0, 0
			for _, id := range members[latestKey] {
				d := period.device(id)
				d.fields[fieldStatus].remember("latest", date)
				if d.inScope != date {
					continue
				}
				latestCount++
				if c := counted.device(id); c.latest != date {
					c.latest = date
					day.latest++
				}
			}
			for _, id := range members[outdatedKey] {
				d := period.device(id)
				d.fields[fieldStatus].remember("outdated", date)
				if d.inScope != date {
					continue
				}
				outdatedCount++
				if c := counted.device(id); c.outdated != date {
					c.outdated = date
					day.outdated++
				}
			}

			if q.debug {
				daySummary := fmt.Sprintf("total_requests=%d unique_clients=%d clients_using_latest_version=%d clients_outdated=%d",
					day.requests, day.clients, day.latest, day.outdated)
				logrus.Debugf("Telemetry daily stats before for app %s date %s: %s", app, date, daySummary)
				logrus.Debugf("Telemetry daily stats after for app %s date %s: %s", app, date, daySummary)
			}
			logrus.Debugf("Telemetry requests for app %s date %s: %d", app, date, requests)
			logrus.Debugf("Telemetry unique clients for app %s date %s: %d", app, date, uniqueInScope)
			logrus.Debugf("Telemetry latest version clients for app %s date %s: %d", app, date, latestCount)
			logrus.Debugf("Telemetry outdated clients for app %s date %s: %d", app, date, outdatedCount)

			for _, sk := range setKeys[date][app] {
				for _, id := range members[sk.key] {
					// Recorded before any filter check: a filter matches a device's last value, not any day's.
					period.device(id).fields[sk.field].remember(sk.value, date)
				}
			}

			if q.debug {
				logDebugUnion := func(field int, value string, ids []string) {
					if !inFilter(debugFilters[field], value) {
						return
					}
					if debugUnions[field] == nil {
						debugUnions[field] = map[string]map[string]struct{}{}
					}
					union := debugUnions[field][value]
					if union == nil {
						union = map[string]struct{}{}
						debugUnions[field][value] = union
					}
					for _, id := range ids {
						if d := period[id]; d != nil && d.inScope == date {
							union[id] = struct{}{}
						}
					}
					if len(union) > 0 {
						logrus.Debugf("Telemetry %s usage for app %s date %s %s: %d", debugNames[field], app, date, value, len(union))
					}
				}
				for _, version := range knownVersions {
					logDebugUnion(fieldVersion, version, members[base+":version_usage:"+date+":"+version])
				}
				for _, sk := range setKeys[date][app] {
					if sk.field != fieldVersion {
						logDebugUnion(sk.field, sk.value, members[sk.key])
					}
				}
			}
		}
		if len(apps) > 0 {
			dailyStats = append(dailyStats, DailyStats{
				Date:                      date,
				TotalRequests:             day.requests,
				UniqueClients:             day.clients,
				ClientsUsingLatestVersion: day.latest,
				ClientsOutdated:           day.outdated,
			})
		}
	}

	newest := <-newestLoaded
	parsed := versionCache{}
	var statusFromPublished, appClientsInScope int

	// Period totals take each device at its last known state in each app, and count it once per value
	// across apps. Filters match that last state too.
	var periodClients int64
	appClients := map[string]int64{}
	statusSets := periodBucket{}
	versionSets := periodBucket{}
	platformSets := periodBucket{}
	archSets := periodBucket{}
	channelSets := periodBucket{}
	for _, app := range apps {
		for id, d := range periods[app] {
			if !d.seen ||
				!d.fields[fieldChannel].matches(q.channels) ||
				!d.fields[fieldPlatform].matches(q.platforms) ||
				!d.fields[fieldArch].matches(q.architectures) {
				continue
			}
			if c := counted.device(id); !c.period {
				c.period = true
				periodClients++
			}
			appClientsInScope++
			appClients[app]++
			if status, ok := publishedStatus(newest, parsed, app, d); ok {
				statusSets.add(status, id)
				statusFromPublished++
			} else {
				d.fields[fieldStatus].addTo(statusSets, id, nil)
			}
			d.fields[fieldVersion].addTo(versionSets, id, nil)
			d.fields[fieldPlatform].addTo(platformSets, id, q.platforms)
			d.fields[fieldArch].addTo(archSets, id, q.architectures)
			d.fields[fieldChannel].addTo(channelSets, id, q.channels)
		}
	}
	logrus.Debugf("Telemetry period statuses compared with newest published versions: %d of %d app clients (published groups: %d)",
		statusFromPublished, appClientsInScope, len(newest))
	statusCounts := statusSets.counts()
	versionCounts := versionSets.counts()
	platformCounts := platformSets.counts()
	archCounts := archSets.counts()
	channelCounts := channelSets.counts()

	result := telemetryAppResult{
		TotalRequests:             totalRequests,
		UniqueClients:             periodClients,
		ClientsUsingLatestVersion: statusCounts["latest"],
		ClientsOutdated:           statusCounts["outdated"],
		TotalActiveApps:           len(activeApps),
		DailyStats:                dailyStats,
	}
	logrus.Debugf("Telemetry final daily stats: %+v", result.DailyStats)
	logrus.Debugf("Telemetry final known versions: %v", knownVersions)

	activeList := make([]string, 0, len(activeApps))
	for _, app := range apps {
		if activeApps[app] {
			activeList = append(activeList, app)
		}
	}
	logrus.Debugf("Telemetry active apps before count: %v", activeList)
	logrus.Debugf("Telemetry active apps count: %d", len(activeList))
	logrus.Debugf("Telemetry result total active apps: %d", result.TotalActiveApps)
	logrus.Debugf("Telemetry active apps: %v", activeList)

	// A device that reports to several apps counts in each of them here, so these can add up to more
	// than the summary's unique clients.
	result.ActiveApps = make([]ActiveAppUsage, 0, len(activeList))
	for _, app := range activeList {
		result.ActiveApps = append(result.ActiveApps, ActiveAppUsage{AppName: app, UniqueClients: appClients[app]})
	}
	slices.SortFunc(result.ActiveApps, func(a, b ActiveAppUsage) int {
		if c := cmp.Compare(b.UniqueClients, a.UniqueClients); c != 0 {
			return c
		}
		return strings.Compare(a.AppName, b.AppName)
	})

	result.Versions.KnownVersions = knownVersions
	var usedVersions []string
	for _, version := range knownVersions {
		if count := versionCounts[version]; count > 0 {
			result.Versions.Usage = append(result.Versions.Usage, VersionUsage{Version: version, ClientCount: count})
			usedVersions = append(usedVersions, version)
		}
	}
	result.Versions.UsedVersionsCount = len(usedVersions)
	logrus.Debugf("Telemetry used versions before count: %v", usedVersions)
	logrus.Debugf("Telemetry used versions count: %d", len(usedVersions))
	logrus.Debugf("Telemetry result used versions count: %d", result.Versions.UsedVersionsCount)
	logrus.Debugf("Telemetry used versions: %v", usedVersions)
	logrus.Debugf("Telemetry version usage: %+v", result.Versions.Usage)

	for _, name := range sortedKeys(platformCounts) {
		result.Platforms = append(result.Platforms, PlatformUsage{Platform: name, ClientCount: platformCounts[name]})
	}
	for _, name := range sortedKeys(archCounts) {
		result.Architectures = append(result.Architectures, ArchitectureUsage{Arch: name, ClientCount: archCounts[name]})
	}
	for _, name := range sortedKeys(channelCounts) {
		result.Channels = append(result.Channels, ChannelUsage{Channel: name, ClientCount: channelCounts[name]})
	}

	encoded, err := json.Marshal(result)
	if err != nil {
		return "", err
	}
	logrus.Debugf("Telemetry final result before encode: %+v", result)
	logrus.Debugf("Telemetry final result: %s", encoded)
	return string(encoded), nil
}

func sortedKeys(m map[string]int64) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
