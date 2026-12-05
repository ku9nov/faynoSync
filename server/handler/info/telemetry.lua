-- Telemetry aggregation script
-- Args:
-- 1: admin name
-- 2: date range (JSON array of dates)
-- 3: app name (or '*' for all apps)
-- 4: filter channels (JSON array)
-- 5: filter platforms (JSON array)
-- 6: filter architectures (JSON array)
-- 7: debug mode (boolean)

local admin = ARGV[1]
local date_range = cjson.decode(ARGV[2])
local app_name = ARGV[3]
local filter_channels = cjson.decode(ARGV[4]) or {}
local filter_platforms = cjson.decode(ARGV[5]) or {}
local filter_architectures = cjson.decode(ARGV[6]) or {}
local debug_mode = ARGV[7] == "true"

-- Helper function for debug logging with TTL
local function debug_log(key, value)
    if debug_mode then
        redis.call('SET', key, value, 'EX', 300) -- 300 seconds = 5 minutes
    end
end

-- Debug: Log input parameters
debug_log('debug:input_params', cjson.encode({
    admin = admin,
    date_range = date_range,
    app_name = app_name,
    filter_channels = filter_channels,
    filter_platforms = filter_platforms,
    filter_architectures = filter_architectures
}))

-- Oldest day first, so the last day a device was seen sets its period-level state.
table.sort(date_range)

-- Initialize result structure
local result = {
    total_requests = 0,
    unique_clients = 0,
    clients_using_latest_version = 0,
    clients_outdated = 0,
    total_active_apps = 0,
    daily_stats = {},
    versions = {
        known_versions = {},
        usage = {},
        used_versions_count = 0
    },
    platforms = {},
    architectures = {},
    channels = {}
}

-- Helper function to check if value is in array
local function in_array(arr, val)
    -- Check if array is empty (no filters)
    if type(arr) ~= "table" or next(arr) == nil then
        return true
    end
    -- Check if value exists in array
    for _, v in ipairs(arr) do
        if v == val then
            return true
        end
    end
    return false
end

-- Helper function to check if version is already in known versions
local function version_exists(versions, version)
    for _, v in ipairs(versions) do
        if v == version then
            return true
        end
    end
    return false
end

-- Helper function to count items in a set-like table
local function count_set_items(set_table)
    local count = 0
    for _ in pairs(set_table) do
        count = count + 1
    end
    return count
end

-- Helper function to merge one set into another
local function merge_sets(target_set, source_set)
    for item, _ in pairs(source_set) do
        target_set[item] = true
    end
end

-- Helper function to ensure nested set exists
local function ensure_nested_set(container, key)
    if not container[key] then
        container[key] = {}
    end
    return container[key]
end

-- Get all apps if app_name is '*'
local apps = {}
if app_name == "*" then
    -- Debug: Log the date range we're working with
    debug_log('debug:working_date_range', cjson.encode(date_range))
    
    -- Get all apps that have data for any date in the range
    local all_apps = {}
    for _, date in ipairs(date_range) do
        local pattern = "stats:" .. admin .. ":*:requests:" .. date
        local keys = redis.call('KEYS', pattern)
        for _, key in ipairs(keys) do
            local app = string.match(key, "stats:" .. admin .. ":([^:]+):")
            if app then
                all_apps[app] = true
            end
        end
    end
    
    -- Convert table to array
    for app, _ in pairs(all_apps) do
        table.insert(apps, app)
    end
else
    table.insert(apps, app_name)
end

-- Debug: Log found apps
debug_log('debug:found_apps', cjson.encode(apps))

-- First collect all known versions
local all_known_versions = {}
for _, app in ipairs(apps) do
    local known_versions_key = "stats:" .. admin .. ":" .. app .. ":known_versions"
    local known_versions = redis.call('SMEMBERS', known_versions_key)
    
    -- Debug: Log known versions for each app
    debug_log('debug:known_versions_' .. app, cjson.encode(known_versions))
    
    -- Debug: Log the key we're checking
    debug_log('debug:checking_key_' .. app, known_versions_key)
    
    -- Debug: Log the number of versions found
    debug_log('debug:versions_count_' .. app, #known_versions)
    
    for _, version in ipairs(known_versions) do
        if not version_exists(all_known_versions, version) then
            table.insert(all_known_versions, version)
        end
    end
end

-- Debug: Log all collected versions before sorting
debug_log('debug:all_versions_before_sort', cjson.encode(all_known_versions))

-- Sort versions and assign to result
table.sort(all_known_versions)
result.versions.known_versions = all_known_versions

-- Debug: Log collected known versions
debug_log('debug:collected_known_versions', cjson.encode(result.versions.known_versions))

-- Helper function to get filtered client IDs based on filters
local function get_filtered_clients(admin, app, date, filter_channels, filter_platforms, filter_architectures)
    local all_clients = {}
    local filtered_clients = {}
    
    -- Get all clients for this app and date
    local clients_key = "stats:" .. admin .. ":" .. app .. ":unique_clients:" .. date
    local all_client_ids = redis.call('SMEMBERS', clients_key)
    
    -- Convert to table for faster lookup
    for _, client_id in ipairs(all_client_ids) do
        all_clients[client_id] = true
    end
    
    -- If no filters are active, return all clients
    if (not filter_channels or type(filter_channels) ~= "table" or next(filter_channels) == nil) and 
       (not filter_platforms or type(filter_platforms) ~= "table" or next(filter_platforms) == nil) and 
       (not filter_architectures or type(filter_architectures) ~= "table" or next(filter_architectures) == nil) then
        return all_clients, all_clients
    end
    
    -- Check each client against filters
    for client_id, _ in pairs(all_clients) do
        local matches_filters = true
        
        -- Check channel filters
        if filter_channels and type(filter_channels) == "table" and next(filter_channels) ~= nil then
            local matches_channel = false
            for _, channel in ipairs(filter_channels) do
                local channel_key = "stats:" .. admin .. ":" .. app .. ":channels:" .. date .. ":" .. channel
                if redis.call('SISMEMBER', channel_key, client_id) == 1 then
                    matches_channel = true
                    break
                end
            end
            if not matches_channel then
                matches_filters = false
            end
        end
        
        -- Check platform filters
        if matches_filters and filter_platforms and type(filter_platforms) == "table" and next(filter_platforms) ~= nil then
            local matches_platform = false
            for _, platform in ipairs(filter_platforms) do
                local platform_key = "stats:" .. admin .. ":" .. app .. ":platforms:" .. date .. ":" .. platform
                if redis.call('SISMEMBER', platform_key, client_id) == 1 then
                    matches_platform = true
                    break
                end
            end
            if not matches_platform then
                matches_filters = false
            end
        end
        
        -- Check architecture filters
        if matches_filters and filter_architectures and type(filter_architectures) == "table" and next(filter_architectures) ~= nil then
            local matches_arch = false
            for _, arch in ipairs(filter_architectures) do
                local arch_key = "stats:" .. admin .. ":" .. app .. ":architectures:" .. date .. ":" .. arch
                if redis.call('SISMEMBER', arch_key, client_id) == 1 then
                    matches_arch = true
                    break
                end
            end
            if not matches_arch then
                matches_filters = false
            end
        end
        
        if matches_filters then
            filtered_clients[client_id] = true
        end
    end
    
    return filtered_clients, all_clients
end

local daily_stats_map = {}
-- Running unions per breakdown; they only feed the debug logs below, so they are built in debug mode only.
local version_client_sets = {}
local platform_client_sets = {}
local arch_client_sets = {}
local channel_client_sets = {}

-- Per app: the devices seen in the period, and for each field (version, channel, platform, arch, status)
-- the value from the last day a device reported it. Flat tables keyed by device ID, so a later day only
-- overwrites entries. extra holds further values from that same day, which only platform and arch can have,
-- because tracking does not clear them within a day. Keyed by app, because one device ID can report to
-- several apps.
local app_periods = {}

local function new_field()
    return {value = {}, date = {}, extra = {}}
end

local function period_for(app)
    local period = app_periods[app]
    if not period then
        period = {
            seen = {},
            version = new_field(),
            channel = new_field(),
            platform = new_field(),
            arch = new_field(),
            status = new_field()
        }
        app_periods[app] = period
    end
    return period
end

-- Dates run oldest first, so a later day replaces what an earlier day left.
local function remember(field, client_ids, value, date)
    local values, dates, extras = field.value, field.date, field.extra
    for _, client_id in ipairs(client_ids) do
        if dates[client_id] ~= date then
            values[client_id] = value
            dates[client_id] = date
            extras[client_id] = nil
        elseif values[client_id] ~= value then
            local more = extras[client_id]
            if not more then
                more = {}
                extras[client_id] = more
            end
            more[value] = true
        end
    end
end

local function last_matches(filter, field, client_id)
    if type(filter) ~= "table" or next(filter) == nil then
        return true
    end
    local value = field.value[client_id]
    if value == nil then
        return false
    end
    if in_array(filter, value) then
        return true
    end
    local more = field.extra[client_id]
    if more then
        for other, _ in pairs(more) do
            if in_array(filter, other) then
                return true
            end
        end
    end
    return false
end

-- Process each app
for _, app in ipairs(apps) do
    -- Debug: Log current app and date range
    debug_log('debug:processing_app_' .. app, cjson.encode({
        app = app,
        date_range = date_range
    }))
    
    -- Process each date in the range
    for _, date in ipairs(date_range) do
        local base_pattern = "stats:" .. admin .. ":" .. app
        
        -- Debug: Log current date processing
        debug_log('debug:processing_date_' .. app .. '_' .. date, cjson.encode({
            date = date,
            base_pattern = base_pattern
        }))
        
        -- Get filtered clients for this date
        local filtered_clients, day_clients = get_filtered_clients(admin, app, date, filter_channels, filter_platforms, filter_architectures)
        local period = period_for(app)
        for client_id, _ in pairs(day_clients) do
            period.seen[client_id] = true
        end
        
        -- Get total requests
        local requests_key = base_pattern .. ":requests:" .. date
        local requests = tonumber(redis.call('GET', requests_key)) or 0
        result.total_requests = result.total_requests + requests

        -- Ensure daily bucket exists
        if not daily_stats_map[date] then
            daily_stats_map[date] = {
                total_requests = 0,
                unique_clients = {},
                clients_using_latest_version = {},
                clients_outdated = {}
            }
        end
        daily_stats_map[date].total_requests = daily_stats_map[date].total_requests + requests
        
        -- Count filtered unique clients
        local filtered_unique_count = count_set_items(filtered_clients)
        merge_sets(daily_stats_map[date].unique_clients, filtered_clients)
        
        -- Count filtered latest version clients
        local latest_key = base_pattern .. ":clients_using_latest_version:" .. date
        local latest_clients = redis.call('SMEMBERS', latest_key)
        remember(period.status, latest_clients, 'latest', date)
        local latest_clients_for_scope = {}
        for _, client_id in ipairs(latest_clients) do
            if filtered_clients[client_id] then
                latest_clients_for_scope[client_id] = true
            end
        end
        local filtered_latest_count = count_set_items(latest_clients_for_scope)
        merge_sets(daily_stats_map[date].clients_using_latest_version, latest_clients_for_scope)
        
        -- Count filtered outdated clients
        local outdated_key = base_pattern .. ":clients_outdated:" .. date
        local outdated_clients = redis.call('SMEMBERS', outdated_key)
        remember(period.status, outdated_clients, 'outdated', date)
        local outdated_clients_for_scope = {}
        for _, client_id in ipairs(outdated_clients) do
            if filtered_clients[client_id] then
                outdated_clients_for_scope[client_id] = true
            end
        end
        local filtered_outdated_count = count_set_items(outdated_clients_for_scope)
        merge_sets(daily_stats_map[date].clients_outdated, outdated_clients_for_scope)

        -- Debug: Log daily stats before update
        debug_log('debug:daily_stats_before_' .. app .. '_' .. date, cjson.encode(daily_stats_map[date]))

        -- Debug: Log daily stats after update
        debug_log('debug:daily_stats_after_' .. app .. '_' .. date, cjson.encode(daily_stats_map[date]))
        
        -- Debug: Log requests for this date
        debug_log('debug:requests_' .. app .. '_' .. date, tostring(requests))
        
        -- Debug: Log unique clients for this date
        debug_log('debug:unique_clients_' .. app .. '_' .. date, tostring(filtered_unique_count))
        
        -- Debug: Log latest version clients for this date
        debug_log('debug:latest_version_clients_' .. app .. '_' .. date, tostring(filtered_latest_count))
        
        -- Debug: Log outdated clients for this date
        debug_log('debug:outdated_clients_' .. app .. '_' .. date, tostring(filtered_outdated_count))
        
        -- Get version usage for all known versions (filtered)
        for _, version in ipairs(result.versions.known_versions) do
            local version_key = base_pattern .. ":version_usage:" .. date .. ":" .. version
            local version_clients = redis.call('SMEMBERS', version_key)
            remember(period.version, version_clients, version, date)
            if debug_mode then
                local version_set = ensure_nested_set(version_client_sets, version)
                for _, client_id in ipairs(version_clients) do
                    if filtered_clients[client_id] then
                        version_set[client_id] = true
                    end
                end
                local filtered_version_count = count_set_items(version_set)
                if filtered_version_count > 0 then
                    -- Debug: Log version usage for this date
                    debug_log('debug:version_usage_' .. app .. '_' .. date .. '_' .. version, tostring(filtered_version_count))
                end
            end
        end
        
        -- Get platform usage (filtered)
        local platform_pattern = base_pattern .. ":platforms:" .. date .. ":*"
        local platform_keys = redis.call('KEYS', platform_pattern)
        for _, key in ipairs(platform_keys) do
            local platform = string.match(key, ":([^:]+)$")
            local platform_clients = redis.call('SMEMBERS', key)
            -- Recorded before the filter check: a filter matches a device's last platform, not any day's.
            remember(period.platform, platform_clients, platform, date)
            if debug_mode and in_array(filter_platforms, platform) then
                local platform_set = ensure_nested_set(platform_client_sets, platform)
                for _, client_id in ipairs(platform_clients) do
                    if filtered_clients[client_id] then
                        platform_set[client_id] = true
                    end
                end
                local filtered_platform_count = count_set_items(platform_set)
                if filtered_platform_count > 0 then
                    -- Debug: Log platform usage for this date
                    debug_log('debug:platform_usage_' .. app .. '_' .. date .. '_' .. platform, tostring(filtered_platform_count))
                end
            end
        end
        
        -- Get architecture usage (filtered)
        local arch_pattern = base_pattern .. ":architectures:" .. date .. ":*"
        local arch_keys = redis.call('KEYS', arch_pattern)
        for _, key in ipairs(arch_keys) do
            local arch = string.match(key, ":([^:]+)$")
            local arch_clients = redis.call('SMEMBERS', key)
            -- Recorded before the filter check: a filter matches a device's last arch, not any day's.
            remember(period.arch, arch_clients, arch, date)
            if debug_mode and in_array(filter_architectures, arch) then
                local arch_set = ensure_nested_set(arch_client_sets, arch)
                for _, client_id in ipairs(arch_clients) do
                    if filtered_clients[client_id] then
                        arch_set[client_id] = true
                    end
                end
                local filtered_arch_count = count_set_items(arch_set)
                if filtered_arch_count > 0 then
                    -- Debug: Log architecture usage for this date
                    debug_log('debug:arch_usage_' .. app .. '_' .. date .. '_' .. arch, tostring(filtered_arch_count))
                end
            end
        end
        
        -- Get channel usage (filtered)
        local channel_pattern = base_pattern .. ":channels:" .. date .. ":*"
        local channel_keys = redis.call('KEYS', channel_pattern)
        for _, key in ipairs(channel_keys) do
            local channel = string.match(key, ":([^:]+)$")
            local channel_clients = redis.call('SMEMBERS', key)
            -- Recorded before the filter check: a filter matches a device's last channel, not any day's.
            remember(period.channel, channel_clients, channel, date)
            if debug_mode and in_array(filter_channels, channel) then
                local channel_set = ensure_nested_set(channel_client_sets, channel)
                for _, client_id in ipairs(channel_clients) do
                    if filtered_clients[client_id] then
                        channel_set[client_id] = true
                    end
                end
                local filtered_channel_count = count_set_items(channel_set)
                if filtered_channel_count > 0 then
                    -- Debug: Log channel usage for this date
                    debug_log('debug:channel_usage_' .. app .. '_' .. date .. '_' .. channel, tostring(filtered_channel_count))
                end
            end
        end
    end
end

-- Period totals take each device once, at its last known state, so latest + outdated and every
-- breakdown add up to unique_clients. Filters match that last state too.
local period_unique_clients = {}
local version_counts = {}
local platform_counts = {}
local arch_counts = {}
local channel_counts = {}

local status_counts = {}

local function bump(counts, field, client_id, filter)
    local value = field.value[client_id]
    if value == nil then
        return
    end
    if in_array(filter, value) then
        counts[value] = (counts[value] or 0) + 1
    end
    local more = field.extra[client_id]
    if more then
        for other, _ in pairs(more) do
            if in_array(filter, other) then
                counts[other] = (counts[other] or 0) + 1
            end
        end
    end
end

for _, period in pairs(app_periods) do
    for client_id, _ in pairs(period.seen) do
        if last_matches(filter_channels, period.channel, client_id) and
           last_matches(filter_platforms, period.platform, client_id) and
           last_matches(filter_architectures, period.arch, client_id) then
            period_unique_clients[client_id] = true
            bump(status_counts, period.status, client_id, {})
            bump(version_counts, period.version, client_id, {})
            bump(platform_counts, period.platform, client_id, filter_platforms)
            bump(arch_counts, period.arch, client_id, filter_architectures)
            bump(channel_counts, period.channel, client_id, filter_channels)
        end
    end
end

result.clients_using_latest_version = status_counts['latest'] or 0
result.clients_outdated = status_counts['outdated'] or 0
result.unique_clients = count_set_items(period_unique_clients)

-- Build daily stats with per-day deduplicated clients
for date, daily in pairs(daily_stats_map) do
    table.insert(result.daily_stats, {
        date = date,
        total_requests = daily.total_requests,
        unique_clients = count_set_items(daily.unique_clients),
        clients_using_latest_version = count_set_items(daily.clients_using_latest_version),
        clients_outdated = count_set_items(daily.clients_outdated)
    })
end

result.versions.usage = {}
for _, version in ipairs(result.versions.known_versions) do
    local version_count = version_counts[version]
    if version_count then
        table.insert(result.versions.usage, {version = version, client_count = version_count})
    end
end

result.platforms = {}
for platform, platform_count in pairs(platform_counts) do
    table.insert(result.platforms, {platform = platform, client_count = platform_count})
end

result.architectures = {}
for arch, arch_count in pairs(arch_counts) do
    table.insert(result.architectures, {arch = arch, client_count = arch_count})
end

result.channels = {}
for channel, channel_count in pairs(channel_counts) do
    table.insert(result.channels, {channel = channel, client_count = channel_count})
end

-- Sort daily stats by date
table.sort(result.daily_stats, function(a, b) return a.date < b.date end)

-- Debug: Log final daily stats
debug_log('debug:final_daily_stats', cjson.encode(result.daily_stats))

-- Debug: Log final known versions
debug_log('debug:final_known_versions', cjson.encode(result.versions.known_versions))

-- Calculate total active apps (count apps that have any data for the date range)
local active_apps = {}
for _, app in ipairs(apps) do
    local has_data = false
    for _, date in ipairs(date_range) do
        local base_pattern = "stats:" .. admin .. ":" .. app
        -- Check if app has any data for this date
        local requests = tonumber(redis.call('GET', base_pattern .. ":requests:" .. date)) or 0
        local unique_clients = redis.call('SCARD', base_pattern .. ":unique_clients:" .. date)
        if requests > 0 or unique_clients > 0 then
            has_data = true
            break
        end
    end
    if has_data then
        table.insert(active_apps, app)
    end
end

-- Debug: Log active apps before counting
debug_log('debug:active_apps_before_count', cjson.encode(active_apps))

-- Set total active apps
local active_apps_count = #active_apps
debug_log('debug:active_apps_count', tostring(active_apps_count))
result.total_active_apps = active_apps_count
debug_log('debug:result_total_active_apps', tostring(result.total_active_apps))

-- Debug: Log active apps
debug_log('debug:active_apps', cjson.encode(active_apps))

-- Calculate used versions count (count versions that have usage data)
local used_versions = {}
for _, usage in ipairs(result.versions.usage) do
    if usage.client_count > 0 then
        table.insert(used_versions, usage.version)
    end
end

-- Debug: Log used versions before counting
debug_log('debug:used_versions_before_count', cjson.encode(used_versions))

-- Set used versions count
local used_versions_count = #used_versions
debug_log('debug:used_versions_count', tostring(used_versions_count))
result.versions.used_versions_count = used_versions_count
debug_log('debug:result_used_versions_count', tostring(result.versions.used_versions_count))

-- Debug: Log used versions
debug_log('debug:used_versions', cjson.encode(used_versions))

-- Debug: Log version usage
debug_log('debug:version_usage', cjson.encode(result.versions.usage))

-- Ensure all arrays are properly initialized
if #result.versions.known_versions == 0 then
    result.versions.known_versions = {}
end
if #result.versions.usage == 0 then
    result.versions.usage = {}
end
if #result.platforms == 0 then
    result.platforms = {}
end
if #result.architectures == 0 then
    result.architectures = {}
end
if #result.channels == 0 then
    result.channels = {}
end

-- Debug: Log final result before encoding
debug_log('debug:final_result_before_encode', cjson.encode(result))

-- Debug: Log final result
debug_log('debug:final_result', cjson.encode(result))

return cjson.encode(result) 