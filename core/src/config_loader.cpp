// Copyright (C) 2026 James Hickman
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

#include "config_loader.h"
#include <iostream>
#include <fstream>
#include <sstream>
#include <map>
#include <memory>
#include <cstdlib>
#include <unistd.h>
#include <algorithm>
#include <cctype>
#include <cerrno>
#include <charconv>
#include <climits>
#include <cmath>
#include <cstdint>
#include <stdexcept>

namespace fileengine {

// ---------------------------------------------------------------------------
// Numeric settings (TESTING_REPORT.md B4). Every numeric key used to go through
// a bare std::stoi/stoul/stod/atoi, so "5434abc" was read as 5434, a port of
// 70000 or -5 was accepted, "-1" for a size became SIZE_MAX, atoi turned junk
// into 0, and "abc" threw std::invalid_argument("stoi") naming no key. Now the
// whole value must be a number inside the key's range, or loading fails with
// an error that names the key. Ranges reject only values that cannot work.
// ---------------------------------------------------------------------------
namespace {

struct NumericRange { long long min; long long max; };

NumericRange range_for(const std::string& key) {
    static const std::map<std::string, NumericRange> ranges = {
        {"FILEENGINE_PG_PORT", {1, 65535}},
        {"FILEENGINE_PG_REPLICA_PORT", {1, 65535}},
        {"FILEENGINE_GRPC_PORT", {1, 65535}},
        {"FILEENGINE_HTTP_METRICS_PORT", {1, 65535}},
        {"REDDIS_PORT", {1, 65535}},
        {"FILEENGINE_REDIS_PORT", {1, 65535}},
        {"--db-port", {1, 65535}},
        {"--listen-port", {1, 65535}},
        {"FILEENGINE_HTTP_THREAD_POOL", {1, 4096}},
        {"--thread-pool-size", {1, 4096}},
        {"REDDIS_DB", {0, INT_MAX}},
        {"FILEENGINE_REDIS_DB", {0, INT_MAX}},
        {"FILEENGINE_STORAGE_WRITE_FORMAT", {1, 2}},
        {"FILEENGINE_S3_RETRY_SECONDS", {1, INT_MAX}},
        {"FILEENGINE_SERVICE_TOKEN_PEPPER_VERSION", {0, INT_MAX}},
        {"FILEENGINE_SERVICE_MAP_CACHE_TTL", {0, INT_MAX}},
        {"FILEENGINE_LOG_RETENTION_DAYS", {0, INT_MAX}},
        // MiB counts: bounded so the byte count (x 2^20) cannot overflow.
        {"FILEENGINE_LOG_ROTATION_SIZE_MB", {1, static_cast<long long>(SIZE_MAX >> 21)}},
        {"FILEENGINE_MAX_CACHE_SIZE_MB", {0, static_cast<long long>(SIZE_MAX >> 21)}},
        // XADD MAXLEN ~ 0 empties the stream; a negative one is a Redis error.
        {"FILEENGINE_EVENTS_STREAM_MAXLEN", {1, LLONG_MAX}},
        {"FILEENGINE_AUDIT_STREAM_MAXLEN", {1, LLONG_MAX}},
        // A zero-capacity outbox drops every event.
        {"FILEENGINE_EVENTS_OUTBOX_CAPACITY", {1, LLONG_MAX}},
        // Chunked uploads. A part over 512 MiB defeats the point of parts; a
        // floor over 90% would refuse every upload; a TTL under a minute
        // expires sessions between two parts.
        {"FILEENGINE_UPLOAD_PART_SIZE_MB", {1, 512}},
        {"FILEENGINE_UPLOAD_MAX_FILE_MB", {1, static_cast<long long>(SIZE_MAX >> 21)}},
        {"FILEENGINE_UPLOAD_MAX_INFLIGHT_MB_PER_USER", {1, static_cast<long long>(SIZE_MAX >> 21)}},
        {"FILEENGINE_UPLOAD_MAX_OPEN_SESSIONS_PER_USER", {1, 100000}},
        {"FILEENGINE_UPLOAD_DISK_FLOOR_MB", {0, static_cast<long long>(SIZE_MAX >> 21)}},
        {"FILEENGINE_UPLOAD_DISK_FLOOR_PERCENT", {0, 90}},
        {"FILEENGINE_UPLOAD_SESSION_TTL_SECONDS", {60, 30LL * 24 * 3600}},
    };
    auto it = ranges.find(key);
    return it != ranges.end() ? it->second : NumericRange{LLONG_MIN, LLONG_MAX};
}

std::string printable_value(const std::string& value) {
    std::string out;
    for (unsigned char c : value.substr(0, 64)) out += (c >= 0x20 && c < 0x7f) ? static_cast<char>(c) : '?';
    if (value.size() > 64) out += "...";
    return out;
}

[[noreturn]] void bad_numeric(const std::string& key, const std::string& value, const std::string& want) {
    throw std::invalid_argument("invalid configuration: " + key + "='" + printable_value(value) +
                                "' must be " + want);
}

// The trimmed value must be a whole base-10 integer (optional sign, digits,
// nothing else) inside the key's range.
long long cfg_integer(const std::string& key, const std::string& raw) {
    const NumericRange r = range_for(key);
    const std::string want = "an integer in [" + std::to_string(r.min) + ", " + std::to_string(r.max) + "]";
    const auto b = raw.find_first_not_of(" \t\r\n");
    const std::string v = b == std::string::npos ? "" : raw.substr(b, raw.find_last_not_of(" \t\r\n") - b + 1);
    long long n = 0;
    const char* first = v.data();
    const char* last = v.data() + v.size();
    if (first != last && *first == '+') ++first;   // from_chars takes '-' but not '+'
    const auto [end, ec] = std::from_chars(first, last, n);
    if (v.empty() || ec != std::errc() || end != last || n < r.min || n > r.max) bad_numeric(key, raw, want);
    return n;
}

int cfg_int(const std::string& key, const std::string& v) { return static_cast<int>(cfg_integer(key, v)); }
long long cfg_ll(const std::string& key, const std::string& v) { return cfg_integer(key, v); }
size_t cfg_size(const std::string& key, const std::string& v) {
    const long long n = cfg_integer(key, v);
    if (n < 0) bad_numeric(key, v, "a non-negative integer");
    return static_cast<size_t>(n);
}

// FILEENGINE_CACHE_THRESHOLD: a finite fraction in [0, 1]
// (CacheManager::set_cache_threshold ignores anything else silently).
double cfg_fraction(const std::string& key, const std::string& raw) {
    const auto b = raw.find_first_not_of(" \t\r\n");
    const std::string v = b == std::string::npos ? "" : raw.substr(b, raw.find_last_not_of(" \t\r\n") - b + 1);
    char* end = nullptr;
    errno = 0;
    const double d = v.empty() ? 0.0 : std::strtod(v.c_str(), &end);
    if (v.empty() || errno != 0 || end != v.c_str() + v.size() || !std::isfinite(d) || d < 0.0 || d > 1.0)
        bad_numeric(key, raw, "a number in [0, 1]");
    return d;
}

}  // namespace

std::string ConfigLoader::get_env_var(const std::string& var, const std::string& default_val) {
    const char* env_val = std::getenv(var.c_str());
    return env_val ? std::string(env_val) : default_val;
}

// REDDIS_HOST may be a bare host ("localhost") or "host:port". Split off the
// port only when it's an unambiguous host:port (single colon, no scheme/path,
// not an IPv6 literal); otherwise treat the whole value as the host.
static void apply_redis_host(const std::string& value, Config& config) {
    if (value.empty()) return;
    auto colon = value.rfind(':');
    if (colon != std::string::npos && value.find('/') == std::string::npos &&
        value.find(':') == colon) {
        try {
            config.events_redis_port = std::stoi(value.substr(colon + 1));
            config.events_redis_host = value.substr(0, colon);
            return;
        } catch (...) {
            // not a numeric port — fall through and use the whole value as host
        }
    }
    config.events_redis_host = value;
}

// Apply the optional event-queueing keys from a parsed key/value map onto the
// config. The Redis connection uses FILEENGINE_REDIS_* (canonical); the older
// REDDIS_* keys are still honored as a legacy alias and read first so the
// canonical names take precedence when both are present. Host is read before
// port so an explicit *_PORT always wins over a port embedded in *_HOST.
static void apply_events_config(const std::map<std::string, std::string>& vars, Config& config) {
    auto get = [&](const char* k) -> const std::string* {
        auto it = vars.find(k);
        return it == vars.end() ? nullptr : &it->second;
    };
    if (auto v = get("FILEENGINE_EVENTS_ENABLED")) config.events_enabled = (*v == "true" || *v == "1");

    // Connection — legacy REDDIS_* first, canonical FILEENGINE_REDIS_* override.
    if (auto v = get("REDDIS_HOST")) apply_redis_host(*v, config);
    if (auto v = get("FILEENGINE_REDIS_HOST")) apply_redis_host(*v, config);
    if (auto v = get("REDDIS_PORT")) config.events_redis_port = cfg_int("REDDIS_PORT", *v);
    if (auto v = get("FILEENGINE_REDIS_PORT")) config.events_redis_port = cfg_int("FILEENGINE_REDIS_PORT", *v);
    if (auto v = get("REDDIS_PASSWORD")) config.events_redis_password = *v;
    if (auto v = get("FILEENGINE_REDIS_PASSWORD")) config.events_redis_password = *v;
    if (auto v = get("REDDIS_DB")) config.events_redis_db = cfg_int("REDDIS_DB", *v);
    if (auto v = get("FILEENGINE_REDIS_DB")) config.events_redis_db = cfg_int("FILEENGINE_REDIS_DB", *v);

    if (auto v = get("FILEENGINE_EVENTS_STREAM")) config.events_stream = *v;
    if (auto v = get("FILEENGINE_EVENTS_STREAM_MAXLEN")) config.events_stream_maxlen = cfg_ll("FILEENGINE_EVENTS_STREAM_MAXLEN", *v);
    if (auto v = get("FILEENGINE_EVENTS_OUTBOX_CAPACITY")) config.events_outbox_capacity = cfg_size("FILEENGINE_EVENTS_OUTBOX_CAPACITY", *v);

    // Durable audit stream — shares the Redis connection above.
    if (auto v = get("FILEENGINE_AUDIT_ENABLED")) config.audit_enabled = (*v == "true" || *v == "1");
    if (auto v = get("FILEENGINE_AUDIT_STREAM")) config.audit_stream = *v;
    if (auto v = get("FILEENGINE_AUDIT_STREAM_MAXLEN")) config.audit_stream_maxlen = cfg_ll("FILEENGINE_AUDIT_STREAM_MAXLEN", *v);
    if (auto v = get("FILEENGINE_AUDIT_WAL_PATH")) config.audit_wal_path = *v;
    if (auto v = get("FILEENGINE_AUDIT_ACCESS_MODE")) config.audit_access_mode = *v;
    if (auto v = get("FILEENGINE_AUDIT_HIDDEN_CHILDREN")) config.audit_hidden_children = (*v == "true" || *v == "1");
    if (auto v = get("FILEENGINE_ROLE_TABLE_WRITES")) config.role_table_writes = (*v == "true" || *v == "1");

    // Chunked upload limits (PROPOSAL_chunked_uploads.md §10).
    if (auto v = get("FILEENGINE_UPLOAD_PART_SIZE_MB")) config.upload_part_size_mb = cfg_ll("FILEENGINE_UPLOAD_PART_SIZE_MB", *v);
    if (auto v = get("FILEENGINE_UPLOAD_MAX_FILE_MB")) config.upload_max_file_mb = cfg_ll("FILEENGINE_UPLOAD_MAX_FILE_MB", *v);
    if (auto v = get("FILEENGINE_UPLOAD_MAX_INFLIGHT_MB_PER_USER")) config.upload_max_inflight_mb_per_user = cfg_ll("FILEENGINE_UPLOAD_MAX_INFLIGHT_MB_PER_USER", *v);
    if (auto v = get("FILEENGINE_UPLOAD_MAX_OPEN_SESSIONS_PER_USER")) config.upload_max_open_sessions_per_user = cfg_int("FILEENGINE_UPLOAD_MAX_OPEN_SESSIONS_PER_USER", *v);
    if (auto v = get("FILEENGINE_UPLOAD_DISK_FLOOR_MB")) config.upload_disk_floor_mb = cfg_ll("FILEENGINE_UPLOAD_DISK_FLOOR_MB", *v);
    if (auto v = get("FILEENGINE_UPLOAD_DISK_FLOOR_PERCENT")) config.upload_disk_floor_percent = cfg_int("FILEENGINE_UPLOAD_DISK_FLOOR_PERCENT", *v);
    if (auto v = get("FILEENGINE_UPLOAD_SESSION_TTL_SECONDS")) config.upload_session_ttl_seconds = cfg_ll("FILEENGINE_UPLOAD_SESSION_TTL_SECONDS", *v);
}

std::map<std::string, std::string> ConfigLoader::parse_env_file(const std::string& filepath) {
    std::map<std::string, std::string> env_vars;
    std::ifstream file(filepath);

    if (!file.is_open()) {
        return env_vars;  // Return empty map if file can't be opened
    }

    std::string line;
    while (std::getline(file, line)) {
        // Skip comments and empty lines
        if (line.empty() || line[0] == '#' || line[0] == ';') {
            continue;
        }

        // Find the first '=' to split key=value
        size_t pos = line.find('=');
        if (pos != std::string::npos) {
            std::string key = line.substr(0, pos);
            std::string value = line.substr(pos + 1);

            // Trim whitespace
            key.erase(0, key.find_first_not_of(" \t\r\n"));
            key.erase(key.find_last_not_of(" \t\r\n") + 1);
            value.erase(0, value.find_first_not_of(" \t\r\n"));
            value.erase(value.find_last_not_of(" \t\r\n") + 1);

            // Remove quotes if present
            if (value.length() >= 2 &&
                ((value.front() == '"' && value.back() == '"') ||
                 (value.front() == '\'' && value.back() == '\''))) {
                value = value.substr(1, value.length() - 2);
            }

            env_vars[key] = value;
        }
    }

    return env_vars;
}

Config ConfigLoader::load_from_file(const std::string& filepath) {
    Config config;
    auto env_vars = parse_env_file(filepath);
    auto it = env_vars.end();

    // Database configuration
    it = env_vars.find("FILEENGINE_PG_HOST");
    if (it != env_vars.end()) config.db_host = it->second;

    it = env_vars.find("FILEENGINE_PG_PORT");
    if (it != env_vars.end()) config.db_port = cfg_int(it->first, it->second);

    it = env_vars.find("FILEENGINE_PG_DATABASE");
    if (it != env_vars.end()) config.db_name = it->second;

    it = env_vars.find("FILEENGINE_PG_USER");
    if (it != env_vars.end()) config.db_user = it->second;

    it = env_vars.find("FILEENGINE_PG_PASSWORD");
    if (it != env_vars.end()) config.db_password = it->second;

    // Read-only replica (secondary) database for disconnect fault tolerance
    // (REPLICATION_FAILOVER.md). Setting FILEENGINE_PG_REPLICA_HOST enables it;
    // FILEENGINE_PG_REPLICA_ENABLED=true defaults the host to localhost. Replica
    // connection params default to the primary's (a streaming standby normally
    // shares db name / role), overridable per field.
    config.secondary_db_port = config.db_port;
    config.secondary_db_name = config.db_name;
    config.secondary_db_user = config.db_user;
    config.secondary_db_password = config.db_password;
    it = env_vars.find("FILEENGINE_PG_REPLICA_HOST");
    if (it != env_vars.end()) {
        config.secondary_db_host = it->second;
    } else {
        auto en = env_vars.find("FILEENGINE_PG_REPLICA_ENABLED");
        if (en != env_vars.end() && (en->second == "true" || en->second == "1" || en->second == "TRUE"))
            config.secondary_db_host = "localhost";
    }
    it = env_vars.find("FILEENGINE_PG_REPLICA_PORT");
    if (it != env_vars.end()) config.secondary_db_port = cfg_int(it->first, it->second);
    it = env_vars.find("FILEENGINE_PG_REPLICA_DATABASE");
    if (it != env_vars.end()) config.secondary_db_name = it->second;
    it = env_vars.find("FILEENGINE_PG_REPLICA_USER");
    if (it != env_vars.end()) config.secondary_db_user = it->second;
    it = env_vars.find("FILEENGINE_PG_REPLICA_PASSWORD");
    if (it != env_vars.end()) config.secondary_db_password = it->second;

    // Storage configuration
    it = env_vars.find("FILEENGINE_STORAGE_BASE");
    if (it != env_vars.end()) config.storage_base_path = it->second;

    // Compression and encryption settings
    it = env_vars.find("FILEENGINE_ENCRYPT_DATA");
    if (it != env_vars.end()) config.encrypt_data = (it->second == "true" || it->second == "TRUE" || it->second == "1");

    it = env_vars.find("FILEENGINE_COMPRESS_DATA");
    if (it != env_vars.end()) config.compress_data = (it->second == "true" || it->second == "TRUE" || it->second == "1");

    it = env_vars.find("FILEENGINE_SELECTIVE_COMPRESSION");
    if (it != env_vars.end()) config.storage_selective_compression = (it->second == "true" || it->second == "TRUE" || it->second == "1");

    it = env_vars.find("FILEENGINE_STORAGE_WRITE_FORMAT");
    if (it != env_vars.end()) config.storage_write_format = cfg_int(it->first, it->second);

    it = env_vars.find("AT_REST_KEY");
    if (it != env_vars.end()) config.encryption_key = it->second;

    // S3/MinIO configuration
    it = env_vars.find("FILEENGINE_S3_ENDPOINT");
    if (it != env_vars.end()) config.s3_endpoint = it->second;

    it = env_vars.find("FILEENGINE_S3_REGION");
    if (it != env_vars.end()) config.s3_region = it->second;

    it = env_vars.find("FILEENGINE_S3_BUCKET");
    if (it != env_vars.end()) config.s3_bucket = it->second;

    it = env_vars.find("FILEENGINE_S3_ACCESS_KEY");
    if (it != env_vars.end()) config.s3_access_key = it->second;

    it = env_vars.find("FILEENGINE_S3_SECRET_KEY");
    if (it != env_vars.end()) config.s3_secret_key = it->second;

    it = env_vars.find("FILEENGINE_S3_PATH_STYLE");
    if (it != env_vars.end()) config.s3_path_style = (it->second == "true" || it->second == "TRUE" || it->second == "1");

    // Cache configuration
    it = env_vars.find("FILEENGINE_CACHE_THRESHOLD");
    if (it != env_vars.end()) config.cache_threshold = cfg_fraction(it->first, it->second);

    it = env_vars.find("FILEENGINE_MAX_CACHE_SIZE_MB");
    if (it != env_vars.end()) config.max_cache_size_mb = cfg_size(it->first, it->second);

    it = env_vars.find("FILEENGINE_MULTI_TENANT_ENABLED");
    if (it != env_vars.end()) config.multi_tenant_enabled = (it->second == "true" || it->second == "1");

    // Server configuration - Changed to match .env file
    it = env_vars.find("FILEENGINE_GRPC_HOST");
    if (it != env_vars.end()) config.server_address = it->second;

    it = env_vars.find("FILEENGINE_GRPC_PORT");
    if (it != env_vars.end()) config.server_port = cfg_int(it->first, it->second);

    it = env_vars.find("FILEENGINE_HTTP_THREAD_POOL");
    if (it != env_vars.end()) config.thread_pool_size = cfg_int(it->first, it->second);

    // Security configuration
    it = env_vars.find("FILEENGINE_ROOT_USER");
    if (it != env_vars.end()) config.root_user_enabled = (it->second == "true" || it->second == "1");

    it = env_vars.find("FILEENGINE_DEFAULT_WORLD_READABLE");
    if (it != env_vars.end()) config.default_world_readable = (it->second == "true" || it->second == "1");

    // Monitoring REST listener
    it = env_vars.find("FILEENGINE_HTTP_METRICS_ENABLED");
    if (it != env_vars.end()) config.http_metrics_enabled = (it->second == "true" || it->second == "1");
    it = env_vars.find("FILEENGINE_HTTP_METRICS_ADDR");
    if (it != env_vars.end()) config.http_metrics_addr = it->second;
    it = env_vars.find("FILEENGINE_HTTP_METRICS_ALLOW_IPS");
    if (it != env_vars.end()) config.http_metrics_allow_ips = it->second;
    it = env_vars.find("FILEENGINE_HTTP_METRICS_PORT");
    if (it != env_vars.end()) config.http_metrics_port = cfg_int(it->first, it->second);
    it = env_vars.find("FILEENGINE_METRICS_TENANT_LABEL");
    if (it != env_vars.end()) config.metrics_tenant_label = (it->second == "true" || it->second == "1");

    // Sync configuration
    it = env_vars.find("FILEENGINE_S3_SYNC_SUPPORT");
    if (it != env_vars.end()) config.sync_enabled = (it->second == "true" || it->second == "minio" || it->second == "s3");

    it = env_vars.find("FILEENGINE_S3_RETRY_SECONDS");
    if (it != env_vars.end()) config.sync_retry_seconds = cfg_int(it->first, it->second);

    // Logging configuration
    if (env_vars.count("FILEENGINE_LOG_LEVEL")) config.log_level = env_vars.at("FILEENGINE_LOG_LEVEL");
    if (env_vars.count("FILEENGINE_LOG_FILE_PATH")) config.log_file_path = env_vars.at("FILEENGINE_LOG_FILE_PATH");
    if (env_vars.count("FILEENGINE_LOG_TO_CONSOLE")) config.log_to_console = (env_vars.at("FILEENGINE_LOG_TO_CONSOLE") == "true");
    if (env_vars.count("FILEENGINE_LOG_REDACT_NAMES")) config.log_redact_names = (env_vars.at("FILEENGINE_LOG_REDACT_NAMES") != "false");
    if (env_vars.count("FILEENGINE_SERVICE_AUTH_REQUIRED")) config.service_auth_required = (env_vars.at("FILEENGINE_SERVICE_AUTH_REQUIRED") != "false");
    if (env_vars.count("FILEENGINE_ERASURE_PARTICIPANTS")) config.erasure_participants = env_vars.at("FILEENGINE_ERASURE_PARTICIPANTS");
    if (env_vars.count("FILEENGINE_SERVICE_TOKEN_PEPPER")) config.service_token_pepper = env_vars.at("FILEENGINE_SERVICE_TOKEN_PEPPER");
    if (env_vars.count("FILEENGINE_SERVICE_TOKEN_PREVIOUS_PEPPER")) config.service_token_previous_pepper = env_vars.at("FILEENGINE_SERVICE_TOKEN_PREVIOUS_PEPPER");
    if (env_vars.count("FILEENGINE_SERVICE_TOKEN_PEPPER_VERSION")) config.service_token_pepper_version = cfg_int("FILEENGINE_SERVICE_TOKEN_PEPPER_VERSION", env_vars.at("FILEENGINE_SERVICE_TOKEN_PEPPER_VERSION"));
    if (env_vars.count("FILEENGINE_SERVICE_MAP_CACHE_TTL")) config.service_map_cache_ttl_seconds = cfg_int("FILEENGINE_SERVICE_MAP_CACHE_TTL", env_vars.at("FILEENGINE_SERVICE_MAP_CACHE_TTL"));
    if (env_vars.count("FILEENGINE_BOOTSTRAP_SOCKET")) config.bootstrap_socket_path = env_vars.at("FILEENGINE_BOOTSTRAP_SOCKET");
    if (env_vars.count("FILEENGINE_LOG_TO_FILE")) config.log_to_file = (env_vars.at("FILEENGINE_LOG_TO_FILE") == "true");
    if (env_vars.count("FILEENGINE_LOG_ROTATION_SIZE_MB")) config.log_rotation_size_mb = cfg_size("FILEENGINE_LOG_ROTATION_SIZE_MB", env_vars.at("FILEENGINE_LOG_ROTATION_SIZE_MB"));
    if (env_vars.count("FILEENGINE_LOG_RETENTION_DAYS")) config.log_retention_days = cfg_int("FILEENGINE_LOG_RETENTION_DAYS", env_vars.at("FILEENGINE_LOG_RETENTION_DAYS"));

    // Event queueing (optional). Redis connection uses the REDDIS_* keys.
    apply_events_config(env_vars, config);

    return config;
}

Config ConfigLoader::load_from_env() {
    Config config;

    // Load from environment variables - use special indicator for unset values
    std::string env_value;

    env_value = get_env_var("FILEENGINE_PG_HOST", ""); // Empty string means not set
    if (!env_value.empty()) config.db_host = env_value;

    env_value = get_env_var("FILEENGINE_PG_PORT", "");
    if (!env_value.empty()) config.db_port = cfg_int("FILEENGINE_PG_PORT", env_value);

    env_value = get_env_var("FILEENGINE_PG_DATABASE", "");
    if (!env_value.empty()) config.db_name = env_value;

    env_value = get_env_var("FILEENGINE_PG_USER", "");
    if (!env_value.empty()) config.db_user = env_value;

    env_value = get_env_var("FILEENGINE_PG_PASSWORD", "");
    if (!env_value.empty()) config.db_password = env_value;

    env_value = get_env_var("FILEENGINE_STORAGE_BASE", "");
    if (!env_value.empty()) config.storage_base_path = env_value;

    env_value = get_env_var("FILEENGINE_ENCRYPT_DATA", "");
    if (!env_value.empty()) config.encrypt_data = (env_value == "true" || env_value == "TRUE" || env_value == "1");

    env_value = get_env_var("FILEENGINE_COMPRESS_DATA", "");
    if (!env_value.empty()) config.compress_data = (env_value == "true" || env_value == "TRUE" || env_value == "1");

    env_value = get_env_var("FILEENGINE_SELECTIVE_COMPRESSION", "");
    if (!env_value.empty()) config.storage_selective_compression =
        (env_value == "true" || env_value == "TRUE" || env_value == "1");

    env_value = get_env_var("FILEENGINE_STORAGE_WRITE_FORMAT", "");
    if (!env_value.empty()) config.storage_write_format = cfg_int("FILEENGINE_STORAGE_WRITE_FORMAT", env_value);

    env_value = get_env_var("AT_REST_KEY", "");
    if (!env_value.empty()) config.encryption_key = env_value;

    env_value = get_env_var("FILEENGINE_S3_ENDPOINT", "");
    if (!env_value.empty()) config.s3_endpoint = env_value;

    env_value = get_env_var("FILEENGINE_S3_REGION", "");
    if (!env_value.empty()) config.s3_region = env_value;

    env_value = get_env_var("FILEENGINE_S3_BUCKET", "");
    if (!env_value.empty()) config.s3_bucket = env_value;

    env_value = get_env_var("FILEENGINE_S3_ACCESS_KEY", "");
    if (!env_value.empty()) config.s3_access_key = env_value;

    env_value = get_env_var("FILEENGINE_S3_SECRET_KEY", "");
    if (!env_value.empty()) config.s3_secret_key = env_value;

    env_value = get_env_var("FILEENGINE_S3_PATH_STYLE", "");
    if (!env_value.empty()) config.s3_path_style = (env_value == "true" || env_value == "TRUE" || env_value == "1");

    env_value = get_env_var("FILEENGINE_CACHE_THRESHOLD", "");
    if (!env_value.empty()) config.cache_threshold = cfg_fraction("FILEENGINE_CACHE_THRESHOLD", env_value);

    env_value = get_env_var("FILEENGINE_MAX_CACHE_SIZE_MB", "");
    if (!env_value.empty()) config.max_cache_size_mb = cfg_size("FILEENGINE_MAX_CACHE_SIZE_MB", env_value);

    env_value = get_env_var("FILEENGINE_MULTI_TENANT_ENABLED", "");
    if (!env_value.empty()) config.multi_tenant_enabled = (env_value == "true" || env_value == "1");

    // Server configuration - Changed to match .env file
    env_value = get_env_var("FILEENGINE_GRPC_HOST", "");
    if (!env_value.empty()) config.server_address = env_value;

    env_value = get_env_var("FILEENGINE_GRPC_PORT", "");
    if (!env_value.empty()) config.server_port = cfg_int("FILEENGINE_GRPC_PORT", env_value);

    env_value = get_env_var("FILEENGINE_HTTP_THREAD_POOL", "");
    if (!env_value.empty()) config.thread_pool_size = cfg_int("FILEENGINE_HTTP_THREAD_POOL", env_value);

    // Security configuration
    env_value = get_env_var("FILEENGINE_ROOT_USER", "");
    if (!env_value.empty()) config.root_user_enabled = (env_value == "true" || env_value == "1");

    env_value = get_env_var("FILEENGINE_DEFAULT_WORLD_READABLE", "");
    if (!env_value.empty()) config.default_world_readable = (env_value == "true" || env_value == "1");

    // Monitoring REST listener
    env_value = get_env_var("FILEENGINE_HTTP_METRICS_ENABLED", "");
    if (!env_value.empty()) config.http_metrics_enabled = (env_value == "true" || env_value == "1");
    env_value = get_env_var("FILEENGINE_HTTP_METRICS_ADDR", "");
    if (!env_value.empty()) config.http_metrics_addr = env_value;
    env_value = get_env_var("FILEENGINE_HTTP_METRICS_ALLOW_IPS", "");
    if (!env_value.empty()) config.http_metrics_allow_ips = env_value;
    env_value = get_env_var("FILEENGINE_HTTP_METRICS_PORT", "");
    if (!env_value.empty()) config.http_metrics_port = cfg_int("FILEENGINE_HTTP_METRICS_PORT", env_value);
    env_value = get_env_var("FILEENGINE_METRICS_TENANT_LABEL", "");
    if (!env_value.empty()) config.metrics_tenant_label = (env_value == "true" || env_value == "1");

    // Sync configuration
    env_value = get_env_var("FILEENGINE_S3_SYNC_SUPPORT", "");
    if (!env_value.empty()) config.sync_enabled = (env_value == "true" || env_value == "minio" || env_value == "s3");

    env_value = get_env_var("FILEENGINE_S3_RETRY_SECONDS", "");
    if (!env_value.empty()) config.sync_retry_seconds = cfg_int("FILEENGINE_S3_RETRY_SECONDS", env_value);

    env_value = get_env_var("FILEENGINE_S3_SYNC_ON_STARTUP", "");
    if (!env_value.empty()) config.sync_on_startup = (env_value == "true");

    env_value = get_env_var("FILEENGINE_S3_SYNC_ON_DEMAND", "");
    if (!env_value.empty()) config.sync_on_demand = (env_value == "true");

    env_value = get_env_var("FILEENGINE_S3_SYNC_PATTERN", "");
    if (!env_value.empty()) config.sync_pattern = env_value;

    env_value = get_env_var("FILEENGINE_S3_SYNC_BIDIRECTIONAL", "");
    if (!env_value.empty()) config.sync_bidirectional = (env_value == "true");

    // Logging configuration
    env_value = get_env_var("FILEENGINE_LOG_LEVEL", "");
    if (!env_value.empty()) config.log_level = env_value;

    env_value = get_env_var("FILEENGINE_LOG_FILE_PATH", "");
    if (!env_value.empty()) config.log_file_path = env_value;

    env_value = get_env_var("FILEENGINE_LOG_TO_CONSOLE", "");
    if (!env_value.empty()) config.log_to_console = (env_value == "true");

    // Note the inverted default: absent OR anything but "false" means redact.
    // A knob that weakens a privacy default must be opted into explicitly, not
    // reached by a typo.
    env_value = get_env_var("FILEENGINE_LOG_REDACT_NAMES", "");
    if (!env_value.empty()) config.log_redact_names = (env_value != "false");

    // Service authentication. Note the inverted default on _REQUIRED, matching
    // _LOG_REDACT_NAMES: a knob that weakens a security default must be opted
    // into explicitly, not reached by a typo.
    env_value = get_env_var("FILEENGINE_SERVICE_AUTH_REQUIRED", "");
    if (!env_value.empty()) config.service_auth_required = (env_value != "false");
    env_value = get_env_var("FILEENGINE_ERASURE_PARTICIPANTS", "");
    if (!env_value.empty()) config.erasure_participants = env_value;
    env_value = get_env_var("FILEENGINE_SERVICE_TOKEN_PEPPER", "");
    if (!env_value.empty()) config.service_token_pepper = env_value;
    env_value = get_env_var("FILEENGINE_SERVICE_TOKEN_PREVIOUS_PEPPER", "");
    if (!env_value.empty()) config.service_token_previous_pepper = env_value;
    env_value = get_env_var("FILEENGINE_SERVICE_TOKEN_PEPPER_VERSION", "");
    if (!env_value.empty()) config.service_token_pepper_version = cfg_int("FILEENGINE_SERVICE_TOKEN_PEPPER_VERSION", env_value);
    env_value = get_env_var("FILEENGINE_SERVICE_MAP_CACHE_TTL", "");
    if (!env_value.empty()) config.service_map_cache_ttl_seconds = cfg_int("FILEENGINE_SERVICE_MAP_CACHE_TTL", env_value);
    env_value = get_env_var("FILEENGINE_BOOTSTRAP_SOCKET", "");
    if (!env_value.empty()) config.bootstrap_socket_path = env_value;

    env_value = get_env_var("FILEENGINE_LOG_TO_FILE", "");
    if (!env_value.empty()) config.log_to_file = (env_value == "true");

    env_value = get_env_var("FILEENGINE_LOG_ROTATION_SIZE_MB", "");
    if (!env_value.empty()) config.log_rotation_size_mb = cfg_size("FILEENGINE_LOG_ROTATION_SIZE_MB", env_value);

    env_value = get_env_var("FILEENGINE_LOG_RETENTION_DAYS", "");
    if (!env_value.empty()) config.log_retention_days = cfg_int("FILEENGINE_LOG_RETENTION_DAYS", env_value);

    // Event queueing and the durable audit stream, from the process
    // environment. Collect the keys we care about into a map and reuse the
    // shared applier.
    //
    // THIS LIST IS THE GATE. apply_events_config only sees keys that appear
    // here, so a key it knows how to parse is still invisible to a
    // process configured by environment variables until it is named. The
    // FILEENGINE_AUDIT_* keys were missing, which meant audit_enabled could
    // never become true from the environment — every containerised core ran
    // with a NullAuditSink and recorded no file access or mutation whatsoever,
    // while starting cleanly and reporting healthy. Only the services that
    // publish to Redis themselves showed up in the audit log, so it read as
    // "file events are being filtered" rather than "the sink was never built".
    //
    // Adding a FILEENGINE_* key takes three edits, not one: this list, the
    // applier, and the env_has merge in load_config. Miss any and the key is
    // silently ignored.
    {
        std::map<std::string, std::string> ev;
        for (const char* key : {"FILEENGINE_EVENTS_ENABLED",
                                "REDDIS_HOST", "REDDIS_PORT", "REDDIS_PASSWORD", "REDDIS_DB",
                                "FILEENGINE_REDIS_HOST", "FILEENGINE_REDIS_PORT",
                                "FILEENGINE_REDIS_PASSWORD", "FILEENGINE_REDIS_DB",
                                "FILEENGINE_EVENTS_STREAM", "FILEENGINE_EVENTS_STREAM_MAXLEN",
                                "FILEENGINE_EVENTS_OUTBOX_CAPACITY",
                                "FILEENGINE_AUDIT_ENABLED", "FILEENGINE_AUDIT_STREAM",
                                "FILEENGINE_AUDIT_STREAM_MAXLEN", "FILEENGINE_AUDIT_WAL_PATH",
                                "FILEENGINE_AUDIT_ACCESS_MODE",
                                "FILEENGINE_AUDIT_HIDDEN_CHILDREN",
                                "FILEENGINE_ROLE_TABLE_WRITES",
                                "FILEENGINE_UPLOAD_PART_SIZE_MB", "FILEENGINE_UPLOAD_MAX_FILE_MB",
                                "FILEENGINE_UPLOAD_MAX_INFLIGHT_MB_PER_USER",
                                "FILEENGINE_UPLOAD_MAX_OPEN_SESSIONS_PER_USER",
                                "FILEENGINE_UPLOAD_DISK_FLOOR_MB", "FILEENGINE_UPLOAD_DISK_FLOOR_PERCENT",
                                "FILEENGINE_UPLOAD_SESSION_TTL_SECONDS"}) {
            const char* v = std::getenv(key);
            if (v && *v) ev[key] = v;
        }
        apply_events_config(ev, config);
    }

    return config;
}

Config ConfigLoader::load_from_cmd_args(int argc, char* argv[]) {
    Config config;

    // Set all values to designated "unset" state initially
    config.db_host.clear();
    config.db_port = -1;  // Use -1 as indicator for unset integer values
    config.db_name.clear();
    config.db_user.clear();
    config.db_password.clear();
    config.storage_base_path.clear();
    config.s3_endpoint.clear();
    config.s3_region.clear();
    config.s3_bucket.clear();
    config.s3_access_key.clear();
    config.s3_secret_key.clear();
    config.server_address.clear();
    config.server_port = -1;
    config.thread_pool_size = -1;

    // Parse command-line arguments
    for (int i = 1; i < argc; i++) {
        std::string arg = argv[i];
        if (arg == "--config" && i + 1 < argc) {
            // Config file is handled separately in load_config
            ++i;
        } else if (arg == "--db-host" && i + 1 < argc) {
            config.db_host = argv[++i];
        } else if (arg == "--db-port" && i + 1 < argc) {
            config.db_port = cfg_int(arg, argv[++i]);
        } else if (arg == "--db-name" && i + 1 < argc) {
            config.db_name = argv[++i];
        } else if (arg == "--db-user" && i + 1 < argc) {
            config.db_user = argv[++i];
        } else if (arg == "--db-password" && i + 1 < argc) {
            config.db_password = argv[++i];
        } else if (arg == "--storage-path" && i + 1 < argc) {
            config.storage_base_path = argv[++i];
        } else if (arg == "--s3-endpoint" && i + 1 < argc) {
            config.s3_endpoint = argv[++i];
        } else if (arg == "--s3-region" && i + 1 < argc) {
            config.s3_region = argv[++i];
        } else if (arg == "--s3-bucket" && i + 1 < argc) {
            config.s3_bucket = argv[++i];
        } else if (arg == "--s3-access-key" && i + 1 < argc) {
            config.s3_access_key = argv[++i];
        } else if (arg == "--s3-secret-key" && i + 1 < argc) {
            config.s3_secret_key = argv[++i];
        } else if (arg == "--listen-addr" && i + 1 < argc) {
            config.server_address = argv[++i];
        } else if (arg == "--listen-port" && i + 1 < argc) {
            config.server_port = cfg_int(arg, argv[++i]);
        } else if (arg == "--thread-pool-size" && i + 1 < argc) {
            config.thread_pool_size = cfg_int(arg, argv[++i]);
        }
    }

    return config;
}


namespace {

// Is this setting PRESENT in the process environment?
//
// Presence is what makes something an override — not its value. The merge below
// used to infer "the operator set this" by comparing the parsed value against the
// built-in default, which quietly broke two whole classes of setting:
//
//   * any value that HAPPENS TO EQUAL the default could not override a .env
//     entry. FILEENGINE_HTTP_THREAD_POOL=10 was indistinguishable from unset, so
//     a file saying 4 won and the environment was ignored.
//   * booleans became one-way switches. `if (env.encrypt_data)` can turn
//     encryption on but never off; `if (!env.sync_enabled)` can turn sync off but
//     never on. Setting the other value was accepted and silently dropped.
//
// Reading getenv again here is cheap and keeps the fix local: load_from_env()
// already parses correctly, it just had no way to say what it had seen.
bool env_has(const char* key) {
    const char* v = std::getenv(key);
    return v != nullptr && *v != '\0';
}

} // namespace

Config ConfigLoader::load_config(int argc, char* argv[]) {
    Config config;

    // 1. Load from system config file first (lowest priority)
    Config system_config = load_from_file("/etc/fileengine/core.conf");
    config = system_config;  // Start with system config

    // 2. Load from .env file in working directory (overrides system config)
    Config default_file_config = load_from_file(".env");
    auto default_file_vars = parse_env_file(".env");
    auto it = default_file_vars.end();

    // Apply .env file settings (higher priority than system config)
    // Database configuration
    it = default_file_vars.find("FILEENGINE_PG_HOST");
    if (it != default_file_vars.end()) config.db_host = it->second;

    it = default_file_vars.find("FILEENGINE_PG_PORT");
    if (it != default_file_vars.end()) config.db_port = cfg_int(it->first, it->second);

    it = default_file_vars.find("FILEENGINE_PG_DATABASE");
    if (it != default_file_vars.end()) config.db_name = it->second;

    it = default_file_vars.find("FILEENGINE_PG_USER");
    if (it != default_file_vars.end()) config.db_user = it->second;

    it = default_file_vars.find("FILEENGINE_PG_PASSWORD");
    if (it != default_file_vars.end()) config.db_password = it->second;

    // Storage configuration
    it = default_file_vars.find("FILEENGINE_STORAGE_BASE");
    if (it != default_file_vars.end()) config.storage_base_path = it->second;

    // Compression and encryption settings
    it = default_file_vars.find("FILEENGINE_ENCRYPT_DATA");
    if (it != default_file_vars.end()) config.encrypt_data = (it->second == "true" || it->second == "TRUE" || it->second == "1");

    it = default_file_vars.find("FILEENGINE_COMPRESS_DATA");
    if (it != default_file_vars.end()) config.compress_data = (it->second == "true" || it->second == "TRUE" || it->second == "1");

    it = default_file_vars.find("FILEENGINE_SELECTIVE_COMPRESSION");
    if (it != default_file_vars.end()) config.storage_selective_compression = (it->second == "true" || it->second == "TRUE" || it->second == "1");

    it = default_file_vars.find("FILEENGINE_STORAGE_WRITE_FORMAT");
    if (it != default_file_vars.end()) config.storage_write_format = cfg_int(it->first, it->second);

    it = default_file_vars.find("AT_REST_KEY");
    if (it != default_file_vars.end()) config.encryption_key = it->second;

    // S3/MinIO configuration
    it = default_file_vars.find("FILEENGINE_S3_ENDPOINT");
    if (it != default_file_vars.end()) config.s3_endpoint = it->second;

    it = default_file_vars.find("FILEENGINE_S3_REGION");
    if (it != default_file_vars.end()) config.s3_region = it->second;

    it = default_file_vars.find("FILEENGINE_S3_BUCKET");
    if (it != default_file_vars.end()) config.s3_bucket = it->second;

    it = default_file_vars.find("FILEENGINE_S3_ACCESS_KEY");
    if (it != default_file_vars.end()) config.s3_access_key = it->second;

    it = default_file_vars.find("FILEENGINE_S3_SECRET_KEY");
    if (it != default_file_vars.end()) config.s3_secret_key = it->second;

    it = default_file_vars.find("FILEENGINE_S3_PATH_STYLE");
    if (it != default_file_vars.end()) config.s3_path_style = (it->second == "true" || it->second == "TRUE" || it->second == "1");

    // Cache configuration
    it = default_file_vars.find("FILEENGINE_CACHE_THRESHOLD");
    if (it != default_file_vars.end()) config.cache_threshold = cfg_fraction(it->first, it->second);

    it = default_file_vars.find("FILEENGINE_MAX_CACHE_SIZE_MB");
    if (it != default_file_vars.end()) config.max_cache_size_mb = cfg_size(it->first, it->second);

    it = default_file_vars.find("FILEENGINE_MULTI_TENANT_ENABLED");
    if (it != default_file_vars.end()) config.multi_tenant_enabled = (it->second == "true" || it->second == "1");

    // Server configuration - Changed to match .env file
    it = default_file_vars.find("FILEENGINE_GRPC_HOST");
    if (it != default_file_vars.end()) config.server_address = it->second;

    it = default_file_vars.find("FILEENGINE_GRPC_PORT");
    if (it != default_file_vars.end()) config.server_port = cfg_int(it->first, it->second);

    it = default_file_vars.find("FILEENGINE_HTTP_THREAD_POOL");
    if (it != default_file_vars.end()) config.thread_pool_size = cfg_int(it->first, it->second);

    // Security configuration
    it = default_file_vars.find("FILEENGINE_ROOT_USER");
    if (it != default_file_vars.end()) config.root_user_enabled = (it->second == "true" || it->second == "1");

    it = default_file_vars.find("FILEENGINE_DEFAULT_WORLD_READABLE");
    if (it != default_file_vars.end()) config.default_world_readable = (it->second == "true" || it->second == "1");

    // Monitoring REST listener
    it = default_file_vars.find("FILEENGINE_HTTP_METRICS_ENABLED");
    if (it != default_file_vars.end()) config.http_metrics_enabled = (it->second == "true" || it->second == "1");
    it = default_file_vars.find("FILEENGINE_HTTP_METRICS_ADDR");
    if (it != default_file_vars.end()) config.http_metrics_addr = it->second;
    it = default_file_vars.find("FILEENGINE_HTTP_METRICS_ALLOW_IPS");
    if (it != default_file_vars.end()) config.http_metrics_allow_ips = it->second;
    it = default_file_vars.find("FILEENGINE_HTTP_METRICS_PORT");
    if (it != default_file_vars.end()) config.http_metrics_port = cfg_int(it->first, it->second);
    it = default_file_vars.find("FILEENGINE_METRICS_TENANT_LABEL");
    if (it != default_file_vars.end()) config.metrics_tenant_label = (it->second == "true" || it->second == "1");

    // Sync configuration
    it = default_file_vars.find("FILEENGINE_S3_SYNC_SUPPORT");
    if (it != default_file_vars.end()) config.sync_enabled = (it->second == "true" || it->second == "minio" || it->second == "s3");

    it = default_file_vars.find("FILEENGINE_S3_RETRY_SECONDS");
    if (it != default_file_vars.end()) config.sync_retry_seconds = cfg_int(it->first, it->second);

    it = default_file_vars.find("FILEENGINE_S3_SYNC_ON_STARTUP");
    if (it != default_file_vars.end()) config.sync_on_startup = (it->second == "true");

    it = default_file_vars.find("FILEENGINE_S3_SYNC_ON_DEMAND");
    if (it != default_file_vars.end()) config.sync_on_demand = (it->second == "true");

    it = default_file_vars.find("FILEENGINE_S3_SYNC_PATTERN");
    if (it != default_file_vars.end()) config.sync_pattern = it->second;

    it = default_file_vars.find("FILEENGINE_S3_SYNC_BIDIRECTIONAL");
    if (it != default_file_vars.end()) config.sync_bidirectional = (it->second == "true");

    // Logging configuration
    if (default_file_vars.count("FILEENGINE_LOG_LEVEL")) config.log_level = default_file_vars.at("FILEENGINE_LOG_LEVEL");
    if (default_file_vars.count("FILEENGINE_LOG_FILE_PATH")) config.log_file_path = default_file_vars.at("FILEENGINE_LOG_FILE_PATH");
    if (default_file_vars.count("FILEENGINE_LOG_TO_CONSOLE")) config.log_to_console = (default_file_vars.at("FILEENGINE_LOG_TO_CONSOLE") == "true");
    if (default_file_vars.count("FILEENGINE_LOG_REDACT_NAMES")) config.log_redact_names = (default_file_vars.at("FILEENGINE_LOG_REDACT_NAMES") != "false");
    if (default_file_vars.count("FILEENGINE_SERVICE_AUTH_REQUIRED")) config.service_auth_required = (default_file_vars.at("FILEENGINE_SERVICE_AUTH_REQUIRED") != "false");
    if (default_file_vars.count("FILEENGINE_ERASURE_PARTICIPANTS")) config.erasure_participants = default_file_vars.at("FILEENGINE_ERASURE_PARTICIPANTS");
    if (default_file_vars.count("FILEENGINE_SERVICE_TOKEN_PEPPER")) config.service_token_pepper = default_file_vars.at("FILEENGINE_SERVICE_TOKEN_PEPPER");
    if (default_file_vars.count("FILEENGINE_SERVICE_TOKEN_PREVIOUS_PEPPER")) config.service_token_previous_pepper = default_file_vars.at("FILEENGINE_SERVICE_TOKEN_PREVIOUS_PEPPER");
    if (default_file_vars.count("FILEENGINE_SERVICE_TOKEN_PEPPER_VERSION")) config.service_token_pepper_version = cfg_int("FILEENGINE_SERVICE_TOKEN_PEPPER_VERSION", default_file_vars.at("FILEENGINE_SERVICE_TOKEN_PEPPER_VERSION"));
    if (default_file_vars.count("FILEENGINE_SERVICE_MAP_CACHE_TTL")) config.service_map_cache_ttl_seconds = cfg_int("FILEENGINE_SERVICE_MAP_CACHE_TTL", default_file_vars.at("FILEENGINE_SERVICE_MAP_CACHE_TTL"));
    if (default_file_vars.count("FILEENGINE_BOOTSTRAP_SOCKET")) config.bootstrap_socket_path = default_file_vars.at("FILEENGINE_BOOTSTRAP_SOCKET");
    if (default_file_vars.count("FILEENGINE_LOG_TO_FILE")) config.log_to_file = (default_file_vars.at("FILEENGINE_LOG_TO_FILE") == "true");
    if (default_file_vars.count("FILEENGINE_LOG_ROTATION_SIZE_MB")) config.log_rotation_size_mb = cfg_size("FILEENGINE_LOG_ROTATION_SIZE_MB", default_file_vars.at("FILEENGINE_LOG_ROTATION_SIZE_MB"));
    if (default_file_vars.count("FILEENGINE_LOG_RETENTION_DAYS")) config.log_retention_days = cfg_int("FILEENGINE_LOG_RETENTION_DAYS", default_file_vars.at("FILEENGINE_LOG_RETENTION_DAYS"));

    // Event queueing (optional) from .env
    apply_events_config(default_file_vars, config);

    // 3. Load from config file specified on command line with --config or -c (overrides .env and system config)
    std::string config_file = ".env"; // Default if no --config specified
    for (int i = 1; i < argc; i++) {
        std::string arg = argv[i];
        if ((arg == "--config" || arg == "-c") && i + 1 < argc) {
            config_file = argv[++i];
        }
    }

    // Load the specified config file
    auto cmdline_file_vars = parse_env_file(config_file.c_str());

    // Apply command-line specified config file settings (higher priority than .env)
    it = cmdline_file_vars.end();

    // Database configuration
    it = cmdline_file_vars.find("FILEENGINE_PG_HOST");
    if (it != cmdline_file_vars.end()) config.db_host = it->second;

    it = cmdline_file_vars.find("FILEENGINE_PG_PORT");
    if (it != cmdline_file_vars.end()) config.db_port = cfg_int(it->first, it->second);

    it = cmdline_file_vars.find("FILEENGINE_PG_DATABASE");
    if (it != cmdline_file_vars.end()) config.db_name = it->second;

    it = cmdline_file_vars.find("FILEENGINE_PG_USER");
    if (it != cmdline_file_vars.end()) config.db_user = it->second;

    it = cmdline_file_vars.find("FILEENGINE_PG_PASSWORD");
    if (it != cmdline_file_vars.end()) config.db_password = it->second;

    // Storage configuration
    it = cmdline_file_vars.find("FILEENGINE_STORAGE_BASE");
    if (it != cmdline_file_vars.end()) config.storage_base_path = it->second;

    // Compression and encryption settings
    it = cmdline_file_vars.find("FILEENGINE_ENCRYPT_DATA");
    if (it != cmdline_file_vars.end()) config.encrypt_data = (it->second == "true" || it->second == "TRUE" || it->second == "1");

    it = cmdline_file_vars.find("FILEENGINE_COMPRESS_DATA");
    if (it != cmdline_file_vars.end()) config.compress_data = (it->second == "true" || it->second == "TRUE" || it->second == "1");

    it = cmdline_file_vars.find("FILEENGINE_SELECTIVE_COMPRESSION");
    if (it != cmdline_file_vars.end()) config.storage_selective_compression = (it->second == "true" || it->second == "TRUE" || it->second == "1");

    it = cmdline_file_vars.find("FILEENGINE_STORAGE_WRITE_FORMAT");
    if (it != cmdline_file_vars.end()) config.storage_write_format = cfg_int(it->first, it->second);

    it = cmdline_file_vars.find("AT_REST_KEY");
    if (it != cmdline_file_vars.end()) config.encryption_key = it->second;

    // S3/MinIO configuration
    it = cmdline_file_vars.find("FILEENGINE_S3_ENDPOINT");
    if (it != cmdline_file_vars.end()) config.s3_endpoint = it->second;

    it = cmdline_file_vars.find("FILEENGINE_S3_REGION");
    if (it != cmdline_file_vars.end()) config.s3_region = it->second;

    it = cmdline_file_vars.find("FILEENGINE_S3_BUCKET");
    if (it != cmdline_file_vars.end()) config.s3_bucket = it->second;

    it = cmdline_file_vars.find("FILEENGINE_S3_ACCESS_KEY");
    if (it != cmdline_file_vars.end()) config.s3_access_key = it->second;

    it = cmdline_file_vars.find("FILEENGINE_S3_SECRET_KEY");
    if (it != cmdline_file_vars.end()) config.s3_secret_key = it->second;

    it = cmdline_file_vars.find("FILEENGINE_S3_PATH_STYLE");
    if (it != cmdline_file_vars.end()) config.s3_path_style = (it->second == "true" || it->second == "TRUE" || it->second == "1");

    // Cache configuration
    it = cmdline_file_vars.find("FILEENGINE_CACHE_THRESHOLD");
    if (it != cmdline_file_vars.end()) config.cache_threshold = cfg_fraction(it->first, it->second);

    it = cmdline_file_vars.find("FILEENGINE_MAX_CACHE_SIZE_MB");
    if (it != cmdline_file_vars.end()) config.max_cache_size_mb = cfg_size(it->first, it->second);

    it = cmdline_file_vars.find("FILEENGINE_MULTI_TENANT_ENABLED");
    if (it != cmdline_file_vars.end()) config.multi_tenant_enabled = (it->second == "true" || it->second == "1");

    // Server configuration - Changed to match .env file
    it = cmdline_file_vars.find("FILEENGINE_GRPC_HOST");
    if (it != cmdline_file_vars.end()) config.server_address = it->second;

    it = cmdline_file_vars.find("FILEENGINE_GRPC_PORT");
    if (it != cmdline_file_vars.end()) config.server_port = cfg_int(it->first, it->second);

    it = cmdline_file_vars.find("FILEENGINE_HTTP_THREAD_POOL");
    if (it != cmdline_file_vars.end()) config.thread_pool_size = cfg_int(it->first, it->second);

    // Security configuration
    it = cmdline_file_vars.find("FILEENGINE_ROOT_USER");
    if (it != cmdline_file_vars.end()) config.root_user_enabled = (it->second == "true" || it->second == "1");

    it = cmdline_file_vars.find("FILEENGINE_DEFAULT_WORLD_READABLE");
    if (it != cmdline_file_vars.end()) config.default_world_readable = (it->second == "true" || it->second == "1");

    // Monitoring REST listener
    it = cmdline_file_vars.find("FILEENGINE_HTTP_METRICS_ENABLED");
    if (it != cmdline_file_vars.end()) config.http_metrics_enabled = (it->second == "true" || it->second == "1");
    it = cmdline_file_vars.find("FILEENGINE_HTTP_METRICS_ADDR");
    if (it != cmdline_file_vars.end()) config.http_metrics_addr = it->second;
    it = cmdline_file_vars.find("FILEENGINE_HTTP_METRICS_ALLOW_IPS");
    if (it != cmdline_file_vars.end()) config.http_metrics_allow_ips = it->second;
    it = cmdline_file_vars.find("FILEENGINE_HTTP_METRICS_PORT");
    if (it != cmdline_file_vars.end()) config.http_metrics_port = cfg_int(it->first, it->second);
    it = cmdline_file_vars.find("FILEENGINE_METRICS_TENANT_LABEL");
    if (it != cmdline_file_vars.end()) config.metrics_tenant_label = (it->second == "true" || it->second == "1");

    // Sync configuration
    it = cmdline_file_vars.find("FILEENGINE_S3_SYNC_SUPPORT");
    if (it != cmdline_file_vars.end()) config.sync_enabled = (it->second == "true" || it->second == "minio" || it->second == "s3");

    it = cmdline_file_vars.find("FILEENGINE_S3_RETRY_SECONDS");
    if (it != cmdline_file_vars.end()) config.sync_retry_seconds = cfg_int(it->first, it->second);

    it = cmdline_file_vars.find("FILEENGINE_S3_SYNC_ON_STARTUP");
    if (it != cmdline_file_vars.end()) config.sync_on_startup = (it->second == "true");

    it = cmdline_file_vars.find("FILEENGINE_S3_SYNC_ON_DEMAND");
    if (it != cmdline_file_vars.end()) config.sync_on_demand = (it->second == "true");

    it = cmdline_file_vars.find("FILEENGINE_S3_SYNC_PATTERN");
    if (it != cmdline_file_vars.end()) config.sync_pattern = it->second;

    it = cmdline_file_vars.find("FILEENGINE_S3_SYNC_BIDIRECTIONAL");
    if (it != cmdline_file_vars.end()) config.sync_bidirectional = (it->second == "true");

    // Logging configuration
    if (cmdline_file_vars.count("FILEENGINE_LOG_LEVEL")) config.log_level = cmdline_file_vars.at("FILEENGINE_LOG_LEVEL");
    if (cmdline_file_vars.count("FILEENGINE_LOG_FILE_PATH")) config.log_file_path = cmdline_file_vars.at("FILEENGINE_LOG_FILE_PATH");
    if (cmdline_file_vars.count("FILEENGINE_LOG_TO_CONSOLE")) config.log_to_console = (cmdline_file_vars.at("FILEENGINE_LOG_TO_CONSOLE") == "true");
    if (cmdline_file_vars.count("FILEENGINE_LOG_REDACT_NAMES")) config.log_redact_names = (cmdline_file_vars.at("FILEENGINE_LOG_REDACT_NAMES") != "false");
    if (cmdline_file_vars.count("FILEENGINE_SERVICE_AUTH_REQUIRED")) config.service_auth_required = (cmdline_file_vars.at("FILEENGINE_SERVICE_AUTH_REQUIRED") != "false");
    if (cmdline_file_vars.count("FILEENGINE_SERVICE_TOKEN_PEPPER")) config.service_token_pepper = cmdline_file_vars.at("FILEENGINE_SERVICE_TOKEN_PEPPER");
    if (cmdline_file_vars.count("FILEENGINE_SERVICE_TOKEN_PREVIOUS_PEPPER")) config.service_token_previous_pepper = cmdline_file_vars.at("FILEENGINE_SERVICE_TOKEN_PREVIOUS_PEPPER");
    if (cmdline_file_vars.count("FILEENGINE_SERVICE_TOKEN_PEPPER_VERSION")) config.service_token_pepper_version = cfg_int("FILEENGINE_SERVICE_TOKEN_PEPPER_VERSION", cmdline_file_vars.at("FILEENGINE_SERVICE_TOKEN_PEPPER_VERSION"));
    if (cmdline_file_vars.count("FILEENGINE_SERVICE_MAP_CACHE_TTL")) config.service_map_cache_ttl_seconds = cfg_int("FILEENGINE_SERVICE_MAP_CACHE_TTL", cmdline_file_vars.at("FILEENGINE_SERVICE_MAP_CACHE_TTL"));
    if (cmdline_file_vars.count("FILEENGINE_BOOTSTRAP_SOCKET")) config.bootstrap_socket_path = cmdline_file_vars.at("FILEENGINE_BOOTSTRAP_SOCKET");
    if (cmdline_file_vars.count("FILEENGINE_LOG_TO_FILE")) config.log_to_file = (cmdline_file_vars.at("FILEENGINE_LOG_TO_FILE") == "true");
    if (cmdline_file_vars.count("FILEENGINE_LOG_ROTATION_SIZE_MB")) config.log_rotation_size_mb = cfg_size("FILEENGINE_LOG_ROTATION_SIZE_MB", cmdline_file_vars.at("FILEENGINE_LOG_ROTATION_SIZE_MB"));
    if (cmdline_file_vars.count("FILEENGINE_LOG_RETENTION_DAYS")) config.log_retention_days = cfg_int("FILEENGINE_LOG_RETENTION_DAYS", cmdline_file_vars.at("FILEENGINE_LOG_RETENTION_DAYS"));

    // Event queueing (optional) from the --config file
    apply_events_config(cmdline_file_vars, config);

    // 4. Load from environment variables (overrides config files)
    Config env_config = load_from_env();
    if (!env_config.db_host.empty() && env_config.db_host != "localhost") config.db_host = env_config.db_host;
    if (env_config.db_port != 5432) config.db_port = env_config.db_port;
    if (!env_config.db_name.empty() && env_config.db_name != "fileengine") config.db_name = env_config.db_name;
    if (!env_config.db_user.empty() && env_config.db_user != "fileengine_user") config.db_user = env_config.db_user;
    if (!env_config.db_password.empty() && env_config.db_password != "fileengine_password") config.db_password = env_config.db_password;
    // Process environment overrides the files. PRESENCE decides, so a value that
    // equals the default still overrides, and a boolean can be set either way.
    // (Precedence overall: command line > environment > .env > /etc > built-in.)
    if (env_has("FILEENGINE_PG_HOST")) config.db_host = env_config.db_host;
    if (env_has("FILEENGINE_PG_PORT")) config.db_port = env_config.db_port;
    if (env_has("FILEENGINE_PG_DATABASE")) config.db_name = env_config.db_name;
    if (env_has("FILEENGINE_PG_USER")) config.db_user = env_config.db_user;
    if (env_has("FILEENGINE_PG_PASSWORD")) config.db_password = env_config.db_password;
    if (env_has("FILEENGINE_STORAGE_BASE")) config.storage_base_path = env_config.storage_base_path;
    if (env_has("FILEENGINE_ENCRYPT_DATA")) config.encrypt_data = env_config.encrypt_data;
    if (env_has("FILEENGINE_COMPRESS_DATA")) config.compress_data = env_config.compress_data;
    if (env_has("FILEENGINE_SELECTIVE_COMPRESSION")) config.storage_selective_compression = env_config.storage_selective_compression;
    if (env_has("FILEENGINE_STORAGE_WRITE_FORMAT")) config.storage_write_format = env_config.storage_write_format;
    if (env_has("AT_REST_KEY")) config.encryption_key = env_config.encryption_key;
    if (env_has("FILEENGINE_CACHE_THRESHOLD")) config.cache_threshold = env_config.cache_threshold;
    if (env_has("FILEENGINE_MAX_CACHE_SIZE_MB")) config.max_cache_size_mb = env_config.max_cache_size_mb;
    if (env_has("FILEENGINE_MULTI_TENANT_ENABLED")) config.multi_tenant_enabled = env_config.multi_tenant_enabled;
    if (env_has("FILEENGINE_GRPC_HOST")) config.server_address = env_config.server_address;
    if (env_has("FILEENGINE_GRPC_PORT")) config.server_port = env_config.server_port;
    if (env_has("FILEENGINE_HTTP_THREAD_POOL")) config.thread_pool_size = env_config.thread_pool_size;
    if (env_has("FILEENGINE_ROOT_USER")) config.root_user_enabled = env_config.root_user_enabled;
    if (env_has("FILEENGINE_LOG_LEVEL")) config.log_level = env_config.log_level;
    if (env_has("FILEENGINE_LOG_FILE_PATH")) config.log_file_path = env_config.log_file_path;
    if (env_has("FILEENGINE_LOG_TO_CONSOLE")) config.log_to_console = env_config.log_to_console;
    if (env_has("FILEENGINE_LOG_REDACT_NAMES")) config.log_redact_names = env_config.log_redact_names;
    if (env_has("FILEENGINE_SERVICE_AUTH_REQUIRED")) config.service_auth_required = env_config.service_auth_required;
    if (env_has("FILEENGINE_SERVICE_TOKEN_PEPPER")) config.service_token_pepper = env_config.service_token_pepper;
    if (env_has("FILEENGINE_SERVICE_TOKEN_PREVIOUS_PEPPER")) config.service_token_previous_pepper = env_config.service_token_previous_pepper;
    if (env_has("FILEENGINE_SERVICE_TOKEN_PEPPER_VERSION")) config.service_token_pepper_version = env_config.service_token_pepper_version;
    if (env_has("FILEENGINE_SERVICE_MAP_CACHE_TTL")) config.service_map_cache_ttl_seconds = env_config.service_map_cache_ttl_seconds;
    if (env_has("FILEENGINE_BOOTSTRAP_SOCKET")) config.bootstrap_socket_path = env_config.bootstrap_socket_path;
    if (env_has("FILEENGINE_LOG_TO_FILE")) config.log_to_file = env_config.log_to_file;
    if (env_has("FILEENGINE_LOG_ROTATION_SIZE_MB")) config.log_rotation_size_mb = env_config.log_rotation_size_mb;
    if (env_has("FILEENGINE_LOG_RETENTION_DAYS")) config.log_retention_days = env_config.log_retention_days;
    if (env_has("FILEENGINE_S3_ENDPOINT")) config.s3_endpoint = env_config.s3_endpoint;
    if (env_has("FILEENGINE_S3_REGION")) config.s3_region = env_config.s3_region;
    if (env_has("FILEENGINE_S3_BUCKET")) config.s3_bucket = env_config.s3_bucket;
    if (env_has("FILEENGINE_S3_ACCESS_KEY")) config.s3_access_key = env_config.s3_access_key;
    if (env_has("FILEENGINE_S3_SECRET_KEY")) config.s3_secret_key = env_config.s3_secret_key;
    if (env_has("FILEENGINE_S3_PATH_STYLE")) config.s3_path_style = env_config.s3_path_style;
    if (env_has("FILEENGINE_S3_SYNC_SUPPORT")) config.sync_enabled = env_config.sync_enabled;
    if (env_has("FILEENGINE_S3_RETRY_SECONDS")) config.sync_retry_seconds = env_config.sync_retry_seconds;
    if (env_has("FILEENGINE_S3_SYNC_ON_STARTUP")) config.sync_on_startup = env_config.sync_on_startup;
    if (env_has("FILEENGINE_S3_SYNC_ON_DEMAND")) config.sync_on_demand = env_config.sync_on_demand;
    if (env_has("FILEENGINE_S3_SYNC_PATTERN")) config.sync_pattern = env_config.sync_pattern;
    if (env_has("FILEENGINE_S3_SYNC_BIDIRECTIONAL")) config.sync_bidirectional = env_config.sync_bidirectional;
    if (!env_config.secondary_db_host.empty()) config.secondary_db_host = env_config.secondary_db_host;
    if (env_config.secondary_db_port != 5432) config.secondary_db_port = env_config.secondary_db_port;
    if (!env_config.secondary_db_name.empty() && env_config.secondary_db_name != "fileengine_local") config.secondary_db_name = env_config.secondary_db_name;
    if (!env_config.secondary_db_user.empty() && env_config.secondary_db_user != "fileengine_user") config.secondary_db_user = env_config.secondary_db_user;
    if (!env_config.secondary_db_password.empty() && env_config.secondary_db_password != "fileengine_password") config.secondary_db_password = env_config.secondary_db_password;
    // Event queueing — process-env overrides files (compared against defaults)
    if (env_config.events_enabled) config.events_enabled = true;
    if (env_config.events_redis_host != "localhost") config.events_redis_host = env_config.events_redis_host;
    if (env_config.events_redis_port != 6379) config.events_redis_port = env_config.events_redis_port;
    if (!env_config.events_redis_password.empty()) config.events_redis_password = env_config.events_redis_password;
    if (env_config.events_redis_db != 0) config.events_redis_db = env_config.events_redis_db;
    if (env_config.events_stream != "fileengine:events") config.events_stream = env_config.events_stream;
    if (env_config.events_stream_maxlen != 100000) config.events_stream_maxlen = env_config.events_stream_maxlen;
    if (env_config.events_outbox_capacity != 10000) config.events_outbox_capacity = env_config.events_outbox_capacity;

    // Durable audit stream.
    //
    // These were missing entirely. apply_events_config() parsed every
    // FILEENGINE_AUDIT_* key into env_config, and then nothing copied them back
    // here — so audit_enabled fell back to its default of false and
    // make_audit_sink returned a NullAuditSink WITHOUT logging anything, since
    // the disabled branch returns before either the enabled or the
    // compiled-out message. A core configured entirely by environment
    // variables, which is every containerised deployment, therefore emitted no
    // audit events at all while reporting a healthy start. Only the services
    // that publish to Redis themselves — the bridges, ldap_manager — appeared
    // in the audit log, which made it look like file access specifically was
    // being filtered rather than like the core's sink was never built.
    //
    // env_has rather than a comparison against the default: the events_* lines
    // above cannot express "explicitly set to the default value", so
    // FILEENGINE_EVENTS_STREAM=fileengine:events is indistinguishable from
    // unset. That is survivable for a stream name and not for a boolean —
    // FILEENGINE_AUDIT_ENABLED=false must be able to mean false.
    if (env_has("FILEENGINE_AUDIT_ENABLED")) config.audit_enabled = env_config.audit_enabled;
    if (env_has("FILEENGINE_AUDIT_STREAM")) config.audit_stream = env_config.audit_stream;
    if (env_has("FILEENGINE_AUDIT_STREAM_MAXLEN")) config.audit_stream_maxlen = env_config.audit_stream_maxlen;
    if (env_has("FILEENGINE_AUDIT_WAL_PATH")) config.audit_wal_path = env_config.audit_wal_path;
    if (env_has("FILEENGINE_AUDIT_ACCESS_MODE")) config.audit_access_mode = env_config.audit_access_mode;
    if (env_has("FILEENGINE_AUDIT_HIDDEN_CHILDREN")) config.audit_hidden_children = env_config.audit_hidden_children;
    if (env_has("FILEENGINE_ROLE_TABLE_WRITES")) config.role_table_writes = env_config.role_table_writes;
    if (env_has("FILEENGINE_UPLOAD_PART_SIZE_MB")) config.upload_part_size_mb = env_config.upload_part_size_mb;
    if (env_has("FILEENGINE_UPLOAD_MAX_FILE_MB")) config.upload_max_file_mb = env_config.upload_max_file_mb;
    if (env_has("FILEENGINE_UPLOAD_MAX_INFLIGHT_MB_PER_USER")) config.upload_max_inflight_mb_per_user = env_config.upload_max_inflight_mb_per_user;
    if (env_has("FILEENGINE_UPLOAD_MAX_OPEN_SESSIONS_PER_USER")) config.upload_max_open_sessions_per_user = env_config.upload_max_open_sessions_per_user;
    if (env_has("FILEENGINE_UPLOAD_DISK_FLOOR_MB")) config.upload_disk_floor_mb = env_config.upload_disk_floor_mb;
    if (env_has("FILEENGINE_UPLOAD_DISK_FLOOR_PERCENT")) config.upload_disk_floor_percent = env_config.upload_disk_floor_percent;
    if (env_has("FILEENGINE_UPLOAD_SESSION_TTL_SECONDS")) config.upload_session_ttl_seconds = env_config.upload_session_ttl_seconds;
    // Without this line the value is read by load_from_env() and then dropped:
    // the merge below is field-by-field, so a key added to the loader and not to
    // the merge is silently lost. That is how erasure ran with no participants
    // on a stack whose environment named three — the core logged "unset" while
    // /proc/<pid>/environ plainly showed the variable.
    if (env_has("FILEENGINE_ERASURE_PARTICIPANTS")) config.erasure_participants = env_config.erasure_participants;

    // 5. Load from command-line arguments (highest priority)
    Config cmd_config = load_from_cmd_args(argc, argv);
    if (!cmd_config.db_host.empty()) config.db_host = cmd_config.db_host;
    if (cmd_config.db_port != -1) config.db_port = cmd_config.db_port;
    if (!cmd_config.db_name.empty()) config.db_name = cmd_config.db_name;
    if (!cmd_config.db_user.empty()) config.db_user = cmd_config.db_user;
    if (!cmd_config.db_password.empty()) config.db_password = cmd_config.db_password;
    if (!cmd_config.storage_base_path.empty()) config.storage_base_path = cmd_config.storage_base_path;
    if (!cmd_config.s3_endpoint.empty()) config.s3_endpoint = cmd_config.s3_endpoint;
    if (!cmd_config.s3_region.empty()) config.s3_region = cmd_config.s3_region;
    if (!cmd_config.s3_bucket.empty()) config.s3_bucket = cmd_config.s3_bucket;
    if (!cmd_config.s3_access_key.empty()) config.s3_access_key = cmd_config.s3_access_key;
    if (!cmd_config.s3_secret_key.empty()) config.s3_secret_key = cmd_config.s3_secret_key;
    if (!cmd_config.server_address.empty()) config.server_address = cmd_config.server_address;
    if (cmd_config.server_port != -1) config.server_port = cmd_config.server_port;
    if (cmd_config.thread_pool_size != -1) config.thread_pool_size = cmd_config.thread_pool_size;

    return config;
}

} // namespace fileengine