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

#include <iostream>
#include <memory>
#include <string>
#include <thread>
#include "fileengine/rpc_interceptor.h"
#include "fileengine/service_auth_interceptor.h"
#include "fileengine/bootstrap_listener.h"
#include <signal.h>
#include <csignal>
#include <cstdlib>
#include <grpcpp/grpcpp.h>
#include <grpcpp/health_check_service_interface.h>
#include <grpcpp/ext/proto_server_reflection_plugin.h>

#include "fileengine/filesystem.h"
#include "fileengine/database.h"
#include "fileengine/storage.h"
#include "fileengine/s3_storage.h"
#include "fileengine/tenant_manager.h"
#include "fileengine/acl_manager.h"
#include "fileengine/cache_manager.h"
#include "fileengine/utils.h"
#include "fileengine/object_store_sync.h"
#include "fileengine/grpc_service.h"
#include "fileengine/config_loader.h"
#include "fileengine/storage_tracker.h"
#include "fileengine/file_culler.h"
#include "fileengine/server_logger.h"
#include "fileengine/rest_server.h"
#include "fileengine/event_sink_factory.h"
#include "fileengine/audit_sink_factory.h"

#ifdef FILEENGINE_HAS_SYSTEMD
#include <systemd/sd-daemon.h>
#else
// No-op shims so the call sites compile without #ifdef sprinkles.
static inline int sd_notify(int, const char*) { return 0; }
#endif

// Generated gRPC files are included here
#include "fileservice.grpc.pb.h"

namespace fileengine {

// Global variable for signal handling
volatile sig_atomic_t signal_received = 0;

void signal_handler(int signal) {
    signal_received = signal;
}

} // namespace fileengine

int main(int argc, char** argv) {
    std::cout << "Starting FileEngine gRPC Server..." << std::endl;

    // Load configuration from environment or config file
    // A malformed numeric setting is refused with an error naming the key
    // (TESTING_REPORT.md B4). Exit cleanly with it rather than terminate().
    fileengine::Config config;
    try {
        config = fileengine::ConfigLoader::load_config(argc, argv);
    } catch (const std::exception& e) {
        std::cerr << "FileEngine: " << e.what() << std::endl;
        return 1;
    }

    // Initialize the logging system.
    //
    // This call used to be commented out, which meant the logger ran on its
    // compiled-in defaults and the ENTIRE logging configuration surface was
    // inert: FILEENGINE_LOG_LEVEL, _LOG_FILE_PATH and _LOG_TO_FILE were parsed,
    // validated, threaded through four precedence layers — and then ignored.
    // Setting the level to debug did nothing; file logging never happened at
    // all. That is worse than having no knobs, because the configuration reads
    // as though it is in effect.
    //
    // It matters more now that the logger carries the SECURITY channel: an
    // operator who configures a log file expects a refused permission change to
    // land in it, and until this line was restored it never would have.
    fileengine::ServerLogger::getInstance().initialize(
        config.log_level,
        config.log_file_path,
        config.log_to_console,
        config.log_to_file,
        config.log_rotation_size_mb,
        config.log_retention_days,
        config.log_redact_names
    );

    fileengine::ServerLogger::getInstance().info(
        "Server", "Logger initialized — level=" + config.log_level +
                  ", file=" + (config.log_to_file ? config.log_file_path : std::string("(none)")) +
                  ", name redaction=" + (config.log_redact_names ? "on" : "OFF"));
    if (!config.log_redact_names) {
        // Worth a security-channel line of its own: someone has opted the
        // operational log back into holding party data, and the decision should
        // be visible in the same stream that would later carry the consequences.
        fileengine::ServerLogger::getInstance().security(
            "Server", "Log name redaction is DISABLED — filenames and paths will be "
                      "written to the operational log in clear. Intended for debugging "
                      "only; the log is rotated, shipped and archived.");
    }

    std::cout << "Config loaded:" << std::endl;
    std::cout << "  DB Host: " << config.db_host << std::endl;
    std::cout << "  DB Port: " << config.db_port << std::endl;
    std::cout << "  DB Name: " << config.db_name << std::endl;
    std::cout << "  Storage Path: " << config.storage_base_path << std::endl;
    std::cout << "  S3 Endpoint: " << config.s3_endpoint << std::endl;
    std::cout << "  Log Level: " << config.log_level << std::endl;
    std::cout << "  Log File: " << config.log_file_path << std::endl;
    std::cout << "  Log to Console: " << (config.log_to_console ? "true" : "false") << std::endl;

    // Connect to the database
    std::cout << "Connecting to database..." << std::endl;
    auto database = std::make_shared<fileengine::Database>(config.db_host, config.db_port, config.db_name,
                                                         config.db_user, config.db_password,
                                                         config.thread_pool_size); // Use configured thread pool size
    if (!database->connect()) {
        std::cerr << "Failed to connect to database" << std::endl;
        return -1;
    }

    std::cout << "Database connected successfully." << std::endl;

    // Configure secondary/local database if specified in the config
    if (!config.secondary_db_host.empty()) {
        database->configure_secondary_connection(config.secondary_db_host, config.secondary_db_port,
                                                 config.secondary_db_name, config.secondary_db_user,
                                                 config.secondary_db_password);
        std::cout << "Secondary database configured for failover." << std::endl;
    }

    // Start monitoring to detect database connection failures and attempt reconnection
    database->start_connection_monitoring();
    std::cout << "Database connection monitoring started." << std::endl;

    // Create the core system tables if not already created
    std::cout << "Ensuring database schema exists..." << std::endl;
    auto schema_result = database->create_schema();
    if (!schema_result.success) {
        std::cerr << "Failed to create database schema: " << schema_result.error << std::endl;
        return -1;
    }

    std::cout << "Database schema verified." << std::endl;

    // Initialize S3 storage if configured
    std::cout << "Initializing object store..." << std::endl;
    auto s3_storage = std::make_unique<fileengine::S3Storage>(config.s3_endpoint, config.s3_region, config.s3_bucket,
                                                              config.s3_access_key, config.s3_secret_key,
                                                              !config.s3_path_style); // path_style flag is inverted in constructor

    auto s3_init_result = s3_storage->initialize();
    if (!s3_init_result.success) {
        std::cerr << "Failed to initialize S3 storage: " << s3_init_result.error << std::endl;
        // Continue anyway, as local storage can work without S3
    } else {
        std::cout << "S3 storage initialized successfully." << std::endl;
    }

    // Initialize storage tracker
    auto storage_tracker = std::make_unique<fileengine::StorageTracker>(config.storage_base_path);

    // Initialize storage
    std::cout << "Initializing local storage..." << std::endl;
    auto storage = std::make_unique<fileengine::Storage>(config.storage_base_path, config.encrypt_data, config.compress_data);

    // Initialize tenant manager
    std::cout << "Initializing tenant manager..." << std::endl;
    fileengine::TenantConfig tenant_config;
    tenant_config.db_host = config.db_host;
    tenant_config.db_port = config.db_port;
    tenant_config.db_name = config.db_name;
    tenant_config.db_user = config.db_user;
    tenant_config.db_password = config.db_password;
    tenant_config.storage_base_path = config.storage_base_path;
    tenant_config.s3_endpoint = config.s3_endpoint;
    tenant_config.s3_region = config.s3_region;
    tenant_config.s3_bucket = config.s3_bucket;
    tenant_config.s3_access_key = config.s3_access_key;
    tenant_config.s3_secret_key = config.s3_secret_key;
    tenant_config.s3_path_style = !config.s3_path_style; // path_style flag is inverted in constructor
    tenant_config.encrypt_data = config.encrypt_data;
    tenant_config.compress_data = config.compress_data;
    tenant_config.storage_write_format = config.storage_write_format;
    tenant_config.storage_selective_compression = config.storage_selective_compression;
    tenant_config.encryption_key = config.encryption_key;  // Added for encryption support

    auto tenant_manager = std::make_shared<fileengine::TenantManager>(tenant_config, database, storage_tracker.get());

    // Initialize ACL manager
    auto acl_manager = std::make_shared<fileengine::AclManager>(database);
    acl_manager->set_default_world_readable(config.default_world_readable);
    // The system_admin bypass is role-driven (no config flag) — upstream is
    // trusted to only attach kSystemAdminRole to legitimately admin requests.

    // Initialize cache manager
    auto cache_manager = std::make_unique<fileengine::CacheManager>(storage.get(), s3_storage.get(), config.cache_threshold);

    // Initialize filesystem
    std::cout << "Initializing filesystem..." << std::endl;
    auto filesystem = std::make_shared<fileengine::FileSystem>(tenant_manager);
    filesystem->set_acl_manager(acl_manager);
    {
        // Chunked upload limits (PROPOSAL_chunked_uploads.md §4.8, D5).
        fileengine::UploadLimits ul;
        ul.part_size = static_cast<uint64_t>(config.upload_part_size_mb) << 20;
        ul.max_file_bytes = static_cast<uint64_t>(config.upload_max_file_mb) << 20;
        ul.max_inflight_bytes_per_user = static_cast<uint64_t>(config.upload_max_inflight_mb_per_user) << 20;
        ul.max_open_sessions_per_user = config.upload_max_open_sessions_per_user;
        ul.disk_floor_bytes = static_cast<uint64_t>(config.upload_disk_floor_mb) << 20;
        ul.disk_floor_fraction = config.upload_disk_floor_percent / 100.0;
        ul.session_ttl_seconds = config.upload_session_ttl_seconds;
        // A configured part size below the client minimum lowers the minimum
        // with it, rather than making every client request fall back.
        ul.min_part_size = std::min<uint64_t>(ul.min_part_size, ul.part_size);
        filesystem->set_upload_limits(ul);
        SERVER_LOG_INFO("Server", "chunked uploads: part " + std::to_string(config.upload_part_size_mb) +
                        " MiB, max file " + std::to_string(config.upload_max_file_mb) + " MiB, in flight per user " +
                        std::to_string(config.upload_max_inflight_mb_per_user) + " MiB, floor max(" +
                        std::to_string(config.upload_disk_floor_mb) + " MiB, " +
                        std::to_string(config.upload_disk_floor_percent) + "%), ttl " +
                        std::to_string(config.upload_session_ttl_seconds) + " s");
    }

    // Who must acknowledge an erasure before it counts as complete (§5.4.3).
    //
    // Deliberately configuration and not inference. The platform is à-la-carte,
    // so the core cannot know which derived-data services a deployment runs —
    // and being wrong either way is bad in a specific direction: listing a
    // service that is absent leaves every erasure permanently incomplete (an
    // alarm that cries wolf), while omitting one that IS running certifies
    // erasures complete with the extracted text and embeddings still in place.
    // The second is a false compliance claim, so it is worth the noise of
    // requiring deployments to state it.
    {
        std::vector<std::string> participants;
        const std::string& raw = config.erasure_participants;
        std::string cur;
        for (char c : raw) {
            if (c == ',') {
                if (!cur.empty()) participants.push_back(cur);
                cur.clear();
            } else if (!std::isspace(static_cast<unsigned char>(c))) {
                cur.push_back(c);
            }
        }
        if (!cur.empty()) participants.push_back(cur);
        filesystem->set_erasure_participants(participants);
        if (participants.empty()) {
            SERVER_LOG_WARN("Server",
                "FILEENGINE_ERASURE_PARTICIPANTS is unset: an erasure will be reported COMPLETE "
                "once the core's own content is destroyed. That is correct only if this deployment "
                "runs no services holding derived data (csai, discussion, difference). If it does, "
                "list them or erasures will be certified complete while extracted text and "
                "embeddings remain.");
        } else {
            std::string joined;
            for (const auto& p : participants) joined += (joined.empty() ? "" : ",") + p;
            SERVER_LOG_INFO("Server", "Erasure participants: " + joined);
        }
    }

    // Optional file-activity event emission (Redis). make_event_sink returns
    // nullptr when disabled/not compiled in, so this is a no-op by default.
    if (auto event_sink = fileengine::make_event_sink(config)) {
        filesystem->set_event_sink(event_sink);

        // Route accountability freshness hints (§4.3) onto that same stream.
        // The hint is a trigger and nothing more: it says "at least seq N
        // exists", the consumer reacts by reading the core table out of
        // schedule, and a lost hint costs latency only because the scheduled
        // poll collects the record regardless. Which is exactly why this rides
        // the fail-open, trimmed, drop-oldest event stream rather than the
        // durable audit path — those properties are correct for a notification
        // and unacceptable for a system of record.
        //
        // Wired only when events are enabled: with no sink there are no hints,
        // and the pull path is unaffected.
        std::weak_ptr<fileengine::FileSystem> fs_weak = filesystem;
        database->set_accountability_hint(
            [fs_weak](const std::string& tenant, std::int64_t seq) {
                if (auto fs = fs_weak.lock()) fs->publish_accountability_hint(tenant, seq);
            });
    }

    // Durable audit emitter (§5). Never null: a NullAuditSink when disabled/not
    // compiled in, so handlers can always publish(). Stopped via RAII (the sink's
    // destructor joins the worker) when it and the service go out of scope.
    auto audit_sink = fileengine::make_audit_sink(config);

    // Initialize file culling system
    std::cout << "Initializing file culling system..." << std::endl;
    auto file_culler = std::make_unique<fileengine::FileCuller>(storage.get(), s3_storage.get(), storage_tracker.get());

    // Set the file culler for cache management (create a separate instance for the filesystem)
    filesystem->set_file_culler(std::make_unique<fileengine::FileCuller>(storage.get(), s3_storage.get(), storage_tracker.get()));

    // Initialize the default tenant to ensure root directory exists
    std::cout << "Initializing default tenant..." << std::endl;
    bool default_tenant_init = tenant_manager->initialize_tenant("default");
    if (default_tenant_init) {
        std::cout << "Default tenant initialized successfully." << std::endl;
    } else {
        std::cerr << "Warning: Failed to initialize default tenant" << std::endl;
    }

    // Configure and initialize object store sync
    std::cout << "Initializing object store sync..." << std::endl;
    fileengine::SyncConfig sync_config;
    sync_config.enabled = config.sync_enabled;
    sync_config.retry_seconds = config.sync_retry_seconds;
    sync_config.sync_on_startup = config.sync_on_startup;
    sync_config.sync_on_demand = config.sync_on_demand;
    sync_config.sync_pattern = config.sync_pattern;
    sync_config.bidirectional = config.sync_bidirectional;

    auto object_store_sync = std::make_unique<fileengine::ObjectStoreSync>(database, storage.get(), s3_storage.get());
    object_store_sync->configure(sync_config);

    // Start the sync service if S3 is available
    if (s3_init_result.success) {
        auto sync_result = object_store_sync->start_sync_service();
        if (!sync_result.success) {
            std::cerr << "Failed to start object store sync: " << sync_result.error << std::endl;
            // Continue anyway, as sync is not critical for basic operation
        } else {
            std::cout << "Object store sync initialized and started." << std::endl;
        }
    } else {
        std::cout << "Object store sync not started (S3 not available)" << std::endl;
    }

    // Start the file culling system
    file_culler->start_automatic_culling();
    std::cout << "File culling system initialized and started." << std::endl;

    // Create gRPC service
    std::cout << "Initializing gRPC service..." << std::endl;
    fileengine::GRPCFileService service(filesystem, tenant_manager, acl_manager, std::move(storage_tracker), audit_sink, config.audit_access_mode, config.audit_hidden_children);
    service.set_role_table_writes(config.role_table_writes);
    if (config.role_table_writes) {
        SERVER_LOG_WARN("Server", "FILEENGINE_ROLE_TABLE_WRITES is on: the role write RPCs change the "
                                  "core role table (directory-less test deployments only)");
    }

    std::string server_address = config.server_address + ":" + std::to_string(config.server_port);
    std::cout << "Attempting to bind gRPC server to " << server_address << std::endl;

    grpc::EnableDefaultHealthCheckService(true);
    grpc::reflection::InitProtoReflectionServerBuilderPlugin();

    // Set the number of threads based on configuration (the config loader should handle the environment variable)
    int num_threads = config.thread_pool_size; // Use the configuration value
    std::cout << "Setting gRPC server to use " << num_threads << " threads" << std::endl;

    grpc::ServerBuilder builder;
    builder.AddListeningPort(server_address, grpc::InsecureServerCredentials());
    builder.RegisterService(&service);
    // File content moves through the StreamFileUpload/Download RPCs in small
    // chunks, so no single message should be large. Raise the per-message cap
    // anyway (default is 4 MiB) as a safety net for any unary path that still
    // carries a whole payload; genuinely large files must use the streaming RPCs.
    builder.SetMaxReceiveMessageSize(64 * 1024 * 1024);
    builder.SetMaxSendMessageSize(64 * 1024 * 1024);
    // Set thread pool options based on the configuration
    builder.SetSyncServerOption(grpc::ServerBuilder::SyncServerOption::NUM_CQS, num_threads);
    builder.SetSyncServerOption(grpc::ServerBuilder::SyncServerOption::MIN_POLLERS, num_threads);
    builder.SetSyncServerOption(grpc::ServerBuilder::SyncServerOption::MAX_POLLERS, num_threads);

    // In-flight RPC tracking. One interceptor is built per RPC and destroyed
    // when it ends, so this counts request lifetimes exactly — including the
    // paths a handler never returns from normally — without touching any of the
    // 41 handlers. It observes only; every hook proceeds untouched.
    std::vector<std::unique_ptr<grpc::experimental::ServerInterceptorFactoryInterface>>
        interceptors;
    interceptors.push_back(
        std::make_unique<fileengine::RpcLifetimeInterceptorFactory>());

    // Service authentication + capability gating
    // (PROPOSAL_service_authentication.md §3.2, §6). One interceptor for all 42
    // RPCs: a per-method check would eventually miss one, and the miss would be
    // silent — a new handler would simply work, for everybody.
    fileengine::ServiceAuthConfig service_auth;
    service_auth.required        = config.service_auth_required;
    service_auth.pepper          = config.service_token_pepper;
    service_auth.previous_pepper = config.service_token_previous_pepper;
    service_auth.pepper_version  = config.service_token_pepper_version;
    service_auth.cache_ttl       = std::chrono::seconds(config.service_map_cache_ttl_seconds);

    if (service_auth.required && service_auth.pepper.empty()) {
        // Fail at startup rather than at the first call. With auth required and
        // no pepper, every hash comparison would fail and the core would refuse
        // every caller — an outage that presents as "all our services broke"
        // rather than as a missing setting.
        std::cerr << "FATAL: service authentication is required but "
                     "FILEENGINE_SERVICE_TOKEN_PEPPER is not set. Set the pepper, or set "
                     "FILEENGINE_SERVICE_AUTH_REQUIRED=false deliberately during migration."
                  << std::endl;
        fileengine::ServerLogger::getInstance().security(
            "Server", "Refusing to start: service auth required with no pepper configured");
        return -1;
    }
    if (!service_auth.required) {
        // On EVERY start, not once. A warning seen only in the boot nobody read
        // is not a warning, and this is the setting that leaves the door open.
        fileengine::ServerLogger::getInstance().security(
            "Server",
            "Service authentication is NOT REQUIRED — any process that can reach the "
            "gRPC port is accepted, and unauthenticated calls will be recorded as "
            "source_iface=grpc. This is the migration setting; unset "
            "FILEENGINE_SERVICE_AUTH_REQUIRED once every caller carries a token.");
    }

    interceptors.push_back(
        std::make_unique<fileengine::ServiceAuthInterceptorFactory>(
            database.get(), service_auth));
    builder.experimental().SetInterceptorCreators(std::move(interceptors));

    // One-shot enrolment (PROPOSAL_service_authentication.md §3.6).
    //
    // Started ONLY when bootstrap is incomplete, so on an established system the
    // socket is never created and the surface is absent rather than merely
    // closed. The completion marker is deliberately separate from "are there
    // rows in the map" — conditioning on emptiness would reopen the path for
    // anyone who can delete rows, turning a one-shot into a permanent back door.
    std::unique_ptr<fileengine::BootstrapListener> bootstrap;
    {
        // A deployment issued with fileengine_cli has credentials and no marker.
        // Close it properly first, so that emptying the map later cannot reopen
        // enrolment. A failure here changes nothing below: the check still
        // counts credentials, and a check that fails keeps the socket shut.
        auto closed = database->close_service_bootstrap_if_issued(
            fileengine::AccountabilityContext::system());
        if (!closed.success) {
            fileengine::ServerLogger::getInstance().security(
                "Bootstrap", "Could not record bootstrap as closed: " + closed.error);
        } else if (closed.value) {
            fileengine::ServerLogger::getInstance().security(
                "Bootstrap", "Credentials exist but bootstrap was never marked complete "
                             "(issued directly, not by enrolment); marked it complete now");
        }
        auto complete = database->service_bootstrap_complete();
        if (!complete.success) {
            // Fail closed. If we cannot tell whether bootstrap has been used,
            // do NOT open the socket: guessing the other way opens an
            // unauthenticated credential-minting path on a database hiccup.
            fileengine::ServerLogger::getInstance().security(
                "Bootstrap", "Could not determine bootstrap state; the enrolment socket "
                             "will NOT be opened: " + complete.error);
        } else if (!complete.value) {
            fileengine::BootstrapConfig bootstrap_config;
            bootstrap_config.socket_path    = config.bootstrap_socket_path;
            bootstrap_config.pepper         = config.service_token_pepper;
            bootstrap_config.pepper_version = config.service_token_pepper_version;
            if (!bootstrap_config.pepper.empty()) {
                bootstrap = std::make_unique<fileengine::BootstrapListener>(
                    database.get(), bootstrap_config);
                bootstrap->start();
            } else {
                fileengine::ServerLogger::getInstance().security(
                    "Bootstrap", "Bootstrap is incomplete but no pepper is configured, so "
                                 "no credential could be hashed — the enrolment socket is "
                                 "not opened. Set FILEENGINE_SERVICE_TOKEN_PEPPER.");
            }
        }
    }

    std::unique_ptr<grpc::Server> server(builder.BuildAndStart());
    if (!server) {
        std::cerr << "Failed to start gRPC server" << std::endl;
        return -1;
    }

    std::cout << "gRPC Server listening on " << server_address << " with " << num_threads << " threads" << std::endl;

    // --- Monitoring REST listener (Phase A) ---------------------------------
    std::unique_ptr<fileengine::RestServer> rest_listener;
    if (config.http_metrics_enabled) {
        rest_listener = std::make_unique<fileengine::RestServer>(
            database, cache_manager.get(), file_culler.get(),
            // Null when there is no object store: the sync metrics are then not
            // emitted at all, rather than reported as a healthy zero.
            s3_init_result.success ? object_store_sync.get() : nullptr);
        // Optional client-IP allowlist for the unauthenticated monitor (L2):
        // split FILEENGINE_HTTP_METRICS_ALLOW_IPS on commas, trimming blanks.
        if (!config.http_metrics_allow_ips.empty()) {
            std::vector<std::string> ips;
            std::stringstream ss(config.http_metrics_allow_ips);
            std::string ip;
            while (std::getline(ss, ip, ',')) {
                size_t b = ip.find_first_not_of(" \t");
                size_t e = ip.find_last_not_of(" \t");
                if (b != std::string::npos) ips.push_back(ip.substr(b, e - b + 1));
            }
            rest_listener->set_allowed_ips(std::move(ips));
        }
        if (!rest_listener->start(config.http_metrics_addr,
                                  config.http_metrics_port)) {
            std::cerr << "WARNING: REST monitoring listener failed to bind "
                      << config.http_metrics_addr << ":"
                      << config.http_metrics_port
                      << " — continuing without it." << std::endl;
            rest_listener.reset();
        } else {
            std::cout << "Monitoring REST listening on "
                      << config.http_metrics_addr << ":"
                      << config.http_metrics_port << std::endl;
        }
    }

    // --- systemd readiness ---------------------------------------------------
    // sd_notify is a no-op when NOTIFY_SOCKET isn't set (i.e. running outside
    // systemd), so this is safe to call unconditionally.
    sd_notify(0, "READY=1\nSTATUS=Serving gRPC + REST\n");

    // Set up signal handling for graceful shutdown
    std::signal(SIGINT, fileengine::signal_handler);
    std::signal(SIGTERM, fileengine::signal_handler);

    // Wait for signal to shutdown
    while (fileengine::signal_received == 0) {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }

    sd_notify(0, "STOPPING=1\nSTATUS=Shutting down\n");
    std::cout << "\nShutting down gRPC server..." << std::endl;
    // Bounded graceful shutdown: let in-flight RPCs drain for a few seconds, then
    // force-cancel. A no-deadline Shutdown() blocks forever on a stuck or
    // long-lived streaming call (StreamFileUpload/Download).
    server->Shutdown(std::chrono::system_clock::now() + std::chrono::seconds(5));
    if (rest_listener) rest_listener->stop();

    // Stop services in reverse order
    file_culler->stop_automatic_culling();
    if (s3_init_result.success) {
        object_store_sync->stop_sync_service();
    }

    // Cleanup in reverse order
    object_store_sync.reset();
    file_culler.reset();
    cache_manager.reset();
    storage_tracker.reset();
    filesystem.reset();
    acl_manager.reset();
    tenant_manager.reset();
    s3_storage.reset();
    storage.reset();
    database.reset();

    std::cout << "gRPC server shut down completed." << std::endl;

    return 0;
}