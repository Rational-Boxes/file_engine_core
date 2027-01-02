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

#include "grpc_service.h"
#include <iostream>
#include <fstream>
#include <sstream>
#include <google/protobuf/empty.pb.h>
#include <chrono>
#include <ctime>
#include "fileengine/connection_pool_manager.h"
#include "fileengine/database.h"
#include "fileengine/service_auth_interceptor.h"
#include <algorithm>
#include "fileengine/server_logger.h"
#include "json.hpp"

namespace fileengine {

thread_local std::string GRPCFileService::t_audit_source_;

namespace {
// Which door an action came through (PROPOSAL_service_authentication.md §2).
//
// This was hardcoded to "grpc" at all four emit sites — the one thing already
// implied by the call having reached the core, in a field the schema, the
// column and the documented intent all provided for. It now carries the
// authenticated service identity when there is one.
//
// Falls back to "grpc" when service auth is not required and no token was
// presented, which is deliberate: during the migration, records still saying
// "grpc" are exactly the callers not yet carrying a token, so the rollout is
// self-tracking rather than needing a separate inventory.
std::string calling_interface() {
    const auto& caller = CallerContext::current();
    return caller.service_id.empty() ? std::string("grpc") : caller.service_id;
}
}  // namespace

namespace {
// The filesystem root may be referenced either as the empty string or as the
// all-zeros UUID. Internally the storage/database layers use the empty string,
// so canonicalize the all-zeros form at the gRPC boundary.
inline std::string canonical_uid(const std::string& uid) {
    static const std::string kZeroUuid = "00000000-0000-0000-0000-000000000000";
    return uid == kZeroUuid ? std::string() : uid;
}
} // namespace

GRPCFileService::GRPCFileService(std::shared_ptr<FileSystem> filesystem,
                                 std::shared_ptr<TenantManager> tenant_manager,
                                 std::shared_ptr<AclManager> acl_manager,
                                 std::unique_ptr<StorageTracker> storage_tracker,
                                 std::shared_ptr<IAuditSink> audit_sink,
                                 const std::string& audit_access_mode,
                                 bool audit_hidden_children)
    : filesystem_(filesystem), tenant_manager_(tenant_manager), acl_manager_(acl_manager),
      storage_tracker_(std::move(storage_tracker)), audit_sink_(std::move(audit_sink)),
      audit_hidden_children_(audit_hidden_children) {
    // Parse AUDIT_ACCESS_MODE: "full" (default) | "sample:N" | "count[:K]".
    auto parse_interval = [](const std::string& s, std::uint64_t fallback) -> std::uint64_t {
        try {
            std::uint64_t n = std::stoull(s);
            return n < 1 ? 1 : n;
        } catch (...) { return fallback; }
    };
    if (audit_access_mode.rfind("sample:", 0) == 0) {
        access_mode_ = AccessAuditMode::Sample;
        access_interval_ = parse_interval(audit_access_mode.substr(7), 1);
    } else if (audit_access_mode == "count" || audit_access_mode.rfind("count:", 0) == 0) {
        access_mode_ = AccessAuditMode::Count;
        access_interval_ = audit_access_mode.size() > 6 ? parse_interval(audit_access_mode.substr(6), 1000) : 1000;
    } else {
        access_mode_ = AccessAuditMode::Full;  // full-fidelity default (§13)
    }
}

bool GRPCFileService::emit_permission_audit(const std::string& tenant, const std::string& action,
                                            AuditOutcome outcome, const std::string& actor,
                                            const std::vector<std::string>& roles,
                                            const std::string& resource_uid,
                                            const std::string& principal, int principal_type,
                                            const char* effect, int permission_mask) {
    if (!audit_sink_) return true;  // auditing disabled -> never blocks the op

    AuditEntry e;
    e.scope = AuditScope::Tenant;
    e.tenant = tenant;
    e.category = AuditCategory::Permission;
    e.action = action;
    e.outcome = outcome;
    e.actor = actor;
    e.actor_roles = roles;
    e.target_uid = resource_uid;
    e.target_type = AuditTargetType::Acl;
    e.source_iface = calling_interface();
    e.source_addr = t_audit_source_;  // client IP forwarded by the bridge (§13)
    nlohmann::json d;
    d["principal"] = principal;
    d["principal_type"] = principal_type;
    d["effect"] = effect;
    d["permissions"] = permission_mask;
    e.detail = d.dump();
    return audit_sink_->publish(std::move(e));
}

void GRPCFileService::emit_mutate_audit(const std::string& tenant, const std::string& action,
                                        AuditOutcome outcome, const std::string& actor,
                                        const std::vector<std::string>& roles,
                                        const std::string& target_uid, AuditTargetType target_type,
                                        const std::string& detail_json) {
    if (!audit_sink_) return;
    // Classify rendition/sidecar hidden children so their writes can be dropped.
    // The target's NAME is deliberately not resolved or stored — see
    // AuditEntry's comment and §5.4.7: the log carries the uid, and a viewer
    // joins to the current name at read time.
    if (filesystem_ && (target_type == AuditTargetType::File ||
                        target_type == AuditTargetType::Dir ||
                        target_type == AuditTargetType::Version)) {
        // Drop hidden-child / sidecar (rendition) writes unless explicitly enabled
        // — the conversion service's thumbnail/preview output is noise, not signal.
        if (!audit_hidden_children_ && target_type == AuditTargetType::File &&
            filesystem_->audit_target_is_hidden_child(target_uid, tenant)) {
            return;
        }
    }
    AuditEntry e;
    e.scope = AuditScope::Tenant;
    e.tenant = tenant;
    e.category = AuditCategory::Mutate;
    e.action = action;
    e.outcome = outcome;
    e.actor = actor;
    e.actor_roles = roles;
    e.target_uid = target_uid;
    e.target_type = target_type;
    e.source_iface = calling_interface();
    e.source_addr = t_audit_source_;
    e.detail = detail_json;
    audit_sink_->publish(std::move(e));  // best-effort; the mutation proceeds regardless (§6)
}

void GRPCFileService::emit_access_audit(const std::string& tenant, const std::string& action,
                                        AuditOutcome outcome, const std::string& actor,
                                        const std::vector<std::string>& roles,
                                        const std::string& target_uid, AuditTargetType target_type,
                                        const std::string& detail_json) {
    if (!audit_sink_) return;

    // Classify rendition/sidecar hidden children before the sampling valve, so a
    // hidden child never consumes a sample. As above, the name is not resolved.
    if (filesystem_ && (target_type == AuditTargetType::File ||
                        target_type == AuditTargetType::Dir ||
                        target_type == AuditTargetType::Version)) {
        if (!audit_hidden_children_ && target_type == AuditTargetType::File &&
            filesystem_->audit_target_is_hidden_child(target_uid, tenant)) {
            return;
        }
    }

    // Denied accesses are ALWAYS recorded in full — the security signal must never
    // be sampled away (§6/§13). The throughput valve applies to successful reads.
    if (outcome != AuditOutcome::Denied && access_mode_ != AccessAuditMode::Full) {
        const std::uint64_t n = access_counter_.fetch_add(1) + 1;
        if (n % access_interval_ != 0) return;  // suppressed by sampling / aggregation
        if (access_mode_ == AccessAuditMode::Count) {
            // Coarse degraded mode: emit one aggregate marker every K reads instead
            // of the individual entries (still records that access is happening).
            AuditEntry agg;
            agg.scope = AuditScope::Tenant;
            agg.tenant = tenant;
            agg.category = AuditCategory::Access;
            agg.action = "access";
            agg.outcome = AuditOutcome::Ok;
            agg.actor = actor;
            agg.source_iface = calling_interface();
    agg.source_addr = t_audit_source_;
            agg.detail = nlohmann::json({{"aggregated", access_interval_}, {"mode", "count"}}).dump();
            audit_sink_->publish(std::move(agg));
            return;
        }
        // Sample mode: this call is the 1-in-N that gets emitted as-is below.
    }

    AuditEntry e;
    e.scope = AuditScope::Tenant;
    e.tenant = tenant;
    e.category = AuditCategory::Access;
    e.action = action;
    e.outcome = outcome;
    e.actor = actor;
    e.actor_roles = roles;
    e.target_uid = target_uid;
    e.target_type = target_type;
    e.source_iface = calling_interface();
    e.source_addr = t_audit_source_;
    e.detail = detail_json;
    audit_sink_->publish(std::move(e));
}

// Directory operations
grpc::Status GRPCFileService::MakeDirectory(grpc::ServerContext* context,
                                            const fileengine_rpc::MakeDirectoryRequest* request,
                                            fileengine_rpc::MakeDirectoryResponse* response) {
    // Service authentication + capability gating. The interceptor made the
    // decision in one place; this returns it. See CallerContext::verdict —
    // a gRPC server interceptor cannot reject the RPC itself.
    if (auto denied = service_auth_guard(); !denied.ok()) return denied;

    SERVER_LOG_DEBUG("GRPCService::MakeDirectory", ServerLogger::getInstance().detailed_log_prefix() +
              "MakeDirectory called - entering method");
    SERVER_LOG_DEBUG("GRPCService::MakeDirectory", ServerLogger::getInstance().detailed_log_prefix() +
              "MakeDirectory - parent_uid: '" + request->parent_uid() + "', " + SERVER_LOG_REDACT(request->name()));

    // Check if server is in read-only mode
    SERVER_LOG_DEBUG("GRPCService::MakeDirectory", ServerLogger::getInstance().detailed_log_prefix() +
              "MakeDirectory - checking read-only mode");
    if (is_server_in_readonly_mode()) {
        response->set_success(false);
        response->set_error("Server is in read-only mode due to database disconnection");
        SERVER_LOG_ERROR("GRPCService::MakeDirectory", ServerLogger::getInstance().detailed_log_prefix() +
                  "MakeDirectory failed: Server is in read-only mode");
        SERVER_LOG_DEBUG("GRPCService::MakeDirectory", ServerLogger::getInstance().detailed_log_prefix() +
                  "MakeDirectory - exiting with read-only error");
        return grpc::Status::OK;
    }

    // Get the authentication context
    std::string parent_uid = canonical_uid(request->parent_uid());
    std::string name = request->name();
    auto auth_context = request->auth();
    SERVER_LOG_DEBUG("GRPCService::MakeDirectory", ServerLogger::getInstance().detailed_log_prefix() +
              "MakeDirectory - extracted request parameters - parent_uid: '" + parent_uid + "', " + SERVER_LOG_REDACT(name));

    // Determine tenant from auth context
    SERVER_LOG_DEBUG("GRPCService::MakeDirectory", ServerLogger::getInstance().detailed_log_prefix() +
              "MakeDirectory - getting tenant from auth context");
    std::string tenant = get_tenant_from_auth_context(auth_context);
    std::string user = get_user_from_auth_context(auth_context);
    std::vector<std::string> roles = get_roles_from_auth_context(auth_context);
    SERVER_LOG_DEBUG("GRPCService::MakeDirectory", ServerLogger::getInstance().detailed_log_prefix() +
              "MakeDirectory - tenant: '" + tenant + "', user: '" + user + "'");

    // Log the raw auth context for debugging
    SERVER_LOG_DEBUG("GRPCService::MakeDirectory", ServerLogger::getInstance().detailed_log_prefix() +
              "MakeDirectory - raw auth context - user: '" + auth_context.user() + "', tenant: '" + auth_context.tenant() + "'");

    // Check permissions on parent directory
    SERVER_LOG_DEBUG("GRPCService::MakeDirectory", ServerLogger::getInstance().detailed_log_prefix() +
              "MakeDirectory - checking permissions for parent_uid: '" + parent_uid + "', empty check: " + (parent_uid.empty() ? "true" : "false"));
    if (!parent_uid.empty() && !validate_user_permissions(parent_uid, auth_context, static_cast<int>(Permission::WRITE))) { // WRITE permission
        response->set_success(false);
        response->set_error("User does not have permission to create directory in this location");
        SERVER_LOG_ERROR("GRPCService::MakeDirectory", ServerLogger::getInstance().detailed_log_prefix() +
                  "MakeDirectory failed: User " + user + " does not have permission to create directory in " + parent_uid);
        // No name in the detail. §5.4.7: the chain records identifiers and
        // structure, never payload — and a name supplied for a directory that
        // was never created is still party data. The parent uid says where the
        // attempt was made, which is the accountability-relevant fact.
        emit_mutate_audit(tenant, "create_dir", AuditOutcome::Denied, user, roles,
                          parent_uid, AuditTargetType::Dir,
                          nlohmann::json({{"parent", parent_uid}}).dump());
        return grpc::Status::OK;
    }
    SERVER_LOG_DEBUG("GRPCService::MakeDirectory", ServerLogger::getInstance().detailed_log_prefix() +
              "MakeDirectory - permission check passed");

    // Call the filesystem to create the directory
    SERVER_LOG_DEBUG("GRPCService::MakeDirectory", ServerLogger::getInstance().detailed_log_prefix() +
              "MakeDirectory - calling filesystem mkdir with parent_uid: '" + parent_uid + "', " + SERVER_LOG_REDACT(name) + ", tenant: '" + tenant + "', user: '" + user + "'");
    auto result = filesystem_->mkdir(parent_uid, name, user, roles, request->permissions(), tenant);
    SERVER_LOG_DEBUG("GRPCService::MakeDirectory", ServerLogger::getInstance().detailed_log_prefix() +
              "MakeDirectory - filesystem mkdir completed, success: " + (result.success ? "true" : "false"));

    if (result.success) {
        response->set_success(true);
        response->set_uid(result.value);
        response->set_error("");
        SERVER_LOG_INFO("GRPCService::MakeDirectory", ServerLogger::getInstance().detailed_log_prefix() +
                 "MakeDirectory successful for parent_uid: " + request->parent_uid() + ", " + SERVER_LOG_REDACT(request->name()) + ", UID: " + result.value);
        SERVER_LOG_DEBUG("GRPCService::MakeDirectory", ServerLogger::getInstance().detailed_log_prefix() +
                  "MakeDirectory - exiting successfully");
    } else {
        response->set_success(false);
        response->set_uid("");
        response->set_error(result.error);
        SERVER_LOG_ERROR("GRPCService::MakeDirectory", ServerLogger::getInstance().detailed_log_prefix() +
                  "MakeDirectory failed to create directory: " + result.error);
        SERVER_LOG_DEBUG("GRPCService::MakeDirectory", ServerLogger::getInstance().detailed_log_prefix() +
                  "MakeDirectory - exiting with filesystem error: " + result.error);
    }

    emit_mutate_audit(tenant, "create_dir", result.success ? AuditOutcome::Ok : AuditOutcome::Error,
                      user, roles, result.success ? result.value : parent_uid, AuditTargetType::Dir,
                      // The created uid is the target, so a viewer resolves the
                      // current name at read time; storing it here would put a
                      // name in a structure designed never to release it.
                      nlohmann::json({{"parent", parent_uid}}).dump());
    return grpc::Status::OK;
}

grpc::Status GRPCFileService::RemoveDirectory(grpc::ServerContext* context,
                                              const fileengine_rpc::RemoveDirectoryRequest* request,
                                              fileengine_rpc::RemoveDirectoryResponse* response) {
    // Service authentication + capability gating. The interceptor made the
    // decision in one place; this returns it. See CallerContext::verdict —
    // a gRPC server interceptor cannot reject the RPC itself.
    if (auto denied = service_auth_guard(); !denied.ok()) return denied;

    SERVER_LOG_DEBUG("GRPCService", "RemoveDirectory called for uid: " + request->uid());
    std::string dir_uid = canonical_uid(request->uid());
    auto auth_context = request->auth();

    std::string tenant = get_tenant_from_auth_context(auth_context);
    std::string user = get_user_from_auth_context(auth_context);
    std::vector<std::string> roles = get_roles_from_auth_context(auth_context);

    // Check permissions before removing
    if (!validate_user_permissions(dir_uid, auth_context, static_cast<int>(Permission::DELETE))) { // DELETE permission (dedicated bit; security review H1)
        response->set_success(false);
        response->set_error("User does not have permission to remove directory");
        SERVER_LOG_ERROR("GRPCService", "RemoveDirectory failed: User " + user + " does not have permission to remove directory " + dir_uid);
        emit_mutate_audit(tenant, "soft_delete", AuditOutcome::Denied, user, roles, dir_uid, AuditTargetType::Dir);
        return grpc::Status::OK;
    }

    auto result = filesystem_->rmdir(dir_uid, user, roles, tenant);

    response->set_success(result.success);
    if (!result.success) {
        response->set_error(result.error);
        SERVER_LOG_ERROR("GRPCService", "RemoveDirectory failed for uid: " + dir_uid + " with error: " + result.error);
    } else {
        SERVER_LOG_INFO("GRPCService", "RemoveDirectory successful for uid: " + dir_uid);
    }

    emit_mutate_audit(tenant, "soft_delete", result.success ? AuditOutcome::Ok : AuditOutcome::Error,
                      user, roles, dir_uid, AuditTargetType::Dir);
    return grpc::Status::OK;
}

grpc::Status GRPCFileService::ListDirectory(grpc::ServerContext* context,
                                            const fileengine_rpc::ListDirectoryRequest* request,
                                            fileengine_rpc::ListDirectoryResponse* response) {
    // Service authentication + capability gating. The interceptor made the
    // decision in one place; this returns it. See CallerContext::verdict —
    // a gRPC server interceptor cannot reject the RPC itself.
    if (auto denied = service_auth_guard(); !denied.ok()) return denied;

    SERVER_LOG_DEBUG("GRPCService", "ListDirectory called for uid: " + request->uid());
    std::string dir_uid = canonical_uid(request->uid());
    auto auth_context = request->auth();

    std::string tenant = get_tenant_from_auth_context(auth_context);
    std::string user = get_user_from_auth_context(auth_context);
    std::vector<std::string> roles = get_roles_from_auth_context(auth_context);

    // Check read permissions on the directory
    if (!validate_user_permissions(dir_uid, auth_context, static_cast<int>(Permission::READ))) { // READ permission
        response->set_success(false);
        response->set_error("User does not have permission to list directory");
        SERVER_LOG_ERROR("GRPCService", "ListDirectory failed: User " + user + " does not have permission to list directory " + dir_uid);
        emit_access_audit(tenant, "list", AuditOutcome::Denied, user, roles, dir_uid, AuditTargetType::Dir);
        return grpc::Status::OK;
    }

    auto result = filesystem_->listdir(dir_uid, user, roles, tenant);

    response->set_success(result.success);
    if (!result.success) {
        response->set_error(result.error);
        SERVER_LOG_ERROR("GRPCService", "ListDirectory failed for uid: " + dir_uid + " with error: " + result.error);
    } else {
        for (const auto& entry : result.value) {
            // Hide entries the caller cannot read (e.g. private home folders), so a
            // listing only shows what the user may actually access. system_admin
            // bypasses this inside AclManager; read-by-default keeps normal entries.
            if (!validate_user_permissions(entry.uid, auth_context, static_cast<int>(Permission::READ))) {
                continue;
            }
            auto* dir_entry = response->add_entries();
            dir_entry->set_uid(entry.uid);
            dir_entry->set_name(entry.name);
            // Convert internal file type to gRPC file type
            fileengine_rpc::FileType grpc_file_type;
            switch (entry.type) {
                case fileengine::FileType::REGULAR_FILE:
                    grpc_file_type = fileengine_rpc::FileType::REGULAR_FILE;
                    break;
                case fileengine::FileType::DIRECTORY:
                    grpc_file_type = fileengine_rpc::FileType::DIRECTORY;
                    break;
                case fileengine::FileType::SYMLINK:
                    grpc_file_type = fileengine_rpc::FileType::SYMLINK;
                    break;
                default:
                    grpc_file_type = fileengine_rpc::FileType::REGULAR_FILE; // default
                    break;
            }
            dir_entry->set_type(grpc_file_type);
            dir_entry->set_size(entry.size);
            // Internal DirectoryEntry already has int64_t values, so assign directly
            dir_entry->set_created_at(entry.created_at);
            dir_entry->set_modified_at(entry.modified_at);
            dir_entry->set_version_count(entry.version_count);
            dir_entry->set_rendition_count(entry.rendition_count);
            dir_entry->set_deleted(entry.deleted);
            dir_entry->set_owner(entry.owner);
            dir_entry->set_created_by(entry.created_by);
            dir_entry->set_modified_by(entry.modified_by);
        }
        SERVER_LOG_INFO("GRPCService", "ListDirectory successful for uid: " + dir_uid);
    }

    emit_access_audit(tenant, "list", result.success ? AuditOutcome::Ok : AuditOutcome::Error,
                      user, roles, dir_uid, AuditTargetType::Dir);
    return grpc::Status::OK;
}

grpc::Status GRPCFileService::ListRecentFiles(grpc::ServerContext* context,
                                              const fileengine_rpc::ListRecentFilesRequest* request,
                                              fileengine_rpc::ListRecentFilesResponse* response) {
    if (auto denied = service_auth_guard(); !denied.ok()) return denied;
    (void)context;

    auto auth_context = request->auth();
    const std::string tenant = get_tenant_from_auth_context(auth_context);
    const std::string user   = get_user_from_auth_context(auth_context);
    const std::vector<std::string> roles = get_roles_from_auth_context(auth_context);

    // Clamped, not trusted. `limit` decides how much work this does, and an
    // unbounded one from a caller that can read everything is a tenant-wide
    // scan on request.
    int limit = request->limit() > 0 ? request->limit() : 50;
    if (limit > 200) limit = 200;

    // Over-fetch, because rows the caller cannot read are dropped after the
    // query and the page should still fill. Bounded, so a caller who can read
    // nothing cannot make this walk the tenant: it returns a short page and
    // says so via scan_truncated rather than scanning until it finds something.
    const int scan_limit = limit * 4;

    const std::string under_uid = canonical_uid(request->under_uid());

    // One ACL cache scope for the whole page. The old path made each check a
    // separate RPC from another service, with a core client built and closed per
    // call; here they are in-process and share a request-scoped cache, so a tree
    // whose ancestors repeat — which is what a directory of recent edits looks
    // like — resolves them once.
    AclManager::CacheScope acl_scope(*acl_manager_);

    auto candidates = filesystem_->list_recent(tenant, under_uid,
                                               request->since_epoch(), scan_limit);
    if (!candidates.success) {
        response->set_success(false);
        response->set_error(candidates.error);
        SERVER_LOG_ERROR("GRPCService", "ListRecentFiles failed: " + candidates.error);
        emit_access_audit(tenant, "recent.list", AuditOutcome::Error, user, roles,
                          under_uid, AuditTargetType::Dir);
        return grpc::Status::OK;
    }

    int returned = 0;
    int examined = 0;
    for (const auto& info : candidates.value) {
        if (returned >= limit) break;
        ++examined;
        if (!validate_user_permissions(info.uid, auth_context, static_cast<int>(Permission::READ))) {
            continue;
        }
        auto* e = response->add_entries();
        e->set_uid(info.uid);
        e->set_name(info.name);
        e->set_version(info.version);
        e->set_version_count(info.version_count);
        e->set_size(info.size);
        e->set_modified_at(std::chrono::duration_cast<std::chrono::seconds>(
                               info.modified_at.time_since_epoch()).count());
        e->set_modified_by(info.modified_by);
        e->set_owner(info.owner);
        ++returned;
    }

    // How many rows this actually INSPECTED — not how many the query returned.
    // Reporting the candidate count made a page that filled immediately look
    // like it had sifted the whole over-fetch, and `examined - returned` is
    // meant to say how much recent activity the caller cannot see.
    response->set_success(true);
    response->set_examined(examined);
    // Short because the scan bound was hit, not because the tenant ran out.
    response->set_scan_truncated(returned < limit && examined >= scan_limit);

    // ONE event for the query.
    //
    // The point of this RPC is that answering "what changed recently" should not
    // require a stream of per-file events to have been recorded first, nor a
    // per-row check emitting its own. The event says who asked, how wide the
    // question was, how much was examined and how much came back — the gap
    // between the last two being how much of the tenant's recent activity this
    // caller cannot see.
    emit_access_audit(tenant, "recent.list", AuditOutcome::Ok, user, roles,
                      under_uid, AuditTargetType::Dir,
                      "{\"limit\":" + std::to_string(limit) +
                      ",\"examined\":" + std::to_string(examined) +
                      ",\"returned\":" + std::to_string(returned) + "}");

    SERVER_LOG_DEBUG("GRPCService", "ListRecentFiles returned " + std::to_string(returned) +
                                    " of " + std::to_string(examined) + " examined");
    return grpc::Status::OK;
}

grpc::Status GRPCFileService::ListDirectoryWithDeleted(grpc::ServerContext* context,
                                                       const fileengine_rpc::ListDirectoryWithDeletedRequest* request,
                                                       fileengine_rpc::ListDirectoryWithDeletedResponse* response) {
    // Service authentication + capability gating. The interceptor made the
    // decision in one place; this returns it. See CallerContext::verdict —
    // a gRPC server interceptor cannot reject the RPC itself.
    if (auto denied = service_auth_guard(); !denied.ok()) return denied;

    SERVER_LOG_DEBUG("GRPCService", "ListDirectoryWithDeleted called for uid: " + request->uid());
    // For now, implement the same as ListDirectory but indicate this functionality would return deleted items too
    std::string dir_uid = canonical_uid(request->uid());
    auto auth_context = request->auth();

    std::string tenant = get_tenant_from_auth_context(auth_context);
    std::string user = get_user_from_auth_context(auth_context);
    std::vector<std::string> roles = get_roles_from_auth_context(auth_context);

    // Check read permissions on the directory
    if (!validate_user_permissions(dir_uid, auth_context, static_cast<int>(Permission::READ))) { // READ permission
        response->set_success(false);
        response->set_error("User does not have permission to list directory with deleted items");
        SERVER_LOG_ERROR("GRPCService", "ListDirectoryWithDeleted failed: User " + user + " does not have permission to list directory " + dir_uid);
        emit_access_audit(tenant, "list_deleted", AuditOutcome::Denied, user, roles, dir_uid, AuditTargetType::Dir);
        return grpc::Status::OK;
    }

    auto result = filesystem_->listdir_with_deleted(dir_uid, user, roles, tenant);

    response->set_success(result.success);
    if (!result.success) {
        response->set_error(result.error);
        SERVER_LOG_ERROR("GRPCService", "ListDirectoryWithDeleted failed for uid: " + dir_uid + " with error: " + result.error);
    } else {
        for (const auto& entry : result.value) {
            // Hide entries the caller cannot read (same policy as ListDirectory).
            if (!validate_user_permissions(entry.uid, auth_context, static_cast<int>(Permission::READ))) {
                continue;
            }
            auto* dir_entry = response->add_entries();
            dir_entry->set_uid(entry.uid);
            dir_entry->set_name(entry.name);
            // Convert internal file type to gRPC file type
            fileengine_rpc::FileType grpc_file_type;
            switch (entry.type) {
                case fileengine::FileType::REGULAR_FILE:
                    grpc_file_type = fileengine_rpc::FileType::REGULAR_FILE;
                    break;
                case fileengine::FileType::DIRECTORY:
                    grpc_file_type = fileengine_rpc::FileType::DIRECTORY;
                    break;
                case fileengine::FileType::SYMLINK:
                    grpc_file_type = fileengine_rpc::FileType::SYMLINK;
                    break;
                default:
                    grpc_file_type = fileengine_rpc::FileType::REGULAR_FILE; // default
                    break;
            }
            dir_entry->set_type(grpc_file_type);
            dir_entry->set_size(entry.size);
            // Internal DirectoryEntry already has int64_t values, so assign directly
            dir_entry->set_created_at(entry.created_at);
            dir_entry->set_modified_at(entry.modified_at);
            dir_entry->set_version_count(entry.version_count);
            dir_entry->set_rendition_count(entry.rendition_count);
            dir_entry->set_deleted(entry.deleted);
            dir_entry->set_owner(entry.owner);
            dir_entry->set_created_by(entry.created_by);
            dir_entry->set_modified_by(entry.modified_by);
        }
        SERVER_LOG_INFO("GRPCService", "ListDirectoryWithDeleted successful for uid: " + dir_uid);
    }

    emit_access_audit(tenant, "list_deleted", result.success ? AuditOutcome::Ok : AuditOutcome::Error,
                      user, roles, dir_uid, AuditTargetType::Dir);
    return grpc::Status::OK;
}

// File operations
grpc::Status GRPCFileService::Touch(grpc::ServerContext* context,
                                   const fileengine_rpc::TouchRequest* request,
                                   fileengine_rpc::TouchResponse* response) {
    // Service authentication + capability gating. The interceptor made the
    // decision in one place; this returns it. See CallerContext::verdict —
    // a gRPC server interceptor cannot reject the RPC itself.
    if (auto denied = service_auth_guard(); !denied.ok()) return denied;

    SERVER_LOG_DEBUG("GRPCService::Touch", ServerLogger::getInstance().detailed_log_prefix() +
              "Touch called - entering method");
    SERVER_LOG_DEBUG("GRPCService::Touch", ServerLogger::getInstance().detailed_log_prefix() +
              "Touch - parent_uid: '" + request->parent_uid() + "', " + SERVER_LOG_REDACT(request->name()));

    // Check if server is in read-only mode
    SERVER_LOG_DEBUG("GRPCService::Touch", ServerLogger::getInstance().detailed_log_prefix() +
              "Touch - checking read-only mode");
    if (is_server_in_readonly_mode()) {
        response->set_success(false);
        response->set_error("Server is in read-only mode due to database disconnection");
        SERVER_LOG_ERROR("GRPCService::Touch", ServerLogger::getInstance().detailed_log_prefix() +
                  "Touch failed: Server is in read-only mode");
        SERVER_LOG_DEBUG("GRPCService::Touch", ServerLogger::getInstance().detailed_log_prefix() +
                  "Touch - exiting with read-only error");
        return grpc::Status::OK;
    }

    std::string parent_uid = canonical_uid(request->parent_uid());
    std::string name = request->name();
    auto auth_context = request->auth();
    SERVER_LOG_DEBUG("GRPCService::Touch", ServerLogger::getInstance().detailed_log_prefix() +
              "Touch - extracted request parameters - parent_uid: '" + parent_uid + "', " + SERVER_LOG_REDACT(name));

    std::string tenant = get_tenant_from_auth_context(auth_context);
    std::string user = get_user_from_auth_context(auth_context);
    std::vector<std::string> roles = get_roles_from_auth_context(auth_context);
    SERVER_LOG_DEBUG("GRPCService::Touch", ServerLogger::getInstance().detailed_log_prefix() +
              "Touch - tenant: '" + tenant + "', user: '" + user + "'");

    // Log the raw auth context for debugging
    SERVER_LOG_DEBUG("GRPCService::Touch", ServerLogger::getInstance().detailed_log_prefix() +
              "Touch - raw auth context - user: '" + auth_context.user() + "', tenant: '" + auth_context.tenant() + "'");

    // Check permissions on parent directory
    SERVER_LOG_DEBUG("GRPCService::Touch", ServerLogger::getInstance().detailed_log_prefix() +
              "Touch - checking permissions for parent_uid: '" + parent_uid + "', empty check: " + (parent_uid.empty() ? "true" : "false"));
    if (!parent_uid.empty() && !validate_user_permissions(parent_uid, auth_context, static_cast<int>(Permission::WRITE))) { // WRITE permission
        response->set_success(false);
        response->set_error("User does not have permission to create file in this directory");
        SERVER_LOG_ERROR("GRPCService::Touch", ServerLogger::getInstance().detailed_log_prefix() +
                  "Touch failed: User " + user + " does not have permission to create file in directory " + parent_uid);
        SERVER_LOG_DEBUG("GRPCService::Touch", ServerLogger::getInstance().detailed_log_prefix() +
                  "Touch - exiting with permission error");
        emit_mutate_audit(tenant, "create_file", AuditOutcome::Denied, user, roles,
                          parent_uid, AuditTargetType::File,
                          nlohmann::json({{"parent", parent_uid}}).dump());
        return grpc::Status::OK;
    }
    SERVER_LOG_DEBUG("GRPCService::Touch", ServerLogger::getInstance().detailed_log_prefix() +
              "Touch - permission check passed");

    // Call the filesystem to create the file
    SERVER_LOG_DEBUG("GRPCService::Touch", ServerLogger::getInstance().detailed_log_prefix() +
              "Touch - calling filesystem touch with parent_uid: '" + parent_uid + "', " + SERVER_LOG_REDACT(name) + ", tenant: '" + tenant + "', user: '" + user + "'");
    auto result = filesystem_->touch(parent_uid, name, user, roles, tenant);
    SERVER_LOG_DEBUG("GRPCService::Touch", ServerLogger::getInstance().detailed_log_prefix() +
              "Touch - filesystem touch completed, success: " + (result.success ? "true" : "false"));

    response->set_success(result.success);
    if (result.success) {
        response->set_uid(result.value);
        response->set_error("");
        SERVER_LOG_INFO("GRPCService::Touch", ServerLogger::getInstance().detailed_log_prefix() +
                 "Touch successful for parent_uid: " + parent_uid + ", " + SERVER_LOG_REDACT(name) + ", UID: " + result.value);
        SERVER_LOG_DEBUG("GRPCService::Touch", ServerLogger::getInstance().detailed_log_prefix() +
                  "Touch - exiting successfully");
    } else {
        response->set_uid("");
        response->set_error(result.error);
        SERVER_LOG_ERROR("GRPCService::Touch", ServerLogger::getInstance().detailed_log_prefix() +
                  "Touch failed for parent_uid: " + parent_uid + ", " + SERVER_LOG_REDACT(name) + " with error: " + result.error);
        SERVER_LOG_DEBUG("GRPCService::Touch", ServerLogger::getInstance().detailed_log_prefix() +
                  "Touch - exiting with filesystem error: " + result.error);
    }

    SERVER_LOG_DEBUG("GRPCService::Touch", ServerLogger::getInstance().detailed_log_prefix() +
              "Touch - returning status OK");
    emit_mutate_audit(tenant, "create_file", result.success ? AuditOutcome::Ok : AuditOutcome::Error,
                      user, roles, result.success ? result.value : parent_uid, AuditTargetType::File,
                      nlohmann::json({{"parent", parent_uid}}).dump());
    return grpc::Status::OK;
}

grpc::Status GRPCFileService::RemoveFile(grpc::ServerContext* context,
                                        const fileengine_rpc::RemoveFileRequest* request,
                                        fileengine_rpc::RemoveFileResponse* response) {
    // Service authentication + capability gating. The interceptor made the
    // decision in one place; this returns it. See CallerContext::verdict —
    // a gRPC server interceptor cannot reject the RPC itself.
    if (auto denied = service_auth_guard(); !denied.ok()) return denied;

    SERVER_LOG_DEBUG("GRPCService", "RemoveFile called for uid: " + request->uid());
    // Check if server is in read-only mode
    if (is_server_in_readonly_mode()) {
        response->set_success(false);
        response->set_error("Server is in read-only mode due to database disconnection");
        SERVER_LOG_ERROR("GRPCService", "RemoveFile failed: Server is in read-only mode");
        return grpc::Status::OK;
    }

    std::string file_uid = canonical_uid(request->uid());
    auto auth_context = request->auth();

    std::string tenant = get_tenant_from_auth_context(auth_context);
    std::string user = get_user_from_auth_context(auth_context);
    std::vector<std::string> roles = get_roles_from_auth_context(auth_context);

    // Check permissions on the file
    if (!validate_user_permissions(file_uid, auth_context, static_cast<int>(Permission::DELETE))) { // DELETE permission (dedicated bit; security review H1)
        response->set_success(false);
        response->set_error("User does not have permission to remove file");
        SERVER_LOG_ERROR("GRPCService", "RemoveFile failed: User " + user + " does not have permission to remove file " + file_uid);
        emit_mutate_audit(tenant, "soft_delete", AuditOutcome::Denied, user, roles, file_uid, AuditTargetType::File);
        return grpc::Status::OK;
    }

    auto result = filesystem_->remove(file_uid, user, roles, tenant);

    response->set_success(result.success);
    if (!result.success) {
        response->set_error(result.error);
        SERVER_LOG_ERROR("GRPCService", "RemoveFile failed for uid: " + file_uid + " with error: " + result.error);
    } else {
        SERVER_LOG_INFO("GRPCService", "RemoveFile successful for uid: " + file_uid);
    }

    emit_mutate_audit(tenant, "soft_delete", result.success ? AuditOutcome::Ok : AuditOutcome::Error,
                      user, roles, file_uid, AuditTargetType::File);
    return grpc::Status::OK;
}

grpc::Status GRPCFileService::UndeleteFile(grpc::ServerContext* context,
                                          const fileengine_rpc::UndeleteFileRequest* request,
                                          fileengine_rpc::UndeleteFileResponse* response) {
    // Service authentication + capability gating. The interceptor made the
    // decision in one place; this returns it. See CallerContext::verdict —
    // a gRPC server interceptor cannot reject the RPC itself.
    if (auto denied = service_auth_guard(); !denied.ok()) return denied;

    SERVER_LOG_DEBUG("GRPCService", "UndeleteFile called for uid: " + request->uid());
    std::string file_uid = canonical_uid(request->uid());
    auto auth_context = request->auth();

    std::string tenant = get_tenant_from_auth_context(auth_context);
    std::string user = get_user_from_auth_context(auth_context);
    std::vector<std::string> roles = get_roles_from_auth_context(auth_context);

    // For now, we'll just check if the user has permission to write in the directory
    // In a real implementation, there would be a special undelete permission check
    if (!validate_user_permissions(file_uid, auth_context, static_cast<int>(Permission::UNDELETE))) { // UNDELETE permission (dedicated bit; security review H1)
        response->set_success(false);
        response->set_error("User does not have permission to undelete file");
        SERVER_LOG_ERROR("GRPCService", "UndeleteFile failed: User " + user + " does not have permission to undelete file " + file_uid);
        emit_mutate_audit(tenant, "undelete", AuditOutcome::Denied, user, roles, file_uid, AuditTargetType::File);
        return grpc::Status::OK;
    }

    auto result = filesystem_->undelete(file_uid, user, roles, tenant);

    response->set_success(result.success);
    if (!result.success) {
        response->set_error(result.error);
        SERVER_LOG_ERROR("GRPCService", "UndeleteFile failed for uid: " + file_uid + " with error: " + result.error);
    } else {
        SERVER_LOG_INFO("GRPCService", "UndeleteFile successful for uid: " + file_uid);
    }

    emit_mutate_audit(tenant, "undelete", result.success ? AuditOutcome::Ok : AuditOutcome::Error,
                      user, roles, file_uid, AuditTargetType::File);
    return grpc::Status::OK;
}

grpc::Status GRPCFileService::PutFile(grpc::ServerContext* context,
                                     const fileengine_rpc::PutFileRequest* request,
                                     fileengine_rpc::PutFileResponse* response) {
    // Service authentication + capability gating. The interceptor made the
    // decision in one place; this returns it. See CallerContext::verdict —
    // a gRPC server interceptor cannot reject the RPC itself.
    if (auto denied = service_auth_guard(); !denied.ok()) return denied;

    SERVER_LOG_DEBUG("GRPCService::PutFile", ServerLogger::getInstance().detailed_log_prefix() +
              "PutFile called - entering method");
    SERVER_LOG_DEBUG("GRPCService::PutFile", ServerLogger::getInstance().detailed_log_prefix() +
              "PutFile - file_uid: '" + request->uid() + "', data size: " + std::to_string(request->data().size()));

    // Check if server is in read-only mode
    SERVER_LOG_DEBUG("GRPCService::PutFile", ServerLogger::getInstance().detailed_log_prefix() +
              "PutFile - checking read-only mode");
    if (is_server_in_readonly_mode()) {
        response->set_success(false);
        response->set_error("Server is in read-only mode due to database disconnection");
        SERVER_LOG_ERROR("GRPCService::PutFile", ServerLogger::getInstance().detailed_log_prefix() +
                  "PutFile failed: Server is in read-only mode");
        SERVER_LOG_DEBUG("GRPCService::PutFile", ServerLogger::getInstance().detailed_log_prefix() +
                  "PutFile - exiting with read-only error");
        return grpc::Status::OK;
    }

    std::string file_uid = canonical_uid(request->uid());
    auto file_data = request->data();
    auto auth_context = request->auth();
    SERVER_LOG_DEBUG("GRPCService::PutFile", ServerLogger::getInstance().detailed_log_prefix() +
              "PutFile - extracted request parameters - file_uid: '" + file_uid + "', data size: " + std::to_string(file_data.size()));

    std::string tenant = get_tenant_from_auth_context(auth_context);
    std::string user = get_user_from_auth_context(auth_context);
    std::vector<std::string> roles = get_roles_from_auth_context(auth_context);
    SERVER_LOG_DEBUG("GRPCService::PutFile", ServerLogger::getInstance().detailed_log_prefix() +
              "PutFile - tenant: '" + tenant + "', user: '" + user + "'");

    // Log the raw auth context for debugging
    SERVER_LOG_DEBUG("GRPCService::PutFile", ServerLogger::getInstance().detailed_log_prefix() +
              "PutFile - raw auth context - user: '" + auth_context.user() + "', tenant: '" + auth_context.tenant() + "'");

    // Check permissions - user needs write access to the file
    SERVER_LOG_DEBUG("GRPCService::PutFile", ServerLogger::getInstance().detailed_log_prefix() +
              "PutFile - checking permissions for file_uid: '" + file_uid + "'");
    if (!validate_user_permissions(file_uid, auth_context, static_cast<int>(Permission::WRITE))) { // WRITE permission
        response->set_success(false);
        response->set_error("User does not have permission to write to file");
        SERVER_LOG_ERROR("GRPCService::PutFile", ServerLogger::getInstance().detailed_log_prefix() +
                  "PutFile failed: User " + user + " does not have permission to write to file " + file_uid);
        SERVER_LOG_DEBUG("GRPCService::PutFile", ServerLogger::getInstance().detailed_log_prefix() +
                  "PutFile - exiting with permission error");
        emit_mutate_audit(tenant, "write", AuditOutcome::Denied, user, roles,
                          file_uid, AuditTargetType::File,
                          nlohmann::json({{"size", file_data.size()}}).dump());
        return grpc::Status::OK;
    }
    SERVER_LOG_DEBUG("GRPCService::PutFile", ServerLogger::getInstance().detailed_log_prefix() +
              "PutFile - permission check passed");

    // Convert bytes to std::vector<uint8_t>
    SERVER_LOG_DEBUG("GRPCService::PutFile", ServerLogger::getInstance().detailed_log_prefix() +
              "PutFile - converting data to vector, size: " + std::to_string(file_data.size()));
    std::vector<uint8_t> data_vec(file_data.begin(), file_data.end());

    SERVER_LOG_DEBUG("GRPCService::PutFile", ServerLogger::getInstance().detailed_log_prefix() +
              "PutFile - calling filesystem put with file_uid: '" + file_uid + "', tenant: '" + tenant + "', user: '" + user + "'");
    auto result = filesystem_->put(file_uid, data_vec, user, roles, tenant);
    SERVER_LOG_DEBUG("GRPCService::PutFile", ServerLogger::getInstance().detailed_log_prefix() +
              "PutFile - filesystem put completed, success: " + (result.success ? "true" : "false"));

    response->set_success(result.success);
    if (!result.success) {
        response->set_error(result.error);
        SERVER_LOG_ERROR("GRPCService::PutFile", ServerLogger::getInstance().detailed_log_prefix() +
                  "PutFile failed for uid: " + file_uid + " with error: " + result.error);
        SERVER_LOG_DEBUG("GRPCService::PutFile", ServerLogger::getInstance().detailed_log_prefix() +
                  "PutFile - exiting with filesystem error: " + result.error);
    } else {
        SERVER_LOG_INFO("GRPCService::PutFile", ServerLogger::getInstance().detailed_log_prefix() +
                 "PutFile successful for uid: " + file_uid);
        SERVER_LOG_DEBUG("GRPCService::PutFile", ServerLogger::getInstance().detailed_log_prefix() +
                  "PutFile - exiting successfully");
    }

    SERVER_LOG_DEBUG("GRPCService::PutFile", ServerLogger::getInstance().detailed_log_prefix() +
              "PutFile - returning status OK");
    emit_mutate_audit(tenant, "write", result.success ? AuditOutcome::Ok : AuditOutcome::Error,
                      user, roles, file_uid, AuditTargetType::File,
                      nlohmann::json({{"size", file_data.size()}}).dump());
    return grpc::Status::OK;
}

grpc::Status GRPCFileService::GetFile(grpc::ServerContext* context,
                                     const fileengine_rpc::GetFileRequest* request,
                                     fileengine_rpc::GetFileResponse* response) {
    // Service authentication + capability gating. The interceptor made the
    // decision in one place; this returns it. See CallerContext::verdict —
    // a gRPC server interceptor cannot reject the RPC itself.
    if (auto denied = service_auth_guard(); !denied.ok()) return denied;

    SERVER_LOG_DEBUG("GRPCService", "GetFile called for uid: " + request->uid());
    std::string file_uid = canonical_uid(request->uid());
    std::string version_timestamp = request->version_timestamp();
    auto auth_context = request->auth();

    std::string tenant = get_tenant_from_auth_context(auth_context);
    std::string user = get_user_from_auth_context(auth_context);
    std::vector<std::string> roles = get_roles_from_auth_context(auth_context);

    // Check permissions - user needs read access to the file
    if (!validate_user_permissions(file_uid, auth_context, static_cast<int>(Permission::READ))) { // READ permission
        response->set_success(false);
        response->set_error("User does not have permission to read file");
        SERVER_LOG_ERROR("GRPCService", "GetFile failed: User " + user + " does not have permission to read file " + file_uid);
        emit_access_audit(tenant, "read", AuditOutcome::Denied, user, roles, file_uid, AuditTargetType::File);
        return grpc::Status::OK;
    }

    auto result = filesystem_->get(file_uid, user, roles, tenant);

    response->set_success(result.success);
    if (result.success) {
        response->set_data(std::string(result.value.begin(), result.value.end()));
        response->set_error("");
        SERVER_LOG_INFO("GRPCService", "GetFile successful for uid: " + file_uid);
    } else {
        response->set_error(result.error);
        SERVER_LOG_ERROR("GRPCService", "GetFile failed for uid: " + file_uid + " with error: " + result.error);
    }

    emit_access_audit(tenant, "read", result.success ? AuditOutcome::Ok : AuditOutcome::Error,
                      user, roles, file_uid, AuditTargetType::File);
    return grpc::Status::OK;
}

// File information operations
grpc::Status GRPCFileService::Stat(grpc::ServerContext* context,
                                  const fileengine_rpc::StatRequest* request,
                                  fileengine_rpc::StatResponse* response) {
    // Service authentication + capability gating. The interceptor made the
    // decision in one place; this returns it. See CallerContext::verdict —
    // a gRPC server interceptor cannot reject the RPC itself.
    if (auto denied = service_auth_guard(); !denied.ok()) return denied;

    SERVER_LOG_DEBUG("GRPCService", "Stat called for uid: " + request->uid());
    std::string file_uid = canonical_uid(request->uid());
    auto auth_context = request->auth();

    std::string tenant = get_tenant_from_auth_context(auth_context);
    std::string user = get_user_from_auth_context(auth_context);
    std::vector<std::string> roles = get_roles_from_auth_context(auth_context);

    // Check permissions - user needs read access to stat the file
    if (!validate_user_permissions(file_uid, auth_context, static_cast<int>(Permission::READ))) { // READ permission
        response->set_success(false);
        response->set_error("User does not have permission to access file information");
        SERVER_LOG_ERROR("GRPCService", "Stat failed: User " + user + " does not have permission to access file information for " + file_uid);
        emit_access_audit(tenant, "stat", AuditOutcome::Denied, user, roles, file_uid, AuditTargetType::File);
        return grpc::Status::OK;
    }

    auto result = filesystem_->stat(file_uid, user, roles, tenant);

    response->set_success(result.success);
    if (result.success) {
        auto* info = response->mutable_info();
        info->set_uid(result.value.uid);
        info->set_name(result.value.name);
        info->set_parent_uid(result.value.parent_uid);
        // Convert internal file type to gRPC file type
        fileengine_rpc::FileType grpc_file_type;
        switch (result.value.type) {
            case fileengine::FileType::REGULAR_FILE:
                grpc_file_type = fileengine_rpc::FileType::REGULAR_FILE;
                break;
            case fileengine::FileType::DIRECTORY:
                grpc_file_type = fileengine_rpc::FileType::DIRECTORY;
                break;
            case fileengine::FileType::SYMLINK:
                grpc_file_type = fileengine_rpc::FileType::SYMLINK;
                break;
            default:
                grpc_file_type = fileengine_rpc::FileType::REGULAR_FILE; // default
                break;
        }
        info->set_type(grpc_file_type);
        info->set_size(result.value.size);
        info->set_owner(result.value.owner);
        info->set_permissions(result.value.permissions);
        // Convert time point to timestamp
        info->set_created_at(std::chrono::duration_cast<std::chrono::seconds>(
            result.value.created_at.time_since_epoch()).count());
        info->set_modified_at(std::chrono::duration_cast<std::chrono::seconds>(
            result.value.modified_at.time_since_epoch()).count());
        info->set_version(result.value.version);
        info->set_rendition_count(result.value.rendition_count);
        SERVER_LOG_INFO("GRPCService", "Stat successful for uid: " + file_uid);
    } else {
        response->set_error(result.error);
        SERVER_LOG_ERROR("GRPCService", "Stat failed for uid: " + file_uid + " with error: " + result.error);
    }

    emit_access_audit(tenant, "stat", result.success ? AuditOutcome::Ok : AuditOutcome::Error,
                      user, roles, file_uid, AuditTargetType::File);
    return grpc::Status::OK;
}

grpc::Status GRPCFileService::Exists(grpc::ServerContext* context,
                                    const fileengine_rpc::ExistsRequest* request,
                                    fileengine_rpc::ExistsResponse* response) {
    // Service authentication + capability gating. The interceptor made the
    // decision in one place; this returns it. See CallerContext::verdict —
    // a gRPC server interceptor cannot reject the RPC itself.
    if (auto denied = service_auth_guard(); !denied.ok()) return denied;

    SERVER_LOG_DEBUG("GRPCService", "Exists called for uid: " + request->uid());
    std::string file_uid = canonical_uid(request->uid());
    auto auth_context = request->auth();

    std::string tenant = get_tenant_from_auth_context(auth_context);
    std::string user = get_user_from_auth_context(auth_context);
    std::vector<std::string> roles = get_roles_from_auth_context(auth_context);

    auto result = filesystem_->exists(file_uid, tenant);

    response->set_success(result.success);
    if (result.success) {
        response->set_exists(result.value);
        SERVER_LOG_INFO("GRPCService", "Exists successful for uid: " + file_uid);
    } else {
        response->set_error(result.error);
        SERVER_LOG_ERROR("GRPCService", "Exists failed for uid: " + file_uid + " with error: " + result.error);
    }

    emit_access_audit(tenant, "exists", result.success ? AuditOutcome::Ok : AuditOutcome::Error,
                      user, roles, file_uid, AuditTargetType::File);
    return grpc::Status::OK;
}

// File manipulation operations
grpc::Status GRPCFileService::Rename(grpc::ServerContext* context,
                                    const fileengine_rpc::RenameRequest* request,
                                    fileengine_rpc::RenameResponse* response) {
    // Service authentication + capability gating. The interceptor made the
    // decision in one place; this returns it. See CallerContext::verdict —
    // a gRPC server interceptor cannot reject the RPC itself.
    if (auto denied = service_auth_guard(); !denied.ok()) return denied;

    SERVER_LOG_DEBUG("GRPCService", "Rename called for uid: " + request->uid() + " to " + SERVER_LOG_REDACT(request->new_name()));
    // Check if server is in read-only mode
    if (is_server_in_readonly_mode()) {
        response->set_success(false);
        response->set_error("Server is in read-only mode due to database disconnection");
        SERVER_LOG_ERROR("GRPCService", "Rename failed: Server is in read-only mode");
        return grpc::Status::OK;
    }

    std::string uid = canonical_uid(request->uid());
    std::string new_name = request->new_name();
    auto auth_context = request->auth();

    std::string tenant = get_tenant_from_auth_context(auth_context);
    std::string user = get_user_from_auth_context(auth_context);
    std::vector<std::string> roles = get_roles_from_auth_context(auth_context);

    // Check permissions - user needs write access to rename the file
    if (!validate_user_permissions(uid, auth_context, static_cast<int>(Permission::WRITE))) { // WRITE permission
        response->set_success(false);
        response->set_error("User does not have permission to rename file");
        SERVER_LOG_ERROR("GRPCService", "Rename failed: User " + user + " does not have permission to rename file " + uid);
        emit_mutate_audit(tenant, "rename", AuditOutcome::Denied, user, roles, uid, AuditTargetType::File,
                          // A rename's new name is the payload of the operation. The target
                          // uid is recorded, so a viewer resolves whatever the
                          // file is called now; the chain keeps the act, not the text.
                          nlohmann::json({{"renamed", true}}).dump());
        return grpc::Status::OK;
    }

    auto result = filesystem_->rename(uid, new_name, user, roles, tenant);

    response->set_success(result.success);
    if (!result.success) {
        response->set_error(result.error);
        SERVER_LOG_ERROR("GRPCService", "Rename failed for uid: " + uid + " with error: " + result.error);
    } else {
        SERVER_LOG_INFO("GRPCService", "Rename successful for uid: " + uid);
    }

    emit_mutate_audit(tenant, "rename", result.success ? AuditOutcome::Ok : AuditOutcome::Error,
                      user, roles, uid, AuditTargetType::File,
                      // A rename's new name is the payload of the operation. The target
                          // uid is recorded, so a viewer resolves whatever the
                          // file is called now; the chain keeps the act, not the text.
                          nlohmann::json({{"renamed", true}}).dump());
    return grpc::Status::OK;
}

grpc::Status GRPCFileService::Move(grpc::ServerContext* context,
                                  const fileengine_rpc::MoveRequest* request,
                                  fileengine_rpc::MoveResponse* response) {
    // Service authentication + capability gating. The interceptor made the
    // decision in one place; this returns it. See CallerContext::verdict —
    // a gRPC server interceptor cannot reject the RPC itself.
    if (auto denied = service_auth_guard(); !denied.ok()) return denied;

    SERVER_LOG_DEBUG("GRPCService", "Move called for source_uid: " + request->source_uid() + " to " + request->destination_parent_uid());
    std::string source_uid = canonical_uid(request->source_uid());
    std::string dest_uid = canonical_uid(request->destination_parent_uid());
    auto auth_context = request->auth();

    std::string tenant = get_tenant_from_auth_context(auth_context);
    std::string user = get_user_from_auth_context(auth_context);
    std::vector<std::string> roles = get_roles_from_auth_context(auth_context);

    // Check permissions on source and destination
    if (!validate_user_permissions(source_uid, auth_context, static_cast<int>(Permission::WRITE))) { // WRITE permission
        response->set_success(false);
        response->set_error("User does not have permission to move source file");
        SERVER_LOG_ERROR("GRPCService", "Move failed: User " + user + " does not have permission to move source file " + source_uid);
        emit_mutate_audit(tenant, "move", AuditOutcome::Denied, user, roles, source_uid, AuditTargetType::File,
                          nlohmann::json({{"dest_parent", dest_uid}}).dump());
        return grpc::Status::OK;
    }

    if (!validate_user_permissions(dest_uid, auth_context, static_cast<int>(Permission::WRITE))) { // WRITE permission
        response->set_success(false);
        response->set_error("User does not have permission to move to destination directory");
        SERVER_LOG_ERROR("GRPCService", "Move failed: User " + user + " does not have permission to move to destination directory " + dest_uid);
        emit_mutate_audit(tenant, "move", AuditOutcome::Denied, user, roles, source_uid, AuditTargetType::File,
                          nlohmann::json({{"dest_parent", dest_uid}}).dump());
        return grpc::Status::OK;
    }

    auto result = filesystem_->move(source_uid, dest_uid, user, roles, tenant);

    response->set_success(result.success);
    if (!result.success) {
        response->set_error(result.error);
        SERVER_LOG_ERROR("GRPCService", "Move failed for source_uid: " + source_uid + " to " + dest_uid + " with error: " + result.error);
    } else {
        SERVER_LOG_INFO("GRPCService", "Move successful for source_uid: " + source_uid + " to " + dest_uid);
    }

    emit_mutate_audit(tenant, "move", result.success ? AuditOutcome::Ok : AuditOutcome::Error,
                      user, roles, source_uid, AuditTargetType::File,
                      nlohmann::json({{"dest_parent", dest_uid}}).dump());
    return grpc::Status::OK;
}

grpc::Status GRPCFileService::Copy(grpc::ServerContext* context,
                                  const fileengine_rpc::CopyRequest* request,
                                  fileengine_rpc::CopyResponse* response) {
    // Service authentication + capability gating. The interceptor made the
    // decision in one place; this returns it. See CallerContext::verdict —
    // a gRPC server interceptor cannot reject the RPC itself.
    if (auto denied = service_auth_guard(); !denied.ok()) return denied;

    SERVER_LOG_DEBUG("GRPCService", "Copy called for source_uid: " + request->source_uid() + " to " + request->destination_parent_uid());
    std::string source_uid = canonical_uid(request->source_uid());
    std::string dest_uid = canonical_uid(request->destination_parent_uid());
    auto auth_context = request->auth();

    std::string tenant = get_tenant_from_auth_context(auth_context);
    std::string user = get_user_from_auth_context(auth_context);
    std::vector<std::string> roles = get_roles_from_auth_context(auth_context);

    // Check permissions on source and destination
    if (!validate_user_permissions(source_uid, auth_context, static_cast<int>(Permission::READ))) { // READ permission
        response->set_success(false);
        response->set_error("User does not have permission to read source file");
        SERVER_LOG_ERROR("GRPCService", "Copy failed: User " + user + " does not have permission to read source file " + source_uid);
        emit_mutate_audit(tenant, "copy", AuditOutcome::Denied, user, roles, source_uid, AuditTargetType::File,
                          nlohmann::json({{"dest_parent", dest_uid}}).dump());
        return grpc::Status::OK;
    }

    if (!validate_user_permissions(dest_uid, auth_context, static_cast<int>(Permission::WRITE))) { // WRITE permission
        response->set_success(false);
        response->set_error("User does not have permission to write to destination directory");
        SERVER_LOG_ERROR("GRPCService", "Copy failed: User " + user + " does not have permission to write to destination directory " + dest_uid);
        emit_mutate_audit(tenant, "copy", AuditOutcome::Denied, user, roles, source_uid, AuditTargetType::File,
                          nlohmann::json({{"dest_parent", dest_uid}}).dump());
        return grpc::Status::OK;
    }

    auto result = filesystem_->copy(source_uid, dest_uid, user, roles, tenant);

    response->set_success(result.success);
    if (!result.success) {
        response->set_error(result.error);
        SERVER_LOG_ERROR("GRPCService", "Copy failed for source_uid: " + source_uid + " to " + dest_uid + " with error: " + result.error);
    } else {
        SERVER_LOG_INFO("GRPCService", "Copy successful for source_uid: " + source_uid + " to " + dest_uid);
    }

    emit_mutate_audit(tenant, "copy", result.success ? AuditOutcome::Ok : AuditOutcome::Error,
                      user, roles, source_uid, AuditTargetType::File,
                      nlohmann::json({{"dest_parent", dest_uid}}).dump());
    return grpc::Status::OK;
}

// Version operations
grpc::Status GRPCFileService::ListVersions(grpc::ServerContext* context,
                                          const fileengine_rpc::ListVersionsRequest* request,
                                          fileengine_rpc::ListVersionsResponse* response) {
    // Service authentication + capability gating. The interceptor made the
    // decision in one place; this returns it. See CallerContext::verdict —
    // a gRPC server interceptor cannot reject the RPC itself.
    if (auto denied = service_auth_guard(); !denied.ok()) return denied;

    SERVER_LOG_DEBUG("GRPCService", "ListVersions called for uid: " + request->uid());
    std::string file_uid = canonical_uid(request->uid());
    auto auth_context = request->auth();

    std::string tenant = get_tenant_from_auth_context(auth_context);
    std::string user = get_user_from_auth_context(auth_context);
    std::vector<std::string> roles = get_roles_from_auth_context(auth_context);

    // Check permissions - user needs read access to list file versions
    if (!validate_user_permissions(file_uid, auth_context, static_cast<int>(Permission::VIEW_VERSIONS))) { // VIEW_VERSIONS permission (dedicated bit; security review H1)
        response->set_success(false);
        response->set_error("User does not have permission to list file versions");
        SERVER_LOG_ERROR("GRPCService", "ListVersions failed: User " + user + " does not have permission to list file versions for " + file_uid);
        emit_access_audit(tenant, "list_versions", AuditOutcome::Denied, user, roles, file_uid, AuditTargetType::File);
        return grpc::Status::OK;
    }

    auto result = filesystem_->list_versions_detailed(file_uid, user, roles, tenant);

    response->set_success(result.success);
    if (result.success) {
        for (const auto& version : result.value) {
            // `versions` is the deprecated timestamp-only field, still filled so
            // clients built against the old contract keep working; `entries`
            // carries the uploader alongside it. Same order, same count.
            response->add_versions(version.version_timestamp);
            auto* entry = response->add_entries();
            entry->set_version_timestamp(version.version_timestamp);
            entry->set_revised_by(version.revised_by);
        }
        SERVER_LOG_INFO("GRPCService", "ListVersions successful for uid: " + file_uid);
    } else {
        response->set_error(result.error);
        SERVER_LOG_ERROR("GRPCService", "ListVersions failed for uid: " + file_uid + " with error: " + result.error);
    }

    emit_access_audit(tenant, "list_versions", result.success ? AuditOutcome::Ok : AuditOutcome::Error,
                      user, roles, file_uid, AuditTargetType::File);
    return grpc::Status::OK;
}

grpc::Status GRPCFileService::GetVersion(grpc::ServerContext* context,
                                        const fileengine_rpc::GetVersionRequest* request,
                                        fileengine_rpc::GetVersionResponse* response) {
    // Service authentication + capability gating. The interceptor made the
    // decision in one place; this returns it. See CallerContext::verdict —
    // a gRPC server interceptor cannot reject the RPC itself.
    if (auto denied = service_auth_guard(); !denied.ok()) return denied;

    SERVER_LOG_DEBUG("GRPCService", "GetVersion called for uid: " + request->uid() + " with version " + request->version_timestamp());
    std::string file_uid = canonical_uid(request->uid());
    std::string version_timestamp = request->version_timestamp();
    auto auth_context = request->auth();

    std::string tenant = get_tenant_from_auth_context(auth_context);
    std::string user = get_user_from_auth_context(auth_context);
    std::vector<std::string> roles = get_roles_from_auth_context(auth_context);

    // Check permissions - user needs read access to access file version
    if (!validate_user_permissions(file_uid, auth_context, static_cast<int>(Permission::RETRIEVE_BACK_VERSION))) { // RETRIEVE_BACK_VERSION permission (dedicated bit; security review H1)
        response->set_success(false);
        response->set_error("User does not have permission to access file version");
        SERVER_LOG_ERROR("GRPCService", "GetVersion failed: User " + user + " does not have permission to access file version for " + file_uid);
        emit_access_audit(tenant, "read_version", AuditOutcome::Denied, user, roles, file_uid, AuditTargetType::File,
                          nlohmann::json({{"version", version_timestamp}}).dump());
        return grpc::Status::OK;
    }

    auto result = filesystem_->get_version(file_uid, version_timestamp, user, roles, tenant);

    response->set_success(result.success);
    if (result.success) {
        response->set_data(std::string(result.value.begin(), result.value.end()));
        SERVER_LOG_INFO("GRPCService", "GetVersion successful for uid: " + file_uid);
    } else {
        response->set_error(result.error);
        SERVER_LOG_ERROR("GRPCService", "GetVersion failed for uid: " + file_uid + " with error: " + result.error);
    }

    emit_access_audit(tenant, "read_version", result.success ? AuditOutcome::Ok : AuditOutcome::Error,
                      user, roles, file_uid, AuditTargetType::File,
                      nlohmann::json({{"version", version_timestamp}}).dump());
    return grpc::Status::OK;
}

grpc::Status GRPCFileService::RestoreToVersion(grpc::ServerContext* context,
                                              const fileengine_rpc::RestoreToVersionRequest* request,
                                              fileengine_rpc::RestoreToVersionResponse* response) {
    // Service authentication + capability gating. The interceptor made the
    // decision in one place; this returns it. See CallerContext::verdict —
    // a gRPC server interceptor cannot reject the RPC itself.
    if (auto denied = service_auth_guard(); !denied.ok()) return denied;

    SERVER_LOG_DEBUG("GRPCService", "RestoreToVersion called for uid: " + request->uid() + " with version " + request->version_timestamp());
    std::string file_uid = canonical_uid(request->uid());
    std::string version_timestamp = request->version_timestamp();
    auto auth_context = request->auth();

    std::string tenant = get_tenant_from_auth_context(auth_context);
    std::string user = get_user_from_auth_context(auth_context);
    std::vector<std::string> roles = get_roles_from_auth_context(auth_context);

    // Check permissions - user needs write access to restore to version
    // In some systems, this might be a special permission, but typically requires write access
    if (!validate_user_permissions(file_uid, auth_context, static_cast<int>(Permission::RESTORE_TO_VERSION))) { // RESTORE_TO_VERSION permission (dedicated bit; security review H1)
        response->set_success(false);
        response->set_error("User does not have permission to restore to version");
        SERVER_LOG_ERROR("GRPCService", "RestoreToVersion failed: User " + user + " does not have permission to restore to version for " + file_uid);
        emit_mutate_audit(tenant, "restore_version", AuditOutcome::Denied, user, roles, file_uid, AuditTargetType::File,
                          nlohmann::json({{"version", version_timestamp}}).dump());
        return grpc::Status::OK;
    }

    auto result = filesystem_->restore_to_version(file_uid, version_timestamp, user, roles, tenant);

    response->set_success(result.success);
    if (result.success) {
        response->set_restored_version(version_timestamp);
        response->set_error("");
        SERVER_LOG_INFO("GRPCService", "RestoreToVersion successful for uid: " + file_uid);
    } else {
        response->set_error(result.error);
        SERVER_LOG_ERROR("GRPCService", "RestoreToVersion failed for uid: " + file_uid + " with error: " + result.error);
    }

    emit_mutate_audit(tenant, "restore_version", result.success ? AuditOutcome::Ok : AuditOutcome::Error,
                      user, roles, file_uid, AuditTargetType::File,
                      nlohmann::json({{"version", version_timestamp}}).dump());
    return grpc::Status::OK;
}

// Metadata operations
grpc::Status GRPCFileService::SetMetadata(grpc::ServerContext* context,
                                         const fileengine_rpc::SetMetadataRequest* request,
                                         fileengine_rpc::SetMetadataResponse* response) {
    // Service authentication + capability gating. The interceptor made the
    // decision in one place; this returns it. See CallerContext::verdict —
    // a gRPC server interceptor cannot reject the RPC itself.
    if (auto denied = service_auth_guard(); !denied.ok()) return denied;

    SERVER_LOG_DEBUG("GRPCService", "SetMetadata called for uid: " + request->uid() + " with key " + request->key());
    std::string file_uid = canonical_uid(request->uid());
    std::string key = request->key();
    std::string value = request->value();
    auto auth_context = request->auth();

    std::string tenant = get_tenant_from_auth_context(auth_context);
    std::string user = get_user_from_auth_context(auth_context);
    std::vector<std::string> roles = get_roles_from_auth_context(auth_context);

    // Check permissions - user needs write access to set metadata
    if (!validate_user_permissions(file_uid, auth_context, static_cast<int>(Permission::WRITE))) { // WRITE permission
        response->set_success(false);
        response->set_error("User does not have permission to set metadata");
        SERVER_LOG_ERROR("GRPCService", "SetMetadata failed: User " + user + " does not have permission to set metadata for " + file_uid);
        emit_mutate_audit(tenant, "set_metadata", AuditOutcome::Denied, user, roles, file_uid, AuditTargetType::File,
                          nlohmann::json({{"key", key}}).dump());
        return grpc::Status::OK;
    }

    auto result = filesystem_->set_metadata(file_uid, key, value, user, roles, tenant);

    response->set_success(result.success);
    if (!result.success) {
        response->set_error(result.error);
        SERVER_LOG_ERROR("GRPCService", "SetMetadata failed for uid: " + file_uid + " with error: " + result.error);
    } else {
        SERVER_LOG_INFO("GRPCService", "SetMetadata successful for uid: " + file_uid);
    }

    emit_mutate_audit(tenant, "set_metadata", result.success ? AuditOutcome::Ok : AuditOutcome::Error,
                      user, roles, file_uid, AuditTargetType::File,
                      nlohmann::json({{"key", key}}).dump());
    return grpc::Status::OK;
}

grpc::Status GRPCFileService::GetMetadata(grpc::ServerContext* context,
                                         const fileengine_rpc::GetMetadataRequest* request,
                                         fileengine_rpc::GetMetadataResponse* response) {
    // Service authentication + capability gating. The interceptor made the
    // decision in one place; this returns it. See CallerContext::verdict —
    // a gRPC server interceptor cannot reject the RPC itself.
    if (auto denied = service_auth_guard(); !denied.ok()) return denied;

    SERVER_LOG_DEBUG("GRPCService", "GetMetadata called for uid: " + request->uid() + " with key " + request->key());
    std::string file_uid = canonical_uid(request->uid());
    std::string key = request->key();
    auto auth_context = request->auth();

    std::string tenant = get_tenant_from_auth_context(auth_context);
    std::string user = get_user_from_auth_context(auth_context);
    std::vector<std::string> roles = get_roles_from_auth_context(auth_context);

    // Check permissions - user needs read access to get metadata
    if (!validate_user_permissions(file_uid, auth_context, static_cast<int>(Permission::READ))) { // READ permission
        response->set_success(false);
        response->set_error("User does not have permission to get metadata");
        SERVER_LOG_ERROR("GRPCService", "GetMetadata failed: User " + user + " does not have permission to get metadata for " + file_uid);
        emit_access_audit(tenant, "read_metadata", AuditOutcome::Denied, user, roles, file_uid, AuditTargetType::File,
                          nlohmann::json({{"key", key}}).dump());
        return grpc::Status::OK;
    }

    auto result = filesystem_->get_metadata(file_uid, key, user, roles, tenant);

    response->set_success(result.success);
    if (result.success) {
        response->set_value(result.value);
        SERVER_LOG_INFO("GRPCService", "GetMetadata successful for uid: " + file_uid);
    } else {
        response->set_error(result.error);
        SERVER_LOG_ERROR("GRPCService", "GetMetadata failed for uid: " + file_uid + " with error: " + result.error);
    }

    emit_access_audit(tenant, "read_metadata", result.success ? AuditOutcome::Ok : AuditOutcome::Error,
                      user, roles, file_uid, AuditTargetType::File,
                      nlohmann::json({{"key", key}}).dump());
    return grpc::Status::OK;
}

grpc::Status GRPCFileService::GetAllMetadata(grpc::ServerContext* context,
                                            const fileengine_rpc::GetAllMetadataRequest* request,
                                            fileengine_rpc::GetAllMetadataResponse* response) {
    // Service authentication + capability gating. The interceptor made the
    // decision in one place; this returns it. See CallerContext::verdict —
    // a gRPC server interceptor cannot reject the RPC itself.
    if (auto denied = service_auth_guard(); !denied.ok()) return denied;

    SERVER_LOG_DEBUG("GRPCService", "GetAllMetadata called for uid: " + request->uid());
    std::string file_uid = canonical_uid(request->uid());
    auto auth_context = request->auth();

    std::string tenant = get_tenant_from_auth_context(auth_context);
    std::string user = get_user_from_auth_context(auth_context);
    std::vector<std::string> roles = get_roles_from_auth_context(auth_context);

    // Check permissions - user needs read access to get metadata
    if (!validate_user_permissions(file_uid, auth_context, static_cast<int>(Permission::READ))) { // READ permission
        response->set_success(false);
        response->set_error("User does not have permission to get metadata");
        SERVER_LOG_ERROR("GRPCService", "GetAllMetadata failed: User " + user + " does not have permission to get metadata for " + file_uid);
        emit_access_audit(tenant, "read_metadata", AuditOutcome::Denied, user, roles, file_uid, AuditTargetType::File);
        return grpc::Status::OK;
    }

    auto result = filesystem_->get_all_metadata(file_uid, user, roles, tenant);

    response->set_success(result.success);
    if (result.success) {
        for (const auto& [k, v] : result.value) {
            (*response->mutable_metadata())[k] = v;
        }
        SERVER_LOG_INFO("GRPCService", "GetAllMetadata successful for uid: " + file_uid);
    } else {
        response->set_error(result.error);
        SERVER_LOG_ERROR("GRPCService", "GetAllMetadata failed for uid: " + file_uid + " with error: " + result.error);
    }

    emit_access_audit(tenant, "read_metadata", result.success ? AuditOutcome::Ok : AuditOutcome::Error,
                      user, roles, file_uid, AuditTargetType::File);
    return grpc::Status::OK;
}

grpc::Status GRPCFileService::DeleteMetadata(grpc::ServerContext* context,
                                            const fileengine_rpc::DeleteMetadataRequest* request,
                                            fileengine_rpc::DeleteMetadataResponse* response) {
    // Service authentication + capability gating. The interceptor made the
    // decision in one place; this returns it. See CallerContext::verdict —
    // a gRPC server interceptor cannot reject the RPC itself.
    if (auto denied = service_auth_guard(); !denied.ok()) return denied;

    SERVER_LOG_DEBUG("GRPCService", "DeleteMetadata called for uid: " + request->uid() + " with key " + request->key());
    std::string file_uid = canonical_uid(request->uid());
    std::string key = request->key();
    auto auth_context = request->auth();

    std::string tenant = get_tenant_from_auth_context(auth_context);
    std::string user = get_user_from_auth_context(auth_context);
    std::vector<std::string> roles = get_roles_from_auth_context(auth_context);

    // Check permissions - user needs write access to delete metadata
    if (!validate_user_permissions(file_uid, auth_context, static_cast<int>(Permission::WRITE))) { // WRITE permission
        response->set_success(false);
        response->set_error("User does not have permission to delete metadata");
        SERVER_LOG_ERROR("GRPCService", "DeleteMetadata failed: User " + user + " does not have permission to delete metadata for " + file_uid);
        emit_mutate_audit(tenant, "delete_metadata", AuditOutcome::Denied, user, roles, file_uid, AuditTargetType::File,
                          nlohmann::json({{"key", key}}).dump());
        return grpc::Status::OK;
    }

    auto result = filesystem_->delete_metadata(file_uid, key, user, roles, tenant);

    response->set_success(result.success);
    if (!result.success) {
        response->set_error(result.error);
        SERVER_LOG_ERROR("GRPCService", "DeleteMetadata failed for uid: " + file_uid + " with error: " + result.error);
    } else {
        SERVER_LOG_INFO("GRPCService", "DeleteMetadata successful for uid: " + file_uid);
    }

    emit_mutate_audit(tenant, "delete_metadata", result.success ? AuditOutcome::Ok : AuditOutcome::Error,
                      user, roles, file_uid, AuditTargetType::File,
                      nlohmann::json({{"key", key}}).dump());
    return grpc::Status::OK;
}

grpc::Status GRPCFileService::GetMetadataForVersion(grpc::ServerContext* context,
                                                   const fileengine_rpc::GetMetadataForVersionRequest* request,
                                                   fileengine_rpc::GetMetadataForVersionResponse* response) {
    // Service authentication + capability gating. The interceptor made the
    // decision in one place; this returns it. See CallerContext::verdict —
    // a gRPC server interceptor cannot reject the RPC itself.
    if (auto denied = service_auth_guard(); !denied.ok()) return denied;

    SERVER_LOG_DEBUG("GRPCService", "GetMetadataForVersion called for uid: " + request->uid() + " with version " + request->version_timestamp());
    std::string file_uid = canonical_uid(request->uid());
    std::string version_timestamp = request->version_timestamp();
    std::string key = request->key();
    auto auth_context = request->auth();

    std::string tenant = get_tenant_from_auth_context(auth_context);
    std::string user = get_user_from_auth_context(auth_context);
    std::vector<std::string> roles = get_roles_from_auth_context(auth_context);

    // Check permissions - user needs read access to get metadata
    if (!validate_user_permissions(file_uid, auth_context, static_cast<int>(Permission::READ))) { // READ permission
        response->set_success(false);
        response->set_error("User does not have permission to get metadata for version");
        SERVER_LOG_ERROR("GRPCService", "GetMetadataForVersion failed: User " + user + " does not have permission to get metadata for version for " + file_uid);
        emit_access_audit(tenant, "read_metadata", AuditOutcome::Denied, user, roles, file_uid, AuditTargetType::File,
                          nlohmann::json({{"version", version_timestamp}}).dump());
        return grpc::Status::OK;
    }

    auto result = filesystem_->get_metadata_for_version(file_uid, version_timestamp, key, user, roles, tenant);

    response->set_success(result.success);
    if (result.success) {
        response->set_value(result.value);
        SERVER_LOG_INFO("GRPCService", "GetMetadataForVersion successful for uid: " + file_uid);
    } else {
        response->set_error(result.error);
        SERVER_LOG_ERROR("GRPCService", "GetMetadataForVersion failed for uid: " + file_uid + " with error: " + result.error);
    }

    emit_access_audit(tenant, "read_metadata", result.success ? AuditOutcome::Ok : AuditOutcome::Error,
                      user, roles, file_uid, AuditTargetType::File,
                      nlohmann::json({{"version", version_timestamp}}).dump());
    return grpc::Status::OK;
}

grpc::Status GRPCFileService::GetAllMetadataForVersion(grpc::ServerContext* context,
                                                      const fileengine_rpc::GetAllMetadataForVersionRequest* request,
                                                      fileengine_rpc::GetAllMetadataForVersionResponse* response) {
    // Service authentication + capability gating. The interceptor made the
    // decision in one place; this returns it. See CallerContext::verdict —
    // a gRPC server interceptor cannot reject the RPC itself.
    if (auto denied = service_auth_guard(); !denied.ok()) return denied;

    SERVER_LOG_DEBUG("GRPCService", "GetAllMetadataForVersion called for uid: " + request->uid() + " with version " + request->version_timestamp());
    std::string file_uid = canonical_uid(request->uid());
    std::string version_timestamp = request->version_timestamp();
    auto auth_context = request->auth();

    std::string tenant = get_tenant_from_auth_context(auth_context);
    std::string user = get_user_from_auth_context(auth_context);
    std::vector<std::string> roles = get_roles_from_auth_context(auth_context);

    // Check permissions - user needs read access to get metadata
    if (!validate_user_permissions(file_uid, auth_context, static_cast<int>(Permission::READ))) { // READ permission
        response->set_success(false);
        response->set_error("User does not have permission to get metadata for version");
        SERVER_LOG_ERROR("GRPCService", "GetAllMetadataForVersion failed: User " + user + " does not have permission to get metadata for version for " + file_uid);
        return grpc::Status::OK;
    }

    auto result = filesystem_->get_all_metadata_for_version(file_uid, version_timestamp, user, roles, tenant);

    response->set_success(result.success);
    if (result.success) {
        for (const auto& [k, v] : result.value) {
            (*response->mutable_metadata())[k] = v;
        }
        SERVER_LOG_INFO("GRPCService", "GetAllMetadataForVersion successful for uid: " + file_uid);
    } else {
        response->set_error(result.error);
        SERVER_LOG_ERROR("GRPCService", "GetAllMetadataForVersion failed for uid: " + file_uid + " with error: " + result.error);
    }

    return grpc::Status::OK;
}

// ACL operations
grpc::Status GRPCFileService::GrantPermission(grpc::ServerContext* context,
                                             const fileengine_rpc::GrantPermissionRequest* request,
                                             fileengine_rpc::GrantPermissionResponse* response) {
    // Service authentication + capability gating. The interceptor made the
    // decision in one place; this returns it. See CallerContext::verdict —
    // a gRPC server interceptor cannot reject the RPC itself.
    if (auto denied = service_auth_guard(); !denied.ok()) return denied;

    SERVER_LOG_DEBUG("GRPCService", "GrantPermission called for resource_uid: " + request->resource_uid() + " for principal " + request->principal());
    std::string resource_uid = canonical_uid(request->resource_uid());
    std::string principal = request->principal();
    // A "role:" prefix designates a role principal; the stored principal is the
    // bare role name so permission checks (which compare ROLE rules against the
    // caller's effective role names) can match it. A "claim:" prefix designates
    // a claim (ABAC) principal; the stored principal is the bare "key=value"
    // matched against the requester's auth claims. Everything else is a user.
    PrincipalType principal_type = PrincipalType::USER;
    if (principal.rfind("role:", 0) == 0) {
        principal_type = PrincipalType::ROLE;
        principal = principal.substr(5);
    } else if (principal.rfind("claim:", 0) == 0) {
        principal_type = PrincipalType::CLAIM;
        principal = principal.substr(6);
    } else if (principal == kEveryonePrincipal || principal == "other") {
        // The "everyone" group (legacy alias "other") targets the OTHER catch-all
        // principal — a rule that applies to every user regardless of identity
        // (e.g. a DENY READ to hide a resource from everyone). The principal
        // string is kept as-is; OTHER rules match by type, not by name.
        principal_type = PrincipalType::OTHER;
    }
    fileengine_rpc::Permission permission = request->permission();
    auto auth_context = request->auth();

    std::string tenant = get_tenant_from_auth_context(auth_context);
    std::string user = get_user_from_auth_context(auth_context);
    std::vector<std::string> roles = get_roles_from_auth_context(auth_context);

    // Granting/revoking permissions requires the MANAGE_ACL bit on the
    // resource, NOT plain WRITE — otherwise any user with write access could
    // escalate themselves or others. system_admin role bypass is applied
    // inside AclManager::check_permission.
    if (!validate_user_permissions(resource_uid, auth_context, static_cast<int>(Permission::MANAGE_ACL))) {
        response->set_success(false);
        response->set_error("User does not have permission to grant permissions");
        SERVER_LOG_ERROR("GRPCService", "GrantPermission failed: User " + user + " does not have MANAGE_ACL on " + resource_uid);
        // A denied permission-change attempt is a security signal (§3) — record it
        // best-effort; the op is already rejected so durability need not gate it.
        emit_permission_audit(tenant, "acl_grant", AuditOutcome::Denied, user, roles,
                              resource_uid, principal, static_cast<int>(principal_type),
                              (request->effect() == fileengine_rpc::AclEffect::DENY ? "deny" : "allow"), 0);
        return grpc::Status::OK;
    }

    // Convert gRPC Permission to our internal representation
    int converted_permissions;
    switch(permission) {
        case fileengine_rpc::Permission::READ:
            converted_permissions = static_cast<int>(fileengine::Permission::READ);
            break;
        case fileengine_rpc::Permission::WRITE:
            converted_permissions = static_cast<int>(fileengine::Permission::WRITE);
            break;
        case fileengine_rpc::Permission::DELETE:
            converted_permissions = static_cast<int>(fileengine::Permission::DELETE);
            break;
        case fileengine_rpc::Permission::LIST_DELETED:
            converted_permissions = static_cast<int>(fileengine::Permission::LIST_DELETED);
            break;
        case fileengine_rpc::Permission::UNDELETE:
            converted_permissions = static_cast<int>(fileengine::Permission::UNDELETE);
            break;
        case fileengine_rpc::Permission::VIEW_VERSIONS:
            converted_permissions = static_cast<int>(fileengine::Permission::VIEW_VERSIONS);
            break;
        case fileengine_rpc::Permission::RETRIEVE_BACK_VERSION:
            converted_permissions = static_cast<int>(fileengine::Permission::RETRIEVE_BACK_VERSION);
            break;
        case fileengine_rpc::Permission::RESTORE_TO_VERSION:
            converted_permissions = static_cast<int>(fileengine::Permission::RESTORE_TO_VERSION);
            break;
        case fileengine_rpc::Permission::EXECUTE:
            converted_permissions = static_cast<int>(fileengine::Permission::EXECUTE);
            break;
        case fileengine_rpc::Permission::MANAGE_ACL:
            converted_permissions = static_cast<int>(fileengine::Permission::MANAGE_ACL);
            break;
        case fileengine_rpc::Permission::ACL_INHERIT:
            converted_permissions = static_cast<int>(fileengine::Permission::ACL_INHERIT);
            break;
        case fileengine_rpc::Permission::CULL_VERSIONS:
            converted_permissions = static_cast<int>(fileengine::Permission::CULL_VERSIONS);
            break;
        case fileengine_rpc::Permission::ERASE:
            converted_permissions = static_cast<int>(fileengine::Permission::ERASE);
            break;
        default:
            converted_permissions = static_cast<int>(fileengine::Permission::READ);  // Default to read permission
            break;
    }

    // A mask supersedes the single-bit field. Callers that set eleven bits now
    // make one call instead of eleven; `permission` stays for existing clients.
    if (request->permission_mask() != 0) {
        converted_permissions = request->permission_mask();
    }

    AclEffect rule_effect = (request->effect() == fileengine_rpc::AclEffect::DENY)
                                ? AclEffect::DENY : AclEffect::ALLOW;

    const char* effect_str = (rule_effect == AclEffect::DENY) ? "deny" : "allow";
    // Best-effort now, and deliberately so — this used to be a fail-closed
    // WRITE-AHEAD that refused the operation if the audit entry could not be
    // durably captured (usage_logging_and_auditing.md §6). That gate existed
    // because nothing else guaranteed a record. Something else does now.
    //
    // The accountability record below is strictly stronger: it commits in the
    // SAME TRANSACTION as the ACL change rather than durably-but-separately, it
    // cannot be turned off by configuration, and it lives in PostgreSQL rather
    // than a node-local WAL. Keeping the old gate on top of it would not add a
    // guarantee — it would only add a second way for the operation to fail, on a
    // path whose whole purpose is that permission changes are recorded.
    //
    // It was also close to vacuous already: with auditing unconfigured the sink
    // is a NullAuditSink that "pretends every entry is durable", so the gate
    // returned true and blocked nothing in the default deployment.
    //
    // The entry itself stays. It feeds cross-service correlation and the rules
    // engine, which the core-local record cannot do.
    // ONE event, whether this touches one node or fifty thousand.
    //
    // A recursive apply that emitted an event per node would be the same fan-out
    // the recursive form exists to remove, and it would land on the audit chain,
    // which serializes appends per tenant — the event stream would become slower
    // than the walk it replaced. The event names the ROOT and says the scope was
    // a subtree; the per-node expansion is derivable from the ACL table, while
    // what an auditor needs is who widened access, to what, and how far.
    const char* audit_action = request->recursive() ? "acl_grant_subtree" : "acl_grant";
    emit_permission_audit(tenant, audit_action, AuditOutcome::Ok, user, roles,
                          resource_uid, principal, static_cast<int>(principal_type),
                          effect_str, converted_permissions);

    // The accountability record is written by the DB layer inside this grant's
    // own transaction (PROPOSAL_accountability_record.md §5.1), so a failure to
    // record fails the grant. That is the point: unlike the write-ahead above —
    // which is durable-but-separate — this cannot leave a committed permission
    // change with no record of it. The subtree form writes exactly one record,
    // naming the root and the number of nodes reached.
    Result<void> result = Result<void>::ok();
    int nodes_affected = 0;
    if (request->recursive()) {
        auto sub = acl_manager_->grant_permission_subtree(resource_uid, principal,
                                                          principal_type,
                                                          converted_permissions, tenant,
                                                          accountability_ctx(auth_context),
                                                          rule_effect);
        if (sub.success) {
            nodes_affected = sub.value;
        } else {
            result = Result<void>::err(sub.error);
        }
    } else {
        result = acl_manager_->grant_permission(resource_uid, principal,
                                                principal_type,
                                                converted_permissions, tenant,
                                                accountability_ctx(auth_context),
                                                rule_effect);
        if (result.success) nodes_affected = 1;
    }

    response->set_success(result.success);
    response->set_nodes_affected(nodes_affected);
    if (!result.success) {
        response->set_error(result.error);
        SERVER_LOG_ERROR("GRPCService", "GrantPermission failed for resource_uid: " + resource_uid + " with error: " + result.error);
        // The write-ahead entry recorded an intended grant that then errored;
        // record the failure truthfully (best-effort).
        emit_permission_audit(tenant, audit_action, AuditOutcome::Error, user, roles,
                              resource_uid, principal, static_cast<int>(principal_type),
                              effect_str, converted_permissions);
    } else {
        SERVER_LOG_INFO("GRPCService", "GrantPermission successful for resource_uid: " + resource_uid);
        // Data-governance event: a permission was granted on this resource.
        filesystem_->publish_acl_change(tenant, resource_uid, principal, converted_permissions, user);
    }

    return grpc::Status::OK;
}

grpc::Status GRPCFileService::GetResourceAcls(grpc::ServerContext* context,
                                             const fileengine_rpc::GetResourceAclsRequest* request,
                                             fileengine_rpc::GetResourceAclsResponse* response) {
    // Service authentication + capability gating. The interceptor made the
    // decision in one place; this returns it. See CallerContext::verdict —
    // a gRPC server interceptor cannot reject the RPC itself.
    if (auto denied = service_auth_guard(); !denied.ok()) return denied;

    (void)context;
    std::string resource_uid = canonical_uid(request->resource_uid());
    auto auth_context = request->auth();
    std::string tenant = get_tenant_from_auth_context(auth_context);
    std::string user = get_user_from_auth_context(auth_context);
    SERVER_LOG_DEBUG("GRPCService", "GetResourceAcls called for resource_uid: " + resource_uid);

    // Viewing a resource's ACL entries is a privileged operation (the ACL
    // editor), so require MANAGE_ACL — the same bit grant/revoke require.
    if (!validate_user_permissions(resource_uid, auth_context, static_cast<int>(Permission::MANAGE_ACL))) {
        response->set_success(false);
        response->set_error("User does not have permission to view ACLs");
        SERVER_LOG_ERROR("GRPCService", "GetResourceAcls failed: User " + user + " lacks MANAGE_ACL on " + resource_uid);
        return grpc::Status::OK;
    }

    auto tenant_context = tenant_manager_->get_tenant_context(tenant);
    if (!tenant_context || !tenant_context->db) {
        response->set_success(false);
        response->set_error("Tenant context not found or database unavailable");
        SERVER_LOG_ERROR("GRPCService", "GetResourceAcls failed: Tenant context not found for tenant: " + tenant);
        return grpc::Status::OK;
    }

    auto result = tenant_context->db->get_acls_for_resource(resource_uid, tenant);
    if (!result.success) {
        response->set_success(false);
        response->set_error(result.error);
        SERVER_LOG_ERROR("GRPCService", "GetResourceAcls failed: " + result.error);
        return grpc::Status::OK;
    }

    response->set_success(true);
    for (const auto& e : result.value) {
        auto* m = response->add_acls();
        m->set_principal(e.principal);
        m->set_type(e.type);
        m->set_permissions(e.permissions);
        m->set_effect(e.effect);
    }
    return grpc::Status::OK;
}

grpc::Status GRPCFileService::RevokePermission(grpc::ServerContext* context,
                                              const fileengine_rpc::RevokePermissionRequest* request,
                                              fileengine_rpc::RevokePermissionResponse* response) {
    // Service authentication + capability gating. The interceptor made the
    // decision in one place; this returns it. See CallerContext::verdict —
    // a gRPC server interceptor cannot reject the RPC itself.
    if (auto denied = service_auth_guard(); !denied.ok()) return denied;

    SERVER_LOG_DEBUG("GRPCService", "RevokePermission called for resource_uid: " + request->resource_uid() + " for principal " + request->principal());
    std::string resource_uid = canonical_uid(request->resource_uid());
    std::string principal = request->principal();
    // Mirror GrantPermission: "role:" prefix targets a role principal,
    // "claim:" targets a claim (ABAC) principal stored as bare "key=value".
    PrincipalType principal_type = PrincipalType::USER;
    if (principal.rfind("role:", 0) == 0) {
        principal_type = PrincipalType::ROLE;
        principal = principal.substr(5);
    } else if (principal.rfind("claim:", 0) == 0) {
        principal_type = PrincipalType::CLAIM;
        principal = principal.substr(6);
    } else if (principal == kEveryonePrincipal || principal == "other") {
        // The "everyone" group (legacy alias "other") targets the OTHER catch-all
        // principal — a rule that applies to every user regardless of identity
        // (e.g. a DENY READ to hide a resource from everyone). The principal
        // string is kept as-is; OTHER rules match by type, not by name.
        principal_type = PrincipalType::OTHER;
    }
    fileengine_rpc::Permission permission = request->permission();
    auto auth_context = request->auth();

    std::string tenant = get_tenant_from_auth_context(auth_context);
    std::string user = get_user_from_auth_context(auth_context);
    std::vector<std::string> roles = get_roles_from_auth_context(auth_context);

    // Revoking permissions requires MANAGE_ACL — see GrantPermission above.
    if (!validate_user_permissions(resource_uid, auth_context, static_cast<int>(Permission::MANAGE_ACL))) {
        response->set_success(false);
        response->set_error("User does not have permission to revoke permissions");
        SERVER_LOG_ERROR("GRPCService", "RevokePermission failed: User " + user + " does not have MANAGE_ACL on " + resource_uid);
        // A denied permission-change attempt is a security signal (§3) — record it.
        emit_permission_audit(tenant, "acl_revoke", AuditOutcome::Denied, user, roles,
                              resource_uid, principal, static_cast<int>(principal_type),
                              (request->effect() == fileengine_rpc::AclEffect::DENY ? "deny" : "allow"), 0);
        return grpc::Status::OK;
    }

    int converted_permissions;
    switch(permission) {
        case fileengine_rpc::Permission::READ:
            converted_permissions = static_cast<int>(fileengine::Permission::READ);
            break;
        case fileengine_rpc::Permission::WRITE:
            converted_permissions = static_cast<int>(fileengine::Permission::WRITE);
            break;
        case fileengine_rpc::Permission::DELETE:
            converted_permissions = static_cast<int>(fileengine::Permission::DELETE);
            break;
        case fileengine_rpc::Permission::LIST_DELETED:
            converted_permissions = static_cast<int>(fileengine::Permission::LIST_DELETED);
            break;
        case fileengine_rpc::Permission::UNDELETE:
            converted_permissions = static_cast<int>(fileengine::Permission::UNDELETE);
            break;
        case fileengine_rpc::Permission::VIEW_VERSIONS:
            converted_permissions = static_cast<int>(fileengine::Permission::VIEW_VERSIONS);
            break;
        case fileengine_rpc::Permission::RETRIEVE_BACK_VERSION:
            converted_permissions = static_cast<int>(fileengine::Permission::RETRIEVE_BACK_VERSION);
            break;
        case fileengine_rpc::Permission::RESTORE_TO_VERSION:
            converted_permissions = static_cast<int>(fileengine::Permission::RESTORE_TO_VERSION);
            break;
        case fileengine_rpc::Permission::EXECUTE:
            converted_permissions = static_cast<int>(fileengine::Permission::EXECUTE);
            break;
        case fileengine_rpc::Permission::MANAGE_ACL:
            converted_permissions = static_cast<int>(fileengine::Permission::MANAGE_ACL);
            break;
        case fileengine_rpc::Permission::ACL_INHERIT:
            converted_permissions = static_cast<int>(fileengine::Permission::ACL_INHERIT);
            break;
        case fileengine_rpc::Permission::CULL_VERSIONS:
            converted_permissions = static_cast<int>(fileengine::Permission::CULL_VERSIONS);
            break;
        case fileengine_rpc::Permission::ERASE:
            converted_permissions = static_cast<int>(fileengine::Permission::ERASE);
            break;
        default:
            converted_permissions = static_cast<int>(fileengine::Permission::READ);  // Default to read permission
            break;
    }

    if (request->permission_mask() != 0) {
        converted_permissions = request->permission_mask();
    }

    AclEffect rule_effect = (request->effect() == fileengine_rpc::AclEffect::DENY)
                                ? AclEffect::DENY : AclEffect::ALLOW;

    const char* effect_str = (rule_effect == AclEffect::DENY) ? "deny" : "allow";
    // Best-effort now, and deliberately so — this used to be a fail-closed
    // WRITE-AHEAD that refused the operation if the audit entry could not be
    // durably captured (usage_logging_and_auditing.md §6). That gate existed
    // because nothing else guaranteed a record. Something else does now.
    //
    // The accountability record below is strictly stronger: it commits in the
    // SAME TRANSACTION as the ACL change rather than durably-but-separately, it
    // cannot be turned off by configuration, and it lives in PostgreSQL rather
    // than a node-local WAL. Keeping the old gate on top of it would not add a
    // guarantee — it would only add a second way for the operation to fail, on a
    // path whose whole purpose is that permission changes are recorded.
    //
    // It was also close to vacuous already: with auditing unconfigured the sink
    // is a NullAuditSink that "pretends every entry is durable", so the gate
    // returned true and blocked nothing in the default deployment.
    //
    // The entry itself stays. It feeds cross-service correlation and the rules
    // engine, which the core-local record cannot do.
    // ONE event for the operation — see the note in GrantPermission.
    const char* audit_action = request->recursive() ? "acl_revoke_subtree" : "acl_revoke";
    emit_permission_audit(tenant, audit_action, AuditOutcome::Ok, user, roles,
                          resource_uid, principal, static_cast<int>(principal_type),
                          effect_str, converted_permissions);

    Result<void> result = Result<void>::ok();
    int nodes_affected = 0;
    if (request->recursive()) {
        auto sub = acl_manager_->revoke_permission_subtree(resource_uid, principal,
                                                           principal_type,
                                                           converted_permissions, tenant,
                                                           accountability_ctx(auth_context),
                                                           rule_effect);
        if (sub.success) {
            nodes_affected = sub.value;
        } else {
            result = Result<void>::err(sub.error);
        }
    } else {
        result = acl_manager_->revoke_permission(resource_uid, principal,
                                                 principal_type,
                                                 converted_permissions, tenant,
                                                 accountability_ctx(auth_context),
                                                 rule_effect);
        if (result.success) nodes_affected = 1;
    }

    response->set_success(result.success);
    response->set_nodes_affected(nodes_affected);
    if (!result.success) {
        response->set_error(result.error);
        SERVER_LOG_ERROR("GRPCService", "RevokePermission failed for resource_uid: " + resource_uid + " with error: " + result.error);
        emit_permission_audit(tenant, audit_action, AuditOutcome::Error, user, roles,
                              resource_uid, principal, static_cast<int>(principal_type),
                              effect_str, converted_permissions);
    } else {
        SERVER_LOG_INFO("GRPCService", "RevokePermission successful for resource_uid: " + resource_uid);
        // Data-governance event: a permission was revoked on this resource.
        filesystem_->publish_acl_change(tenant, resource_uid, principal, converted_permissions, user);
    }

    return grpc::Status::OK;
}

grpc::Status GRPCFileService::CheckPermission(grpc::ServerContext* context,
                                             const fileengine_rpc::CheckPermissionRequest* request,
                                             fileengine_rpc::CheckPermissionResponse* response) {
    // Service authentication + capability gating. The interceptor made the
    // decision in one place; this returns it. See CallerContext::verdict —
    // a gRPC server interceptor cannot reject the RPC itself.
    if (auto denied = service_auth_guard(); !denied.ok()) return denied;

    SERVER_LOG_DEBUG("GRPCService", "CheckPermission called for resource_uid: " + request->resource_uid() + " for user " + request->auth().user());
    std::string resource_uid = canonical_uid(request->resource_uid());
    fileengine_rpc::Permission required_permission = request->required_permission();
    auto auth_context = request->auth();

    std::string tenant = get_tenant_from_auth_context(auth_context);
    std::string user = get_user_from_auth_context(auth_context);
    std::vector<std::string> roles = get_roles_from_auth_context(auth_context);

    int required_permissions_int;
    switch(required_permission) {
        case fileengine_rpc::Permission::READ:
            required_permissions_int = static_cast<int>(fileengine::Permission::READ);
            break;
        case fileengine_rpc::Permission::WRITE:
            required_permissions_int = static_cast<int>(fileengine::Permission::WRITE);
            break;
        case fileengine_rpc::Permission::DELETE:
            required_permissions_int = static_cast<int>(fileengine::Permission::DELETE);
            break;
        case fileengine_rpc::Permission::LIST_DELETED:
            required_permissions_int = static_cast<int>(fileengine::Permission::LIST_DELETED);
            break;
        case fileengine_rpc::Permission::UNDELETE:
            required_permissions_int = static_cast<int>(fileengine::Permission::UNDELETE);
            break;
        case fileengine_rpc::Permission::VIEW_VERSIONS:
            required_permissions_int = static_cast<int>(fileengine::Permission::VIEW_VERSIONS);
            break;
        case fileengine_rpc::Permission::RETRIEVE_BACK_VERSION:
            required_permissions_int = static_cast<int>(fileengine::Permission::RETRIEVE_BACK_VERSION);
            break;
        case fileengine_rpc::Permission::RESTORE_TO_VERSION:
            required_permissions_int = static_cast<int>(fileengine::Permission::RESTORE_TO_VERSION);
            break;
        case fileengine_rpc::Permission::EXECUTE:
            required_permissions_int = static_cast<int>(fileengine::Permission::EXECUTE);
            break;
        case fileengine_rpc::Permission::MANAGE_ACL:
            required_permissions_int = static_cast<int>(fileengine::Permission::MANAGE_ACL);
            break;
        case fileengine_rpc::Permission::ACL_INHERIT:
            required_permissions_int = static_cast<int>(fileengine::Permission::ACL_INHERIT);
            break;
        case fileengine_rpc::Permission::CULL_VERSIONS:
            required_permissions_int = static_cast<int>(fileengine::Permission::CULL_VERSIONS);
            break;
        case fileengine_rpc::Permission::ERASE:
            required_permissions_int = static_cast<int>(fileengine::Permission::ERASE);
            break;
        default:
            // An unrecognised permission is answered NO, and loudly.
            //
            // This used to fall through to READ, which is how a missing ERASE
            // case shipped: a caller asking "may I erase?" was silently asked
            // "may I read?" and told yes. The SPA decides whether to OFFER
            // erasure from this answer, so every administrator saw the button
            // and every one of them got a 403 on pressing it.
            //
            // Downgrading an unknown question to the weakest permission is the
            // wrong direction for a security query in any case: a permission the
            // core does not recognise cannot be meaningfully checked, so it is
            // refused rather than approximated.
            SERVER_LOG_SECURITY("GRPCService",
                                "CheckPermission asked about an unrecognised permission (" +
                                std::to_string(static_cast<int>(required_permission)) +
                                ") for " + user + " on " + resource_uid + " — answering no");
            response->set_success(true);
            response->set_has_permission(false);
            return grpc::Status::OK;
            break;
    }

    std::map<std::string, std::string> claims = get_claims_from_auth_context(auth_context);
    auto result = acl_manager_->check_permission(resource_uid, user, roles,
                                                 required_permissions_int, tenant, claims);

    response->set_success(result.success);
    if (result.success) {
        response->set_has_permission(result.value);
        SERVER_LOG_INFO("GRPCService", "CheckPermission successful for resource_uid: " + resource_uid);
    } else {
        response->set_error(result.error);
        SERVER_LOG_ERROR("GRPCService", "CheckPermission failed for resource_uid: " + resource_uid + " with error: " + result.error);
    }

    return grpc::Status::OK;
}

grpc::Status GRPCFileService::GetEffectivePermissions(grpc::ServerContext* /*context*/,
                                             const fileengine_rpc::GetEffectivePermissionsRequest* request,
                                             fileengine_rpc::GetEffectivePermissionsResponse* response) {
    // Service authentication + capability gating. The interceptor made the
    // decision in one place; this returns it. See CallerContext::verdict —
    // a gRPC server interceptor cannot reject the RPC itself.
    if (auto denied = service_auth_guard(); !denied.ok()) return denied;

    std::string resource_uid = canonical_uid(request->resource_uid());
    auto auth_context = request->auth();
    std::string tenant = get_tenant_from_auth_context(auth_context);
    std::string user = get_user_from_auth_context(auth_context);
    std::vector<std::string> roles = get_roles_from_auth_context(auth_context);
    SERVER_LOG_DEBUG("GRPCService", "GetEffectivePermissions for resource_uid: " + resource_uid +
                     " user: " + user + " claims: " + std::to_string(auth_context.claims_size()));

    // Resolve the full effective permission set for this principal on the
    // resource, evaluating ACLs only (no read/list of the entity). The principal
    // is (user, roles, claims): claims feed CLAIM-type (ABAC) rule matching so an
    // external indexer gets the same decision the filesystem would enforce.
    std::map<std::string, std::string> claims = get_claims_from_auth_context(auth_context);
    auto result = acl_manager_->get_effective_permissions(resource_uid, user, roles, tenant, claims);
    if (!result.success) {
        response->set_success(false);
        response->set_error(result.error);
        SERVER_LOG_ERROR("GRPCService", "GetEffectivePermissions failed for " + resource_uid + ": " + result.error);
        return grpc::Status::OK;
    }

    int bits = result.value;
    response->set_success(true);
    response->set_permission_bits(bits);
    // Decompose the internal bit-flag mask into the wire Permission enum.
    auto add = [&](fileengine::Permission flag, fileengine_rpc::Permission p) {
        if (bits & static_cast<int>(flag)) response->add_permissions(p);
    };
    add(fileengine::Permission::READ, fileengine_rpc::READ);
    add(fileengine::Permission::WRITE, fileengine_rpc::WRITE);
    add(fileengine::Permission::DELETE, fileengine_rpc::DELETE);
    add(fileengine::Permission::LIST_DELETED, fileengine_rpc::LIST_DELETED);
    add(fileengine::Permission::UNDELETE, fileengine_rpc::UNDELETE);
    add(fileengine::Permission::VIEW_VERSIONS, fileengine_rpc::VIEW_VERSIONS);
    add(fileengine::Permission::RETRIEVE_BACK_VERSION, fileengine_rpc::RETRIEVE_BACK_VERSION);
    add(fileengine::Permission::RESTORE_TO_VERSION, fileengine_rpc::RESTORE_TO_VERSION);
    add(fileengine::Permission::EXECUTE, fileengine_rpc::EXECUTE);
    add(fileengine::Permission::MANAGE_ACL, fileengine_rpc::MANAGE_ACL);
    add(fileengine::Permission::ACL_INHERIT, fileengine_rpc::ACL_INHERIT);
    add(fileengine::Permission::CULL_VERSIONS, fileengine_rpc::CULL_VERSIONS);

    SERVER_LOG_INFO("GRPCService", "GetEffectivePermissions ok for " + resource_uid +
                    " bits=" + std::to_string(bits));
    return grpc::Status::OK;
}

// Streaming operations for large files
grpc::Status GRPCFileService::StreamFileUpload(grpc::ServerContext* context,
                                              grpc::ServerReader<fileengine_rpc::PutFileRequest>* reader,
                                              fileengine_rpc::PutFileResponse* response) {
    // Service authentication + capability gating. The interceptor made the
    // decision in one place; this returns it. See CallerContext::verdict —
    // a gRPC server interceptor cannot reject the RPC itself.
    if (auto denied = service_auth_guard(); !denied.ok()) return denied;

    SERVER_LOG_DEBUG("GRPCService", "StreamFileUpload called");
    // Check if server is in read-only mode
    if (is_server_in_readonly_mode()) {
        response->set_success(false);
        response->set_error("Server is in read-only mode due to database disconnection");
        SERVER_LOG_ERROR("GRPCService", "StreamFileUpload failed: Server is in read-only mode");
        return grpc::Status::OK;
    }

    // Read the first message for the target uid + auth (the data field, if any,
    // is the first body chunk). Subsequent messages carry only data.
    fileengine_rpc::PutFileRequest first;
    if (!reader->Read(&first)) {
        response->set_success(false);
        response->set_error("No file data received");
        SERVER_LOG_ERROR("GRPCService", "StreamFileUpload failed: No file data received");
        return grpc::Status::OK;
    }
    // The interceptor checks requests that arrive with the call; this one's
    // messages are read here, so the tenant-name rule is applied here.
    if (auto bad = check_request_tenants(first); !bad.ok()) return bad;
    const std::string file_uid = first.uid();
    const fileengine_rpc::AuthenticationContext auth_context = first.auth();
    if (file_uid.empty()) {
        response->set_success(false);
        response->set_error("No file data received");
        SERVER_LOG_ERROR("GRPCService", "StreamFileUpload failed: missing uid");
        return grpc::Status::OK;
    }

    const std::string tenant = get_tenant_from_auth_context(auth_context);
    const std::string user = get_user_from_auth_context(auth_context);
    const std::vector<std::string> roles = get_roles_from_auth_context(auth_context);

    // Pull body chunks straight from the gRPC stream into the streaming writer —
    // the whole file is never assembled in memory. The first chunk is the data
    // already read above; the rest come from successive Read() calls.
    bool first_pending = true;
    fileengine_rpc::PutFileRequest msg;
    auto next_chunk = [&](std::vector<uint8_t>& out) -> bool {
        out.clear();
        if (first_pending) {
            first_pending = false;
            const std::string& d = first.data();
            out.assign(d.begin(), d.end());
            return true;
        }
        if (!reader->Read(&msg)) {
            // Read() is false both when the client finished (WritesDone) and
            // when it went away. Only the first is an ending. Treating a
            // cancelled or broken stream as complete used to commit whatever
            // had arrived as the file's new CURRENT version — a closed browser
            // tab could replace a good file with its first few megabytes.
            if (context->IsCancelled()) throw std::runtime_error("upload cancelled by the client");
            return false;
        }
        const std::string& d = msg.data();
        out.assign(d.begin(), d.end());
        return true;
    };

    auto result = filesystem_->put_stream(file_uid, next_chunk, user, roles, tenant);
    response->set_success(result.success);
    if (!result.success) {
        response->set_error(result.error);
        SERVER_LOG_ERROR("GRPCService", "StreamFileUpload failed for uid: " + file_uid + " with error: " + result.error);
    } else {
        SERVER_LOG_INFO("GRPCService", "StreamFileUpload successful for uid: " + file_uid);
    }
    emit_mutate_audit(tenant, "write", result.success ? AuditOutcome::Ok : AuditOutcome::Error,
                      user, roles, file_uid, AuditTargetType::File);
    return grpc::Status::OK;
}

grpc::Status GRPCFileService::StreamFileDownload(grpc::ServerContext* context,
                                                const fileengine_rpc::GetFileRequest* request,
                                                grpc::ServerWriter<fileengine_rpc::GetFileResponse>* writer) {
    // Service authentication + capability gating. The interceptor made the
    // decision in one place; this returns it. See CallerContext::verdict —
    // a gRPC server interceptor cannot reject the RPC itself.
    if (auto denied = service_auth_guard(); !denied.ok()) return denied;

    SERVER_LOG_DEBUG("GRPCService", "StreamFileDownload called for uid: " + request->uid());
    std::string file_uid = canonical_uid(request->uid());
    auto auth_context = request->auth();

    std::string tenant = get_tenant_from_auth_context(auth_context);
    std::string user = get_user_from_auth_context(auth_context);
    std::vector<std::string> roles = get_roles_from_auth_context(auth_context);

    // Stream plaintext chunks straight from storage to the client — the whole
    // file is never assembled in memory (get_stream re-validates READ access and
    // handles decrypt/decompress + S3 restore). Each chunk is written as it is
    // produced; a Write() failure (client disconnect) aborts early.
    //
    // GetFileRequest has always carried an optional version_timestamp; this
    // honours it. Previously it was accepted and silently ignored, so a caller
    // asking to stream a past version got the current one — and anything
    // wanting an older version had to fall back to the unary GetVersion, which
    // is capped by the message limit.
    // SR-10 - SR-13. offset 0 + length 0 is the whole file, so a client that
    // never sets the fields gets exactly today's behaviour (SR-21).
    const int64_t req_offset = request->offset();
    const int64_t req_length = request->length();

    // The range metadata rides on the FIRST frame only (SR-12). It cannot be
    // known before the read starts — total_size comes from the version row and
    // range_method from how the read was satisfied — so the first frame is
    // emitted lazily, once there is something to report alongside it.
    FileSystem::RangeReport report;
    bool first_frame_sent = false;

    auto result = filesystem_->get_range(
        file_uid, req_offset, req_length,
        [&](const uint8_t* p, size_t n) -> bool {
            fileengine_rpc::GetFileResponse response;
            response.set_success(true);
            response.set_data(std::string(reinterpret_cast<const char*>(p), n));
            if (!first_frame_sent) {
                response.set_total_size(report.total_size);
                response.set_range_start(report.range_start);
                response.set_range_length(report.range_length);
                response.set_ranged(report.ranged);
                response.set_range_method(report.range_method);
                first_frame_sent = true;
            }
            return writer->Write(response);
        },
        user, roles, tenant, request->version_timestamp(), &report);

    if (result.success && !first_frame_sent) {
        // Nothing to send — an empty file, or a window that starts at or past
        // the end. The metadata is still owed: without a total a door cannot
        // answer 416 `bytes */total` and fell back to "200, empty body".
        fileengine_rpc::GetFileResponse response;
        response.set_success(true);
        response.set_total_size(report.total_size);
        response.set_range_start(report.range_start);
        response.set_range_length(0);
        response.set_ranged(report.ranged);
        response.set_range_method(report.range_method);
        first_frame_sent = true;
        writer->Write(response);
    }
    if (result.success) {
        SERVER_LOG_INFO("GRPCService", "StreamFileDownload successful for uid: " + file_uid);
    } else {
        // Emit an error frame. NOTE: with GCM the auth tag trails the ciphertext,
        // so a tag failure can surface only after some chunks were already sent;
        // the client treats a success=false frame as "discard what was received".
        fileengine_rpc::GetFileResponse response;
        response.set_success(false);
        response.set_error(result.error);
        writer->Write(response);
        SERVER_LOG_ERROR("GRPCService", "StreamFileDownload failed for uid: " + file_uid + " with error: " + result.error);
    }

    // SR-20: a ranged read records WHAT WAS READ and whether those bytes were
    // covered by a verified tag. Today the log cannot tell "read the whole
    // document" from "read 4 KB of it", and for a departed-employee review that
    // is precisely the distinction that matters.
    //
    // One event per RPC, never per frame: a scrubbing media player would
    // otherwise flood a hash-chained log.
    const std::string action = report.ranged ? "download_range" : "download_stream";
    emit_access_audit(tenant, action, result.success ? AuditOutcome::Ok : AuditOutcome::Error,
                      user, roles, file_uid, AuditTargetType::File);
    return grpc::Status::OK;
}

// Administrative operations
grpc::Status GRPCFileService::GetTenantState(grpc::ServerContext* /*context*/,
                                            const fileengine_rpc::TenantStateRequest* request,
                                            fileengine_rpc::TenantStateResponse* response) {
    // The doors' login check (§3.4c). Deliberately plain: a read of the global
    // registry, no side effects, and no authorization beyond the service
    // capability the interceptor already required.
    //
    // NOT gated on the END USER's roles, and that is not an oversight. A door
    // asks this BEFORE it has decided whether to admit anybody — that is the
    // whole point of a login check — so requiring a resolved user would make the
    // question unanswerable at the moment it needs answering.
    const std::string tenant = request->tenant();
    if (tenant.empty()) {
        response->set_success(false);
        response->set_error("tenant is required");
        return grpc::Status::OK;
    }

    auto db = tenant_manager_ ? tenant_manager_->shared_database() : nullptr;
    if (!db) {
        // FAIL CLOSED at the source too. The door refuses on any error, but
        // saying success=false rather than inventing a state means the door
        // reports "could not determine" instead of "suspended" — different
        // operator responses (§3.4c property 1 and property 4).
        response->set_success(false);
        response->set_error("tenant registry unavailable");
        SERVER_LOG_ERROR("GRPCService::GetTenantState",
                         "No database available to read tenant state for '" + tenant + "'");
        return grpc::Status::OK;
    }

    auto rec = db->get_tenant_state(tenant);
    if (!rec.success) {
        response->set_success(false);
        response->set_error(rec.error);
        SERVER_LOG_ERROR("GRPCService::GetTenantState",
                         "Failed to read tenant state for '" + tenant + "': " + rec.error);
        return grpc::Status::OK;
    }

    response->set_success(true);
    if (!rec.value.has_value()) {
        // No registry row. Distinct from suspended: "no such tenant" and
        // "suspended" need different operator responses, and a door that
        // conflates them tells the wrong story to the person on the phone.
        response->set_found(false);
        response->set_admits(false);
        return grpc::Status::OK;
    }

    const auto& st = *rec.value;
    response->set_found(true);
    response->set_state(tenant_state_name(st.state));
    response->set_state_since(st.state_since);
    response->set_state_by(st.state_by);
    response->set_state_note(st.note);
    // Advisory. The door applies its own shared policy and refuses on
    // disagreement; this is here so the core is not the only thing that knows
    // the rule, and so a mismatch is detectable rather than invisible.
    response->set_admits(tenant_state_admits(st.state));
    return grpc::Status::OK;
}

grpc::Status GRPCFileService::GetStorageUsage(grpc::ServerContext* context,
                                            const fileengine_rpc::StorageUsageRequest* request,
                                            fileengine_rpc::StorageUsageResponse* response) {
    // Service authentication + capability gating. The interceptor made the
    // decision in one place; this returns it. See CallerContext::verdict —
    // a gRPC server interceptor cannot reject the RPC itself.
    if (auto denied = service_auth_guard(); !denied.ok()) return denied;

    SERVER_LOG_DEBUG("GRPCService", "GetStorageUsage called for tenant: " + request->tenant());
    auto auth_context = request->auth();
    std::string tenant = request->tenant().empty() ? "default" : request->tenant();

    try {
        if (storage_tracker_) {
            // Storage usage reports the status of the NODE / filesystem the files
            // are cached on — it is host-level, not tenant-scoped.
            fileengine::StorageUsage usage = storage_tracker_->get_node_usage();

            response->set_success(true);
            response->set_error("");
            response->set_total_space(usage.total_space_bytes);
            response->set_used_space(usage.used_space_bytes);
            response->set_available_space(usage.available_space_bytes);
            response->set_usage_percentage(usage.usage_percentage);
        } else {
            // No tracker: say so. This used to invent 1 GB / 50%, which a page
            // then showed as if it had been measured.
            response->set_success(false);
            response->set_error("storage tracking is not available on this node");
            return grpc::Status::OK;
        }

        SERVER_LOG_INFO("GRPCService", "GetStorageUsage successful for tenant: " + tenant);
    } catch (const std::exception& e) {
        SERVER_LOG_ERROR("GRPCService", "GetStorageUsage failed: " + std::string(e.what()));
        response->set_success(false);
        response->set_error("Failed to get storage usage: " + std::string(e.what()));
        return grpc::Status(grpc::StatusCode::INTERNAL, e.what());
    }

    return grpc::Status::OK;
}

grpc::Status GRPCFileService::GetTenantStorage(grpc::ServerContext* /*context*/,
                                             const fileengine_rpc::TenantStorageRequest* request,
                                             fileengine_rpc::TenantStorageResponse* response) {
    if (auto denied = service_auth_guard(); !denied.ok()) return denied;

    // The tenant is the caller's own, from the authenticated context. A request
    // naming another tenant is refused rather than quietly answered for the
    // caller's: the figures are the caller's business only.
    const std::string tenant = get_tenant_from_auth_context(request->auth());
    if (!request->tenant().empty() && request->tenant() != tenant) {
        response->set_success(false);
        response->set_error("tenant does not match the caller");
        return grpc::Status(grpc::StatusCode::PERMISSION_DENIED, "tenant does not match the caller");
    }

    const std::int64_t now = static_cast<std::int64_t>(std::time(nullptr));
    {
        std::lock_guard<std::mutex> lock(tenant_storage_mu_);
        auto it = tenant_storage_cache_.find(tenant);
        if (it != tenant_storage_cache_.end() &&
            now - it->second.measured_at() < kTenantStorageCacheSeconds) {
            *response = it->second;
            return grpc::Status::OK;
        }
    }

    auto tenant_context = tenant_manager_->get_tenant_context(tenant);
    auto* db = tenant_context ? dynamic_cast<Database*>(tenant_context->db.get()) : nullptr;
    if (!db) {
        response->set_success(false);
        response->set_error("Tenant context not found or database unavailable");
        return grpc::Status::OK;
    }
    auto r = db->tenant_storage_summary(tenant);
    if (!r.success) {
        SERVER_LOG_ERROR("GRPCService", "GetTenantStorage failed for " + tenant + ": " + r.error);
        response->set_success(false);
        response->set_error(r.error);
        return grpc::Status::OK;
    }
    auto fill = [](fileengine_rpc::TenantStorageClass* out, const Database::TenantStorageClass& c) {
        out->set_bytes(c.bytes);
        out->set_files(c.files);
        out->set_versions(c.versions);
    };
    response->set_success(true);
    fill(response->mutable_active(), r.value.active);
    fill(response->mutable_deleted(), r.value.deleted);
    fill(response->mutable_renditions(), r.value.renditions);
    response->set_measured_at(now);

    std::lock_guard<std::mutex> lock(tenant_storage_mu_);
    tenant_storage_cache_[tenant] = *response;
    return grpc::Status::OK;
}

grpc::Status GRPCFileService::PurgeOldVersions(grpc::ServerContext* context,
                                              const fileengine_rpc::PurgeOldVersionsRequest* request,
                                              fileengine_rpc::PurgeOldVersionsResponse* response) {
    // Service authentication + capability gating. The interceptor made the
    // decision in one place; this returns it. See CallerContext::verdict —
    // a gRPC server interceptor cannot reject the RPC itself.
    if (auto denied = service_auth_guard(); !denied.ok()) return denied;

    SERVER_LOG_DEBUG("GRPCService", "PurgeOldVersions called for uid: " + request->uid());
    std::string file_uid = canonical_uid(request->uid());
    int keep_count = request->keep_count();
    auto auth_context = request->auth();

    std::string tenant = get_tenant_from_auth_context(auth_context);
    std::string user = get_user_from_auth_context(auth_context);
    std::vector<std::string> roles = get_roles_from_auth_context(auth_context);

    // Purging old versions permanently destroys data, so it requires the
    // dedicated CULL_VERSIONS permission — WRITE is deliberately insufficient.
    // This permission is never granted by default and must be granted
    // explicitly. system_admin bypass is applied inside check_permission.
    if (!validate_user_permissions(file_uid, auth_context, static_cast<int>(Permission::CULL_VERSIONS))) {
        response->set_success(false);
        response->set_error("User does not have permission to purge old versions (requires CULL_VERSIONS)");
        SERVER_LOG_ERROR("GRPCService", "PurgeOldVersions failed: User " + user + " lacks CULL_VERSIONS to purge old versions for " + file_uid);
        emit_mutate_audit(tenant, "cull_versions", AuditOutcome::Denied, user, roles, file_uid, AuditTargetType::File,
                          nlohmann::json({{"keep_count", keep_count}}).dump());
        return grpc::Status::OK;
    }

    auto result = filesystem_->purge_old_versions(file_uid, keep_count, user, roles, tenant);

    response->set_success(result.success);
    if (!result.success) {
        response->set_error(result.error);
        SERVER_LOG_ERROR("GRPCService", "PurgeOldVersions failed for uid: " + file_uid + " with error: " + result.error);
    } else {
        SERVER_LOG_INFO("GRPCService", "PurgeOldVersions successful for uid: " + file_uid + " (keep_count=" + std::to_string(keep_count) + ")");
    }

    emit_mutate_audit(tenant, "cull_versions", result.success ? AuditOutcome::Ok : AuditOutcome::Error,
                      user, roles, file_uid, AuditTargetType::File,
                      nlohmann::json({{"keep_count", keep_count}}).dump());
    return grpc::Status::OK;
}

// ── Erasure (§5.4) ─────────────────────────────────────────────────────────

grpc::Status GRPCFileService::EraseFile(grpc::ServerContext* context,
                                        const fileengine_rpc::EraseFileRequest* request,
                                        fileengine_rpc::EraseFileResponse* response) {
    if (auto denied = service_auth_guard(); !denied.ok()) return denied;
    (void)context;

    const std::string file_uid = canonical_uid(request->uid());
    auto auth_context = request->auth();
    const std::string tenant = get_tenant_from_auth_context(auth_context);
    const std::string user   = get_user_from_auth_context(auth_context);
    const auto roles         = get_roles_from_auth_context(auth_context);

    // ERASE, and only ERASE. Unlike every other permission this one is NOT
    // conferred by the tenant_admin bypass (§5.4.9): tenant_admin maps from a
    // tenant's `administrators` LDAP group, an ordinary operational population,
    // and a blanket bypass would mean every tenant administrator silently held
    // the strongest destroy-data permission on the platform. It has to be
    // granted, which is what makes holding it a deliberate, recorded act.
    if (!validate_user_permissions(file_uid, auth_context, static_cast<int>(Permission::ERASE))) {
        response->set_success(false);
        response->set_error("User does not have permission to erase this file (requires ERASE)");
        SERVER_LOG_ERROR("GRPCService", "EraseFile denied: " + user + " lacks ERASE for " + file_uid);
        emit_mutate_audit(tenant, "erase", AuditOutcome::Denied, user, roles, file_uid,
                          AuditTargetType::File, "{}");
        return grpc::Status::OK;
    }

    auto result = filesystem_->erase_file(file_uid, request->reason(), request->retain_name(),
                                          user, roles, tenant);
    response->set_success(result.success);
    if (!result.success) {
        response->set_error(result.error);
        SERVER_LOG_ERROR("GRPCService", "EraseFile failed for " + file_uid + ": " + result.error);
        emit_mutate_audit(tenant, "erase", AuditOutcome::Error, user, roles, file_uid,
                          AuditTargetType::File, "{}");
        return grpc::Status::OK;
    }

    response->set_erasure_id(result.value.erasure_id);
    // INITIATED unless there was nobody to wait for. Reporting COMPLETE here
    // when participants are outstanding would be the false compliance claim the
    // whole design exists to avoid — the core's copy is gone, but the extracted
    // text and embeddings are not, yet.
    response->set_state(result.value.complete ? fileengine_rpc::ERASURE_COMPLETE
                                              : fileengine_rpc::ERASURE_INITIATED);
    for (const auto& p : result.value.awaiting) response->add_awaiting(p);
    for (const auto& id : result.value.erasure_ids) response->add_erasure_ids(id);

    SERVER_LOG_INFO("GRPCService", "EraseFile " + file_uid + " -> erasure " + result.value.erasure_id +
                    " (erasures=" + std::to_string(result.value.erasure_ids.size()) +
                    ", versions=" + std::to_string(result.value.versions_destroyed) +
                    ", renditions=" + std::to_string(result.value.renditions_destroyed) +
                    ", awaiting=" + std::to_string(result.value.awaiting.size()) + ")");
    emit_mutate_audit(tenant, "erase", AuditOutcome::Ok, user, roles, file_uid, AuditTargetType::File,
                      nlohmann::json({{"erasure_id", result.value.erasure_id},
                                      {"versions_destroyed", result.value.versions_destroyed},
                                      {"renditions_destroyed", result.value.renditions_destroyed},
                                      {"name_retained", request->retain_name()}}).dump());
    return grpc::Status::OK;
}

grpc::Status GRPCFileService::ListPendingErasures(
        grpc::ServerContext* context,
        const fileengine_rpc::ListPendingErasuresRequest* request,
        fileengine_rpc::ListPendingErasuresResponse* response) {
    if (auto denied = service_auth_guard(); !denied.ok()) return denied;
    (void)context;

    auto auth_context = request->auth();
    const std::string tenant = get_tenant_from_auth_context(auth_context);
    const std::string participant = request->participant();
    if (participant.empty()) {
        response->set_success(false);
        response->set_error("participant is required");
        return grpc::Status::OK;
    }

    // all_tenants sweeps every tenant; the per-row tenant is what the consumer
    // must acknowledge with.
    auto result = filesystem_->list_pending_erasures(
        participant, request->limit(), request->all_tenants() ? std::string() : tenant);
    response->set_success(result.success);
    if (!result.success) {
        response->set_error(result.error);
        return grpc::Status::OK;
    }
    for (const auto& row : result.value) {
        auto* e = response->add_erasures();
        e->set_erasure_id(row.erasure_id);
        e->set_uid(row.file_uid);
        e->set_tenant(row.tenant.empty() ? tenant : row.tenant);
        e->set_initiated_at(row.initiated_at);
    }
    return grpc::Status::OK;
}

grpc::Status GRPCFileService::AcknowledgeErasure(
        grpc::ServerContext* context,
        const fileengine_rpc::AcknowledgeErasureRequest* request,
        fileengine_rpc::AcknowledgeErasureResponse* response) {
    if (auto denied = service_auth_guard(); !denied.ok()) return denied;
    (void)context;

    auto auth_context = request->auth();
    const std::string tenant = get_tenant_from_auth_context(auth_context);
    const std::string user   = get_user_from_auth_context(auth_context);
    const auto roles         = get_roles_from_auth_context(auth_context);
    if (request->participant().empty()) {
        response->set_success(false);
        response->set_error("participant is required");
        return grpc::Status::OK;
    }

    auto result = filesystem_->acknowledge_erasure(request->erasure_id(), request->participant(),
                                                   request->complied(), request->detail(),
                                                   user, roles, tenant);
    response->set_success(result.success);
    if (!result.success) {
        response->set_error(result.error);
        return grpc::Status::OK;
    }
    const auto& st = result.value;
    response->set_state(st.state == "complete" ? fileengine_rpc::ERASURE_COMPLETE
                        : st.state == "failed" ? fileengine_rpc::ERASURE_FAILED
                                               : fileengine_rpc::ERASURE_INITIATED);
    SERVER_LOG_INFO("GRPCService", "AcknowledgeErasure " + request->erasure_id() + " by " +
                    request->participant() + " complied=" + (request->complied() ? "yes" : "no") +
                    " -> " + st.state);
    return grpc::Status::OK;
}

grpc::Status GRPCFileService::GetErasureStatus(
        grpc::ServerContext* context,
        const fileengine_rpc::GetErasureStatusRequest* request,
        fileengine_rpc::GetErasureStatusResponse* response) {
    if (auto denied = service_auth_guard(); !denied.ok()) return denied;
    (void)context;

    auto auth_context = request->auth();
    const std::string tenant = get_tenant_from_auth_context(auth_context);

    auto result = filesystem_->get_erasure_status(request->erasure_id(), tenant);
    response->set_success(result.success);
    if (!result.success) {
        response->set_error(result.error);
        return grpc::Status::OK;
    }
    const auto& st = result.value;
    response->set_uid(st.file_uid);
    response->set_tenant(tenant);
    response->set_state(st.state == "complete" ? fileengine_rpc::ERASURE_COMPLETE
                        : st.state == "failed" ? fileengine_rpc::ERASURE_FAILED
                                               : fileengine_rpc::ERASURE_INITIATED);
    response->set_initiated_at(st.initiated_at);
    response->set_completed_at(st.completed_at);
    response->set_actor(st.actor);
    response->set_reason(st.reason);
    for (const auto& a : st.acks) {
        auto* ack = response->add_acks();
        ack->set_participant(a.participant);
        ack->set_acked_at(a.acked_at);
        ack->set_complied(a.complied);
        ack->set_detail(a.detail);
    }
    for (const auto& p : st.awaiting) response->add_awaiting(p);
    return grpc::Status::OK;
}

grpc::Status GRPCFileService::ListAccountabilityRecords(
        grpc::ServerContext* context,
        const fileengine_rpc::ListAccountabilityRecordsRequest* request,
        fileengine_rpc::ListAccountabilityRecordsResponse* response) {
    // Service authentication + capability gating. The interceptor made the
    // decision in one place; this returns it. See CallerContext::verdict —
    // a gRPC server interceptor cannot reject the RPC itself.
    if (auto denied = service_auth_guard(); !denied.ok()) return denied;

    (void)context;
    auto auth_context = request->auth();
    const std::string caller = get_user_from_auth_context(auth_context);
    const std::vector<std::string> caller_roles = get_roles_from_auth_context(auth_context);
    // NOTE: read the requested tenant from the REQUEST, not from the caller's
    // auth context. The consumer is one service polling every tenant's chain in
    // turn, so its own auth context names one tenant while it asks about
    // another. get_tenant_from_auth_context is still called for its side effect
    // of stashing source_addr for the audit trail.
    (void)get_tenant_from_auth_context(auth_context);
    const std::string tenant = request->tenant().empty() ? std::string("default")
                                                          : request->tenant();

    const bool is_reader = std::find(caller_roles.begin(), caller_roles.end(),
                                     kAccountabilityReaderRole) != caller_roles.end();
    const bool is_system_admin = std::find(caller_roles.begin(), caller_roles.end(),
                                           kSystemAdminRole) != caller_roles.end();

    // Gated on a dedicated role, not on ordinary gRPC reachability (§4.3.1).
    // Everything inside the boundary is trusted; that is not a reason to let
    // everything inside it read the security log.
    if (!is_reader && !is_system_admin) {
        response->set_success(false);
        response->set_error("Reading accountability records requires the "
                            + std::string(kAccountabilityReaderRole) + " role");
        // Someone reached the security log's door without the key. That is a
        // security event whether it is a misconfiguration or a probe, and it
        // must not be suppressible by log level.
        SERVER_LOG_SECURITY("GRPCService",
                            "Accountability read DENIED — user=" + caller + " tenant=" + tenant +
                            " lacks " + std::string(kAccountabilityReaderRole));
        // A denied attempt to read the security log is itself a security signal.
        emit_permission_audit(tenant, "accountability_read", AuditOutcome::Denied, caller,
                              caller_roles, /*resource_uid=*/"", /*principal=*/caller,
                              /*principal_type=*/0, "allow", 0);
        return grpc::Status::OK;
    }

    // The global (tenant-lifecycle) chain is readable by the SAME dedicated
    // role, not by system_admin alone.
    //
    // An earlier version restricted it to system_admin on the theory that a
    // cross-tenant chain is a strictly higher grant. That was wrong twice over.
    // It bought nothing — the reader role already permits asking for any tenant
    // by name, so iterating tenants was never blocked — and it broke the one
    // consumer the endpoint exists for: audit_service has to drain the global
    // chain to see tenant deletions, without which it polls vanished schemas
    // forever and retains history the platform believes it destroyed (§7.3).
    //
    // What the chain actually holds is also the least sensitive thing in the
    // system: that a tenant was created or destroyed, by whom, when. No tenant
    // contents ever reach it.
    const bool is_global = (request->tenant() == kGlobalChainKey);

    auto tenant_context = tenant_manager_->get_tenant_context(is_global ? "default" : tenant);
    if (!tenant_context || !tenant_context->db) {
        response->set_success(false);
        response->set_error("Tenant context not found or database unavailable");
        return grpc::Status::OK;
    }

    bool has_more = false;
    auto records = tenant_context->db->list_accountability_records(
        is_global ? std::string(kGlobalChainKey) : tenant,
        request->newer_than_ts_micros(), request->limit(), has_more);
    if (!records.success) {
        response->set_success(false);
        response->set_error(records.error);
        // Not necessarily tampering, but the consumer cannot verify what it
        // cannot read, and a chain that stops being readable stops being
        // evidence. Loud, and on the unsuppressable channel.
        SERVER_LOG_SECURITY("GRPCService", "Accountability read FAILED for tenant " + tenant +
                                           ": " + records.error);
        return grpc::Status::OK;
    }

    for (const auto& r : records.value) {
        auto* out = response->add_records();
        out->set_seq(r.seq);
        out->set_ts_micros(r.ts_micros);
        out->set_ts(r.ts_iso);
        out->set_actor(r.record.ctx.actor);
        for (const auto& role : r.record.ctx.actor_roles) out->add_actor_roles(role);
        out->set_source_iface(r.record.ctx.source_iface);
        out->set_source_addr(r.record.ctx.source_addr);
        out->set_category(to_string(r.record.category));
        out->set_action(r.record.action);
        out->set_target_uid(r.record.target_uid);
        out->set_target_type(r.record.target_type);
        out->set_principal(r.record.principal);
        // Canonical JSON, not a re-serialization: the consumer hashes these bytes.
        out->set_detail(r.record.detail.empty() ? std::string("{}")
                                                : r.record.detail.canonical_json());
        out->set_prev_hash(std::string(r.prev_hash.begin(), r.prev_hash.end()));
        out->set_hash(std::string(r.hash.begin(), r.hash.end()));
        out->set_global_tenant(r.record.global_tenant);
    }
    response->set_has_more(has_more);

    // The head position, so a consumer can distinguish "nothing new" from
    // "I am reading state that has not caught up" (§4.3). Best-effort: a failure
    // here leaves head_seq at 0, which the consumer reads as "unknown" rather
    // than as an assertion, so it never manufactures a false staleness alarm.
    if (auto* db = dynamic_cast<Database*>(tenant_context->db.get())) {
        auto head = db->accountability_head_seq(is_global ? std::string(kGlobalChainKey) : tenant);
        if (head.success) response->set_head_seq(head.value);
    }

    response->set_success(true);
    return grpc::Status::OK;
}

grpc::Status GRPCFileService::TriggerSync(grpc::ServerContext* /*context*/,
                                         const fileengine_rpc::TriggerSyncRequest* /*request*/,
                                         fileengine_rpc::TriggerSyncResponse* response) {
    if (auto denied = service_auth_guard(); !denied.ok()) return denied;
    // Retired (F3). It never did anything: it answered success and started no
    // work. The object-store sync loop already runs for every tenant on its own
    // interval, and a real per-tenant trigger would let any tenant cause bucket
    // scans for all of them. Sync health is in the core's metrics.
    response->set_success(false);
    response->set_error("TriggerSync is retired: object-store sync runs automatically");
    return grpc::Status(grpc::StatusCode::UNIMPLEMENTED,
                        "TriggerSync is retired: object-store sync runs automatically");
}

// Role management.
//
// Role membership lives in the directory (LDAP), written by ldap_manager and
// read by every door per request; nothing reads this table's membership back
// (AclManager unions it with the request's roles, and it is empty). So the four
// write RPCs used to answer success for a change that never took effect. They
// now refuse with FAILED_PRECONDITION unless FILEENGINE_ROLE_TABLE_WRITES is
// set, which only a directory-less test deployment should do: there the table
// IS the role source, and the writes keep their accountability records and
// role.* events.
grpc::Status GRPCFileService::role_table_write(
        const char* rpc, const fileengine_rpc::AuthenticationContext& auth_context,
        const std::function<Result<void>(RoleManager&, const std::string& tenant,
                                         const AccountabilityContext&)>& op,
        const std::function<void(const std::string& tenant, const std::string& actor)>& on_success,
        bool* success, std::string* error) {
    // Service authentication + capability gating. The interceptor made the
    // decision in one place; this returns it. See CallerContext::verdict —
    // a gRPC server interceptor cannot reject the RPC itself.
    if (auto denied = service_auth_guard(); !denied.ok()) return denied;

    *success = false;
    if (!role_table_writes_) {
        *error = kRoleWritesInDirectory;
        return grpc::Status(grpc::StatusCode::FAILED_PRECONDITION, kRoleWritesInDirectory);
    }

    const std::string tenant = get_tenant_from_auth_context(auth_context);
    auto tenant_context = tenant_manager_->get_tenant_context(tenant);
    if (!tenant_context || !tenant_context->db) {
        *error = "Tenant context not found or database unavailable";
        SERVER_LOG_ERROR("GRPCService", std::string(rpc) + " failed: tenant context not found for tenant: " + tenant);
        return grpc::Status::OK;
    }

    RoleManager role_manager(tenant_context->db);
    auto result = op(role_manager, tenant, accountability_ctx(auth_context));
    *success = result.success;
    if (!result.success) {
        *error = result.error;
        SERVER_LOG_ERROR("GRPCService", std::string(rpc) + " failed: " + result.error);
    } else if (on_success) {
        on_success(tenant, get_user_from_auth_context(auth_context));
    }
    return grpc::Status::OK;
}

// Write a role_table_write outcome into any of the four response types.
template <typename Resp>
static grpc::Status finish_role_write(Resp* response, bool success, const std::string& error,
                                      grpc::Status status) {
    response->set_success(success);
    if (!success) response->set_error(error);
    return status;
}

grpc::Status GRPCFileService::CreateRole(grpc::ServerContext*,
                                         const fileengine_rpc::CreateRoleRequest* request,
                                         fileengine_rpc::CreateRoleResponse* response) {
    bool ok; std::string err;
    auto st = role_table_write("CreateRole", request->auth(),
        [&](RoleManager& rm, const std::string& tenant, const AccountabilityContext& ctx) {
            return rm.create_role(request->role(), tenant, ctx);
        }, nullptr, &ok, &err);
    return finish_role_write(response, ok, err, st);
}

grpc::Status GRPCFileService::DeleteRole(grpc::ServerContext*,
                                         const fileengine_rpc::DeleteRoleRequest* request,
                                         fileengine_rpc::DeleteRoleResponse* response) {
    bool ok; std::string err;
    auto st = role_table_write("DeleteRole", request->auth(),
        [&](RoleManager& rm, const std::string& tenant, const AccountabilityContext& ctx) {
            return rm.delete_role(request->role(), tenant, ctx);
        },
        // Data-governance event: deleting a role revokes its grants from all members.
        [&](const std::string& tenant, const std::string& actor) {
            filesystem_->publish_role_change(tenant, FileEventType::RoleDeleted,
                                             request->role(), "", actor);
        }, &ok, &err);
    return finish_role_write(response, ok, err, st);
}

grpc::Status GRPCFileService::AssignUserToRole(grpc::ServerContext*,
                                               const fileengine_rpc::AssignUserToRoleRequest* request,
                                               fileengine_rpc::AssignUserToRoleResponse* response) {
    bool ok; std::string err;
    auto st = role_table_write("AssignUserToRole", request->auth(),
        [&](RoleManager& rm, const std::string& tenant, const AccountabilityContext& ctx) {
            return rm.assign_user_to_role(request->user(), request->role(), tenant, ctx);
        },
        // Data-governance event: role membership grants effective access.
        [&](const std::string& tenant, const std::string& actor) {
            filesystem_->publish_role_change(tenant, FileEventType::RoleAssigned,
                                             request->role(), request->user(), actor);
        }, &ok, &err);
    return finish_role_write(response, ok, err, st);
}

grpc::Status GRPCFileService::RemoveUserFromRole(grpc::ServerContext*,
                                                 const fileengine_rpc::RemoveUserFromRoleRequest* request,
                                                 fileengine_rpc::RemoveUserFromRoleResponse* response) {
    bool ok; std::string err;
    auto st = role_table_write("RemoveUserFromRole", request->auth(),
        [&](RoleManager& rm, const std::string& tenant, const AccountabilityContext& ctx) {
            return rm.remove_user_from_role(request->user(), request->role(), tenant, ctx);
        },
        // Data-governance event: removing membership revokes effective access.
        [&](const std::string& tenant, const std::string& actor) {
            filesystem_->publish_role_change(tenant, FileEventType::RoleMemberRemoved,
                                             request->role(), request->user(), actor);
        }, &ok, &err);
    return finish_role_write(response, ok, err, st);
}

grpc::Status GRPCFileService::GetRolesForUser(grpc::ServerContext* context,
                                           const fileengine_rpc::GetRolesForUserRequest* request,
                                           fileengine_rpc::GetRolesForUserResponse* response) {
    // Service authentication + capability gating. The interceptor made the
    // decision in one place; this returns it. See CallerContext::verdict —
    // a gRPC server interceptor cannot reject the RPC itself.
    if (auto denied = service_auth_guard(); !denied.ok()) return denied;

    SERVER_LOG_DEBUG("GRPCService", "GetRolesForUser called for user: " + request->user());

    auto auth_context = request->auth();
    std::string tenant = get_tenant_from_auth_context(auth_context);

    auto tenant_context = tenant_manager_->get_tenant_context(tenant);
    if (!tenant_context || !tenant_context->db) {
        response->set_success(false);
        response->set_error("Tenant context not found or database unavailable");
        SERVER_LOG_ERROR("GRPCService", "GetRolesForUser failed: Tenant context not found for tenant: " + tenant);
        return grpc::Status::OK;
    }

    auto role_manager = std::make_shared<RoleManager>(tenant_context->db);
    auto result = role_manager->get_roles_for_user(request->user(), tenant);

    if (!result.success) {
        response->set_success(false);
        response->set_error(result.error);
        SERVER_LOG_ERROR("GRPCService", "GetRolesForUser failed for user " + request->user() + ": " + result.error);
        return grpc::Status::OK;
    }

    response->set_success(true);
    for (const auto& r : result.value) {
        response->add_roles(r);
    }
    return grpc::Status::OK;
}

grpc::Status GRPCFileService::GetUsersForRole(grpc::ServerContext* context,
                                           const fileengine_rpc::GetUsersForRoleRequest* request,
                                           fileengine_rpc::GetUsersForRoleResponse* response) {
    // Service authentication + capability gating. The interceptor made the
    // decision in one place; this returns it. See CallerContext::verdict —
    // a gRPC server interceptor cannot reject the RPC itself.
    if (auto denied = service_auth_guard(); !denied.ok()) return denied;

    SERVER_LOG_DEBUG("GRPCService", "GetUsersForRole called for role: " + request->role());

    auto auth_context = request->auth();
    std::string tenant = get_tenant_from_auth_context(auth_context);

    auto tenant_context = tenant_manager_->get_tenant_context(tenant);
    if (!tenant_context || !tenant_context->db) {
        response->set_success(false);
        response->set_error("Tenant context not found or database unavailable");
        SERVER_LOG_ERROR("GRPCService", "GetUsersForRole failed: Tenant context not found for tenant: " + tenant);
        return grpc::Status::OK;
    }

    auto role_manager = std::make_shared<RoleManager>(tenant_context->db);
    auto result = role_manager->get_users_for_role(request->role(), tenant);

    if (!result.success) {
        response->set_success(false);
        response->set_error(result.error);
        SERVER_LOG_ERROR("GRPCService", "GetUsersForRole failed for role " + request->role() + ": " + result.error);
        return grpc::Status::OK;
    }

    response->set_success(true);
    for (const auto& u : result.value) {
        response->add_users(u);
    }
    return grpc::Status::OK;
}

grpc::Status GRPCFileService::GetAllRoles(grpc::ServerContext* context,
                                        const fileengine_rpc::GetAllRolesRequest* request,
                                        fileengine_rpc::GetAllRolesResponse* response) {
    // Service authentication + capability gating. The interceptor made the
    // decision in one place; this returns it. See CallerContext::verdict —
    // a gRPC server interceptor cannot reject the RPC itself.
    if (auto denied = service_auth_guard(); !denied.ok()) return denied;

    SERVER_LOG_DEBUG("GRPCService", "GetAllRoles called");

    auto auth_context = request->auth();
    std::string tenant = get_tenant_from_auth_context(auth_context);

    auto tenant_context = tenant_manager_->get_tenant_context(tenant);
    if (!tenant_context || !tenant_context->db) {
        response->set_success(false);
        response->set_error("Tenant context not found or database unavailable");
        SERVER_LOG_ERROR("GRPCService", "GetAllRoles failed: Tenant context not found for tenant: " + tenant);
        return grpc::Status::OK;
    }

    auto role_manager = std::make_shared<RoleManager>(tenant_context->db);
    auto result = role_manager->get_all_roles(tenant);

    if (!result.success) {
        response->set_success(false);
        response->set_error(result.error);
        SERVER_LOG_ERROR("GRPCService", "GetAllRoles failed: " + result.error);
        return grpc::Status::OK;
    }

    response->set_success(true);
    for (const auto& r : result.value) {
        response->add_roles(r);
    }
    return grpc::Status::OK;
}

grpc::Status GRPCFileService::ListClaims(grpc::ServerContext* context,
                                        const fileengine_rpc::ListClaimsRequest* request,
                                        fileengine_rpc::ListClaimsResponse* response) {
    // Service authentication + capability gating. The interceptor made the
    // decision in one place; this returns it. See CallerContext::verdict —
    // a gRPC server interceptor cannot reject the RPC itself.
    if (auto denied = service_auth_guard(); !denied.ok()) return denied;

    (void)context;
    SERVER_LOG_DEBUG("GRPCService", "ListClaims called");

    auto auth_context = request->auth();
    std::string tenant = get_tenant_from_auth_context(auth_context);

    auto tenant_context = tenant_manager_->get_tenant_context(tenant);
    if (!tenant_context || !tenant_context->db) {
        response->set_success(false);
        response->set_error("Tenant context not found or database unavailable");
        SERVER_LOG_ERROR("GRPCService", "ListClaims failed: Tenant context not found for tenant: " + tenant);
        return grpc::Status::OK;
    }

    auto result = tenant_context->db->list_claims(request->prefix(), request->limit(), tenant);
    if (!result.success) {
        response->set_success(false);
        response->set_error(result.error);
        SERVER_LOG_ERROR("GRPCService", "ListClaims failed: " + result.error);
        return grpc::Status::OK;
    }

    response->set_success(true);
    for (const auto& c : result.value) {
        response->add_claims(c);
    }
    return grpc::Status::OK;
}


// ===========================================================================
// Chunked, resumable uploads (PROPOSAL_chunked_uploads.md)
// ===========================================================================

namespace {
fileengine_rpc::UploadErrorCode to_rpc(UploadError e) {
    switch (e) {
        case UploadError::None: return fileengine_rpc::UPLOAD_OK;
        case UploadError::NotFound: return fileengine_rpc::UPLOAD_NOT_FOUND;
        case UploadError::BadRequest: return fileengine_rpc::UPLOAD_BAD_REQUEST;
        case UploadError::PermissionDenied: return fileengine_rpc::UPLOAD_PERMISSION_DENIED;
        case UploadError::TooLarge: return fileengine_rpc::UPLOAD_TOO_LARGE;
        case UploadError::InflightExceeded: return fileengine_rpc::UPLOAD_INFLIGHT_EXCEEDED;
        case UploadError::TooManySessions: return fileengine_rpc::UPLOAD_TOO_MANY_SESSIONS;
        case UploadError::InsufficientStorage: return fileengine_rpc::UPLOAD_INSUFFICIENT_STORAGE;
        case UploadError::Conflict: return fileengine_rpc::UPLOAD_CONFLICT;
        case UploadError::HeadMoved: return fileengine_rpc::UPLOAD_HEAD_MOVED;
        case UploadError::NameClash: return fileengine_rpc::UPLOAD_NAME_CLASH;
        case UploadError::Unavailable: return fileengine_rpc::UPLOAD_UNAVAILABLE;
        case UploadError::Internal: return fileengine_rpc::UPLOAD_INTERNAL;
    }
    return fileengine_rpc::UPLOAD_INTERNAL;
}

void fill_session(const UploadSession& s, fileengine_rpc::UploadSessionResponse* r) {
    r->set_upload_id(s.id);
    r->set_file_uid(s.file_uid);
    r->set_creates_file(s.create_file);
    r->set_size(static_cast<int64_t>(s.declared_size));
    r->set_part_size(static_cast<int64_t>(s.part_size));
    r->set_part_count(static_cast<int32_t>(s.part_count()));
    r->set_block_size(static_cast<int32_t>(s.block_size));
    r->set_expires_at(s.expires_at);
    r->set_state(s.state);
    r->set_bytes_received(static_cast<int64_t>(s.bytes_received));
    r->set_version(s.version_timestamp);
}

template <typename Resp>
void set_failure(Resp* r, UploadError code, const std::string& error) {
    r->set_success(false);
    r->set_code(to_rpc(code));
    r->set_error(error);
}
} // namespace

grpc::Status GRPCFileService::CreateUpload(grpc::ServerContext* context,
                                           const fileengine_rpc::CreateUploadRequest* request,
                                           fileengine_rpc::UploadSessionResponse* response) {
    (void)context;
    if (auto denied = service_auth_guard(); !denied.ok()) return denied;
    if (is_server_in_readonly_mode()) {
        set_failure(response, UploadError::Unavailable, "Server is in read-only mode due to database disconnection");
        return grpc::Status::OK;
    }
    const std::string tenant = get_tenant_from_auth_context(request->auth());
    const std::string user = get_user_from_auth_context(request->auth());
    const std::vector<std::string> roles = get_roles_from_auth_context(request->auth());
    if (request->size() < 0) {
        set_failure(response, UploadError::BadRequest, "size must not be negative");
        return grpc::Status::OK;
    }
    CreateUploadRequest req;
    req.target_file_uid = request->file_uid();
    req.parent_uid = canonical_uid(request->parent_uid());
    req.name = request->name();
    req.size = static_cast<uint64_t>(request->size());
    req.sha256 = request->sha256();
    req.if_match = request->if_match();
    req.part_size = request->part_size() > 0 ? static_cast<uint64_t>(request->part_size()) : 0;
    req.replace = !request->no_replace();
    auto r = filesystem_->create_upload(req, user, roles, tenant);
    if (!r.ok()) {
        set_failure(response, r.code, r.error);
        if (r.code == UploadError::PermissionDenied) {
            emit_mutate_audit(tenant, "write", AuditOutcome::Denied, user, roles,
                              req.target_file_uid.empty() ? req.parent_uid : req.target_file_uid,
                              req.target_file_uid.empty() ? AuditTargetType::Dir : AuditTargetType::File,
                              "{\"method\":\"chunked\",\"stage\":\"create\"}");
        }
        return grpc::Status::OK;
    }
    response->set_success(true);
    response->set_code(fileengine_rpc::UPLOAD_OK);
    fill_session(r.value, response);
    return grpc::Status::OK;
}

grpc::Status GRPCFileService::UploadPart(grpc::ServerContext* context,
                                         grpc::ServerReader<fileengine_rpc::UploadPartRequest>* reader,
                                         fileengine_rpc::UploadPartResponse* response) {
    (void)context;
    if (auto denied = service_auth_guard(); !denied.ok()) return denied;
    if (is_server_in_readonly_mode()) {
        set_failure(response, UploadError::Unavailable, "Server is in read-only mode due to database disconnection");
        return grpc::Status::OK;
    }
    fileengine_rpc::UploadPartRequest first;
    if (!reader->Read(&first)) {
        set_failure(response, UploadError::BadRequest, "no part data received");
        return grpc::Status::OK;
    }
    // Streamed messages are read here, not by the interceptor, so the
    // tenant-name rule is applied here (as StreamFileUpload does).
    if (auto bad = check_request_tenants(first); !bad.ok()) return bad;
    if (first.upload_id().empty() || first.part_number() < 0) {
        set_failure(response, UploadError::BadRequest, "upload_id and part_number are required");
        return grpc::Status::OK;
    }
    const std::string tenant = get_tenant_from_auth_context(first.auth());
    const std::string user = get_user_from_auth_context(first.auth());
    bool first_pending = true;
    fileengine_rpc::UploadPartRequest msg;
    auto next_chunk = [&](std::vector<uint8_t>& out) -> bool {
        out.clear();
        if (first_pending) {
            first_pending = false;
            const std::string& d = first.data();
            out.assign(d.begin(), d.end());
            return true;
        }
        if (!reader->Read(&msg)) return false;
        const std::string& d = msg.data();
        out.assign(d.begin(), d.end());
        return true;
    };
    const uint32_t n = static_cast<uint32_t>(first.part_number());
    auto r = filesystem_->upload_part(first.upload_id(), n, next_chunk, first.sha256(), user, tenant);
    response->set_part_number(first.part_number());
    if (!r.ok()) {
        set_failure(response, r.code, r.error);
        return grpc::Status::OK;
    }
    response->set_success(true);
    response->set_code(fileengine_rpc::UPLOAD_OK);
    response->set_size(static_cast<int64_t>(r.value.plaintext_len));
    response->set_sha256(r.value.sha256);
    return grpc::Status::OK;
}

grpc::Status GRPCFileService::GetUpload(grpc::ServerContext* context,
                                        const fileengine_rpc::GetUploadRequest* request,
                                        fileengine_rpc::UploadSessionResponse* response) {
    (void)context;
    if (auto denied = service_auth_guard(); !denied.ok()) return denied;
    const std::string tenant = get_tenant_from_auth_context(request->auth());
    const std::string user = get_user_from_auth_context(request->auth());
    auto r = filesystem_->get_upload(request->upload_id(), user, tenant);
    if (!r.ok()) {
        set_failure(response, r.code, r.error);
        return grpc::Status::OK;
    }
    response->set_success(true);
    response->set_code(fileengine_rpc::UPLOAD_OK);
    fill_session(r.value.session, response);
    for (const auto& p : r.value.parts) {
        auto* pi = response->add_parts();
        pi->set_part_number(static_cast<int32_t>(p.n));
        pi->set_size(static_cast<int64_t>(p.plaintext_len));
        pi->set_sha256(p.sha256);
    }
    return grpc::Status::OK;
}

grpc::Status GRPCFileService::CompleteUpload(grpc::ServerContext* context,
                                             const fileengine_rpc::CompleteUploadRequest* request,
                                             fileengine_rpc::CompleteUploadResponse* response) {
    (void)context;
    if (auto denied = service_auth_guard(); !denied.ok()) return denied;
    if (is_server_in_readonly_mode()) {
        set_failure(response, UploadError::Unavailable, "Server is in read-only mode due to database disconnection");
        return grpc::Status::OK;
    }
    const std::string tenant = get_tenant_from_auth_context(request->auth());
    const std::string user = get_user_from_auth_context(request->auth());
    const std::vector<std::string> roles = get_roles_from_auth_context(request->auth());
    // The part count goes into the audit detail; read it before the commit
    // deletes the session.
    auto before = filesystem_->get_upload(request->upload_id(), user, tenant);
    const uint32_t parts = before.ok() ? before.value.session.part_count() : 0;
    const uint64_t bytes = before.ok() ? before.value.session.declared_size : 0;
    const std::string target = before.ok() ? before.value.session.file_uid : "";
    CompleteUploadOptions opts;
    opts.replace = !request->no_replace();
    opts.ignore_if_match = request->ignore_if_match();
    auto r = filesystem_->complete_upload(request->upload_id(), opts, user, roles, tenant);
    // ONE file.write per upload, at commit — never one per part. References the
    // file by uid only (the name is content-grade PII).
    const std::string detail = "{\"method\":\"chunked\",\"parts\":" + std::to_string(parts) +
                               ",\"bytes\":" + std::to_string(bytes) +
                               (r.ok() && r.value.reencoded ? ",\"reencoded\":true" : "") + "}";
    if (!r.ok()) {
        set_failure(response, r.code, r.error);
        if (before.ok() && (r.code == UploadError::PermissionDenied || r.code == UploadError::Internal)) {
            emit_mutate_audit(tenant, "write",
                              r.code == UploadError::PermissionDenied ? AuditOutcome::Denied : AuditOutcome::Error,
                              user, roles, target, AuditTargetType::File, detail);
        }
        return grpc::Status::OK;
    }
    response->set_success(true);
    response->set_code(fileengine_rpc::UPLOAD_OK);
    response->set_file_uid(r.value.file_uid);
    response->set_version(r.value.version);
    response->set_created(r.value.created);
    response->set_reencoded(r.value.reencoded);
    emit_mutate_audit(tenant, "write", AuditOutcome::Ok, user, roles, r.value.file_uid, AuditTargetType::File, detail);
    return grpc::Status::OK;
}

grpc::Status GRPCFileService::AbortUpload(grpc::ServerContext* context,
                                          const fileengine_rpc::AbortUploadRequest* request,
                                          fileengine_rpc::AbortUploadResponse* response) {
    (void)context;
    if (auto denied = service_auth_guard(); !denied.ok()) return denied;
    const std::string tenant = get_tenant_from_auth_context(request->auth());
    const std::string user = get_user_from_auth_context(request->auth());
    auto r = filesystem_->abort_upload(request->upload_id(), user, tenant);
    if (!r.ok()) {
        set_failure(response, r.code, r.error);
        return grpc::Status::OK;
    }
    response->set_success(true);
    response->set_code(fileengine_rpc::UPLOAD_OK);
    return grpc::Status::OK;
}

} // namespace fileengine