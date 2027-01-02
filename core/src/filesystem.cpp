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

#include <regex>
#include "fileengine/filesystem.h"
#include "fileengine/utils.h"
#include "fileengine/version_id.h"
#include "fileengine/server_logger.h"
#include "fileengine/crypto_utils.h"
#include "fileengine/compression_policy.h"
#include "fileengine/storage_format_v2.h"
#include "fileengine/service_auth_interceptor.h"
#include <algorithm>
#include <optional>
#include <fstream>
#include <filesystem>

namespace fileengine {
namespace {

// storage_pipeline.md SR-2: what to UNDO on a read is what was DONE on the
// write, read off the version row — never re-derived from the deployment's
// current configuration.
//
// An absent record (a version written before SR-1, or a database that does not
// implement the record) falls back to the configuration, which is exactly how
// that row is already being read today. The fallback is therefore safe and is
// also temporary: FileSystem backfills every such row once per tenant (SR-3).
struct AppliedTransform {
    bool compress = false;
    bool encrypt = false;
    int16_t storage_format = 1;
    bool from_record = false;   // false = fell back to configuration
};

AppliedTransform resolve_applied_transform(
        const std::shared_ptr<IDatabase>& db, IStorage* storage,
        const std::string& file_uid, const std::string& version, const std::string& tenant) {
    AppliedTransform t;
    t.compress = storage && storage->is_compression_enabled();
    t.encrypt = storage && storage->is_encryption_enabled();

    if (!db || version.empty()) return t;
    auto rec = db->get_version_transform(file_uid, version, tenant);
    if (!rec.success || !rec.value.has_value()) return t;

    const VersionTransform& v = *rec.value;
    // SR-32: the reader is selected by the RECORDED format, never by sniffing
    // the blob. v1 versions keep exactly today's code path, for as long as any
    // exist — which, since there is no rewrite pass (§6.9), is indefinitely.
    t.storage_format = v.storage_format;
    if (v.compressed.has_value()) { t.compress = *v.compressed; t.from_record = true; }
    if (v.encrypted.has_value())  { t.encrypt  = *v.encrypted;  t.from_record = true; }
    return t;
}

// SR-32 / SR-34: decode a v2 blob held in memory. The blob carries its own
// block size, salt, compression flags and plaintext length, so nothing is
// passed in except the key and the identity the AAD binds.
Result<std::vector<uint8_t>> decode_v2_buffer(const std::vector<uint8_t>& blob,
                                              const std::string& key,
                                              const std::string& file_uid,
                                              const std::string& version) {
    v2::VersionIdentity vid;
    vid.file_uid = file_uid;
    vid.version_timestamp = version;
    std::vector<uint8_t> out;
    auto e = v2::decode(blob, key, vid, out);
    if (e) {
        return Result<std::vector<uint8_t>>::err(
            std::string("storage format v2: ") + v2::status_name(e.status) +
            " (" + e.detail + ")");
    }
    return Result<std::vector<uint8_t>>::ok(std::move(out));
}

} // namespace


namespace {
// Convert a system_clock time_point to whole UNIX epoch seconds, matching the
// int64 timestamp fields in the proto DirectoryEntry/FileInfo messages.
int64_t to_epoch_seconds(const std::chrono::system_clock::time_point& tp) {
    return std::chrono::duration_cast<std::chrono::seconds>(tp.time_since_epoch()).count();
}

// Returns true if `candidate` is `ancestor` itself or nested somewhere inside
// it, by walking the parent chain up to the root (empty parent_uid).
//
// Used to reject copying/moving a directory into its own subtree. Without this
// guard a recursive directory copy into a descendant never terminates — each
// level creates a fresh child inside the destination, which then appears in the
// next listing — exhausting the stack and crashing the server (SIGSEGV). For
// move it would splice an unreachable cycle into the tree. kMaxDepth bounds the
// walk so a pre-existing cycle can't hang the request.
bool is_within_subtree(const std::shared_ptr<IDatabase>& db,
                       const std::string& candidate,
                       const std::string& ancestor,
                       const std::string& tenant) {
    constexpr int kMaxDepth = 4096;
    std::string current = candidate;
    for (int depth = 0; depth < kMaxDepth && !current.empty(); ++depth) {
        if (current == ancestor) return true;
        auto info = db->get_file_by_uid(current, tenant);
        if (!info.success || !info.value.has_value()) break;
        current = info.value->parent_uid;
    }
    return false;
}
} // namespace

FileSystem::FileSystem(std::shared_ptr<TenantManager> tenant_manager)
    : tenant_manager_(tenant_manager) {
    // Initialize file culler (cache management) - will be set by the server with proper dependencies
    // The actual initialization will happen when the server sets it up with storage tracker
    // Start the async backup worker thread
    start_async_backup_worker();
    // Expiry sweep + background content hashing for chunked uploads.
    start_upload_maintenance();
}

FileSystem::~FileSystem() {
    shutdown();
}

Result<std::string> FileSystem::mkdir(const std::string& parent_uid, const std::string& name,
                                      const std::string& user,
                                      const std::vector<std::string>& roles,
                                      int permissions,
                                      const std::string& tenant) {
    // Request-scoped cache: the parent ACL is read once by the WRITE check
    // and again by compute_initial_acl_grants — share the read.
    std::optional<AclManager::CacheScope> cache_scope;
    if (acl_manager_) cache_scope.emplace(*acl_manager_);

    // Detailed debug logging for entry
    SERVER_LOG_DEBUG("FileSystem::mkdir", ServerLogger::getInstance().detailed_log_prefix() +
              "Entering mkdir operation - parent_uid: " + parent_uid +
              ", " + SERVER_LOG_REDACT(name) + ", user: " + user + ", tenant: " + tenant);

    auto context = get_tenant_context(tenant);
    if (!context || !context->db) {
        SERVER_LOG_ERROR("FileSystem::mkdir", ServerLogger::getInstance().detailed_log_prefix() +
                  "Database not available for tenant: " + tenant);
        return Result<std::string>::err("Database not available for tenant: " + tenant);
    }

    SERVER_LOG_DEBUG("FileSystem::mkdir", ServerLogger::getInstance().detailed_log_prefix() +
              "Validating permissions for user: " + user + " on parent: " + parent_uid);

    // Check permissions - the user needs write permission on the parent directory.
    // Creating directly under the filesystem root is restricted to callers
    // holding the system_admin role in their effective roles.
    if (parent_uid.empty()) {
        SERVER_LOG_DEBUG("FileSystem::mkdir", ServerLogger::getInstance().detailed_log_prefix() +
                  "Attempting root directory creation - only allowed for system_admin role");
        if (!acl_manager_ || !acl_manager_->is_admin(user, roles, tenant)) {
            SERVER_LOG_ERROR("FileSystem::mkdir", ServerLogger::getInstance().detailed_log_prefix() +
                      "Non-admin user attempting to create in root directory");
            return Result<std::string>::err("Only an admin (system_admin or tenant_admin) can create in the root directory");
        }
    } else {
        auto perm_result = validate_user_permissions(parent_uid, user, roles, static_cast<int>(Permission::WRITE), tenant);
        if (!perm_result.success || !perm_result.value) {
            SERVER_LOG_ERROR("FileSystem::mkdir", ServerLogger::getInstance().detailed_log_prefix() +
                      "User " + user + " does not have permission to create directory in " + parent_uid);
            return Result<std::string>::err("User does not have permission to create directory");
        }
        SERVER_LOG_DEBUG("FileSystem::mkdir", ServerLogger::getInstance().detailed_log_prefix() +
                  "User " + user + " has permission to create directory in " + parent_uid);
    }

    std::string new_uid = Utils::generate_uuid();
    std::string path = parent_uid.empty() ? "/" + name : parent_uid + "/" + name;
    SERVER_LOG_DEBUG("FileSystem::mkdir", ServerLogger::getInstance().detailed_log_prefix() +
              "Generated new UID: " + new_uid + " for directory path: " + path);

    // Atomic creation: file row + default/inherited ACLs in one transaction
    // so a crash mid-creation can't leave a directory without ACLs.
    auto grants = compute_initial_acl_grants(parent_uid, user, tenant);
    SERVER_LOG_DEBUG("FileSystem::mkdir", ServerLogger::getInstance().detailed_log_prefix() +
              "Inserting directory atomically with UID: " + new_uid);
    auto db_result = context->db->create_file_with_acls(new_uid, name, path, parent_uid,
                                                       FileType::DIRECTORY, user, permissions,
                                                       grants, tenant);
    if (!db_result.success) {
        SERVER_LOG_ERROR("FileSystem::mkdir", ServerLogger::getInstance().detailed_log_prefix() +
                  "Failed to create directory in database: " + db_result.error);
        return Result<std::string>::err("Failed to create directory in database: " + db_result.error);
    }

    SERVER_LOG_DEBUG("FileSystem::mkdir", ServerLogger::getInstance().detailed_log_prefix() +
              "Successfully created directory with UID: " + new_uid);
    emit_fs_event(tenant, FileEventType::DirCreated, new_uid, user);
    return Result<std::string>::ok(new_uid);
}

Result<void> FileSystem::rmdir(const std::string& dir_uid, const std::string& user,
                               const std::vector<std::string>& roles,
                               const std::string& tenant) {
    SERVER_LOG_DEBUG("FileSystem::rmdir", ServerLogger::getInstance().detailed_log_prefix() +
              "Entering rmdir operation - dir_uid: " + dir_uid +
              ", user: " + user + ", tenant: " + tenant);

    auto context = get_tenant_context(tenant);
    if (!context || !context->db) {
        SERVER_LOG_ERROR("FileSystem::rmdir", ServerLogger::getInstance().detailed_log_prefix() +
                  "Database not available for tenant: " + tenant);
        return Result<void>::err("Database not available for tenant: " + tenant);
    }

    // Check permissions - the user needs write permission on the directory
    SERVER_LOG_DEBUG("FileSystem::rmdir", ServerLogger::getInstance().detailed_log_prefix() +
              "Checking permissions for user: " + user + " on directory: " + dir_uid);
    auto perm_result = validate_user_permissions(dir_uid, user, roles, static_cast<int>(Permission::DELETE), tenant); // dedicated DELETE bit (H1)
    if (!perm_result.success || !perm_result.value) {
        SERVER_LOG_ERROR("FileSystem::rmdir", ServerLogger::getInstance().detailed_log_prefix() +
                  "User " + user + " does not have permission to remove directory " + dir_uid);
        return Result<void>::err("User does not have permission to remove directory");
    }
    SERVER_LOG_DEBUG("FileSystem::rmdir", ServerLogger::getInstance().detailed_log_prefix() +
              "User " + user + " has permission to remove directory " + dir_uid);

    // A non-empty directory may be deleted: soft-deleting the folder node hides
    // its whole subtree by reachability (a descendant of a deleted folder is
    // treated as unreachable everywhere — see AclManager::has_deleted_ancestor),
    // WITHOUT rewriting each child's own `deleted` flag. So an undelete of this
    // folder restores exactly the children that weren't individually deleted, and
    // children someone did delete stay deleted. No recursive child delete needed.

    // Mark directory as deleted in database
    SERVER_LOG_DEBUG("FileSystem::rmdir", ServerLogger::getInstance().detailed_log_prefix() +
              "Marking directory " + dir_uid + " as deleted in database");
    auto db_result = context->db->delete_file(dir_uid, tenant);
    if (!db_result.success) {
        SERVER_LOG_ERROR("FileSystem::rmdir", ServerLogger::getInstance().detailed_log_prefix() +
                  "Failed to remove directory from database: " + db_result.error);
        return Result<void>::err("Failed to remove directory from database: " + db_result.error);
    }
    SERVER_LOG_DEBUG("FileSystem::rmdir", ServerLogger::getInstance().detailed_log_prefix() +
              "Successfully marked directory " + dir_uid + " as deleted");

    emit_fs_event(tenant, FileEventType::DirDeleted, dir_uid, user);
    return Result<void>::ok();
}

Result<std::vector<DirectoryEntry>> FileSystem::listdir(const std::string& dir_uid,
                                                        const std::string& user,
                                                        const std::vector<std::string>& roles,
                                                        const std::string& tenant) {
    auto context = get_tenant_context(tenant);
    if (!context || !context->db) {
        return Result<std::vector<DirectoryEntry>>::err("Database not available for tenant: " + tenant);
    }
    
    // Check permissions - the user needs read permission on the directory.
    // (validate_user_permissions -> ancestors_readable also hides the directory
    // when one of ITS ancestors is soft-deleted.)
    auto perm_result = validate_user_permissions(dir_uid, user, roles, static_cast<int>(Permission::READ), tenant);
    if (!perm_result.success || !perm_result.value) {
        return Result<std::vector<DirectoryEntry>>::err("User does not have permission to list directory");
    }

    // A directory that is itself soft-deleted must not enumerate its children —
    // otherwise a stale/deep-linked UID could leak the contents of a deleted
    // folder even though it's hidden from its parent's listing. The hardcoded
    // system_admin bypasses this (and all ACL/reachability hiding) so a superuser
    // is never locked out of inspecting or recovering a deleted subtree.
    if (!acl_manager_ || !acl_manager_->is_admin(user, roles, tenant)) {
        auto dir_info = context->db->get_file_by_uid_include_deleted(dir_uid, tenant);
        if (dir_info.success && dir_info.value.has_value() && dir_info.value->deleted) {
            return Result<std::vector<DirectoryEntry>>::err("Directory does not exist");
        }
    }

    // List files in the directory
    auto db_result = context->db->list_files_in_directory(dir_uid, tenant);
    if (!db_result.success) {
        return Result<std::vector<DirectoryEntry>>::err("Failed to list directory: " + db_result.error);
    }
    
    // Convert FileInfo to DirectoryEntry
    std::vector<DirectoryEntry> entries;
    for (const auto& file_info : db_result.value) {
        DirectoryEntry entry;
        entry.uid = file_info.uid;
        entry.name = file_info.name;
        entry.type = file_info.type;
        entry.size = file_info.size;
        // These int64 fields are otherwise read uninitialized by the gRPC layer.
        entry.created_at = to_epoch_seconds(file_info.created_at);
        entry.modified_at = to_epoch_seconds(file_info.modified_at);
        entry.version_count = file_info.version_count;
        entry.rendition_count = file_info.rendition_count;
        entry.deleted = file_info.deleted;
        entry.owner = file_info.owner;
        entry.created_by = file_info.created_by;
        entry.modified_by = file_info.modified_by;

        entries.push_back(entry);
    }

    return Result<std::vector<DirectoryEntry>>::ok(entries);
}

Result<std::vector<FileInfo>> FileSystem::list_recent(const std::string& tenant,
                                                      const std::string& under_uid,
                                                      std::int64_t since_epoch,
                                                      int scan_limit) {
    TenantContext* context = get_tenant_context(tenant);
    if (!context || !context->db) {
        return Result<std::vector<FileInfo>>::err("No database for tenant " + tenant);
    }
    return context->db->list_recent_files(tenant, under_uid, since_epoch, scan_limit);
}

Result<std::vector<DirectoryEntry>> FileSystem::listdir_with_deleted(const std::string& dir_uid,
                                                                     const std::string& user,
                                                                     const std::vector<std::string>& roles,
                                                                     const std::string& tenant) {
    auto context = get_tenant_context(tenant);
    if (!context || !context->db) {
        return Result<std::vector<DirectoryEntry>>::err("Database not available for tenant: " + tenant);
    }
    
    // Check permissions - the user needs read permission on the directory
    auto perm_result = validate_user_permissions(dir_uid, user, roles, static_cast<int>(Permission::READ), tenant);
    if (!perm_result.success || !perm_result.value) {
        return Result<std::vector<DirectoryEntry>>::err("User does not have permission to list directory");
    }
    
    // List files in the directory including deleted ones
    auto db_result = context->db->list_files_in_directory_with_deleted(dir_uid, tenant);
    if (!db_result.success) {
        return Result<std::vector<DirectoryEntry>>::err("Failed to list directory with deleted: " + db_result.error);
    }
    
    // Convert FileInfo to DirectoryEntry
    std::vector<DirectoryEntry> entries;
    for (const auto& file_info : db_result.value) {
        DirectoryEntry entry;
        entry.uid = file_info.uid;
        entry.name = file_info.name;
        entry.type = file_info.type;
        entry.size = file_info.size;
        // These int64 fields are otherwise read uninitialized by the gRPC layer.
        entry.created_at = to_epoch_seconds(file_info.created_at);
        entry.modified_at = to_epoch_seconds(file_info.modified_at);
        entry.version_count = file_info.version_count;
        entry.rendition_count = file_info.rendition_count;
        entry.deleted = file_info.deleted;
        entry.owner = file_info.owner;
        entry.created_by = file_info.created_by;
        entry.modified_by = file_info.modified_by;

        entries.push_back(entry);
    }

    return Result<std::vector<DirectoryEntry>>::ok(entries);
}

Result<std::string> FileSystem::touch(const std::string& parent_uid, const std::string& name,
                                      const std::string& user,
                                      const std::vector<std::string>& roles,
                                      const std::string& tenant) {
    std::optional<AclManager::CacheScope> cache_scope;
    if (acl_manager_) cache_scope.emplace(*acl_manager_);

    auto context = get_tenant_context(tenant);
    if (!context || !context->db) {
        return Result<std::string>::err("Database not available for tenant: " + tenant);
    }
    
    // Check permissions - the user needs write permission on the parent directory.
    // Creating directly under the filesystem root is restricted to system admins.
    if (parent_uid.empty()) {
        if (!acl_manager_ || !acl_manager_->is_admin(user, roles, tenant)) {
            return Result<std::string>::err("Only an admin (system_admin or tenant_admin) can create in the root directory");
        }
    } else {
        auto perm_result = validate_user_permissions(parent_uid, user, roles, static_cast<int>(Permission::WRITE), tenant);
        if (!perm_result.success || !perm_result.value) {
            return Result<std::string>::err("User does not have permission to create file");
        }
    }
    
    std::string new_uid = Utils::generate_uuid();
    std::string path = parent_uid.empty() ? "/" + name : parent_uid + "/" + name;
    
    // Atomic creation: file row + default/inherited ACLs in one transaction.
    auto grants = compute_initial_acl_grants(parent_uid, user, tenant);
    auto db_result = context->db->create_file_with_acls(new_uid, name, path, parent_uid,
                                                       FileType::REGULAR_FILE, user, 0644,
                                                       grants, tenant);
    if (!db_result.success) {
        return Result<std::string>::err("Failed to create file in database: " + db_result.error);
    }

    emit_fs_event(tenant, FileEventType::FileCreated, new_uid, user);
    return Result<std::string>::ok(new_uid);
}

Result<void> FileSystem::remove(const std::string& file_uid, const std::string& user,
                                const std::vector<std::string>& roles,
                                const std::string& tenant) {
    auto context = get_tenant_context(tenant);
    if (!context || !context->db) {
        return Result<void>::err("Database not available for tenant: " + tenant);
    }
    
    // Check permissions - the user needs write permission on the file
    auto perm_result = validate_user_permissions(file_uid, user, roles, static_cast<int>(Permission::DELETE), tenant); // dedicated DELETE bit (H1)
    if (!perm_result.success || !perm_result.value) {
        return Result<void>::err("User does not have permission to remove file");
    }
    
    // Mark file as deleted in database
    auto db_result = context->db->delete_file(file_uid, tenant);
    if (!db_result.success) {
        return Result<void>::err("Failed to remove file from database: " + db_result.error);
    }

    // Cascade to hidden renditions: they are children of the file, so removing
    // the file removes its alternate-format copies too (one level). Best-effort.
    auto rend_list = context->db->list_files_in_directory(file_uid, tenant);
    if (rend_list.success) {
        for (const auto& rend : rend_list.value) {
            auto del = context->db->delete_file(rend.uid, tenant);
            if (!del.success) {
                SERVER_LOG_ERROR("FileSystem::remove", ServerLogger::getInstance().detailed_log_prefix() +
                          "Failed to remove rendition " + rend.uid + ": " + del.error);
            }
        }
    }

    emit_fs_event(tenant, FileEventType::FileDeleted, file_uid, user);
    return Result<void>::ok();
}

Result<void> FileSystem::undelete(const std::string& file_uid, const std::string& user,
                                  const std::vector<std::string>& roles,
                                  const std::string& tenant) {
    auto context = get_tenant_context(tenant);
    if (!context || !context->db) {
        return Result<void>::err("Database not available for tenant: " + tenant);
    }
    
    // Check permissions - the user needs write permission on the file
    auto perm_result = validate_user_permissions(file_uid, user, roles, static_cast<int>(Permission::UNDELETE), tenant); // dedicated UNDELETE bit (H1)
    if (!perm_result.success || !perm_result.value) {
        return Result<void>::err("User does not have permission to undelete file");
    }
    
    // Mark file as not deleted in database
    auto db_result = context->db->undelete_file(file_uid, tenant);
    if (!db_result.success) {
        return Result<void>::err("Failed to undelete file in database: " + db_result.error);
    }

    emit_fs_event(tenant, FileEventType::FileRestored, file_uid, user);
    return Result<void>::ok();
}

// The one write path for a version's bytes (see filesystem.h). Lifted out of
// put() unchanged so copy() and restore_to_version() encode exactly as a put
// does: a v2 blob is bound to {file_uid, version_timestamp} (SR-25), so bytes
// can never be reused under another file or version — they are re-encoded.
Result<void> FileSystem::write_version_bytes(TenantContext* context,
                                             const std::string& file_uid,
                                             const std::string& version_timestamp,
                                             const std::vector<uint8_t>& data,
                                             const std::string& user,
                                             const std::string& tenant) {
    if (!context || !context->db || !context->storage) {
        return Result<void>::err("Database or storage not available for tenant: " + tenant);
    }

    // Process data for storage (compress and encrypt if enabled)
    std::vector<uint8_t> processed_data = data;

    // SR-5 / SR-6 / SR-6a: decide from the BYTES whether compression is worth
    // anything for this payload. Video, images, Office documents (ZIP
    // containers) and the conversion pipeline's own renditions gain nothing,
    // and the cost is paid again on every read.
    const bool compression_on = context->storage && context->storage->is_compression_enabled();
    // The measurement is opt-in. With it off, compression behaves exactly as it
    // always has — everything is compressed when compression is enabled — so the
    // first deploy of this work changes nothing about what is WRITTEN and stays
    // reversible. See Config::storage_selective_compression.
    CompressionPolicyConfig comp_cfg;
    comp_cfg.enabled = compression_on;
    const CompressionDecision comp_decision =
        context->config.storage_selective_compression
            ? decide_compression(data, comp_cfg)
            : CompressionDecision{compression_on,
                                  compression_on ? CompressionDecisionReason::MeasuredGood
                                                 : CompressionDecisionReason::Disabled,
                                  -1.0};

    // §7.1 / SR-33: v2 is written only when the deployment asks for it. The
    // reader is always present; this switch is what P6 turns on, separately
    // from the deploy that shipped the code.
    const bool write_v2 = (context->config.storage_write_format == 2);

    // v2 compresses and encrypts per block, so the whole-payload transforms
    // below are skipped entirely rather than run and discarded.
    const bool applied_compression = !write_v2 && comp_decision.compress;

    if (applied_compression) {
        try {
            processed_data = fileengine::CryptoUtils::compress_data(processed_data);
            SERVER_LOG_DEBUG("FileSystem::write_version_bytes", "Data compressed from " + std::to_string(data.size()) +
                             " to " + std::to_string(processed_data.size()) + " bytes");
        } catch (const std::exception& e) {
            SERVER_LOG_ERROR("FileSystem::write_version_bytes", "Compression failed: " + std::string(e.what()));
            return Result<void>::err("Failed to compress data: " + std::string(e.what()));
        }
    } else if (comp_cfg.enabled) {
        SERVER_LOG_DEBUG("FileSystem::write_version_bytes", std::string("Compression skipped (") +
                         comp_decision.reason_name() + ") for " + file_uid);
    }

    // Check if encryption is enabled for this tenant/context
    const bool encryption_on = context->storage && context->storage->is_encryption_enabled();
    const bool applied_encryption = !write_v2 && encryption_on;
    if (applied_encryption) {
        try {
            // Get the encryption key from the config
            std::string encryption_key = context->config.encryption_key;
            if (encryption_key.empty()) {
                return Result<void>::err("Encryption key not available");
            }

            processed_data = fileengine::CryptoUtils::encrypt_data(processed_data, encryption_key);
            SERVER_LOG_DEBUG("FileSystem::write_version_bytes", "Data encrypted successfully");
        } catch (const std::exception& e) {
            SERVER_LOG_ERROR("FileSystem::write_version_bytes", "Encryption failed: " + std::string(e.what()));
            return Result<void>::err("Failed to encrypt data: " + std::string(e.what()));
        }
    }

    if (write_v2) {
        v2::Options o;
        o.encrypt = encryption_on;
        // v2 decides compression per BLOCK (SR-31), so the whole-payload
        // decision above only says whether to try at all.
        o.compress = comp_cfg.enabled;
        o.block_size = v2::kDefaultBlockSize;
        v2::VersionIdentity vid;
        vid.file_uid = file_uid;
        vid.version_timestamp = version_timestamp;

        std::vector<uint8_t> encoded;
        auto enc = v2::encode(data, context->config.encryption_key, vid, encoded, o);
        if (enc) {
            return Result<void>::err(std::string("Failed to encode storage format v2: ") +
                                     v2::status_name(enc.status) + " (" + enc.detail + ")");
        }
        processed_data.swap(encoded);
    }

    // Store the processed file in storage
    auto storage_result = context->storage->store_file(file_uid, version_timestamp, processed_data, tenant);
    if (!storage_result.success) {
        return Result<void>::err("Failed to store file in storage: " + storage_result.error);
    }

    // Record file creation in storage tracker for cache management
    if (context->storage_tracker) {
        context->storage_tracker->record_file_creation(storage_result.value, data.size(), tenant);
    }
    
    // Record the version in the database
    auto insert_version_result = context->db->insert_version(file_uid, version_timestamp, data.size(),
                                                             storage_result.value, user, tenant);
    if (!insert_version_result.success) {
        return Result<void>::err("Failed to record version: " + insert_version_result.error);
    }

    // SR-1: record what was actually applied, in the same operation that
    // records the version. A failure here is fatal rather than logged: a
    // version whose transform is unrecorded reads back through the
    // configuration fallback, and if the flags ever change that read is
    // silently wrong. Refusing the write is the recoverable outcome.
    {
        VersionTransform vt;
        // For v2 the header is authoritative (SR-35) and carries all of this;
        // the columns are the index that selects a reader cheaply.
        vt.compressed = write_v2 ? comp_cfg.enabled : applied_compression;
        vt.encrypted = write_v2 ? encryption_on : applied_encryption;
        vt.storage_format = write_v2 ? 2 : 1;
        vt.key_id = 0;
        auto rec = context->db->set_version_transform(file_uid, version_timestamp, vt, tenant);
        if (!rec.success) {
            return Result<void>::err("Failed to record storage transform: " + rec.error);
        }
    }

    return Result<void>::ok();
}

namespace {

// Undo what the WRITE did to a stored blob, read off the version row (SR-2):
// v2 by its own header, v1 by the recorded compressed/encrypted flags.
Result<std::vector<uint8_t>> decode_stored_version(TenantContext* context,
                                                   std::vector<uint8_t> blob,
                                                   const std::string& file_uid,
                                                   const std::string& version_timestamp,
                                                   const std::string& tenant) {
    const AppliedTransform applied = resolve_applied_transform(
        context->db, context->storage.get(), file_uid, version_timestamp, tenant);

    if (applied.storage_format == 2) {
        return decode_v2_buffer(blob, context->config.encryption_key, file_uid, version_timestamp);
    }
    if (applied.encrypt) {
        const std::string& encryption_key = context->config.encryption_key;
        if (encryption_key.empty()) {
            return Result<std::vector<uint8_t>>::err("Encryption key not available");
        }
        try {
            blob = fileengine::CryptoUtils::decrypt_data(blob, encryption_key);
        } catch (const std::exception& e) {
            return Result<std::vector<uint8_t>>::err("Failed to decrypt version data: " + std::string(e.what()));
        }
    }
    if (applied.compress) {
        try {
            blob = fileengine::CryptoUtils::decompress_data(blob);
        } catch (const std::exception& e) {
            return Result<std::vector<uint8_t>>::err("Failed to decompress version data: " + std::string(e.what()));
        }
    }
    return Result<std::vector<uint8_t>>::ok(std::move(blob));
}

}  // namespace

Result<std::vector<uint8_t>> FileSystem::read_version_content(TenantContext* context,
                                                              const std::string& file_uid,
                                                              const std::string& version_timestamp,
                                                              const std::string& tenant) {
    if (!context || !context->db) {
        return Result<std::vector<uint8_t>>::err("Database not available for tenant: " + tenant);
    }
    auto path_result = context->db->get_version_storage_path(file_uid, version_timestamp, tenant);
    if (!path_result.success || !path_result.value.has_value()) {
        return Result<std::vector<uint8_t>>::err("Version storage path not found for " + file_uid +
                                                 " @ " + version_timestamp);
    }

    std::vector<uint8_t> blob;
    bool have = false;
    if (context->storage) {
        auto local = context->storage->read_file(path_result.value.value(), tenant);
        if (local.success) { blob = std::move(local.value); have = true; }
    }
    // The disk cull keeps only what is synced to the object store (cache-cull
    // invariant), so a version missing locally is fetched from there — the
    // blob is the same bytes, and the local copy is rehydrated best-effort.
    if (!have && context->object_store) {
        const std::string remote = context->object_store->get_storage_path(file_uid, version_timestamp, tenant);
        auto r = context->object_store->read_file(remote, tenant);
        if (r.success) {
            blob = std::move(r.value);
            have = true;
            if (context->storage) {
                auto back = context->storage->store_file(file_uid, version_timestamp, blob, tenant);
                if (!back.success) {
                    SERVER_LOG_WARN("FileSystem::read_version_content",
                                    "Could not rehydrate " + file_uid + " @ " + version_timestamp +
                                    " locally: " + back.error);
                }
            }
        }
    }
    if (!have) {
        return Result<std::vector<uint8_t>>::err("Version content not found for " + file_uid +
                                                 " @ " + version_timestamp);
    }
    return decode_stored_version(context, std::move(blob), file_uid, version_timestamp, tenant);
}

Result<void> FileSystem::put(const std::string& file_uid, const std::vector<uint8_t>& data,
                             const std::string& user,
                             const std::vector<std::string>& roles,
                             const std::string& tenant) {
    auto context = get_tenant_context(tenant);
    if (!context || !context->db || !context->storage) {
        return Result<void>::err("Database or storage not available for tenant: " + tenant);
    }
    
    // Check permissions - the user needs write permission on the file
    auto perm_result = validate_user_permissions(file_uid, user, roles, static_cast<int>(Permission::WRITE), tenant);
    if (!perm_result.success || !perm_result.value) {
        return Result<void>::err("User does not have permission to write file");
    }
    
    // Get the file info to check if it exists
    auto file_info_result = context->db->get_file_by_uid(file_uid, tenant);
    if (!file_info_result.success || !file_info_result.value.has_value()) {
        return Result<void>::err("File does not exist");
    }
    
    
    // Check if we need to perform cache pruning before storing
    // Only proceed with cache management if object store is available to prevent data loss
    if (file_culler_ && context->object_store) {
        // Verify object store is initialized and available
        bool object_store_available = context->object_store->is_initialized();
        if (object_store_available) {
            // Try to perform culling to free up space for the specific file size
            size_t file_size = data.size();
            auto culling_result = file_culler_->perform_culling_for_space(file_size);
            if (!culling_result.success) {
                // Log the error but continue with the operation
                SERVER_LOG_WARN("FileSystem::put", "Cache culling failed: " + culling_result.error);
            }
        } else {
            // If object store is not available, we cannot safely cull local files
            return Result<void>::err("Object store not available - cannot perform cache culling to make space");
        }
    } else if (file_culler_ && !context->object_store) {
        // If culling is enabled but no object store is configured, return an error to prevent data loss
        return Result<void>::err("Cache culling requires object store configuration to prevent data loss");
    }

    // Claim a version id no other write to this file holds (version_id.h).
    auto reserved = version_id::reserve(*context->storage, file_uid, tenant);
    if (!reserved.success) return Result<void>::err(reserved.error);
    const std::string version_timestamp = reserved.value.version;

    // Encode, store, and record the version + its transform (SR-1).
    auto written = write_version_bytes(context, file_uid, version_timestamp, data, user, tenant);
    if (!written.success) {
        std::error_code ec;
        std::filesystem::remove(reserved.value.path, ec);
        return written;
    }

    // Point the file at the new version.
    auto update_result = context->db->update_file_current_version(file_uid, version_timestamp, tenant);
    if (!update_result.success) {
        return Result<void>::err("Failed to update current version: " + update_result.error);
    }

    // Keep files.size in sync with the current content so stat/listdir report
    // the real byte size (the version table alone is not read by stat).
    auto update_size_result = context->db->update_file_size(file_uid, static_cast<int64_t>(data.size()), tenant);
    if (!update_size_result.success) {
        SERVER_LOG_ERROR("FileSystem::put", ServerLogger::getInstance().detailed_log_prefix() +
                  "Failed to update file size for " + file_uid + ": " + update_size_result.error);
    }

    // Update the modification time
    auto update_time_result = context->db->update_file_modified(file_uid, tenant);
    if (!update_time_result.success) {
        // Log error but don't fail the operation
    }
    
    // If we have an object store, consider backing up asynchronously using the async worker thread
// TODO: Implement async worker thread to save to the object store so that the operation can return as soon as the local write is complete. Make sure to not conflict with the startup or connection recovery sync. Debug log-level needs to be very detailed.
    if (context->object_store) {
        SERVER_LOG_DEBUG("FileSystem::put", ServerLogger::getInstance().detailed_log_prefix() +
                  "[PERFORMANCE ENHANCEMENT] Object store available, scheduling async backup for file_uid: " + file_uid +
                  " [CONCURRENCY WARNING] Ensure this doesn't conflict with startup/connection recovery sync operations");

        // Schedule the backup to happen asynchronously on the backup worker thread
        // This allows the PUT operation to return immediately after local storage is complete
        {
            std::lock_guard<std::mutex> lock(queue_mutex_);
            // Pass the version timestamp that was used when storing the file
            backup_queue_.push({file_uid, tenant, version_timestamp});
            SERVER_LOG_DEBUG("FileSystem::put", ServerLogger::getInstance().detailed_log_prefix() +
                      "[PERFORMANCE ENHANCEMENT] Backup task queued for file_uid: " + file_uid +
                      " with version: " + version_timestamp);
        }
        queue_cv_.notify_one(); // Wake up the backup worker thread

        SERVER_LOG_DEBUG("FileSystem::put", ServerLogger::getInstance().detailed_log_prefix() +
                  "[PERFORMANCE ENHANCEMENT] Async backup scheduled, returning immediately while backup continues in background");
    } else {
        SERVER_LOG_DEBUG("FileSystem::put", ServerLogger::getInstance().detailed_log_prefix() +
                  "[PERFORMANCE ENHANCEMENT] No object store available, skipping async backup for file_uid: " + file_uid);
    }

    // CRITICAL CONCURRENCY INFO: Operation completed successfully but potential race conditions may occur
    // during the async backup process that happens after this method returns
    SERVER_LOG_DEBUG("FileSystem::put", ServerLogger::getInstance().detailed_log_prefix() +
              "Put operation completed successfully for file_uid: " + file_uid +
              " [CONCURRENCY CRITICAL] NOTE: Race conditions possible during async operations after this point");

    emit_fs_event(tenant, FileEventType::FileUpdated, file_uid, user);
    // Non-versioned sidecars keep exactly one version (see below). The new
    // version is already committed, so a failure here must NOT fail the write —
    // the caller would see an error for content that landed, and a retry would
    // add another version. It is logged loudly instead, and the next write
    // retires every superseded version, not just the newest, so it self-heals.
    if (auto r = retire_superseded_sidecar_versions(file_uid, user, roles, tenant); !r.success) {
        SERVER_LOG_ERROR("FileSystem", "sidecar " + file_uid + " keeps superseded versions: " + r.error);
    }
    return Result<void>::ok();
}

Result<std::vector<uint8_t>> FileSystem::get(const std::string& file_uid,
                                              const std::string& user,
                                              const std::vector<std::string>& roles,
                                              const std::string& tenant) {
    auto context = get_tenant_context(tenant);
    if (!context || !context->db) {
        return Result<std::vector<uint8_t>>::err("Database not available for tenant: " + tenant);
    }

    // Check permissions - the user needs read permission on the file
    auto perm_result = validate_user_permissions(file_uid, user, roles, static_cast<int>(Permission::READ), tenant);
    if (!perm_result.success || !perm_result.value) {
        return Result<std::vector<uint8_t>>::err("User does not have permission to read file");
    }

    // Get the file info to determine the current version
    auto file_info_result = context->db->get_file_by_uid(file_uid, tenant);
    if (!file_info_result.success || !file_info_result.value.has_value()) {
        return Result<std::vector<uint8_t>>::err("File does not exist");
    }

    std::string current_version = file_info_result.value->version;
    if (current_version.empty()) {
        // If no version is set, get the latest version
        auto versions_result = list_versions(file_uid, user, roles, tenant);
        if (!versions_result.success || versions_result.value.empty()) {
            return Result<std::vector<uint8_t>>::err("No versions available for file");
        }
        current_version = versions_result.value[0]; // Latest version
    }

    // Look up the actual stored path from the versions table. The schema's
    // storage_path column is the source of truth — important for restored
    // versions where (uid, new_timestamp) doesn't map to a real file but the
    // row points at an older version's file.
    std::string local_storage_path;
    auto path_result = context->db->get_version_storage_path(file_uid, current_version, tenant);
    if (path_result.success && path_result.value.has_value()) {
        local_storage_path = path_result.value.value();
    } else {
        // Fallback: derive from (uid, version_timestamp). Covers callers
        // that wrote bytes before a versions row existed.
        local_storage_path = context->storage->get_storage_path(file_uid, current_version, tenant);
    }
    std::string s3_storage_path = context->object_store ?
        context->object_store->get_storage_path(file_uid, current_version, tenant) : "N/A";

    SERVER_LOG_DEBUG("FileSystem::get", "File UID: " + file_uid);
    SERVER_LOG_DEBUG("FileSystem::get", "Current version: " + current_version);
    SERVER_LOG_DEBUG("FileSystem::get", "Tenant: " + tenant);
    SERVER_LOG_DEBUG("FileSystem::get", "Local storage path: " + local_storage_path);
    SERVER_LOG_DEBUG("FileSystem::get", "S3 storage path: " + s3_storage_path);

    // Check if file exists locally
    bool file_exists_locally = false;
    if (context->storage) {
        SERVER_LOG_DEBUG("FileSystem::get", "Checking if file exists locally at: " + local_storage_path);
        auto exists_result = context->storage->file_exists(local_storage_path, tenant);
        SERVER_LOG_DEBUG("FileSystem::get", "Local file exists result: " + std::string(exists_result.success ? "success" : "error"));
        if (exists_result.success) {
            SERVER_LOG_DEBUG("FileSystem::get", "Local file exists: " + std::string(exists_result.value ? "true" : "false"));
            file_exists_locally = exists_result.value;
        } else {
            SERVER_LOG_DEBUG("FileSystem::get", "Error checking local file existence: " + exists_result.error);
        }
    } else {
        SERVER_LOG_DEBUG("FileSystem::get", "No storage context available");
    }

    // If file doesn't exist locally, attempt to restore from S3
    if (!file_exists_locally && context->object_store) {
        SERVER_LOG_DEBUG("FileSystem::get", "File does not exist locally, attempting to restore from S3");

        // Compose the path to the remote payload in object store
        std::string remote_payload_path = context->object_store->get_storage_path(file_uid, current_version, tenant);
        SERVER_LOG_DEBUG("FileSystem::get", "Remote payload path: " + remote_payload_path);

        // Check if the payload exists in the remote object store
        SERVER_LOG_DEBUG("FileSystem::get", "Checking if file exists in S3 at: " + remote_payload_path);
        auto remote_exists_result = context->object_store->file_exists(remote_payload_path, tenant);
        SERVER_LOG_DEBUG("FileSystem::get", "S3 file exists result: " + std::string(remote_exists_result.success ? "success" : "error"));

        if (remote_exists_result.success && remote_exists_result.value) {
            SERVER_LOG_DEBUG("FileSystem::get", "S3 file exists: true");

            // Read from the remote object store
            SERVER_LOG_DEBUG("FileSystem::get", "Reading file from S3 at: " + remote_payload_path);
            auto object_store_result = context->object_store->read_file(remote_payload_path, tenant);
            SERVER_LOG_DEBUG("FileSystem::get", "S3 read result: " + std::string(object_store_result.success ? "success" : "error"));

            if (object_store_result.success) {
                SERVER_LOG_DEBUG("FileSystem::get", "Successfully read " + std::to_string(object_store_result.value.size()) + " bytes from S3");

                // Store the payload locally at the expected local path (for future access)
                if (context->storage) {
                    SERVER_LOG_DEBUG("FileSystem::get", "Storing file locally at: " + local_storage_path);
                    auto store_result = context->storage->store_file(file_uid, current_version,
                                                                     object_store_result.value, tenant);
                    SERVER_LOG_DEBUG("FileSystem::get", "Local store result: " + std::string(store_result.success ? "success" : "error"));

                    if (store_result.success) {
                        SERVER_LOG_DEBUG("FileSystem::get", "File successfully restored to local storage at: " + store_result.value);
                    } else {
                        SERVER_LOG_WARN("FileSystem::get", "Failed to store file locally: " + store_result.error + " (continuing with S3 data)");
                    }
                } else {
                    SERVER_LOG_WARN("FileSystem::get", "No storage context available for local storage (continuing with S3 data)");
                }

                // Add to cache if available
                if (cache_manager_) {
                    cache_manager_->add_file(local_storage_path, object_store_result.value, tenant);
                    SERVER_LOG_DEBUG("FileSystem::get", "Added file to cache");
                }

                // Return the data directly from S3 (don't re-read from disk)
                SERVER_LOG_DEBUG("FileSystem::get", "Returning file data restored from S3");
                return Result<std::vector<uint8_t>>::ok(object_store_result.value);
            } else {
                SERVER_LOG_ERROR("FileSystem::get", "Failed to read file from S3: " + object_store_result.error);
            }
        } else if (!remote_exists_result.success) {
            SERVER_LOG_ERROR("FileSystem::get", "Error checking S3 file existence: " + remote_exists_result.error);
        } else {
            SERVER_LOG_DEBUG("FileSystem::get", "File does not exist in S3 at the expected path");
        }
    } else if (!context->object_store) {
        SERVER_LOG_DEBUG("FileSystem::get", "No object store context available");
    } else {
        SERVER_LOG_DEBUG("FileSystem::get", "File exists locally, no need to restore from S3");
    }

    // Now read the file from local storage (either it was already there, or restoration from S3 failed)
    if (file_exists_locally && context->storage) {
        SERVER_LOG_DEBUG("FileSystem::get", "Reading file from local storage at: " + local_storage_path);
        auto storage_result = context->storage->read_file(local_storage_path, tenant);
        if (storage_result.success) {
            SERVER_LOG_DEBUG("FileSystem::get", "Successfully read " + std::to_string(storage_result.value.size()) + " bytes from local storage");

            // Process data after reading (decrypt and decompress if needed).
            //
            // SR-2: what to undo is what the WRITE did, read off the version
            // row — not what the deployment is configured for now. Asking
            // configuration here is the defect: flip compression off and this
            // path hands the raw zlib stream back as the file's content, with
            // no error.
            std::vector<uint8_t> processed_data = storage_result.value;
            const AppliedTransform applied = resolve_applied_transform(
                context->db, context->storage.get(), file_uid, current_version, tenant);

            if (applied.storage_format == 2) {
                auto dec = decode_v2_buffer(processed_data, context->config.encryption_key,
                                            file_uid, current_version);
                if (!dec.success) return Result<std::vector<uint8_t>>::err(dec.error);
                if (cache_manager_) cache_manager_->add_file(local_storage_path, dec.value, tenant);
                return Result<std::vector<uint8_t>>::ok(dec.value);
            }

            if (applied.encrypt) {
                try {
                    // Get the encryption key from the config
                    std::string encryption_key = context->config.encryption_key;
                    if (encryption_key.empty()) {
                        return Result<std::vector<uint8_t>>::err("Encryption key not available");
                    }

                    processed_data = fileengine::CryptoUtils::decrypt_data(processed_data, encryption_key);
                    SERVER_LOG_DEBUG("FileSystem::get", "Data decrypted successfully");
                } catch (const std::exception& e) {
                    SERVER_LOG_ERROR("FileSystem::get", "Decryption failed: " + std::string(e.what()));
                    return Result<std::vector<uint8_t>>::err("Failed to decrypt data: " + std::string(e.what()));
                }
            }

            if (applied.compress) {
                try {
                    processed_data = fileengine::CryptoUtils::decompress_data(processed_data);
                    SERVER_LOG_DEBUG("FileSystem::get", "Data decompressed successfully");
                } catch (const std::exception& e) {
                    SERVER_LOG_ERROR("FileSystem::get", "Decompression failed: " + std::string(e.what()));
                    return Result<std::vector<uint8_t>>::err("Failed to decompress data: " + std::string(e.what()));
                }
            }

            // Add to cache if available
            if (cache_manager_) {
                cache_manager_->add_file(local_storage_path, processed_data, tenant);
            }
            return Result<std::vector<uint8_t>>::ok(processed_data);
        } else {
            SERVER_LOG_ERROR("FileSystem::get", "Failed to read file from local storage: " + storage_result.error);
            return Result<std::vector<uint8_t>>::err("Failed to read file from local storage: " + storage_result.error);
        }
    }

    SERVER_LOG_ERROR("FileSystem::get", "File content not found in storage or object store");
    return Result<std::vector<uint8_t>>::err("File content not found in storage or object store");
}

Result<void> FileSystem::put_stream(const std::string& file_uid,
                                    const std::function<bool(std::vector<uint8_t>&)>& next_chunk,
                                    const std::string& user,
                                    const std::vector<std::string>& roles,
                                    const std::string& tenant) {
    auto context = get_tenant_context(tenant);
    if (!context || !context->db || !context->storage) {
        return Result<void>::err("Database or storage not available for tenant: " + tenant);
    }
    auto perm_result = validate_user_permissions(file_uid, user, roles, static_cast<int>(Permission::WRITE), tenant);
    if (!perm_result.success || !perm_result.value) {
        return Result<void>::err("User does not have permission to write file");
    }
    auto file_info_result = context->db->get_file_by_uid(file_uid, tenant);
    if (!file_info_result.success || !file_info_result.value.has_value()) {
        return Result<void>::err("File does not exist");
    }
    // Mirror put()'s culling safety guard: without an object store we cannot
    // safely free local space (and a stream has no known size to cull by).
    if (file_culler_ && !context->object_store) {
        return Result<void>::err("Cache culling requires object store configuration to prevent data loss");
    }

    // Claim the version id BEFORE a byte is streamed: two uploads that start in
    // the same millisecond used to share one path and interleave (version_id.h).
    auto reserved = version_id::reserve(*context->storage, file_uid, tenant);
    if (!reserved.success) return Result<void>::err(reserved.error);
    const std::string version_timestamp = reserved.value.version;
    const std::string storage_path = reserved.value.path;
    // Give the claim back on any failure before the blob is complete, so an
    // abandoned upload leaves no empty file behind.
    struct Unclaim {
        std::string path; bool keep = false;
        ~Unclaim() { if (!keep) { std::error_code ec; std::filesystem::remove(path, ec); } }
    } unclaim{storage_path};

    const bool compression_allowed = context->storage->is_compression_enabled();
    const bool do_encrypt = context->storage->is_encryption_enabled();
    std::string encryption_key;
    if (do_encrypt) {
        encryption_key = context->config.encryption_key;
        if (encryption_key.empty()) return Result<void>::err("Encryption key not available");
    }

    // SR-7: a streaming write cannot see the whole payload, so the compression
    // decision is made from the FIRST buffer and applied unchanged to the rest.
    // That is also why the answer has to be recorded (SR-1) rather than
    // recomputed on read — nothing later in the stream can revise it.
    std::vector<uint8_t> first_chunk;
    {
        // next_chunk THROWS when its input failed rather than ended (a client
        // that went away mid-upload): that must fail the write, never be
        // mistaken for end-of-input and commit a truncated version. The probe
        // is outside the main try below, so it needs its own.
        std::vector<uint8_t> probe;
        try {
            while (next_chunk(probe)) {
                if (!probe.empty()) { first_chunk = probe; break; }
            }
        } catch (const std::exception& e) {
            return Result<void>::err(std::string("Failed to stream file to storage: ") + e.what());
        }
    }
    CompressionPolicyConfig stream_cfg;
    stream_cfg.enabled = compression_allowed;
    const CompressionDecision stream_decision =
        context->config.storage_selective_compression
            ? decide_compression(first_chunk, stream_cfg)
            : CompressionDecision{compression_allowed,
                                  compression_allowed ? CompressionDecisionReason::MeasuredGood
                                                      : CompressionDecisionReason::Disabled,
                                  -1.0};
    const bool do_compress = stream_decision.compress;
    if (compression_allowed && !do_compress) {
        SERVER_LOG_DEBUG("FileSystem::put_stream", std::string("Compression skipped (") +
                         stream_decision.reason_name() + ") for " + file_uid);
    }

    // §7.1 / SR-33, exactly as in put(). This line is the fix for a defect that
    // reached production: put_stream used to ignore storage_write_format and
    // hard-code v1, so a deployment configured for v2 wrote v1 for every file
    // that arrived through a door — which is all of them, since StreamFileUpload
    // lands here. The config was read, the core was healthy, and nothing said
    // the setting had no effect.
    const bool write_v2 = (context->config.storage_write_format == 2);

    // v2 compresses and encrypts PER BLOCK, so the stream transforms below are
    // skipped rather than run and discarded — same division as put().
    const bool apply_stream_compression = !write_v2 && do_compress;
    const bool apply_stream_encryption  = !write_v2 && do_encrypt;

    try {
        std::filesystem::create_directories(std::filesystem::path(storage_path).parent_path());
    } catch (const std::exception& e) {
        return Result<void>::err("Failed to create storage directory: " + std::string(e.what()));
    }

    std::ofstream ofs(storage_path, std::ios::binary | std::ios::trunc);
    if (!ofs.is_open()) {
        return Result<void>::err("Failed to open storage file for writing: " + storage_path);
    }

    uint64_t original_size = 0;
    try {
        std::unique_ptr<CompressStream> compressor;
        std::unique_ptr<EncryptStream> encryptor;
        if (apply_stream_compression) compressor = std::make_unique<CompressStream>();
        if (apply_stream_encryption) encryptor = std::make_unique<EncryptStream>(encryption_key);

        std::vector<uint8_t> chunk, cbuf, ebuf;
        auto sink = [&](const uint8_t* p, size_t n) {
            if (n > 0) ofs.write(reinterpret_cast<const char*>(p), static_cast<std::streamsize>(n));
        };

        // v2::Writer takes plaintext in whatever chunking it arrives in and cuts
        // its own blocks, which is the whole reason it is a Writer and not just
        // encode() — so the door's chunk sizes never reach the format.
        std::unique_ptr<v2::Writer> v2w;
        if (write_v2) {
            v2::Options o;
            o.encrypt = do_encrypt;
            // v2 decides compression per block (SR-31); the stream decision
            // above only says whether to try at all.
            o.compress = compression_allowed;
            o.block_size = v2::kDefaultBlockSize;
            v2::VersionIdentity vid;
            vid.file_uid = file_uid;
            vid.version_timestamp = version_timestamp;
            v2w = std::make_unique<v2::Writer>(
                [&](const uint8_t* p, size_t n) { sink(p, n); return true; },
                encryption_key, vid, o);
        }

        // Push one plaintext chunk through compress -> encrypt -> disk, or hand
        // it to the v2 writer, which does both itself.
        auto feed = [&](const uint8_t* p, size_t n) {
            if (v2w) {
                auto e = v2w->write(p, n);
                if (e) {
                    throw std::runtime_error(std::string("storage format v2 write failed: ") +
                                             v2::status_name(e.status) + " (" + e.detail + ")");
                }
                return;
            }
            if (apply_stream_compression) { compressor->update(p, n, cbuf); p = cbuf.data(); n = cbuf.size(); }
            if (n == 0) return;
            if (apply_stream_encryption) { encryptor->update(p, n, ebuf); sink(ebuf.data(), ebuf.size()); }
            else sink(p, n);
        };

        // The first buffer was already pulled above to make the decision; feed
        // it before resuming the stream so no bytes are lost or reordered.
        if (!first_chunk.empty()) {
            original_size += first_chunk.size();
            feed(first_chunk.data(), first_chunk.size());
        }
        while (next_chunk(chunk)) {
            if (chunk.empty()) continue;
            original_size += chunk.size();
            feed(chunk.data(), chunk.size());
        }

        if (v2w) {
            // ALWAYS finish, including for an empty payload. v2 is
            // self-describing, so a zero-byte file is still a header, an empty
            // block index, a trailer and a footer — a truly empty blob would be
            // unreadable rather than empty, and the reader would be right to
            // refuse it.
            auto e = v2w->finish();
            if (e) {
                throw std::runtime_error(std::string("storage format v2 finish failed: ") +
                                         v2::status_name(e.status) + " (" + e.detail + ")");
            }
            ofs.flush();
            ofs.close();
        } else if (original_size == 0) {
            // Empty content -> empty blob (matches the one-shot convention where
            // compress/encrypt of empty data yields an empty stored blob).
            ofs.close();
        } else {
            if (apply_stream_compression) {
                compressor->finish(cbuf);            // flush trailing compressed bytes
                if (!cbuf.empty()) {
                    if (apply_stream_encryption) { encryptor->update(cbuf.data(), cbuf.size(), ebuf); sink(ebuf.data(), ebuf.size()); }
                    else sink(cbuf.data(), cbuf.size());
                }
            }
            if (apply_stream_encryption) {
                encryptor->finish(ebuf);             // appends the 16-byte GCM tag
                sink(ebuf.data(), ebuf.size());
            }
            ofs.flush();
            ofs.close();
        }
        if (ofs.fail()) throw std::runtime_error("write error on " + storage_path);
        unclaim.keep = true;
    } catch (const std::exception& e) {
        if (ofs.is_open()) ofs.close();
        std::error_code ec;
        std::filesystem::remove(storage_path, ec);   // drop the partial file
        return Result<void>::err(std::string("Failed to stream file to storage: ") + e.what());
    }

    // Bookkeeping — identical to put().
    if (context->storage_tracker) {
        context->storage_tracker->record_file_creation(storage_path, original_size, tenant);
    }
    auto update_result = context->db->update_file_current_version(file_uid, version_timestamp, tenant);
    if (!update_result.success) return Result<void>::err("Failed to update current version: " + update_result.error);
    auto insert_version_result = context->db->insert_version(file_uid, version_timestamp,
                                                             static_cast<int64_t>(original_size), storage_path, user, tenant);
    if (!insert_version_result.success) return Result<void>::err("Failed to record version: " + insert_version_result.error);
    {
        // SR-1, as in put(): fatal rather than logged.
        VersionTransform vt;
        // Mirrors put(): under v2 the per-payload booleans describe what the
        // format was ALLOWED to do, because the actual choice is per block.
        vt.compressed = write_v2 ? compression_allowed : do_compress;
        vt.encrypted = do_encrypt;
        vt.storage_format = write_v2 ? 2 : 1;
        vt.key_id = 0;
        auto rec = context->db->set_version_transform(file_uid, version_timestamp, vt, tenant);
        if (!rec.success) return Result<void>::err("Failed to record storage transform: " + rec.error);
    }
    auto update_size_result = context->db->update_file_size(file_uid, static_cast<int64_t>(original_size), tenant);
    if (!update_size_result.success) {
        SERVER_LOG_ERROR("FileSystem::put_stream", "Failed to update file size for " + file_uid + ": " + update_size_result.error);
    }
    context->db->update_file_modified(file_uid, tenant);

    if (context->object_store) {
        {
            std::lock_guard<std::mutex> lock(queue_mutex_);
            backup_queue_.push({file_uid, tenant, version_timestamp});
        }
        queue_cv_.notify_one();
    }
    emit_fs_event(tenant, FileEventType::FileUpdated, file_uid, user);
    // Non-versioned sidecars keep exactly one version (see below). The new
    // version is already committed, so a failure here must NOT fail the write —
    // the caller would see an error for content that landed, and a retry would
    // add another version. It is logged loudly instead, and the next write
    // retires every superseded version, not just the newest, so it self-heals.
    if (auto r = retire_superseded_sidecar_versions(file_uid, user, roles, tenant); !r.success) {
        SERVER_LOG_ERROR("FileSystem", "sidecar " + file_uid + " keeps superseded versions: " + r.error);
    }
    return Result<void>::ok();
}

// Largest plaintext run handed to the sink in one call, and therefore the
// largest gRPC message StreamFileDownload can emit.
//
// The size is chosen to be smaller than the SMALLEST default any of our clients
// applies, not merely smaller than ours: grpc-js defaults to a 4 MiB receive
// limit, so a JavaScript consumer that never sets channel options still works.
// A large message also monopolises the connection while it is written, which is
// the congestion this bound exists to prevent.
static constexpr size_t kMaxStreamChunkBytes = 1024 * 1024;


Result<void> FileSystem::get_stream(const std::string& file_uid,
                                    const std::function<bool(const uint8_t*, size_t)>& raw_on_chunk,
                                    const std::string& user,
                                    const std::vector<std::string>& roles,
                                    const std::string& tenant,
                                    const std::string& version_timestamp) {
    // SR-21: the whole file, byte for byte as before. get_range with no window
    // is the same code path, so there is no second implementation to drift.
    return get_range(file_uid, 0, 0, raw_on_chunk, user, roles, tenant,
                     version_timestamp, nullptr);
}

Result<void> FileSystem::get_range(const std::string& file_uid,
                                   int64_t req_offset, int64_t req_length,
                                   const std::function<bool(const uint8_t*, size_t)>& raw_on_chunk,
                                   const std::string& user,
                                   const std::vector<std::string>& roles,
                                   const std::string& tenant,
                                   const std::string& version_timestamp,
                                   RangeReport* report) {
    if (req_offset < 0 || req_length < 0) {
        return Result<void>::err("Range offset and length must not be negative");
    }
    const bool windowed = (req_offset > 0 || req_length > 0);

    // The plaintext cursor. Bytes before the window are decrypted and inflated
    // (they must be — neither transform is seekable) but never handed to the
    // caller, and never cross the RPC boundary. That is the whole of tier 1:
    // the discarded bytes stop being transmitted.
    int64_t produced = 0;                 // plaintext bytes seen so far
    int64_t delivered = 0;                // plaintext bytes handed to the caller
    bool window_done = false;

    // Every emit path below goes through this, so the bound holds regardless of
    // how much plaintext a given source produces at once. Two sources produce a
    // lot: the cold path hands over the whole restored file, and decompression
    // inflates a 256 KiB read into however much plaintext it encodes — for
    // compressible content that can be the entire file from a single read.
    // Bounding at the sink covers both, and covers whatever is added later.
    const auto on_chunk = [&](const uint8_t* p, size_t n) -> bool {
        if (n == 0) return true;
        if (window_done) return false;

        size_t consumed_here = 0;
        while (consumed_here < n) {
            const int64_t chunk_start = produced + static_cast<int64_t>(consumed_here);
            const size_t remaining = n - consumed_here;

            // Skip anything before the window.
            if (chunk_start + static_cast<int64_t>(remaining) <= req_offset) {
                consumed_here = n;
                break;
            }
            size_t skip = 0;
            if (chunk_start < req_offset) {
                skip = static_cast<size_t>(req_offset - chunk_start);
            }
            size_t avail = remaining - skip;
            if (req_length > 0) {
                const int64_t left = req_length - delivered;
                if (left <= 0) { window_done = true; break; }
                if (static_cast<int64_t>(avail) > left) avail = static_cast<size_t>(left);
            }

            size_t off = 0;
            while (off < avail) {
                const size_t take = std::min(kMaxStreamChunkBytes, avail - off);
                if (!raw_on_chunk(p + consumed_here + skip + off, take)) {
                    produced += static_cast<int64_t>(consumed_here);
                    return false;
                }
                off += take;
                delivered += static_cast<int64_t>(take);
            }
            consumed_here += skip + avail;
            if (req_length > 0 && delivered >= req_length) { window_done = true; break; }
        }
        produced += static_cast<int64_t>(n);
        // Returning false stops the read loop. For a windowed read that is the
        // early termination that makes a head range cheap; the caller's own
        // false is handled above.
        return !window_done;
    };

    auto context = get_tenant_context(tenant);
    if (!context || !context->db) {
        return Result<void>::err("Database not available for tenant: " + tenant);
    }
    auto perm_result = validate_user_permissions(file_uid, user, roles, static_cast<int>(Permission::READ), tenant);
    if (!perm_result.success || !perm_result.value) {
        return Result<void>::err("User does not have permission to read file");
    }
    auto file_info_result = context->db->get_file_by_uid(file_uid, tenant);
    if (!file_info_result.success || !file_info_result.value.has_value()) {
        return Result<void>::err("File does not exist");
    }

    // An explicit version wins; empty means "whatever the file is at now".
    std::string current_version = version_timestamp.empty()
                                      ? file_info_result.value->version
                                      : version_timestamp;
    if (current_version.empty()) {
        auto versions_result = list_versions(file_uid, user, roles, tenant);
        if (!versions_result.success || versions_result.value.empty()) {
            return Result<void>::err("No versions available for file");
        }
        current_version = versions_result.value[0];
    }

    std::string local_storage_path;
    auto path_result = context->db->get_version_storage_path(file_uid, current_version, tenant);
    if (path_result.success && path_result.value.has_value()) {
        local_storage_path = path_result.value.value();
    } else {
        local_storage_path = context->storage->get_storage_path(file_uid, current_version, tenant);
    }

    bool file_exists_locally = false;
    if (context->storage) {
        auto exists_result = context->storage->file_exists(local_storage_path, tenant);
        if (exists_result.success) file_exists_locally = exists_result.value;
    }

    // Cold path (not on local disk): restore from the object store FIRST, in
    // bounded pieces, then fall through to the local streaming path below.
    //
    // The obvious shortcut — call the whole-buffer get() and emit its result —
    // holds the entire file in memory, which is exactly what streaming exists
    // to avoid, and it is the rare-but-largest case: an archived file is
    // typically archived because it is big.
    //
    // A raw byte-for-byte copy is correct here because the object store and
    // local storage hold the SAME processed bytes: FileSystem::put encrypts and
    // compresses before either sees the data, and Storage::store_file writes
    // what it is given without re-processing. Decrypt/decompress then happens
    // once, in the local streaming loop below — the same code path a warm read
    // takes, rather than a second implementation of it.
    if (!file_exists_locally && context->object_store && context->storage) {
        const std::string remote_path =
            context->object_store->get_storage_path(file_uid, current_version, tenant);
        auto remote_exists = context->object_store->file_exists(remote_path, tenant);
        if (remote_exists.success && remote_exists.value) {
            std::error_code ec;
            std::filesystem::create_directories(
                std::filesystem::path(local_storage_path).parent_path(), ec);
            // Write to a sibling temp file and rename into place, so a restore
            // interrupted half-way cannot leave a truncated file that later
            // reads would treat as the whole thing.
            const std::string tmp_path = local_storage_path + ".restore.tmp";
            std::ofstream out(tmp_path, std::ios::binary | std::ios::trunc);
            if (out.is_open()) {
                bool write_ok = true;
                auto restore = context->object_store->read_file_stream(
                    remote_path,
                    [&](const uint8_t* p, size_t n) -> bool {
                        out.write(reinterpret_cast<const char*>(p),
                                  static_cast<std::streamsize>(n));
                        write_ok = write_ok && out.good();
                        return write_ok;
                    },
                    tenant);
                out.close();
                if (restore.success && write_ok && out.good()) {
                    std::filesystem::rename(tmp_path, local_storage_path, ec);
                    if (!ec) {
                        file_exists_locally = true;
                    } else {
                        SERVER_LOG_WARN("FileSystem::get_stream",
                                        "restore rename failed: " + ec.message());
                        std::filesystem::remove(tmp_path, ec);
                    }
                } else {
                    std::filesystem::remove(tmp_path, ec);
                }
            }
        }
    }

    // Restore unavailable or unsuccessful: fall back to the whole-buffer read
    // so the request still succeeds. Bounded emit still applies (see on_chunk).
    if (!file_exists_locally) {
        auto r = version_timestamp.empty()
                     ? get(file_uid, user, roles, tenant)
                     : get_version(file_uid, current_version, user, roles, tenant);
        if (!r.success) return Result<void>::err(r.error);
        // Whole-buffer fallback: the total is simply the buffer, known before
        // the (single) emit — SR-12 holds on this path too.
        if (report) {
            const int64_t total = static_cast<int64_t>(r.value.size());
            const int64_t avail = std::max<int64_t>(0, total - req_offset);
            report->ranged = windowed;
            report->range_start = req_offset;
            report->total_size = total;
            report->range_length = req_length > 0 ? std::min<int64_t>(req_length, avail) : avail;
            report->range_method = "scan";
        }
        if (!r.value.empty()) on_chunk(r.value.data(), r.value.size());
        return Result<void>::ok();
    }

    // SR-2: the transform to undo comes from the version record, not from the
    // deployment's current flags.
    const AppliedTransform applied = resolve_applied_transform(
        context->db, context->storage.get(), file_uid, current_version, tenant);

    // ── v2: a real seek, and a fully authenticated one ─────────────────────
    //
    // This is what the format is for (§6.1, SR-28/SR-29). The reader maps the
    // plaintext offset to a block index arithmetically, reads only the blocks
    // the window lands in, and verifies the tag of every one of them. So unlike
    // the v1 path below, the cost is proportional to LENGTH rather than to
    // offset+length, and a ranged read is not an unauthenticated read.
    if (applied.storage_format == 2) {
        std::ifstream v2f(local_storage_path, std::ios::binary | std::ios::ate);
        if (!v2f.is_open()) {
            return Result<void>::err("Failed to open file for reading: " + local_storage_path);
        }
        const uint64_t stored_size = static_cast<uint64_t>(v2f.tellg());

        v2::VersionIdentity vid;
        vid.file_uid = file_uid;
        vid.version_timestamp = current_version;

        v2::Reader reader;
        auto opened = reader.open(
            [&v2f](uint64_t off, size_t len, uint8_t* dst) {
                v2f.clear();
                v2f.seekg(static_cast<std::streamoff>(off), std::ios::beg);
                if (!v2f) return false;
                v2f.read(reinterpret_cast<char*>(dst), static_cast<std::streamsize>(len));
                return static_cast<size_t>(v2f.gcount()) == len;
            },
            stored_size, context->config.encryption_key, vid);
        if (opened) {
            return Result<void>::err(std::string("storage format v2: ") +
                                     v2::status_name(opened.status) + " (" + opened.detail + ")");
        }

        const uint64_t total = reader.plaintext_size();
        // SR-12, known NOW — before the first byte. StreamFileDownload copies the
        // report onto its first gRPC frame from inside the sink, so filling it
        // only after the read (as this did) sent every first frame with
        // total_size 0 and ranged false, and no door could answer a correct 206.
        // range_length is the planned window here; it is made exact below.
        if (report) {
            const int64_t avail = std::max<int64_t>(0, static_cast<int64_t>(total) - req_offset);
            report->ranged = windowed;
            report->range_start = req_offset;
            report->range_length = req_length > 0 ? std::min<int64_t>(req_length, avail) : avail;
            report->total_size = static_cast<int64_t>(total);
            report->range_method = "seek";
            report->authenticated = true;   // SR-28: every block touched verified
        }
        // A window starting at or past the end is unsatisfiable (SR-14), and the
        // DOOR says so: StreamFileDownload sends total_size with no bytes and the
        // bridge answers 416 `bytes */total`. The v1 scan reaches exactly that by
        // emitting nothing. v2's reader instead returns RangeNotSatisfiable, which
        // surfaced as an error before any frame, so every door answered 500 to a
        // resume of an already-complete download on a v2 deployment.
        if (windowed && (static_cast<uint64_t>(req_offset) > total ||
                         (static_cast<uint64_t>(req_offset) == total && total > 0))) {
            if (report) report->range_length = 0;
            return Result<void>::ok();
        }
        int64_t emitted = 0;
        auto e = reader.read_range(
            static_cast<uint64_t>(req_offset),
            static_cast<uint64_t>(req_length),
            [&](const uint8_t* p, size_t n) {
                // Same bound as the v1 sink: one plaintext run per gRPC message.
                size_t off = 0;
                while (off < n) {
                    const size_t take = std::min(kMaxStreamChunkBytes, n - off);
                    if (!raw_on_chunk(p + off, take)) return false;
                    off += take;
                    emitted += static_cast<int64_t>(take);
                }
                return true;
            });
        if (e && e.status != v2::Status::Internal) {
            // Status::Internal here means the CALLER's sink refused, which is a
            // normal early stop, not a failure of the read.
            return Result<void>::err(std::string("storage format v2: ") +
                                     v2::status_name(e.status) + " (" + e.detail + ")");
        }
        if (report) {
            report->ranged = windowed;
            report->range_start = req_offset;
            report->range_length = emitted;
            report->total_size = static_cast<int64_t>(total);
            report->range_method = "seek";
            report->authenticated = true;   // SR-28: every block touched verified
        }
        return Result<void>::ok();
    }

    const bool do_compress = applied.compress;
    const bool do_encrypt = applied.encrypt;
    std::string encryption_key;
    if (do_encrypt) {
        encryption_key = context->config.encryption_key;
        if (encryption_key.empty()) return Result<void>::err("Encryption key not available");
    }

    // SR-12 for the v1 path, before the first byte (see the v2 branch above):
    // the total is the version's recorded size; the method is always a scan.
    if (report) {
        int64_t total = 0;
        auto sz = context->db->get_version_size(file_uid, current_version, tenant);
        if (sz.success && sz.value.has_value()) total = *sz.value;
        report->ranged = windowed;
        report->range_start = req_offset;
        report->total_size = total;
        if (total > 0) {
            const int64_t avail = std::max<int64_t>(0, total - req_offset);
            report->range_length = req_length > 0 ? std::min<int64_t>(req_length, avail) : avail;
        }
        report->range_method = "scan";
    }

    std::ifstream ifs(local_storage_path, std::ios::binary);
    if (!ifs.is_open()) {
        return Result<void>::err("Failed to open file for reading: " + local_storage_path);
    }

    try {
        std::unique_ptr<DecryptStream> decryptor;
        std::unique_ptr<DecompressStream> decompressor;
        if (do_encrypt) decryptor = std::make_unique<DecryptStream>(encryption_key);
        if (do_compress) decompressor = std::make_unique<DecompressStream>();

        std::vector<char> buf(256 * 1024);
        std::vector<uint8_t> dbuf, ddbuf;
        bool aborted = false;
        // Emit decrypted+decompressed plaintext to the caller.
        auto emit = [&](const uint8_t* p, size_t n) {
            if (n == 0 || aborted) return;
            if (do_compress) {
                decompressor->update(p, n, ddbuf);
                if (!ddbuf.empty() && !on_chunk(ddbuf.data(), ddbuf.size())) aborted = true;
            } else {
                if (!on_chunk(p, n)) aborted = true;
            }
        };
        // disk bytes -> decrypt -> emit
        auto consume = [&](const uint8_t* p, size_t n) {
            if (do_encrypt) { decryptor->update(p, n, dbuf); emit(dbuf.data(), dbuf.size()); }
            else emit(p, n);
        };

        while (!aborted) {
            ifs.read(buf.data(), static_cast<std::streamsize>(buf.size()));
            std::streamsize n = ifs.gcount();
            if (n <= 0) break;
            consume(reinterpret_cast<const uint8_t*>(buf.data()), static_cast<size_t>(n));
        }
        // SR-15 / SR-16. finish() is what verifies the GCM tag, and it can only
        // do so over the WHOLE object. A read that stopped early never saw the
        // tail, so calling finish() on it is a guaranteed spurious failure —
        // and the bytes it did emit were therefore not authenticated, which the
        // report has to say out loud rather than leave to be assumed.
        //
        // A full read (offset 0, length 0, run to completion) still verifies,
        // exactly as before. That line must not blur: adding ranges must not
        // weaken the integrity guarantee of an ordinary download.
        const bool ran_to_completion = !aborted && !window_done;
        if (ran_to_completion) {
            if (do_encrypt) {
                decryptor->finish(dbuf);     // verifies the GCM tag (throws on mismatch)
                if (!dbuf.empty()) emit(dbuf.data(), dbuf.size());
            }
            if (do_compress) {
                decompressor->finish(ddbuf);
                if (!ddbuf.empty()) on_chunk(ddbuf.data(), ddbuf.size());
            }
        }
        // Unencrypted content has no tag to verify, so it is trivially "as
        // authenticated as it ever was"; encrypted content is authenticated
        // only when finish() ran.
        if (report) report->authenticated = !do_encrypt || ran_to_completion;
    } catch (const std::exception& e) {
        return Result<void>::err(std::string("Failed to stream file from storage: ") + e.what());
    }

    if (report) {
        report->ranged = windowed;
        report->range_start = req_offset;
        report->range_length = delivered;
        // SR-12: the plaintext length of the WHOLE version, not of what this
        // read happened to touch. A windowed read stops early, so `produced` is
        // not it — the authority is the version row, which is also what lets a
        // door emit a valid Content-Range without a second Stat.
        report->total_size = 0;
        if (context->db) {
            auto sz = context->db->get_version_size(file_uid, current_version, tenant);
            if (sz.success && sz.value.has_value()) report->total_size = *sz.value;
        }
        if (report->total_size == 0 && !windowed) report->total_size = produced;
        // Tier 1 serves every format by windowing at the sink, which costs
        // offset+length. SR-13 requires saying so rather than letting callers
        // infer it from latency.
        report->range_method = "scan";
    }
    return Result<void>::ok();
}

Result<FileInfo> FileSystem::stat(const std::string& file_uid, const std::string& user,
                                  const std::vector<std::string>& roles,
                                  const std::string& tenant) {
    auto context = get_tenant_context(tenant);
    if (!context || !context->db) {
        return Result<FileInfo>::err("Database not available for tenant: " + tenant);
    }
    
    // Check permissions - the user needs read permission on the file
    auto perm_result = validate_user_permissions(file_uid, user, roles, static_cast<int>(Permission::READ), tenant);
    if (!perm_result.success || !perm_result.value) {
        return Result<FileInfo>::err("User does not have permission to access file info");
    }
    
    auto db_result = context->db->get_file_by_uid(file_uid, tenant);
    if (!db_result.success || !db_result.value.has_value()) {
        return Result<FileInfo>::err("File does not exist");
    }
    
    return Result<FileInfo>::ok(db_result.value.value());
}

Result<bool> FileSystem::exists(const std::string& file_uid, const std::string& tenant) {
    auto context = get_tenant_context(tenant);
    if (!context || !context->db) {
        return Result<bool>::err("Database not available for tenant: " + tenant);
    }

    auto db_result = context->db->get_file_by_uid(file_uid, tenant);
    if (!db_result.success) {
        return Result<bool>::err(db_result.error);
    }
    if (!db_result.value.has_value()) {
        return Result<bool>::ok(false);
    }

    // exists() has no principal so it skips the ACL path — but reachability by
    // deletion is principal-independent. A descendant of a soft-deleted folder
    // must report as not-existing so it never leaks into surfaces built on
    // exists() (e.g. the dashboard's is-live check).
    if (acl_manager_ && acl_manager_->has_deleted_ancestor(file_uid, tenant)) {
        return Result<bool>::ok(false);
    }

    return Result<bool>::ok(true);
}

namespace {
// If `desired` already names a child of `parent_uid`, append " (n)" before the
// extension to make it unique: "report.pdf" -> "report (1).pdf". Used so copy
// and move never create two siblings with the same name.
std::string unique_child_name(const std::shared_ptr<IDatabase>& db,
                              const std::string& parent_uid,
                              const std::string& desired,
                              const std::string& tenant) {
    auto existing = db->list_files_in_directory(parent_uid, tenant);
    if (!existing.success) return desired;
    const auto& files = existing.value;
    auto taken = [&](const std::string& n) {
        return std::any_of(files.begin(), files.end(),
                           [&](const FileInfo& f) { return f.name == n; });
    };
    if (!taken(desired)) return desired;
    const std::size_t dot = desired.rfind('.');
    const std::string base = (dot != std::string::npos && dot != 0) ? desired.substr(0, dot) : desired;
    const std::string ext  = (dot != std::string::npos && dot != 0) ? desired.substr(dot)    : "";
    for (int n = 1; n < 100000; ++n) {
        std::string cand = base + " (" + std::to_string(n) + ")" + ext;
        if (!taken(cand)) return cand;
    }
    return desired;
}
}  // namespace

Result<void> FileSystem::move(const std::string& src_uid, const std::string& dst_uid,
                              const std::string& user,
                              const std::vector<std::string>& roles,
                              const std::string& tenant) {
    std::optional<AclManager::CacheScope> cache_scope;
    if (acl_manager_) cache_scope.emplace(*acl_manager_);

    auto context = get_tenant_context(tenant);
    if (!context || !context->db) {
        return Result<void>::err("Database not available for tenant: " + tenant);
    }

    // Check permissions - the user needs write permission on both source and destination
    auto src_perm_result = validate_user_permissions(src_uid, user, roles, static_cast<int>(Permission::WRITE), tenant);
    if (!src_perm_result.success || !src_perm_result.value) {
        return Result<void>::err("User does not have permission to move source file");
    }

    // For move operation, dst_uid represents the new parent directory
    auto dst_perm_result = validate_user_permissions(dst_uid, user, roles, static_cast<int>(Permission::WRITE), tenant);
    if (!dst_perm_result.success || !dst_perm_result.value) {
        return Result<void>::err("User does not have permission to move to destination directory");
    }

    // Get the source file info to check if it exists and to get its type
    auto src_info_result = context->db->get_file_by_uid(src_uid, tenant);
    if (!src_info_result.success || !src_info_result.value.has_value()) {
        return Result<void>::err("Source file does not exist");
    }

    // Get the destination directory info to ensure it's a directory
    auto dst_info_result = context->db->get_file_by_uid(dst_uid, tenant);
    if (!dst_info_result.success || !dst_info_result.value.has_value()) {
        return Result<void>::err("Destination directory does not exist");
    }

    if (dst_info_result.value->type != FileType::DIRECTORY) {
        return Result<void>::err("Destination is not a directory");
    }

    // Reject moving a directory into itself or its own subtree, which would
    // splice an unreachable cycle into the tree and break later traversals.
    if (src_info_result.value->type == FileType::DIRECTORY &&
        is_within_subtree(context->db, dst_uid, src_uid, tenant)) {
        return Result<void>::err("Cannot move a directory into itself or its own subtree");
    }

    // Compute a collision-free name in the destination BEFORE re-parenting (so
    // the node isn't yet a child of dst and can't collide with itself).
    const std::string move_name =
        unique_child_name(context->db, dst_uid, src_info_result.value->name, tenant);

    // Update the parent_uid in the database to move the file/directory
    auto db_result = context->db->update_file_parent(src_uid, dst_uid, tenant);
    if (!db_result.success) {
        return Result<void>::err("Failed to move file in database: " + db_result.error);
    }

    // De-duplicate the name on collision (best-effort: the move already succeeded).
    if (move_name != src_info_result.value->name) {
        auto rn = context->db->update_file_name(src_uid, move_name, tenant);
        if (!rn.success) {
            SERVER_LOG_ERROR("FileSystem::move", ServerLogger::getInstance().detailed_log_prefix() +
                      "Moved but failed to de-duplicate name for " + src_uid + ": " + rn.error);
        }
    }

    emit_fs_event(tenant, FileEventType::FileMoved, src_uid, user);
    return Result<void>::ok();
}

Result<void> FileSystem::copy(const std::string& src_uid, const std::string& dst_uid,
                              const std::string& user,
                              const std::vector<std::string>& roles,
                              const std::string& tenant) {
    // copy is the heaviest beneficiary of the cache — recursive directory
    // copies re-validate the same ancestors as they walk the tree.
    std::optional<AclManager::CacheScope> cache_scope;
    if (acl_manager_) cache_scope.emplace(*acl_manager_);

    auto context = get_tenant_context(tenant);
    if (!context || !context->db || !context->storage) {
        return Result<void>::err("Database or storage not available for tenant: " + tenant);
    }

    // Check permissions - the user needs read permission on source and write permission on destination
    auto src_perm_result = validate_user_permissions(src_uid, user, roles, static_cast<int>(Permission::READ), tenant);
    if (!src_perm_result.success || !src_perm_result.value) {
        return Result<void>::err("User does not have permission to read source file");
    }

    // For copy operation, dst_uid represents the new parent directory
    auto dst_perm_result = validate_user_permissions(dst_uid, user, roles, static_cast<int>(Permission::WRITE), tenant);
    if (!dst_perm_result.success || !dst_perm_result.value) {
        return Result<void>::err("User does not have permission to write to destination directory");
    }

    // Get the source file info to check if it exists and to get its type
    auto src_info_result = context->db->get_file_by_uid(src_uid, tenant);
    if (!src_info_result.success || !src_info_result.value.has_value()) {
        return Result<void>::err("Source file does not exist");
    }

    auto src_info = src_info_result.value.value();

    // Get the destination directory info to ensure it's a directory
    auto dst_info_result = context->db->get_file_by_uid(dst_uid, tenant);
    if (!dst_info_result.success || !dst_info_result.value.has_value()) {
        return Result<void>::err("Destination directory does not exist");
    }

    if (dst_info_result.value->type != FileType::DIRECTORY) {
        return Result<void>::err("Destination is not a directory");
    }

    // Reject copying a directory into itself or its own subtree. This would
    // recurse without bound (each created child reappears in the next listing)
    // and crash the server, so guard before doing any work.
    if (src_info.type == FileType::DIRECTORY &&
        is_within_subtree(context->db, dst_uid, src_uid, tenant)) {
        return Result<void>::err("Cannot copy a directory into itself or its own subtree");
    }

    // Generate a new UID + a collision-free name for the copy (so copying into a
    // folder that already has "x.txt" yields "x (1).txt", not a duplicate).
    std::string new_uid = Utils::generate_uuid();
    std::string copy_name = unique_child_name(context->db, dst_uid, src_info.name, tenant);
    std::string new_path = dst_uid + "/" + copy_name;

    // If it's a directory, we need to recursively copy all contents
    if (src_info.type == FileType::DIRECTORY) {
        // Atomic creation: directory row + default/inherited ACLs from dst.
        auto grants = compute_initial_acl_grants(dst_uid, user, tenant);
        auto db_result = context->db->create_file_with_acls(new_uid, copy_name, new_path, dst_uid,
                                                           FileType::DIRECTORY, user, src_info.permissions,
                                                           grants, tenant);
        if (!db_result.success) {
            return Result<void>::err("Failed to create directory in database: " + db_result.error);
        }

        // List all entries in the source directory
        auto list_result = listdir(src_uid, user, roles, tenant);
        if (list_result.success) {
            // Recursively copy each entry in the source directory
            for (const auto& entry : list_result.value) {
                Result<void> copy_result = copy(entry.uid, new_uid, user, roles, tenant);
                if (!copy_result.success) {
                    return Result<void>::err("Failed to copy directory contents: " + copy_result.error);
                }
            }
        }

        emit_fs_event(tenant, FileEventType::DirCreated, new_uid, user);
        return Result<void>::ok();
    } else {
        // It's a regular file — copy the full version history so the copy is a
        // faithful duplicate (history preserved). list_versions() returns
        // NEWEST-first, so the latest is front(); the previous code used back()
        // (the OLDEST version), which copied stale/empty content — e.g. the empty
        // initial version of a touch-then-write file — and dropped history.
        auto versions_result = list_versions(src_uid, user, roles, tenant);
        if (!versions_result.success || versions_result.value.empty()) {
            return Result<void>::err("No versions available for source file");
        }
        const auto& versions = versions_result.value;        // newest-first
        const std::string current_version = versions.front();

        // Create the new file row first (atomic with default/inherited ACLs).
        auto grants = compute_initial_acl_grants(dst_uid, user, tenant);
        auto db_result = context->db->create_file_with_acls(new_uid, copy_name, new_path, dst_uid,
                                                           FileType::REGULAR_FILE, user, src_info.permissions,
                                                           grants, tenant);
        if (!db_result.success) {
            return Result<void>::err("Failed to create file in database: " + db_result.error);
        }

        // Copy every version (oldest -> newest) under the new UID. Each version
        // is DECODED and RE-ENCODED, never byte-copied: a v2 blob is bound to
        // its own {file_uid, version_timestamp} (SR-25), so a copied blob could
        // never be read under the new uid, and the stored length is not the
        // content size. Recording either was the defect (copy-restore-v2).
        int64_t current_size = 0;
        for (auto it = versions.rbegin(); it != versions.rend(); ++it) {
            const std::string& ver = *it;
            auto content = read_version_content(context, src_uid, ver, tenant);
            if (!content.success) {
                return Result<void>::err("Failed to read source version " + ver + ": " + content.error);
            }
            auto written = write_version_bytes(context, new_uid, ver, content.value, user, tenant);
            if (!written.success) {
                return Result<void>::err("Failed to write copied version " + ver + ": " + written.error);
            }
            if (ver == current_version) current_size = static_cast<int64_t>(content.value.size());
            // Schedule an object-store backup for this version.
            if (context->object_store) {
                {
                    std::lock_guard<std::mutex> lock(queue_mutex_);
                    backup_queue_.push({new_uid, tenant, ver});
                }
                queue_cv_.notify_one(); // Wake up the backup worker thread
            }
        }

        // Point the new file at the newest version + mirror its size.
        auto update_result = context->db->update_file_current_version(new_uid, current_version, tenant);
        if (!update_result.success) {
            return Result<void>::err("Failed to update current version: " + update_result.error);
        }
        auto copy_size_result = context->db->update_file_size(new_uid, current_size, tenant);
        if (!copy_size_result.success) {
            SERVER_LOG_ERROR("FileSystem::copy", ServerLogger::getInstance().detailed_log_prefix() +
                      "Failed to update file size for " + new_uid + ": " + copy_size_result.error);
        }

        // Update the modification time
        auto update_time_result = context->db->update_file_modified(new_uid, tenant);
        if (!update_time_result.success) {
            // Log error but don't fail the operation
        }

        // Deep-copy hidden renditions: the source file's children become children
        // of the new copy (one level; names are preserved per convention). copy()
        // rejects a file as a destination parent, so copy each rendition's content
        // and row directly here. Best-effort: a rendition failure doesn't fail the
        // file copy (renditions are regenerable by the re-rendition service).
        auto rend_list = context->db->list_files_in_directory(src_uid, tenant);
        if (rend_list.success) {
            for (const auto& rend : rend_list.value) {
                if (rend.type == FileType::DIRECTORY) continue;  // one level: files only
                auto rv = list_versions(rend.uid, user, roles, tenant);
                if (!rv.success || rv.value.empty()) {
                    SERVER_LOG_ERROR("FileSystem::copy", ServerLogger::getInstance().detailed_log_prefix() +
                              "Skipping rendition with no version: " + rend.uid);
                    continue;
                }
                // The CURRENT rendition: list_versions is newest-first, so back()
                // was the oldest — the same mistake the file loop above fixed.
                std::string r_ver = newest_version(rv.value);
                auto r_read = read_version_content(context, rend.uid, r_ver, tenant);
                if (!r_read.success) {
                    SERVER_LOG_ERROR("FileSystem::copy", ServerLogger::getInstance().detailed_log_prefix() +
                              "Skipping unreadable rendition " + rend.uid + ": " + r_read.error);
                    continue;
                }
                std::string r_new_uid = Utils::generate_uuid();
                auto r_grants = compute_initial_acl_grants(new_uid, user, tenant);
                auto r_db = context->db->create_file_with_acls(
                    r_new_uid, rend.name, new_uid + "/" + rend.name, new_uid,
                    FileType::REGULAR_FILE, user, rend.permissions, r_grants, tenant);
                if (!r_db.success) {
                    SERVER_LOG_ERROR("FileSystem::copy", ServerLogger::getInstance().detailed_log_prefix() +
                              "Failed to copy rendition " + rend.name + ": " + r_db.error);
                    continue;
                }
                // Re-encoded for the new uid (SR-25); the row comes before the bytes
                // here because write_version_bytes records against an existing file.
                auto r_written = write_version_bytes(context, r_new_uid, r_ver, r_read.value, user, tenant);
                if (!r_written.success) {
                    SERVER_LOG_ERROR("FileSystem::copy", ServerLogger::getInstance().detailed_log_prefix() +
                              "Failed to write rendition " + rend.name + ": " + r_written.error);
                    continue;
                }
                context->db->update_file_current_version(r_new_uid, r_ver, tenant);
                context->db->update_file_size(r_new_uid, static_cast<int64_t>(r_read.value.size()), tenant);
                context->db->update_file_modified(r_new_uid, tenant);
            }
        }

        emit_fs_event(tenant, FileEventType::FileCreated, new_uid, user);
        return Result<void>::ok();
    }
}

Result<void> FileSystem::rename(const std::string& uid, const std::string& new_name,
                                const std::string& user,
                                const std::vector<std::string>& roles,
                                const std::string& tenant) {
    auto context = get_tenant_context(tenant);
    if (!context || !context->db) {
        return Result<void>::err("Database not available for tenant: " + tenant);
    }
    
    // Check permissions - the user needs write permission on the file
    auto perm_result = validate_user_permissions(uid, user, roles, static_cast<int>(Permission::WRITE), tenant);
    if (!perm_result.success || !perm_result.value) {
        return Result<void>::err("User does not have permission to rename file");
    }
    
    auto db_result = context->db->update_file_name(uid, new_name, tenant);
    if (!db_result.success) {
        return Result<void>::err("Failed to rename file: " + db_result.error);
    }

    emit_fs_event(tenant, FileEventType::FileRenamed, uid, user);
    return Result<void>::ok();
}

Result<std::vector<VersionInfo>> FileSystem::list_versions_detailed(const std::string& file_uid,
                                                                    const std::string& user,
                                                                    const std::vector<std::string>& roles,
                                                                    const std::string& tenant) {
    auto context = get_tenant_context(tenant);
    if (!context || !context->db) {
        return Result<std::vector<VersionInfo>>::err("Database not available for tenant: " + tenant);
    }

    // Same gate as the timestamp-only form: knowing WHO uploaded a version is
    // part of the version history, so it is guarded by the same VIEW_VERSIONS
    // permission rather than being readable one step more cheaply.
    auto perm_result = validate_user_permissions(file_uid, user, roles, static_cast<int>(Permission::VIEW_VERSIONS), tenant); // dedicated VIEW_VERSIONS bit (H1)
    if (!perm_result.success || !perm_result.value) {
        return Result<std::vector<VersionInfo>>::err("User does not have permission to list versions");
    }

    auto db_result = context->db->list_versions_detailed(file_uid, tenant);
    if (!db_result.success) {
        return Result<std::vector<VersionInfo>>::err("Failed to list versions: " + db_result.error);
    }

    return Result<std::vector<VersionInfo>>::ok(db_result.value);
}

Result<std::vector<std::string>> FileSystem::list_versions(const std::string& file_uid,
                                                           const std::string& user,
                                                           const std::vector<std::string>& roles,
                                                           const std::string& tenant) {
    auto detailed = list_versions_detailed(file_uid, user, roles, tenant);
    if (!detailed.success) {
        return Result<std::vector<std::string>>::err(detailed.error);
    }
    std::vector<std::string> timestamps;
    timestamps.reserve(detailed.value.size());
    for (const auto& v : detailed.value) {
        timestamps.push_back(v.version_timestamp);
    }
    return Result<std::vector<std::string>>::ok(timestamps);
}

Result<std::vector<uint8_t>> FileSystem::get_version(const std::string& file_uid,
                                                     const std::string& version_timestamp,
                                                     const std::string& user,
                                                     const std::vector<std::string>& roles,
                                                     const std::string& tenant) {
    auto context = get_tenant_context(tenant);
    if (!context || !context->db) {
        return Result<std::vector<uint8_t>>::err("Database not available for tenant: " + tenant);
    }
    
    // Check permissions - the user needs read permission on the file
    auto perm_result = validate_user_permissions(file_uid, user, roles, static_cast<int>(Permission::RETRIEVE_BACK_VERSION), tenant); // dedicated RETRIEVE_BACK_VERSION bit (H1)
    if (!perm_result.success || !perm_result.value) {
        return Result<std::vector<uint8_t>>::err("User does not have permission to access version");
    }
    
    // Get the storage path for this version
    auto path_result = context->db->get_version_storage_path(file_uid, version_timestamp, tenant);
    if (!path_result.success || !path_result.value.has_value()) {
        return Result<std::vector<uint8_t>>::err("Version storage path not found");
    }
    
    std::string storage_path = path_result.value.value();
    
    // If we have a cache manager, try to get from cache first
    if (cache_manager_) {
        auto cache_result = cache_manager_->get_file(storage_path, tenant);
        if (cache_result.success) {
            return cache_result;
        }
    }
    
    // Get from storage
    if (context->storage) {
        auto storage_result = context->storage->read_file(storage_path, tenant);
        if (storage_result.success) {
            // Process data after reading (decrypt and decompress if needed).
            // SR-2: from the version record, not from current configuration.
            std::vector<uint8_t> processed_data = storage_result.value;
            const AppliedTransform applied = resolve_applied_transform(
                context->db, context->storage.get(), file_uid, version_timestamp, tenant);

            if (applied.storage_format == 2) {
                auto dec = decode_v2_buffer(processed_data, context->config.encryption_key,
                                            file_uid, version_timestamp);
                if (!dec.success) return Result<std::vector<uint8_t>>::err(dec.error);
                if (cache_manager_) cache_manager_->add_file(storage_path, dec.value, tenant);
                return Result<std::vector<uint8_t>>::ok(dec.value);
            }

            if (applied.encrypt) {
                try {
                    // Get the encryption key from the config
                    std::string encryption_key = context->config.encryption_key;
                    if (encryption_key.empty()) {
                        return Result<std::vector<uint8_t>>::err("Encryption key not available");
                    }

                    processed_data = fileengine::CryptoUtils::decrypt_data(processed_data, encryption_key);
                    SERVER_LOG_DEBUG("FileSystem::get_version", "Version data decrypted successfully");
                } catch (const std::exception& e) {
                    SERVER_LOG_ERROR("FileSystem::get_version", "Decryption failed: " + std::string(e.what()));
                    return Result<std::vector<uint8_t>>::err("Failed to decrypt version data: " + std::string(e.what()));
                }
            }

            if (applied.compress) {
                try {
                    processed_data = fileengine::CryptoUtils::decompress_data(processed_data);
                    SERVER_LOG_DEBUG("FileSystem::get_version", "Version data decompressed successfully");
                } catch (const std::exception& e) {
                    SERVER_LOG_ERROR("FileSystem::get_version", "Decompression failed: " + std::string(e.what()));
                    return Result<std::vector<uint8_t>>::err("Failed to decompress version data: " + std::string(e.what()));
                }
            }

            // Add to cache if available
            if (cache_manager_) {
                cache_manager_->add_file(storage_path, processed_data, tenant);
            }
            return Result<std::vector<uint8_t>>::ok(processed_data);
        }
    }
    
    return Result<std::vector<uint8_t>>::err("Version content not found");
}

Result<bool> FileSystem::restore_to_version(const std::string& file_uid,
                                           const std::string& version_timestamp,
                                           const std::string& user,
                                           const std::vector<std::string>& roles,
                                           const std::string& tenant) {
    auto context = get_tenant_context(tenant);
    if (!context || !context->db) {
        return Result<bool>::err("Database not available for tenant: " + tenant);
    }

    // Check if user has special permission to restore to version
    // Typically requires WRITE permission or special version management permission
    auto perm_result = validate_user_permissions(file_uid, user, roles, static_cast<int>(fileengine::Permission::RESTORE_TO_VERSION), tenant); // dedicated RESTORE_TO_VERSION bit (H1)
    if (!perm_result.success || !perm_result.value) {
        return Result<bool>::err("User does not have permission to restore to version");
    }

    // Restoring makes a NEW version with the old content. It used to insert a
    // row pointing at the old blob (Database::restore_to_version), which is
    // unreadable under v2 — the blob is bound to the OLD version_timestamp
    // (SR-25) — and recorded no transform. Decode the old version and write it
    // through the same path as a put instead.
    auto old_content = read_version_content(context, file_uid, version_timestamp, tenant);
    if (!old_content.success) {
        return Result<bool>::err("Version " + version_timestamp + " could not be read: " + old_content.error);
    }
    auto reserved = version_id::reserve(*context->storage, file_uid, tenant);
    if (!reserved.success) return Result<bool>::err(reserved.error);
    const std::string new_ts = reserved.value.version;
    auto written = write_version_bytes(context, file_uid, new_ts, old_content.value, user, tenant);
    if (!written.success) {
        std::error_code ec;
        std::filesystem::remove(reserved.value.path, ec);
        return Result<bool>::err(written.error);
    }
    auto cur = context->db->update_file_current_version(file_uid, new_ts, tenant);
    if (!cur.success) {
        return Result<bool>::err("Failed to update current version: " + cur.error);
    }
    auto sz = context->db->update_file_size(file_uid, static_cast<int64_t>(old_content.value.size()), tenant);
    if (!sz.success) {
        SERVER_LOG_ERROR("FileSystem::restore_to_version", "Failed to update file size for " + file_uid +
                         ": " + sz.error);
    }
    context->db->update_file_modified(file_uid, tenant);
    if (context->object_store) {
        {
            std::lock_guard<std::mutex> lock(queue_mutex_);
            backup_queue_.push({file_uid, tenant, new_ts});
        }
        queue_cv_.notify_one();
    }
    emit_fs_event(tenant, FileEventType::FileUpdated, file_uid, user);
    return Result<bool>::ok(true);
}

Result<void> FileSystem::backup_to_object_store(const std::string& file_uid,
                                                const std::string& tenant) {
    auto context = get_tenant_context(tenant);
    if (!context || !context->storage || !context->object_store) {
        return Result<void>::err("Storage or object store not available for tenant: " + tenant);
    }

    // Get the most recent version timestamp from the versions table
    // This ensures we're backing up the latest version that was actually stored
    auto versions_result = context->db->list_versions(file_uid, tenant);
    if (!versions_result.success || versions_result.value.empty()) {
        return Result<void>::err("No versions found for file: " + file_uid);
    }

    // list_versions returns newest-first (ORDER BY version_timestamp DESC), so
    // the CURRENT version is the front element. (Using .back() here archived the
    // OLDEST version instead of the current one.)
    std::string current_version = newest_version(versions_result.value);
    if (current_version.empty()) {
        return Result<void>::err("Version timestamp is empty for file: " + file_uid);
    }

    // Construct the local storage path directly using the desaturation pattern
    // This avoids the need to query the database for storage paths
    std::string local_storage_path = context->storage->get_storage_path(file_uid, current_version, tenant);

    // Read the file from local storage
    auto storage_result = context->storage->read_file(local_storage_path, tenant);
    if (!storage_result.success) {
        return Result<void>::err("Failed to read file from local storage: " + storage_result.error);
    }

    // Store in object store using the file UID and version timestamp
    auto obj_store_result = context->object_store->store_file(file_uid, current_version,
                                                              storage_result.value, tenant);
    if (!obj_store_result.success) {
        return Result<void>::err("Failed to store file in object store: " + obj_store_result.error);
    }

    return Result<void>::ok();
}

Result<void> FileSystem::backup_to_object_store_with_version(const std::string& file_uid,
                                                           const std::string& tenant,
                                                           const std::string& version_timestamp) {
    auto context = get_tenant_context(tenant);
    if (!context || !context->storage || !context->object_store) {
        return Result<void>::err("Storage or object store not available for tenant: " + tenant);
    }

    // Validate that the version timestamp is not empty
    if (version_timestamp.empty()) {
        return Result<void>::err("Version timestamp is empty for file: " + file_uid);
    }

    // Construct the local storage path directly using the desaturation pattern
    // This ensures we're backing up the specific version that was stored
    std::string local_storage_path = context->storage->get_storage_path(file_uid, version_timestamp, tenant);

    // Stream the local file to the object store (multipart for large files), so
    // the backup never holds the whole payload in memory.
    auto obj_store_result = context->object_store->store_file_from_path(file_uid, version_timestamp,
                                                                        local_storage_path, tenant);
    if (!obj_store_result.success) {
        return Result<void>::err("Failed to store file in object store: " + obj_store_result.error);
    }

    return Result<void>::ok();
}

// ── Non-versioned sidecars (MEDIA_SHARE.md §8.4, decided 2026-10-04) ────────────
//
// share_service's audience CSVs — `audience.csv` and `audience-<link_uid>.csv`,
// hidden children of a shared media file — are PROJECTIONS of a Postgres table
// holding outside viewers' email addresses. Their history has no value and is
// a liability: after an address is erased (a legal obligation) or a link is
// purged by retention, every earlier version would still hold it.
//
// So these files keep exactly ONE version: each write retires the one it
// superseded. This is a third path that destroys data, alongside the version
// cull and erasure, and it is deliberately as narrow and as recorded as they
// are:
//   * by NAME and PLACE only — a hidden child (parent is a file, not a folder)
//     whose name is exactly `audience.csv` or `audience-<uuid>.csv`. Nothing a
//     user creates in a folder can match, so no one can opt an ordinary file
//     out of retention by naming it;
//   * the superseded version only, in the same write that replaced it — the
//     file is never left without its current content;
//   * the same transactional accountability record a cull writes, carrying
//     reason = "unversioned_sidecar", so the record says WHY history was cut.
// It needs no CULL_VERSIONS grant: the writer is replacing a projection they
// were allowed to write, not exercising a destroy-data permission on content.
bool FileSystem::is_unversioned_sidecar_name(const std::string& name) {
    static const std::regex kPattern(
        "^audience(-[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})?\\.csv$");
    return std::regex_match(name, kPattern);
}

Result<void> FileSystem::retire_superseded_sidecar_versions(const std::string& file_uid,
                                                            const std::string& user,
                                                            const std::vector<std::string>& roles,
                                                            const std::string& tenant) {
    auto context = get_tenant_context(tenant);
    if (!context || !context->db) return Result<void>::ok();
    auto file = context->db->get_file_by_uid(file_uid, tenant);
    if (!file.success || !file.value.has_value()) return Result<void>::ok();
    if (!is_unversioned_sidecar_name(file.value->name)) return Result<void>::ok();
    auto parent = context->db->get_file_by_uid(file.value->parent_uid, tenant);
    if (!parent.success || !parent.value.has_value() ||
        parent.value->type == FileType::DIRECTORY) {
        return Result<void>::ok();       // in a folder: an ordinary, versioned file
    }
    auto versions = context->db->list_versions(file_uid, tenant);
    if (!versions.success) {
        return Result<void>::err("Failed to list versions: " + versions.error);
    }
    if (versions.value.size() <= 1) return Result<void>::ok();
    std::vector<std::string> superseded(versions.value.begin() + 1, versions.value.end());

    AccountabilityContext ctx;
    ctx.actor        = user;
    ctx.actor_roles  = roles;
    ctx.source_iface = CallerContext::current().service_id.empty()
                           ? std::string("grpc")
                           : CallerContext::current().service_id;
    auto purged = context->db->purge_versions(file_uid, superseded, versions.value.front(), 1,
                                              tenant, ctx, "unversioned_sidecar");
    if (!purged.success) {
        return Result<void>::err("Failed to retire superseded sidecar versions: " + purged.error);
    }
    if (context->storage) {
        for (const auto& vts : superseded) {
            context->storage->delete_file(
                context->storage->get_storage_path(file_uid, vts, tenant), tenant);  // best-effort
        }
    }
    return Result<void>::ok();
}

std::string FileSystem::newest_version(const std::vector<std::string>& versions_newest_first) {
    // Database::list_versions yields timestamps ORDER BY version_timestamp DESC,
    // so the newest/current version is the first element.
    return versions_newest_first.empty() ? std::string() : versions_newest_first.front();
}

Result<void> FileSystem::purge_old_versions(const std::string& file_uid, int keep_count,
                                            const std::string& user,
                                            const std::vector<std::string>& roles,
                                            const std::string& tenant) {
    auto context = get_tenant_context(tenant);
    if (!context || !context->db) {
        return Result<void>::err("Database not available for tenant: " + tenant);
    }

    // Purging permanently destroys version history — the single destroy-data
    // operation — so it requires the dedicated CULL_VERSIONS permission, never
    // WRITE. Enforced here (not just at the gRPC boundary) so no in-process
    // caller can bypass the gate. system_admin bypass is applied inside
    // validate_user_permissions.
    auto perm_result = validate_user_permissions(file_uid, user, roles,
                                                 static_cast<int>(fileengine::Permission::CULL_VERSIONS), tenant);
    if (!perm_result.success || !perm_result.value) {
        return Result<void>::err("User does not have permission to purge old versions (requires CULL_VERSIONS)");
    }

    // Always retain at least the current (newest) version so the file stays
    // readable, regardless of the requested keep_count.
    int keep = keep_count > 1 ? keep_count : 1;

    // list_versions returns newest-first.
    auto versions_result = context->db->list_versions(file_uid, tenant);
    if (!versions_result.success) {
        return Result<void>::err("Failed to list versions: " + versions_result.error);
    }
    const auto& versions = versions_result.value;
    if (static_cast<int>(versions.size()) <= keep) {
        return Result<void>::ok();  // nothing old enough to purge
    }

    // Drop everything older than the newest `keep` versions.
    //
    // The metadata rows go in ONE transaction together with the accountability
    // record that describes the cull (PROPOSAL_accountability_record.md §5.2):
    // culling erases history by design, so a record written separately — or not
    // at all — would erase the evidence *of* the cull. It is one logical act, so
    // it is one chained record naming the actor, the target, the keep-count and
    // the cut, not one per destroyed version.
    //
    // The DB transaction runs BEFORE the storage payloads are removed. The
    // previous order deleted bytes first, which meant a failure partway left
    // version rows pointing at content that no longer existed — unreadable
    // history that still looks intact. This way a failure leaves orphaned bytes
    // instead, which are recoverable and which the object-store sync already
    // reconciles. The payload removal itself stays best-effort; object-store
    // copies are intentionally left untouched.
    std::vector<std::string> to_purge(versions.begin() + keep, versions.end());
    const std::string cut_version = versions[keep - 1];   // oldest version RETAINED

    AccountabilityContext ctx;
    ctx.actor        = user;
    ctx.actor_roles  = roles;
    ctx.source_iface = CallerContext::current().service_id.empty()
                           ? std::string("grpc")
                           : CallerContext::current().service_id;

    auto purged = context->db->purge_versions(file_uid, to_purge, cut_version, keep, tenant, ctx);
    if (!purged.success) {
        return Result<void>::err("Failed to purge versions: " + purged.error);
    }

    if (context->storage) {
        for (const auto& vts : to_purge) {
            std::string path = context->storage->get_storage_path(file_uid, vts, tenant);
            context->storage->delete_file(path, tenant);  // best-effort
        }
    }

    return Result<void>::ok();
}

// Erasure — "true delete" (PROPOSAL_accountability_record.md §5.4).
//
// What this does NOT do is as important as what it does: it destroys the core's
// copy and nothing else. Extracted text, embeddings, rendered pages, comment
// text quoting the document and comparison manifests all live in other services
// (§5.4.2), and an erasure that cleared only core storage would be a FALSE
// GUARANTEE. That is why this returns an INITIATED erasure rather than success,
// and why the caller must not present it to a user as a completed one.
Result<FileSystem::EraseOutcome> FileSystem::erase_file(const std::string& file_uid,
                                                        const std::string& reason,
                                                        bool retain_name,
                                                        const std::string& user,
                                                        const std::vector<std::string>& roles,
                                                        const std::string& tenant) {
    auto context = get_tenant_context(tenant);
    if (!context || !context->db) {
        return Result<EraseOutcome>::err("Database not available for tenant: " + tenant);
    }

    // ── Plan the whole subtree before destroying anything ───────────────────
    //
    // Erasing a FOLDER means erasing what is in it, all the way down. Two kinds
    // of child, and they are NOT the same thing — conflating them is what made
    // the first version of this wrong:
    //
    //   a RENDITION is a hidden child of a FILE — a preview, a thumbnail,
    //   extracted text. It is derived from content that is being destroyed
    //   anyway, so it rides on its parent's attestation and needs no
    //   participants of its own;
    //
    //   a MEMBER is a child of a CONTAINER — a real document, with its own
    //   content and its own derived copies in csai, discussion and difference.
    //   It needs its own participants and its own erasure record, or those
    //   services are never asked and their copies survive.
    //
    // Shipped once with folder members treated as renditions: a document inside
    // an erased folder had its core content destroyed while its text and
    // embedding stayed in the search index, with nothing outstanding to show it.
    struct Node {
        std::string uid;
        bool needs_participants = false;   // false only for renditions
    };
    std::vector<Node> plan;

    // Depth-first, children before parents, so a failure part-way leaves
    // children whose parent still exists rather than orphans. Bounded: a
    // pathological or cyclic tree must not run the server out of memory.
    constexpr std::size_t kMaxSubtree = 100000;
    {
        std::vector<std::pair<std::string, bool>> stack;   // uid, parent_is_container
        stack.emplace_back(file_uid, true);                // the root is treated as a real node
        std::vector<Node> discovered;
        while (!stack.empty()) {
            auto [uid, parent_is_container] = stack.back();
            stack.pop_back();
            if (discovered.size() >= kMaxSubtree) {
                return Result<EraseOutcome>::err(
                    "Refusing to erase: the subtree exceeds " + std::to_string(kMaxSubtree) +
                    " entries. Erase it in parts, so the operation stays reviewable.");
            }
            auto info = context->db->get_file_by_uid_include_deleted(uid, tenant);
            if (!info.success || !info.value.has_value()) continue;
            const bool is_container = info.value.value().type == FileType::DIRECTORY;
            // A child of a container is a real file; a child of a file is a
            // rendition and rides on its parent.
            discovered.push_back(Node{uid, parent_is_container});

            auto children = context->db->list_files_in_directory_with_deleted(uid, tenant);
            if (children.success) {
                for (const auto& c : children.value) {
                    if (c.uid == uid) continue;             // defensive: self-parent
                    stack.emplace_back(c.uid, is_container);
                }
            }
        }
        // Reverse to depth-first-post-order: deepest first, root last.
        plan.assign(discovered.rbegin(), discovered.rend());
    }

    // ── Authorize EVERY node before destroying any of them ──────────────────
    //
    // Checked up front rather than as we go: a folder erasure that destroyed
    // half a subtree and then hit a file the caller may not erase would leave
    // the tenant in a state nobody asked for and nothing can undo.
    for (const auto& n : plan) {
        auto perm = validate_user_permissions(n.uid, user, roles,
                                              static_cast<int>(fileengine::Permission::ERASE), tenant);
        if (!perm.success || !perm.value) {
            return Result<EraseOutcome>::err(
                "User does not have permission to erase this file (requires ERASE) — "
                "denied on " + n.uid + ", so nothing was erased");
        }
    }

    AccountabilityContext ctx;
    ctx.actor        = user;
    ctx.actor_roles  = roles;
    ctx.source_iface = CallerContext::current().service_id.empty()
                           ? std::string("grpc")
                           : CallerContext::current().service_id;

    // Both copies, each by its OWN key. The object store is keyed
    // <tenant>/<uid>/<version> while local storage is sharded
    // <tenant>/xx/yy/zz/<uid>/<version>, so passing the local path to the bucket
    // deletes nothing and reports no error.
    //
    // The local half is best-effort as culling's is: the rows are already gone,
    // so a failure leaves orphaned bytes the object-store sync reconciles. The
    // DURABLE half is fatal — an erasure that left content in the bucket has
    // erased nothing while reporting that it has.
    auto destroy_bytes = [&](const std::string& uid, const ErasureInit& init) -> std::string {
        for (const auto& path : init.storage_paths) {
            if (cache_manager_) cache_manager_->remove_file(path);
            if (context->storage) context->storage->delete_file(path, tenant);
        }
        if (!context->object_store) return "";
        std::string failures;
        for (const auto& vts : init.version_timestamps) {
            const std::string key = context->object_store->get_storage_path(uid, vts, tenant);
            auto r = context->object_store->delete_file(key, tenant);
            if (!r.success) {
                if (!failures.empty()) failures += "; ";
                failures += key + ": " + r.error;
            }
        }
        return failures;
    };

    EraseOutcome outcome;
    for (const auto& n : plan) {
        const std::vector<std::string> participants =
            n.needs_participants ? erasure_participants_ : std::vector<std::string>{};

        auto erased = context->db->begin_erasure(n.uid, reason, retain_name,
                                                 participants, tenant, ctx);
        if (!erased.success) {
            // An already-erased DESCENDANT is skipped: a subtree can legitimately
            // contain something erased on its own earlier, and refusing the whole
            // folder for that would be perverse.
            //
            // The ROOT is not skipped. Re-erasing the thing the caller actually
            // named must still be refused, or a second run destroys nothing,
            // reports success, and attests to a destruction that did not happen
            // on that occasion.
            const bool already = erased.error.find("already been erased") != std::string::npos;
            if (already && n.uid != file_uid) continue;
            return Result<EraseOutcome>::err(erased.error);
        }
        const std::string failed = destroy_bytes(n.uid, erased.value);
        if (!failed.empty()) {
            SERVER_LOG_ERROR("FileSystem::erase_file",
                             "Content survives in the object store after erasure of " + n.uid +
                             ": " + failed);
            return Result<EraseOutcome>::err(
                "Erasure incomplete: content survives in the object store (" + failed + ")");
        }

        outcome.erasure_ids.push_back(erased.value.erasure_id);
        outcome.versions_destroyed        += erased.value.versions_destroyed;
        outcome.metadata_values_destroyed += erased.value.metadata_values_destroyed;
        if (n.needs_participants) {
            if (n.uid == file_uid) {
                outcome.erasure_id = erased.value.erasure_id;
                outcome.complete   = erased.value.complete;
            }
        } else {
            ++outcome.renditions_destroyed;
        }

        // Push, for latency. Not the guarantee: the bus is fail-open and
        // drop-oldest, so a dropped event would leave a service holding data the
        // platform has certified destroyed. ListPendingErasures is the guarantee.
        emit_fs_event(tenant, FileEventType::FileErased, n.uid, user);
    }

    if (outcome.erasure_id.empty() && !outcome.erasure_ids.empty()) {
        outcome.erasure_id = outcome.erasure_ids.back();
    }
    outcome.awaiting = erasure_participants_;
    return Result<EraseOutcome>::ok(outcome);
}

Result<std::vector<PendingErasureRow>> FileSystem::list_pending_erasures(
        const std::string& participant, int limit, const std::string& tenant) {
    // One tenant: the ordinary case.
    if (!tenant.empty()) {
        auto context = get_tenant_context(tenant);
        if (!context || !context->db) {
            return Result<std::vector<PendingErasureRow>>::err("Database not available for tenant: " + tenant);
        }
        auto r = context->db->list_pending_erasures(participant, limit, tenant);
        if (r.success) for (auto& row : r.value) row.tenant = tenant;
        return r;
    }

    // Every tenant. The core is the authority on which tenants exist; a consumer
    // sweeping only the tenants it has seen traffic for would leave an erasure
    // in a quiet tenant outstanding for ever, with nothing saying so.
    auto ctx = get_tenant_context("");
    if (!ctx || !ctx->db) {
        return Result<std::vector<PendingErasureRow>>::err("Database not available");
    }
    auto tenants = ctx->db->list_tenants();
    if (!tenants.success) {
        return Result<std::vector<PendingErasureRow>>::err("Failed to list tenants: " + tenants.error);
    }

    std::vector<PendingErasureRow> all;
    for (const auto& t : tenants.value) {
        auto tctx = get_tenant_context(t);
        if (!tctx || !tctx->db) continue;   // a tenant we cannot reach is not a reason to fail the rest
        auto r = tctx->db->list_pending_erasures(participant, limit, t);
        if (!r.success) {
            SERVER_LOG_WARN("FileSystem::list_pending_erasures",
                            "Could not read pending erasures for tenant " + t + ": " + r.error);
            continue;
        }
        for (auto& row : r.value) {
            row.tenant = t;
            all.push_back(std::move(row));
        }
    }
    return Result<std::vector<PendingErasureRow>>::ok(all);
}

Result<ErasureStatusRow> FileSystem::acknowledge_erasure(const std::string& erasure_id,
                                                         const std::string& participant,
                                                         bool complied,
                                                         const std::string& detail,
                                                         const std::string& actor,
                                                         const std::vector<std::string>& roles,
                                                         const std::string& tenant) {
    auto context = get_tenant_context(tenant);
    if (!context || !context->db) {
        return Result<ErasureStatusRow>::err("Database not available for tenant: " + tenant);
    }
    AccountabilityContext ctx;
    ctx.actor        = actor;
    ctx.actor_roles  = roles;
    ctx.source_iface = CallerContext::current().service_id.empty()
                           ? std::string("grpc")
                           : CallerContext::current().service_id;
    return context->db->acknowledge_erasure(erasure_id, participant, complied, detail, tenant, ctx);
}

Result<ErasureStatusRow> FileSystem::get_erasure_status(const std::string& erasure_id,
                                                        const std::string& tenant) {
    auto context = get_tenant_context(tenant);
    if (!context || !context->db) {
        return Result<ErasureStatusRow>::err("Database not available for tenant: " + tenant);
    }
    return context->db->get_erasure(erasure_id, tenant);
}

void FileSystem::update_cache_threshold(double threshold, const std::string& tenant) {
    if (cache_manager_) {
        cache_manager_->set_cache_threshold(threshold);
    }
}

Result<double> FileSystem::get_cache_usage_percentage(const std::string& tenant) const {
    if (cache_manager_) {
        return Result<double>::ok(cache_manager_->get_cache_usage_percentage());
    }
    return Result<double>::err("Cache manager not available");
}

Result<void> FileSystem::set_metadata(const std::string& file_uid, const std::string& key,
                                      const std::string& value, const std::string& user,
                                      const std::vector<std::string>& roles,
                                      const std::string& tenant) {
    auto context = get_tenant_context(tenant);
    if (!context || !context->db) {
        return Result<void>::err("Database not available for tenant: " + tenant);
    }
    
    // Check permissions - the user needs write permission on the file
    auto perm_result = validate_user_permissions(file_uid, user, roles, static_cast<int>(Permission::WRITE), tenant);
    if (!perm_result.success || !perm_result.value) {
        return Result<void>::err("User does not have permission to set metadata");
    }
    
    std::string version_timestamp = "current"; // Would use actual current version in practice
    auto db_result = context->db->set_metadata(file_uid, version_timestamp, key, value, tenant);
    return db_result;
}

Result<std::string> FileSystem::get_metadata(const std::string& file_uid, const std::string& key,
                                             const std::string& user,
                                             const std::vector<std::string>& roles,
                                             const std::string& tenant) {
    auto context = get_tenant_context(tenant);
    if (!context || !context->db) {
        return Result<std::string>::err("Database not available for tenant: " + tenant);
    }
    
    // Check permissions - the user needs read permission on the file
    auto perm_result = validate_user_permissions(file_uid, user, roles, static_cast<int>(Permission::READ), tenant);
    if (!perm_result.success || !perm_result.value) {
        return Result<std::string>::err("User does not have permission to get metadata");
    }
    
    std::string version_timestamp = "current"; // Would use actual current version in practice
    auto db_result = context->db->get_metadata(file_uid, version_timestamp, key, tenant);
    if (!db_result.success || !db_result.value.has_value()) {
        return Result<std::string>::err("Metadata key not found");
    }
    
    return Result<std::string>::ok(db_result.value.value());
}

Result<std::map<std::string, std::string>> FileSystem::get_all_metadata(const std::string& file_uid,
                                                                        const std::string& user,
                                                                        const std::vector<std::string>& roles,
                                                                        const std::string& tenant) {
    auto context = get_tenant_context(tenant);
    if (!context || !context->db) {
        return Result<std::map<std::string, std::string>>::err("Database not available for tenant: " + tenant);
    }
    
    // Check permissions - the user needs read permission on the file
    auto perm_result = validate_user_permissions(file_uid, user, roles, static_cast<int>(Permission::READ), tenant);
    if (!perm_result.success || !perm_result.value) {
        return Result<std::map<std::string, std::string>>::err("User does not have permission to get metadata");
    }
    
    std::string version_timestamp = "current"; // Would use actual current version in practice
    auto db_result = context->db->get_all_metadata(file_uid, version_timestamp, tenant);
    return db_result;
}

Result<void> FileSystem::delete_metadata(const std::string& file_uid, const std::string& key,
                                         const std::string& user,
                                         const std::vector<std::string>& roles,
                                         const std::string& tenant) {
    auto context = get_tenant_context(tenant);
    if (!context || !context->db) {
        return Result<void>::err("Database not available for tenant: " + tenant);
    }
    
    // Check permissions - the user needs write permission on the file
    auto perm_result = validate_user_permissions(file_uid, user, roles, static_cast<int>(Permission::WRITE), tenant);
    if (!perm_result.success || !perm_result.value) {
        return Result<void>::err("User does not have permission to delete metadata");
    }
    
    std::string version_timestamp = "current"; // Would use actual current version in practice
    auto db_result = context->db->delete_metadata(file_uid, version_timestamp, key, tenant);
    return db_result;
}

Result<std::string> FileSystem::get_metadata_for_version(const std::string& file_uid,
                                                         const std::string& version_timestamp,
                                                         const std::string& key,
                                                         const std::string& user,
                                                         const std::vector<std::string>& roles,
                                                         const std::string& tenant) {
    auto context = get_tenant_context(tenant);
    if (!context || !context->db) {
        return Result<std::string>::err("Database not available for tenant: " + tenant);
    }
    
    // Check permissions - the user needs read permission on the file
    auto perm_result = validate_user_permissions(file_uid, user, roles, static_cast<int>(Permission::READ), tenant);
    if (!perm_result.success || !perm_result.value) {
        return Result<std::string>::err("User does not have permission to get metadata");
    }
    
    auto db_result = context->db->get_metadata(file_uid, version_timestamp, key, tenant);
    if (!db_result.success || !db_result.value.has_value()) {
        return Result<std::string>::err("Metadata key not found");
    }
    
    return Result<std::string>::ok(db_result.value.value());
}

Result<std::map<std::string, std::string>> FileSystem::get_all_metadata_for_version(const std::string& file_uid,
                                                                                    const std::string& version_timestamp,
                                                                                    const std::string& user,
                                                                                    const std::vector<std::string>& roles,
                                                                                    const std::string& tenant) {
    auto context = get_tenant_context(tenant);
    if (!context || !context->db) {
        return Result<std::map<std::string, std::string>>::err("Database not available for tenant: " + tenant);
    }
    
    // Check permissions - the user needs read permission on the file
    auto perm_result = validate_user_permissions(file_uid, user, roles, static_cast<int>(Permission::READ), tenant);
    if (!perm_result.success || !perm_result.value) {
        return Result<std::map<std::string, std::string>>::err("User does not have permission to get metadata");
    }
    
    auto db_result = context->db->get_all_metadata(file_uid, version_timestamp, tenant);
    return db_result;
}

Result<void> FileSystem::grant_permission(const std::string& resource_uid,
                                          const std::string& principal,
                                          int permissions,
                                          const std::string& user,
                                          const std::vector<std::string>& roles,
                                          const std::string& tenant) {
    if (!acl_manager_) {
        return Result<void>::err("ACL manager not available");
    }
    
    // Grant requires MANAGE_ACL on the resource — see plan §4.3 / Phase 5.
    auto perm_result = validate_user_permissions(resource_uid, user, roles, static_cast<int>(Permission::MANAGE_ACL), tenant);
    if (!perm_result.success || !perm_result.value) {
        return Result<void>::err("User does not have permission to grant permissions");
    }

    AccountabilityContext ctx;
    ctx.actor        = user;
    ctx.actor_roles  = roles;
    ctx.source_iface = CallerContext::current().service_id.empty()
                           ? std::string("grpc")
                           : CallerContext::current().service_id;
    auto result = acl_manager_->grant_permission(resource_uid, principal, PrincipalType::USER,
                                                 permissions, tenant, ctx);
    if (result.success) {
        emit_acl_event(tenant, resource_uid, principal, permissions, user);
    }
    return result;
}

Result<void> FileSystem::revoke_permission(const std::string& resource_uid,
                                           const std::string& principal,
                                           int permissions,
                                           const std::string& user,
                                           const std::vector<std::string>& roles,
                                           const std::string& tenant) {
    if (!acl_manager_) {
        return Result<void>::err("ACL manager not available");
    }

    // Revoke requires MANAGE_ACL on the resource — see plan §4.3 / Phase 5.
    auto perm_result = validate_user_permissions(resource_uid, user, roles, static_cast<int>(Permission::MANAGE_ACL), tenant);
    if (!perm_result.success || !perm_result.value) {
        return Result<void>::err("User does not have permission to revoke permissions");
    }
    
    AccountabilityContext ctx;
    ctx.actor        = user;
    ctx.actor_roles  = roles;
    ctx.source_iface = CallerContext::current().service_id.empty()
                           ? std::string("grpc")
                           : CallerContext::current().service_id;
    auto result = acl_manager_->revoke_permission(resource_uid, principal, PrincipalType::USER,
                                                  permissions, tenant, ctx);
    if (result.success) {
        emit_acl_event(tenant, resource_uid, principal, permissions, user);
    }
    return result;
}

Result<bool> FileSystem::check_permission(const std::string& resource_uid, 
                                          const std::string& user, 
                                          const std::vector<std::string>& roles, 
                                          int required_permissions, 
                                          const std::string& tenant) {
    if (!acl_manager_) {
        // If no ACL manager, default to allowing access for basic implementation
        return Result<bool>::ok(true);
    }
    
    auto result = acl_manager_->check_permission(resource_uid, user, roles,
                                                 required_permissions, tenant);
    return result;
}

bool FileSystem::audit_target_is_hidden_child(const std::string& uid, const std::string& tenant) {
    // Best-effort classification for the audit log — never let it disturb the
    // caller. Note what this deliberately does NOT do: read the target's name.
    // The row's name is fetched only to reach its parent_uid, and is discarded
    // (§5.4.7 — the log stores the uid and a viewer resolves the name at read
    // time, so an erasure stops the log disclosing it with no cleanup step).
    if (uid.empty()) return false;
    try {
        auto* context = get_tenant_context(tenant);
        if (!context || !context->db) return false;
        auto info = context->db->get_file_by_uid_include_deleted(uid, tenant);
        if (!info.success || !info.value.has_value()) return false;
        // A rendition/sidecar is a hidden child of a *file*: detect via parent type
        // (mirrors the is_rendition enrichment on the event envelope).
        const std::string& parent_uid = info.value.value().parent_uid;
        if (parent_uid.empty()) return false;
        auto parent = context->db->get_file_by_uid_include_deleted(parent_uid, tenant);
        if (parent.success && parent.value.has_value()) {
            return parent.value.value().type == FileType::REGULAR_FILE;
        }
    } catch (...) {
        // fall through to "not hidden" on failure
    }
    return false;
}

void FileSystem::shutdown() {
    stop_upload_maintenance();
    // Stop the async backup worker thread
    stop_async_backup_worker();

    // Drain and stop the event sink (joins its worker). Safe if unset.
    if (event_sink_) {
        event_sink_->stop();
    }

    // Cleanup operations
    if (cache_manager_) {
        cache_manager_->cleanup_cache();
    }
}

void FileSystem::emit_fs_event(const std::string& tenant, FileEventType type,
                               const std::string& uid, const std::string& user) noexcept {
    if (!event_sink_) return;  // events disabled — cheap no-op, no DB work
    try {
        FileEvent ev;
        ev.event_id = Utils::generate_uuid();
        ev.type = type;
        ev.tenant = tenant.empty() ? "default" : tenant;
        ev.file_uid = uid;
        ev.actor = user;
        ev.ts = Utils::get_timestamp_string();

        // Best-effort enrichment. include_deleted so delete/rmdir events still
        // resolve metadata for the row that was just soft-deleted.
        auto context = get_tenant_context(tenant);
        if (context && context->db) {
            auto info = context->db->get_file_by_uid_include_deleted(uid, tenant);
            if (info.success && info.value.has_value()) {
                const auto& fi = info.value.value();
                ev.name = fi.name;
                ev.parent_uid = fi.parent_uid;
                ev.path = fi.path;
                ev.size = fi.size;
                ev.version = fi.version;
                ev.is_folder = (fi.type == FileType::DIRECTORY);
            }
            // A rendition is a hidden child of a *file*: detect via parent type
            // so consumers can ignore the conversion service's own output.
            if (!ev.parent_uid.empty()) {
                auto parent = context->db->get_file_by_uid_include_deleted(ev.parent_uid, tenant);
                if (parent.success && parent.value.has_value()) {
                    ev.is_rendition = (parent.value.value().type == FileType::REGULAR_FILE);
                }
            }
        }
        event_sink_->publish(ev);
    } catch (...) {
        // fail-open: event emission must never disturb the filesystem operation
    }
}

void FileSystem::emit_acl_event(const std::string& tenant, const std::string& resource_uid,
                                const std::string& principal, int permissions,
                                const std::string& user) noexcept {
    if (!event_sink_) return;
    try {
        FileEvent ev;
        ev.event_id = Utils::generate_uuid();
        ev.type = FileEventType::AclChanged;
        ev.tenant = tenant.empty() ? "default" : tenant;
        ev.file_uid = resource_uid;
        ev.principal = principal;
        ev.permissions = permissions;
        ev.actor = user;
        ev.ts = Utils::get_timestamp_string();

        auto context = get_tenant_context(tenant);
        if (context && context->db) {
            auto info = context->db->get_file_by_uid_include_deleted(resource_uid, tenant);
            if (info.success && info.value.has_value()) {
                const auto& fi = info.value.value();
                ev.name = fi.name;
                ev.parent_uid = fi.parent_uid;
                ev.path = fi.path;
                ev.is_folder = (fi.type == FileType::DIRECTORY);
            }
        }
        event_sink_->publish(ev);
    } catch (...) {
        // fail-open
    }
}

void FileSystem::publish_accountability_hint(const std::string& tenant, int64_t seq) noexcept {
    if (!event_sink_ || seq <= 0) return;
    try {
        FileEvent ev;
        ev.event_id = Utils::generate_uuid();
        ev.type = FileEventType::AccountabilityCommitted;
        ev.tenant = tenant.empty() ? "default" : tenant;
        ev.actor = "system";     // the hint is emitted by the core, not by a user
        ev.accountability_seq = seq;
        ev.ts = Utils::get_timestamp_string();
        event_sink_->publish(ev);
    } catch (...) {
        // fail-open, deliberately: the record is already committed and the
        // scheduled poll will collect it. A hint that failed to publish is a
        // latency cost, never a correctness one.
    }
}

void FileSystem::emit_role_event(const std::string& tenant, FileEventType type,
                                 const std::string& role, const std::string& member,
                                 const std::string& user) noexcept {
    if (!event_sink_) return;
    try {
        FileEvent ev;
        ev.event_id = Utils::generate_uuid();
        ev.type = type;
        ev.tenant = tenant.empty() ? "default" : tenant;
        ev.role = role;
        ev.member = member;
        ev.actor = user;
        ev.ts = Utils::get_timestamp_string();
        event_sink_->publish(ev);
    } catch (...) {
        // fail-open
    }
}

void FileSystem::apply_acls_for_new_resource(const std::string& parent_uid,
                                             const std::string& new_uid,
                                             const std::string& user,
                                             const std::string& tenant) {
    if (!acl_manager_) {
        return;
    }
    // Creator gets FULL control on what they just created (read/write/delete,
    // list-deleted/undelete, the version lifecycle, MANAGE_ACL, inherit) so they
    // can fully manage it — regardless of what cascades down from the parent.
    auto default_result = acl_manager_->apply_default_acls(new_uid, user, tenant);
    if (!default_result.success) {
        SERVER_LOG_WARN("FileSystem::apply_acls_for_new_resource",
                        "Failed to apply default ACLs for " + new_uid + ": " + default_result.error);
    }

    // Inherit parent rules marked ACL_INHERIT on top. An empty parent_uid is
    // the tenant root, whose rules are inherited like any parent's.
    if (acl_manager_->parent_has_inheritable_acls(parent_uid, tenant)) {
        // `user` twice: they performed the creation AND they own the result —
        // apply_default_acls above gives the creator full control of it. Passed
        // explicitly rather than left implicit, because the second one decides
        // whether an inherited ERASE survives.
        auto inherit_result = acl_manager_->inherit_acls(parent_uid, new_uid, tenant, user, user);
        if (!inherit_result.success) {
            SERVER_LOG_WARN("FileSystem::apply_acls_for_new_resource",
                            "Inheritance failed for " + new_uid + " from parent " + parent_uid
                            + ": " + inherit_result.error);
        }
    }
}

std::vector<IDatabase::AclGrant> FileSystem::compute_initial_acl_grants(
        const std::string& parent_uid,
        const std::string& creator,
        const std::string& tenant) {
    std::vector<IDatabase::AclGrant> grants;
    if (!acl_manager_) {
        return grants;
    }

    // Creator's default USER bits — FULL control. Mirrors apply_default_acls:
    // delete + list-deleted/undelete + version lifecycle + MANAGE_ACL + inherit
    // (CULL_VERSIONS stays opt-in).
    IDatabase::AclGrant creator_grant;
    creator_grant.principal = creator;
    creator_grant.type = static_cast<int>(PrincipalType::USER);
    creator_grant.permissions =
        static_cast<int>(Permission::READ)
        | static_cast<int>(Permission::WRITE)
        | static_cast<int>(Permission::EXECUTE)
        | static_cast<int>(Permission::DELETE)
        | static_cast<int>(Permission::LIST_DELETED)
        | static_cast<int>(Permission::UNDELETE)
        | static_cast<int>(Permission::VIEW_VERSIONS)
        | static_cast<int>(Permission::RETRIEVE_BACK_VERSION)
        | static_cast<int>(Permission::RESTORE_TO_VERSION)
        | static_cast<int>(Permission::MANAGE_ACL)
        | static_cast<int>(Permission::ACL_INHERIT);
    creator_grant.performed_by = creator;
    creator_grant.effect = static_cast<int>(AclEffect::ALLOW);
    grants.push_back(creator_grant);

    // Optional world-readable default.
    if (acl_manager_->default_world_readable()) {
        IDatabase::AclGrant other_grant;
        other_grant.principal = "other";
        other_grant.type = static_cast<int>(PrincipalType::OTHER);
        other_grant.permissions = static_cast<int>(Permission::READ);
        other_grant.performed_by = creator;
        other_grant.effect = static_cast<int>(AclEffect::ALLOW);
        grants.push_back(other_grant);
    }

    // Inheritable parent rules — INCLUDING the tenant root's. This used to be
    // skipped for an empty parent_uid, so nothing created at the top level of a
    // tenant took the root's inheritable rules: the file_services grant the
    // background workers rely on (provisioned at the root with ACL_INHERIT)
    // reached every node that existed when it was applied and no top-level
    // folder made since, nor anything inside one. In production that was a
    // folder per tenant within a month, and difference_service refused on a
    // file in one of them every fifteen minutes.
    //
    // Same rules as inherit_acls, from the same helper — ERASE stays only on
    // the creator's own rule, which this path previously did not apply.
    auto inherited = acl_manager_->inheritable_rules_for_child(parent_uid, creator, tenant);
    if (inherited.success) {
        for (const auto& rule : inherited.value) {
            IDatabase::AclGrant g;
            g.principal = rule.principal;
            g.type = static_cast<int>(rule.type);
            g.permissions = rule.permissions;
            g.performed_by = creator;
            g.effect = static_cast<int>(rule.effect);
            grants.push_back(g);
        }
    }

    return grants;
}

Result<std::vector<uint8_t>> FileSystem::fetch_from_object_store_if_missing(const std::string& uid,
                                                                           const std::string& version_timestamp,
                                                                           const std::string& tenant) {
    auto context = get_tenant_context(tenant);
    if (!context || !context->object_store) {
        return Result<std::vector<uint8_t>>::err("Object store not available for tenant: " + tenant);
    }

    // Create the storage path for the object store lookup
    auto obj_store_path = context->object_store->get_storage_path(uid, version_timestamp, tenant);

    // Read from object store
    auto object_store_result = context->object_store->read_file(obj_store_path, tenant);
    if (!object_store_result.success) {
        return Result<std::vector<uint8_t>>::err("File not found in object store: " + object_store_result.error);
    }

    // If found in object store, also store in local storage and cache
    if (context->storage) {
        auto store_result = context->storage->store_file(uid, version_timestamp,
                                                         object_store_result.value, tenant);
        if (store_result.success && cache_manager_) {
            cache_manager_->add_file(store_result.value, object_store_result.value, tenant);
        }
    }

    return Result<std::vector<uint8_t>>::ok(object_store_result.value);
}

// One SR-3 backfill per tenant per process. The flags live here rather than in
// TenantContext so nothing about the tenant model changes for a migration.
std::once_flag* FileSystem::backfill_once_for(const std::string& tenant) {
    static std::mutex m;
    static std::map<std::string, std::unique_ptr<std::once_flag>> flags;
    std::lock_guard<std::mutex> lock(m);
    auto it = flags.find(tenant);
    if (it == flags.end()) {
        it = flags.emplace(tenant, std::make_unique<std::once_flag>()).first;
    }
    return it->second.get();
}

TenantContext* FileSystem::get_tenant_context(const std::string& tenant) {
    SERVER_LOG_DEBUG("FileSystem::get_tenant_context", ServerLogger::getInstance().detailed_log_prefix() +
              "Called for tenant: " + tenant);
    if (!tenant_manager_) {
        SERVER_LOG_WARN("FileSystem::get_tenant_context", ServerLogger::getInstance().detailed_log_prefix() +
                 "Tenant manager not available.");
        return nullptr;
    }

    // Get the tenant context
    TenantContext* context = tenant_manager_->get_tenant_context(tenant);

    // If context doesn't exist, try to initialize the tenant first
    if (!context) {
        SERVER_LOG_INFO("FileSystem::get_tenant_context", ServerLogger::getInstance().detailed_log_prefix() +
                 "Tenant context not found for " + tenant + ", attempting initialization.");
        // Try to initialize the tenant (this should create the schema)
        if (tenant_manager_->initialize_tenant(tenant)) {
            SERVER_LOG_INFO("FileSystem::get_tenant_context", ServerLogger::getInstance().detailed_log_prefix() +
                     "Tenant " + tenant + " initialized successfully, re-getting context.");
            // Try getting the context again after initialization
            context = tenant_manager_->get_tenant_context(tenant);
        } else {
            SERVER_LOG_ERROR("FileSystem::get_tenant_context", ServerLogger::getInstance().detailed_log_prefix() +
                      "Failed to initialize tenant: " + tenant);
        }
    } else {
        SERVER_LOG_DEBUG("FileSystem::get_tenant_context", ServerLogger::getInstance().detailed_log_prefix() +
                  "Tenant context found for: " + tenant);
    }

    // SR-3: record, for every version written before the transform columns
    // existed, what the deployment's flags say was done to it — which is the
    // assumption those rows are already being read under. Run once per tenant
    // per process: the UPDATE only touches rows with no record, so it is
    // idempotent, and the guard is here purely to keep it off the hot path.
    //
    // Deliberately best-effort. A failure leaves the configuration fallback in
    // place, which is today's behaviour; refusing to serve the tenant over it
    // would turn a latent inconsistency into an outage.
    if (context && context->db && context->storage) {
        std::call_once(*backfill_once_for(tenant), [&]() {
            auto r = context->db->backfill_version_transforms(
                context->storage->is_compression_enabled(),
                context->storage->is_encryption_enabled(),
                tenant);
            if (!r.success) {
                SERVER_LOG_WARN("FileSystem::get_tenant_context",
                                "Could not backfill version transforms for tenant '" +
                                tenant + "': " + r.error);
            }
        });
    }

    return context;
}

Result<bool> FileSystem::validate_user_permissions(const std::string& resource_uid,
                                                  const std::string& user,
                                                  const std::vector<std::string>& roles,
                                                  int required_permissions,
                                                  const std::string& tenant) {
    // Special rule: The filesystem root (empty UID) is always readable by all users
    // This allows users to list the root directory contents regardless of specific ACLs
    if (resource_uid.empty() && (required_permissions & static_cast<int>(Permission::READ))) {
        SERVER_LOG_DEBUG("FileSystem::validate_user_permissions",
                         ServerLogger::getInstance().detailed_log_prefix() +
                         "Allowing READ access to filesystem root for user: " + user);
        return Result<bool>::ok(true);
    }

    if (!acl_manager_) {
        // Fail closed: without an ACL manager we cannot authorize, so deny.
        // (Security review L1.)
        return Result<bool>::ok(false);
    }

    auto result = acl_manager_->check_permission(resource_uid, user, roles,
                                                 required_permissions, tenant);
    return result;
}

void FileSystem::start_async_backup_worker() {
    if (backup_worker_running_.load()) {
        return; // Already running
    }

    SERVER_LOG_DEBUG("FileSystem", ServerLogger::getInstance().detailed_log_prefix() +
              "[PERFORMANCE ENHANCEMENT] Starting async backup worker thread");

    backup_worker_running_.store(true);
    backup_worker_thread_ = std::thread(&FileSystem::backup_worker_loop, this);

    SERVER_LOG_DEBUG("FileSystem", ServerLogger::getInstance().detailed_log_prefix() +
              "[PERFORMANCE ENHANCEMENT] Async backup worker thread started");
}

void FileSystem::stop_async_backup_worker() {
    if (!backup_worker_running_.load()) {
        return; // Already stopped
    }

    SERVER_LOG_DEBUG("FileSystem", ServerLogger::getInstance().detailed_log_prefix() +
              "[PERFORMANCE ENHANCEMENT] Stopping async backup worker thread");

    backup_worker_running_.store(false);
    queue_cv_.notify_all(); // Wake up the worker thread if it's waiting

    if (backup_worker_thread_.joinable()) {
        backup_worker_thread_.join();
    }

    SERVER_LOG_DEBUG("FileSystem", ServerLogger::getInstance().detailed_log_prefix() +
              "[PERFORMANCE ENHANCEMENT] Async backup worker thread stopped");
}

void FileSystem::backup_worker_loop() {
    SERVER_LOG_DEBUG("FileSystem::backup_worker_loop", ServerLogger::getInstance().detailed_log_prefix() +
              "[PERFORMANCE ENHANCEMENT] Backup worker thread loop started");

    while (backup_worker_running_.load()) {
        BackupTask task;
        bool has_task = false;

        std::unique_lock<std::mutex> lock(queue_mutex_);
        SERVER_LOG_DEBUG("FileSystem::backup_worker_loop", ServerLogger::getInstance().detailed_log_prefix() +
                  "[CONCURRENCY] Backup worker entering wait state.");
        queue_cv_.wait(lock, [this] {
            return !backup_queue_.empty() || !backup_worker_running_.load();
        });
        SERVER_LOG_DEBUG("FileSystem::backup_worker_loop", ServerLogger::getInstance().detailed_log_prefix() +
                  "[CONCURRENCY] Backup worker woke up. Queue empty: " + (backup_queue_.empty() ? "true" : "false") +
                  ", Running: " + (backup_worker_running_.load() ? "true" : "false"));

        if (!backup_worker_running_.load() && backup_queue_.empty()) {
            SERVER_LOG_DEBUG("FileSystem::backup_worker_loop", ServerLogger::getInstance().detailed_log_prefix() +
                      "[CONCURRENCY] Backup worker shutting down (no more tasks and not running).");
            break; // Shutting down and no more tasks
        }

        // Get a task from the queue
        if (!backup_queue_.empty()) {
            task = backup_queue_.front();
            backup_queue_.pop();
            has_task = true;
            SERVER_LOG_DEBUG("FileSystem::backup_worker_loop", ServerLogger::getInstance().detailed_log_prefix() +
                      "[CONCURRENCY] Backup worker retrieved task from queue.");
        } else {
            SERVER_LOG_DEBUG("FileSystem::backup_worker_loop", ServerLogger::getInstance().detailed_log_prefix() +
                      "[CONCURRENCY] Backup worker woke up but no task available (likely shutdown signal).");
        }

        lock.unlock(); // Release lock before processing task to allow other threads to push tasks

        if (has_task) {
            SERVER_LOG_DEBUG("FileSystem::backup_worker_loop", ServerLogger::getInstance().detailed_log_prefix() +
                      "[PERFORMANCE ENHANCEMENT] Processing backup task for file: " + task.file_uid +
                      ", tenant: " + task.tenant);

            // Perform the actual backup operation
            auto context = get_tenant_context(task.tenant);
            if (context && context->object_store) {
                SERVER_LOG_DEBUG("FileSystem::backup_worker_loop", ServerLogger::getInstance().detailed_log_prefix() +
                          "[CONCURRENCY CRITICAL] Beginning object store backup for file: " + task.file_uid +
                          " [PERFORMANCE ENHANCEMENT: Async backup operation]");

                // Use the version timestamp from the task to ensure we backup the correct version
                auto backup_result = backup_to_object_store_with_version(task.file_uid, task.tenant, task.version_timestamp);
                if (backup_result.success) {
                    SERVER_LOG_DEBUG("FileSystem::backup_worker_loop", ServerLogger::getInstance().detailed_log_prefix() +
                              "[PERFORMANCE ENHANCEMENT] Successfully backed up file: " + task.file_uid +
                              " to object store");
                } else {
                    SERVER_LOG_ERROR("FileSystem::backup_worker_loop", ServerLogger::getInstance().detailed_log_prefix() +
                              "[PERFORMANCE ENHANCEMENT] Failed to backup file: " + task.file_uid +
                              " to object store, error: " + backup_result.error);
                }
            } else {
                SERVER_LOG_WARN("FileSystem::backup_worker_loop", ServerLogger::getInstance().detailed_log_prefix() +
                         "[PERFORMANCE ENHANCEMENT] No object store available for tenant: " + task.tenant +
                         ", skipping backup for file: " + task.file_uid);
            }
        }
    }

    SERVER_LOG_DEBUG("FileSystem::backup_worker_loop", ServerLogger::getInstance().detailed_log_prefix() +
              "[PERFORMANCE ENHANCEMENT] Backup worker thread loop ended");
}

} // namespace fileengine