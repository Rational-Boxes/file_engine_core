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

#include "fileengine/tenant_manager.h"
#include "fileengine/database.h"
#include "fileengine/storage.h"
#include "fileengine/s3_storage.h"
#include "fileengine/server_logger.h"
#include "fileengine/tenant_name.h"

namespace fileengine {

TenantManager::TenantManager(const TenantConfig& config, std::shared_ptr<IDatabase> shared_db, class StorageTracker* storage_tracker)
    : config_(config), shared_database_(shared_db), storage_tracker_(storage_tracker) {
}

TenantManager::~TenantManager() {
    // Cleanup all tenant contexts
    std::lock_guard<std::mutex> lock(mutex_);
    tenant_contexts_.clear();
}

TenantContext* TenantManager::get_tenant_context(const std::string& tenant_id) {
    std::string actual_tenant_id = tenant_id;
    if (actual_tenant_id.empty()) {
        actual_tenant_id = "default";  // Use "default" tenant when no tenant is specified
    }
    // The tenant-name rule: anything but [a-z0-9_] has no context, so it is
    // neither provisioned (schema, storage directory, public.tenants row) nor
    // served. Callers already treat nullptr as "tenant unavailable".
    if (!is_valid_tenant_name(actual_tenant_id)) {
        SERVER_LOG_WARN("TenantManager", "refused a tenant that is not a tenant name ([a-z0-9_]), length " +
                                             std::to_string(actual_tenant_id.size()));
        return nullptr;
    }

    std::unique_lock<std::mutex> lock(mutex_);
    for (;;) {
        auto it = tenant_contexts_.find(actual_tenant_id);
        if (it != tenant_contexts_.end()) {
            return it->second.get();
        }
        if (building_.count(actual_tenant_id) == 0) break;
        // Someone else is building this tenant: wait for them, not for a lock
        // every other tenant needs too.
        built_cv_.wait(lock);
    }

    // Build it ourselves, without the lock: the schema migration and the
    // storage/object-store setup are real work, and no other tenant should
    // wait for them. A failed build caches nothing, so the next caller retries.
    building_.insert(actual_tenant_id);
    lock.unlock();
    std::unique_ptr<TenantContext> context(create_tenant_context(actual_tenant_id));
    lock.lock();
    building_.erase(actual_tenant_id);
    TenantContext* out = nullptr;
    if (context) {
        out = context.get();
        tenant_contexts_[actual_tenant_id] = std::move(context);
    }
    built_cv_.notify_all();
    return out;
}

bool TenantManager::initialize_tenant(const std::string& tenant_id,
                                      const AccountabilityContext& ctx) {
    std::string actual_tenant_id = tenant_id;
    if (actual_tenant_id.empty()) {
        actual_tenant_id = "default";  // Use "default" tenant when no tenant is specified
    }

    if (!is_valid_tenant_name(actual_tenant_id)) return false;  // the tenant-name rule

    // Always use the shared database instance - never create new connections outside of the pooling system
    if (shared_database_ == nullptr) {
        return false;  // Cannot initialize without shared database
    }

    // Create tenant-specific schema using the shared database (which uses connection pooling)
    auto result = shared_database_->create_tenant_schema(actual_tenant_id, ctx);
    return result.success;
}

bool TenantManager::tenant_exists(const std::string& tenant_id) const {
    std::string actual_tenant_id = tenant_id;
    if (actual_tenant_id.empty()) {
        actual_tenant_id = "default";  // Use "default" tenant when no tenant is specified
    }

    std::lock_guard<std::mutex> lock(mutex_);
    return tenant_contexts_.find(actual_tenant_id) != tenant_contexts_.end();
}

Result<void> TenantManager::remove_tenant(const std::string& tenant_id,
                                         const AccountabilityContext& ctx) {
    std::string actual_tenant_id = tenant_id;
    if (actual_tenant_id.empty()) {
        actual_tenant_id = "default";  // Use "default" tenant when no tenant is specified
    }

    std::unique_lock<std::mutex> lock(mutex_);
    // A build in flight finishes first, so a removal never races it into
    // re-creating the tenant it is deleting.
    built_cv_.wait(lock, [&] { return building_.count(actual_tenant_id) == 0; });

    auto it = tenant_contexts_.find(actual_tenant_id);
    if (it == tenant_contexts_.end()) {
        return Result<void>::err("Tenant does not exist");
    }

    // Clean up tenant data in the database
    auto context = it->second.get();

    if (context->db) {
        auto db_result = context->db->cleanup_tenant_data(actual_tenant_id, ctx);
        if (!db_result.success) {
            return db_result;
        }
    }

    if (context->storage) {
        auto storage_result = context->storage->clear_storage(actual_tenant_id);
        if (!storage_result.success) {
            return storage_result;
        }
    }

    if (context->object_store) {
        auto obj_store_result = context->object_store->clear_storage(actual_tenant_id);
        if (!obj_store_result.success) {
            return obj_store_result;
        }
    }

    // Remove from our contexts map
    tenant_contexts_.erase(it);
    return Result<void>::ok();
}

TenantContext* TenantManager::create_tenant_context(const std::string& tenant_id) {
    try {
        // Use the shared database instance to avoid creating duplicate connection pools
        // All tenants share the same database connection pool for efficiency
        if (!shared_database_) {
            return nullptr;
        }

        // Ensure tenant schema and tables exist - this will create them if they don't exist
        // Lazy provisioning: the platform, not a person, is creating this
        // tenant, and the record says so rather than guessing at a requester.
        auto schema_result =
            shared_database_->create_tenant_schema(tenant_id, AccountabilityContext::system());
        if (!schema_result.success) {
            // Log the error but continue - some operations might still work
        }

        // Create storage instance for the tenant
        auto storage = std::make_unique<Storage>(
            config_.storage_base_path,
            config_.encrypt_data,
            config_.compress_data
        );

        // Create object store instance
        auto object_store = std::make_unique<S3Storage>(
            config_.s3_endpoint,
            config_.s3_region,
            config_.s3_bucket,
            config_.s3_access_key,
            config_.s3_secret_key,
            config_.s3_path_style
        );

        // Initialize the object store (non-fatal if it fails)
        auto init_result = object_store->initialize();
        if (!init_result.success) {
            // Log warning but continue - object store is optional
        }

        // Create the tenant context
        auto context = std::make_unique<TenantContext>();
        context->db = shared_database_;  // Use shared database instance
        context->storage = std::move(storage);
        context->object_store = std::move(object_store);
        context->storage_tracker = storage_tracker_;
        context->config = config_;  // Copy the tenant configuration

        // Create the tenant directory in storage if it doesn't exist
        if (!tenant_id.empty() && tenant_id != "default") {
            auto tenant_dir_result = context->storage->create_tenant_directory(tenant_id);
            if (!tenant_dir_result.success) {
                // Log warning but continue - directory may already exist
            }
        }

        return context.release();  // Transfer ownership to caller who will place in map
    } catch (const std::exception& ex) {
        return nullptr;
    }
}

} // namespace fileengine