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

#pragma once

#include "types.h"
#include "accountability.h"
#include "chunked_upload.h"
#include <string>
#include <vector>
#include <map>
#include <memory>
#include <optional>

namespace fileengine {

struct FileInfo;
enum class FileType;

// ── What was actually applied to a stored version ──────────────────────────
//
// design_documents/storage_pipeline.md §3, SR-1 / SR-2.
//
// The core used to decide whether to decompress/decrypt on READ by asking the
// deployment's CURRENT configuration — the same question the write asked, at a
// different time. The two agree only for as long as the configuration never
// changes, and when it does the failure is silent in one direction: turning
// compression off makes every read hand the raw zlib stream to the client as
// the file's content, with no error at all.
//
// So a version records what was done to it. `compressed` and `encrypted` are
// OPTIONAL because rows written before this existed cannot know; an absent
// value means "fall back to the deployment flags", which is precisely the
// assumption those rows are already being read under (SR-3). The backfill fills
// them in from the live flags at migration time so the fallback stops being
// load-bearing.
struct VersionTransform {
    std::optional<bool> compressed;      // nullopt = unknown, assume config
    std::optional<bool> encrypted;       // nullopt = unknown, assume config
    int16_t storage_format = 1;          // 1 = the original layout, 2 = §6
    int32_t key_id = 0;                  // 0 = the deployment key
};

// ── Tenant lifecycle state (global registry) ───────────────────────────────
//
// Only `Live` admits a user. Everything else refuses, including Provisioning —
// a half-built tenant must not be reachable — and Decommissioned, whose row
// outlives the data it described and must not become a way back in.
enum class TenantState {
    Requested,
    AwaitingDns,
    Provisioning,
    Live,
    Suspended,
    Decommissioning,
    Decommissioned,
};

//: The stored spelling. Kept in one place so a door, the registry and a log
//: line cannot disagree about what "awaiting_dns" is called.
const char* tenant_state_name(TenantState s);
//: Parse a stored value. Returns false for anything unrecognised — which a
//: caller MUST treat as "do not admit", not as "probably fine". A state this
//: build does not know is a state written by a newer one, and guessing at it
//: is how a suspension becomes advisory.
bool tenant_state_from_string(const std::string& raw, TenantState& out);

//: Does this state admit a user? The single place that answers it, so adding a
//: state cannot quietly admit one: the switch has no default.
bool tenant_state_admits(TenantState s);

struct TenantStateRecord {
    TenantState state = TenantState::Live;
    std::string state_since;   // ISO-8601
    std::string state_by;      // who moved it, empty when never moved
    std::string note;
};

// ── Erasure records (§5.4) ─────────────────────────────────────────────────

// What begin_erasure destroyed, and what the caller must still destroy.
struct ErasureInit {
    std::string erasure_id;
    // Storage paths whose bytes are now unreferenced. Removed AFTER the commit:
    // a failure then leaves orphaned bytes (recoverable, and reconciled by the
    // object-store sync) rather than rows pointing at content that is gone.
    std::vector<std::string> storage_paths;
    // The object store keys off a DIFFERENT layout — <tenant>/<uid>/<version>,
    // where local storage is sharded <tenant>/xx/yy/zz/<uid>/<version> — so the
    // local path cannot be reused to delete the durable copy. It would simply
    // miss, silently, leaving the content in the bucket after the platform
    // reported it destroyed. The caller re-derives the key from these.
    std::vector<std::string> version_timestamps;
    int versions_destroyed = 0;
    int metadata_values_destroyed = 0;
    // True when there is nobody to wait for, so the erasure is already complete.
    bool complete = false;
};

struct PendingErasureRow {
    std::string erasure_id;
    std::string file_uid;
    std::int64_t initiated_at = 0;   // epoch seconds
    // Which tenant this erasure lives in. Set when sweeping across tenants; the
    // acknowledgement must be sent with it, or it lands in the wrong schema.
    std::string tenant;
};

struct ErasureAckRow {
    std::string participant;
    std::int64_t acked_at = 0;
    bool complied = false;
    std::string detail;
};

struct ErasureStatusRow {
    std::string erasure_id;
    std::string file_uid;
    std::string actor;
    std::string reason;
    std::string state;               // initiated|complete|failed
    bool name_retained = false;
    std::int64_t initiated_at = 0;
    std::int64_t completed_at = 0;   // 0 while incomplete
    std::vector<ErasureAckRow> acks;
    std::vector<std::string> awaiting;
};

class IDatabase {
public:
    virtual ~IDatabase() = default;

    // Connection management
    virtual bool connect() = 0;
    virtual void disconnect() = 0;
    virtual bool is_connected() const = 0;

    // Schema management
    virtual Result<void> create_schema() = 0;
    virtual Result<void> drop_schema() = 0;

    // File metadata operations (using UUIDs instead of paths/ids)
    virtual Result<std::string> insert_file(const std::string& uid, const std::string& name,
                                            const std::string& path, const std::string& parent_uid,
                                            FileType type, const std::string& owner,
                                            int permissions, const std::string& tenant = "") = 0;
    // Candidate rows for "what changed most recently", newest version first.
    //
    // Returns UNFILTERED candidates: ACL evaluation stays in AclManager rather
    // than being reimplemented in SQL. Two implementations of "may they read
    // it" is how they drift, and the expensive part of the old dashboard path
    // was never the checks — it was making each one a network round trip from
    // another service, with a client built and closed per call.
    //
    // `scan_limit` bounds the work: the caller asks for more candidates than it
    // needs, filters, and stops. A caller who can read nothing cannot make this
    // walk the whole tenant.
    //
    // Rows are deduplicated to one per file (its newest version). Soft-deleted
    // files and containers are excluded — a folder has no version of its own.
    virtual Result<std::vector<FileInfo>> list_recent_files(const std::string& tenant,
                                                            const std::string& under_uid,
                                                            std::int64_t since_epoch,
                                                            int scan_limit) {
        (void)tenant; (void)under_uid; (void)since_epoch; (void)scan_limit;
        return Result<std::vector<FileInfo>>::err(
            "list_recent_files is not available from this database implementation");
    }

    // Forget the memoised folder mtime for `uid` and its ancestors, so the next
    // read recomputes it by walking the subtree.
    //
    // The write paths maintain this themselves; this is the escape hatch — for
    // tests that need to prove the memo agrees with a fresh walk, and for an
    // operator who has reason to believe it drifted. Cheap: O(depth) UPDATE.
    virtual Result<void> forget_subtree_mtime(const std::string& uid,
                                              const std::string& tenant = "") {
        (void)uid; (void)tenant;
        return Result<void>::ok();
    }

    virtual Result<void> update_file_modified(const std::string& uid, const std::string& tenant = "") = 0;
    virtual Result<void> update_file_current_version(const std::string& uid, const std::string& version_timestamp, const std::string& tenant = "") = 0;
    // Update the stored byte size of a file's current content. Non-pure so
    // existing mocks need no change; the concrete Database overrides it.
    virtual Result<void> update_file_size(const std::string& /*uid*/, int64_t /*size*/, const std::string& /*tenant*/ = "") {
        return Result<void>::ok();
    }
    virtual Result<bool> delete_file(const std::string& uid, const std::string& tenant = "") = 0;
    virtual Result<bool> undelete_file(const std::string& uid, const std::string& tenant = "") = 0;
    virtual Result<std::optional<FileInfo>> get_file_by_uid(const std::string& uid, const std::string& tenant = "") = 0;
    virtual Result<std::optional<FileInfo>> get_file_by_path(const std::string& path, const std::string& tenant = "") = 0;  // Keep for backward compatibility
    virtual Result<void> update_file_name(const std::string& uid, const std::string& new_name, const std::string& tenant = "") = 0;
    virtual Result<std::vector<FileInfo>> list_files_in_directory(const std::string& parent_uid, const std::string& tenant = "") = 0;
    virtual Result<std::vector<FileInfo>> list_files_in_directory_with_deleted(const std::string& parent_uid, const std::string& tenant = "") = 0;
    virtual Result<std::vector<FileInfo>> list_all_files(const std::string& tenant = "") = 0;
    virtual Result<std::optional<FileInfo>> get_file_by_name_and_parent(const std::string& name, const std::string& parent_uid, const std::string& tenant = "") = 0;
    virtual Result<std::optional<FileInfo>> get_file_by_name_and_parent_include_deleted(const std::string& name, const std::string& parent_uid, const std::string& tenant = "") = 0;
    virtual Result<int64_t> get_file_size(const std::string& file_uid, const std::string& tenant = "") = 0;
    virtual Result<int64_t> get_directory_size(const std::string& dir_uid, const std::string& tenant = "") = 0;
    virtual Result<std::optional<FileInfo>> get_file_by_uid_include_deleted(const std::string& uid, const std::string& tenant = "") = 0;
    virtual Result<void> update_file_parent(const std::string& uid, const std::string& new_parent_uid, const std::string& tenant = "") = 0;

    // Path-to-UUID mapping (for backward compatibility)
    virtual Result<std::string> path_to_uid(const std::string& path, const std::string& tenant = "") = 0;
    virtual Result<std::vector<std::string>> uid_to_path(const std::string& uid, const std::string& tenant = "") = 0;

    // Version operations (using UUIDs and timestamp strings)
    virtual Result<int64_t> insert_version(const std::string& file_uid, const std::string& version_timestamp,
                                            int64_t size, const std::string& storage_path,
                                            const std::string& revised_by = "", const std::string& tenant = "") = 0;
    virtual Result<std::optional<std::string>> get_version_storage_path(const std::string& file_uid, const std::string& version_timestamp, const std::string& tenant = "") = 0;
    virtual Result<std::vector<std::string>> list_versions(const std::string& file_uid, const std::string& tenant = "") = 0;
    // Timestamp AND uploader. list_versions() above is the timestamp-only form,
    // kept so existing callers and mocks are unaffected.
    virtual Result<std::vector<VersionInfo>> list_versions_detailed(const std::string& file_uid, const std::string& tenant = "") = 0;
    // Remove a single version row for a file. Non-pure so existing mocks need
    // no update; the concrete Database overrides it.
    virtual Result<bool> delete_version(const std::string& /*file_uid*/, const std::string& /*version_timestamp*/, const std::string& /*tenant*/ = "") {
        return Result<bool>::err("delete_version not implemented");
    }

    // ── Per-version transform record (storage_pipeline.md SR-1/SR-2) ───────
    //
    // Non-pure so existing mocks need no update; the concrete Database
    // overrides all three. A mock that does not returns "unknown", which makes
    // the caller fall back to configuration — today's behaviour exactly.
    virtual Result<std::optional<VersionTransform>> get_version_transform(
            const std::string& /*file_uid*/, const std::string& /*version_timestamp*/,
            const std::string& /*tenant*/ = "") {
        return Result<std::optional<VersionTransform>>::ok(std::nullopt);
    }
    virtual Result<void> set_version_transform(
            const std::string& /*file_uid*/, const std::string& /*version_timestamp*/,
            const VersionTransform& /*t*/, const std::string& /*tenant*/ = "") {
        return Result<void>::ok();
    }
    // Plaintext size of one version. SR-12 needs it for total_size, which is
    // what lets a door emit a valid Content-Range without a second Stat.
    virtual Result<std::optional<int64_t>> get_version_size(
            const std::string& /*file_uid*/, const std::string& /*version_timestamp*/,
            const std::string& /*tenant*/ = "") {
        return Result<std::optional<int64_t>>::ok(std::nullopt);
    }
    // SR-3. One-time, idempotent: fills in only the rows that have no record,
    // from the flags in force right now. Returns how many rows were written.
    virtual Result<int64_t> backfill_version_transforms(
            bool /*compressed*/, bool /*encrypted*/, const std::string& /*tenant*/ = "") {
        return Result<int64_t>::ok(0);
    }

    // ── Tenant lifecycle state (global registry) ───────────────────────────
    //
    // Non-pure so existing mocks need no update. A mock that does not override
    // reports the tenant as ABSENT rather than live: a door that cannot
    // determine state must refuse, and a default that invented "live" would
    // make every unimplemented test double an open door.
    virtual Result<std::optional<TenantStateRecord>> get_tenant_state(
            const std::string& /*tenant*/) {
        return Result<std::optional<TenantStateRecord>>::ok(std::nullopt);
    }
    //: `actor` and `note` are recorded on the row; the tamper-evident history is
    //: the scope=Global audit event the caller emits, not this.
    virtual Result<void> set_tenant_state(
            const std::string& /*tenant*/, TenantState /*state*/,
            const std::string& /*actor*/ = "", const std::string& /*note*/ = "") {
        return Result<void>::err("set_tenant_state not implemented");
    }

    // Version restoration operations
    virtual Result<bool> restore_to_version(const std::string& file_uid, const std::string& version_timestamp, const std::string& user, const std::string& tenant = "") = 0;

    // Metadata operations (versioned by timestamp)
    virtual Result<void> set_metadata(const std::string& file_uid, const std::string& version_timestamp, const std::string& key, const std::string& value, const std::string& tenant = "") = 0;
    virtual Result<std::optional<std::string>> get_metadata(const std::string& file_uid, const std::string& version_timestamp, const std::string& key, const std::string& tenant = "") = 0;
    virtual Result<std::map<std::string, std::string>> get_all_metadata(const std::string& file_uid, const std::string& version_timestamp, const std::string& tenant = "") = 0;
    virtual Result<void> delete_metadata(const std::string& file_uid, const std::string& version_timestamp, const std::string& key, const std::string& tenant = "") = 0;

    // Direct SQL execution for testing
    virtual Result<void> execute(const std::string& sql, const std::string& tenant = "") = 0;
    virtual Result<std::vector<std::vector<std::string>>> query(const std::string& sql, const std::string& tenant = "") = 0;

    // Cache tracking operations
    virtual Result<void> update_file_access_stats(const std::string& uid, const std::string& user, const std::string& tenant = "") = 0;
    virtual Result<std::vector<std::string>> get_least_accessed_files(int limit = 10, const std::string& tenant = "") = 0;
    virtual Result<std::vector<std::string>> get_infrequently_accessed_files(int days_threshold = 30, const std::string& tenant = "") = 0;
    virtual Result<int64_t> get_storage_usage(const std::string& tenant = "") = 0;
    virtual Result<int64_t> get_storage_capacity(const std::string& tenant = "") = 0;

    // Tenant management operations
    // `ctx` attributes the tenant's creation in the GLOBAL accountability record
    // (§7.3). Only a schema that did not already exist writes one — this is
    // called lazily on nearly every tenant context lookup, so recording
    // unconditionally would fill the global chain with duplicate "created"
    // rows for tenants that have existed for months.
    virtual Result<void> create_tenant_schema(const std::string& tenant,
                                              const AccountabilityContext& ctx) = 0;
    virtual Result<bool> tenant_schema_exists(const std::string& tenant) = 0;
    // DROP SCHEMA CASCADE — the platform's most destructive operation. The
    // tenant's own accountability history goes with it, by design (§7.3): a
    // tenant's history is tenant data. The record that the deletion HAPPENED is
    // written to the global table first, in the same transaction, because a
    // record inside the schema being dropped would delete itself.
    virtual Result<void> cleanup_tenant_data(const std::string& tenant,
                                             const AccountabilityContext& ctx) = 0;
    virtual Result<std::vector<std::string>> list_tenants() = 0;

    // ACL operations
    struct AclEntry {
        std::string resource_uid;
        std::string principal;
        int type;
        int permissions;
        int effect = 0; // 0 = ALLOW, 1 = DENY (matches AclEffect)
        long long id = 0; // acls.id; 0 when the row did not come from the table (mocks)
    };

    // A pending ACL grant tied to a not-yet-created resource. Used by
    // create_file_with_acls to wrap the file row + all default/inherited
    // ACLs in a single transaction.
    struct AclGrant {
        std::string principal;
        int type;
        int permissions;
        std::string performed_by;
        int effect = 0; // 0 = ALLOW, 1 = DENY
    };

    // Atomic resource creation: insert the file row and apply all ACL grants
    // in a single Postgres transaction. Either everything commits or nothing
    // does — a crash mid-creation can never leave a file without ACLs.
    // See plan §6.2.
    virtual Result<std::string> create_file_with_acls(const std::string& uid,
                                                       const std::string& name,
                                                       const std::string& path,
                                                       const std::string& parent_uid,
                                                       FileType type,
                                                       const std::string& owner,
                                                       int permissions,
                                                       const std::vector<AclGrant>& acl_grants,
                                                       const std::string& tenant = "") = 0;

    // `ctx` names who is making the change and from where. It replaces the old
    // free-standing performed_by: ctx.actor lands in granted_by and the
    // acl_audit table exactly as before, AND drives the accountability record
    // written in the same transaction as the ACL change. ctx.actor must not be
    // empty — an unattributed authorization change is refused rather than
    // recorded as anonymous (§5.1).
    //
    // ctx.mode selects whether this write is its own accountability event. See
    // AccountabilityMode: every deliberate grant/revoke uses Record; only
    // creation-time default and inherited ACLs use PartOfCreation.
    //
    // effect (default 0 = ALLOW) selects which logical row for the
    // (resource, principal, type) tuple is updated — ALLOW and DENY are stored
    // separately so they can coexist for the same principal.
    virtual Result<void> add_acl(const std::string& resource_uid, const std::string& principal,
                                 int type, int permissions,
                                 const std::string& tenant,
                                 const AccountabilityContext& ctx,
                                 int effect = 0) = 0;

    // Apply `permissions` to `root_uid` AND every descendant, in one statement
    // and one transaction. Returns the number of rows written.
    //
    // This exists because the alternative is a client walking the tree: the
    // bridge's recursive apply issued one listDirectory per folder and one
    // grant per node per permission bit, which for a 50k-node tree is on the
    // order of half a million round trips inside one HTTP request — it timed
    // out having half-applied the tree. The database can express "a row for
    // every descendant" as a single set operation; nothing outside it can.
    //
    // Records ONE accountability record naming the root and the count, not one
    // per node.
    virtual Result<int> add_acl_subtree(const std::string& root_uid, const std::string& principal,
                                        int type, int permissions,
                                        const std::string& tenant,
                                        const AccountabilityContext& ctx,
                                        int effect = 0) = 0;
    // Clear the bits in `permissions` from the matching ACL row. If the
    // resulting permission bitmask is zero the row is deleted. Pass -1 (all
    // bits set) to fully revoke the principal's row in one call. effect
    // (default 0 = ALLOW) selects which logical row to revoke from.
    virtual Result<void> remove_acl(const std::string& resource_uid, const std::string& principal,
                                    int type, int permissions,
                                    const std::string& tenant,
                                    const AccountabilityContext& ctx,
                                    int effect = 0) = 0;

    // Clear `permissions` from `root_uid` and every descendant, in one
    // statement. Rows left with an empty mask are deleted, matching remove_acl:
    // in a read-by-default system an ALLOW row with no bits and no row at all
    // must not be distinguishable, or a revoke leaves evidence that reads as a
    // grant. Returns the number of rows updated or deleted.
    virtual Result<int> remove_acl_subtree(const std::string& root_uid, const std::string& principal,
                                           int type, int permissions,
                                           const std::string& tenant,
                                           const AccountabilityContext& ctx,
                                           int effect = 0) = 0;
    virtual Result<std::vector<AclEntry>> get_acls_for_resource(const std::string& resource_uid,
                                                                 const std::string& tenant = "") = 0;
    virtual Result<std::vector<AclEntry>> get_user_acls(const std::string& resource_uid,
                                                        const std::string& principal,
                                                        int type,
                                                        const std::string& tenant = "") = 0;
    // Catalog the distinct CLAIM-type ACL principals ("key=value") defined across
    // the tenant, for an ACL editor's claim type-ahead. `prefix` is a
    // case-insensitive filter ("" = all); `limit` caps results (<= 0 = no cap).
    virtual Result<std::vector<std::string>> list_claims(const std::string& prefix,
                                                         int limit,
                                                         const std::string& tenant = "") = 0;

    // Role management operations. Each takes the acting identity for the same
    // reason the ACL calls do: the accountability record is written in the
    // operation's own transaction, so the layer that owns the transaction has
    // to know who is acting. Note the coverage limit worth being honest about
    // (§7.2): core `user_roles` is nearly always empty on this platform because
    // roles are request-borne from LDAP groups, so these records cover local
    // role management only — real role accountability comes from ldap_manager
    // recording group-membership changes.
    virtual Result<void> create_role(const std::string& role, const std::string& tenant,
                                     const AccountabilityContext& ctx) = 0;
    virtual Result<void> delete_role(const std::string& role, const std::string& tenant,
                                     const AccountabilityContext& ctx) = 0;
    virtual Result<void> assign_user_to_role(const std::string& user, const std::string& role,
                                             const std::string& tenant,
                                             const AccountabilityContext& ctx) = 0;
    virtual Result<void> remove_user_from_role(const std::string& user, const std::string& role,
                                               const std::string& tenant,
                                               const AccountabilityContext& ctx) = 0;
    virtual Result<std::vector<std::string>> get_roles_for_user(const std::string& user,
                                                                const std::string& tenant = "") = 0;
    virtual Result<std::vector<std::string>> get_users_for_role(const std::string& role,
                                                                const std::string& tenant = "") = 0;
    virtual Result<std::vector<std::string>> get_all_roles(const std::string& tenant = "") = 0;

    // Cull a file's old versions and record the cull, in ONE transaction.
    //
    // Batched deliberately: this is one logical act, and §5.3.2 requires bulk
    // changes to be a single chained record rather than N — both because the
    // chain serializes per tenant and because "the cull removed 40 versions" is
    // the true statement, not forty separate destructions.
    //
    // `cut_version_timestamp` is the oldest version RETAINED, so the record
    // states where the history was cut without listing what was destroyed.
    // Non-pure so ACL/RBAC mocks need no change.
    virtual Result<int> purge_versions(const std::string& /*file_uid*/,
                                       const std::vector<std::string>& /*version_timestamps*/,
                                       const std::string& /*cut_version_timestamp*/,
                                       int /*keep_count*/,
                                       const std::string& /*tenant*/,
                                       const AccountabilityContext& /*ctx*/,
                                       const std::string& /*reason*/ = "") {
        return Result<int>::err("version culling is not available from this database implementation");
    }

    // ── Erasure (§5.4) ──────────────────────────────────────────────────────
    //
    // True delete. The payload is destroyed; the fact is retained.
    //
    // Distinct from remove_file, which is a SOFT delete that undelete reverses.
    // The distinction is not cosmetic: a consumer treats a soft delete as
    // recoverable and may reasonably keep its derived data, so routing erasure
    // through that path would leave extracted text and embeddings exactly where
    // they were — the failure §5.4.2 exists to prevent.
    //
    // Destroys, in one transaction with the record that describes it: every
    // version row, the whole metadata VALUE HISTORY (not just current values —
    // superseded values remain readable otherwise, and PII sits one query away),
    // and, unless retain_name, the filename. Returns the storage paths whose
    // bytes the caller must then destroy, in commit-then-bytes order for the
    // same reason culling uses it: a failure should leave orphaned bytes, which
    // are recoverable and which the object-store sync reconciles, rather than
    // rows pointing at content that no longer exists.
    //
    // `participants` is the roster frozen at initiation. Config changes; an
    // erasure whose required participants shifted underneath it could complete
    // without the service that actually held the data ever having been asked.
    virtual Result<ErasureInit> begin_erasure(const std::string& /*file_uid*/,
                                              const std::string& /*reason*/,
                                              bool /*retain_name*/,
                                              const std::vector<std::string>& /*participants*/,
                                              const std::string& /*tenant*/,
                                              const AccountabilityContext& /*ctx*/) {
        return Result<ErasureInit>::err("erasure is not available from this database implementation");
    }

    // The guarantee path (§5.4.5): erasures this participant has not
    // acknowledged. A service that missed the fail-open event, was down, or was
    // restored from a backup converges through this without the instruction
    // being redelivered.
    virtual Result<std::vector<PendingErasureRow>> list_pending_erasures(
            const std::string& /*participant*/, int /*limit*/, const std::string& /*tenant*/) {
        return Result<std::vector<PendingErasureRow>>::err(
            "erasure is not available from this database implementation");
    }

    // Records one participant's outcome and, when it was the last outstanding
    // one, closes the erasure. `complied == false` is recorded rather than
    // retried into silence: a service that cannot comply is an unmet obligation
    // and must be visible as one.
    virtual Result<ErasureStatusRow> acknowledge_erasure(const std::string& /*erasure_id*/,
                                                         const std::string& /*participant*/,
                                                         bool /*complied*/,
                                                         const std::string& /*detail*/,
                                                         const std::string& /*tenant*/,
                                                         const AccountabilityContext& /*ctx*/) {
        return Result<ErasureStatusRow>::err("erasure is not available from this database implementation");
    }

    // What an auditor is shown: participants, timestamps, outcome.
    virtual Result<ErasureStatusRow> get_erasure(const std::string& /*erasure_id*/,
                                                 const std::string& /*tenant*/) {
        return Result<ErasureStatusRow>::err("erasure is not available from this database implementation");
    }

    // ── The accountability pull surface (§4.3) ──────────────────────────────
    // Read forward by cursor. `newer_than_micros` is the consumer's
    // `recorded_until` watermark in epoch microseconds; because ts is assigned
    // under the chain lock and forced strictly monotonic per tenant (§5.3.3),
    // a strictly-greater-than fetch is exact — it cannot skip a record, return
    // one twice, observe one that was rolled back, or be overtaken by an
    // earlier-stamped record committing later.
    //
    // Pass kGlobalChainKey as `tenant` to read the global tenant-lifecycle
    // chain. Non-pure so the ACL/RBAC mocks need no change; the concrete
    // Database is the only implementation that can honour it.
    virtual Result<std::vector<StoredAccountabilityRecord>> list_accountability_records(
            const std::string& /*tenant*/, std::int64_t /*newer_than_micros*/,
            int /*limit*/, bool& /*has_more*/) {
        return Result<std::vector<StoredAccountabilityRecord>>::err(
            "accountability records are not available from this database implementation");
    }

    // -----------------------------------------------------------------------
    // Chunked uploads (PROPOSAL_chunked_uploads.md §4). Sessions live in the
    // GLOBAL schema with a tenant column on every row: the disk reservation is
    // a property of the volume, not of a tenant, and the expiry sweep is one
    // query. Every lookup is filtered by tenant AND owner, so an id is useless
    // to anyone but its creator.
    //
    // Default bodies refuse, so the test doubles need not implement them.
    // -----------------------------------------------------------------------

    //: Insert a new session after checking, under one lock, the caller's
    //: open-session count and in-flight bytes and the volume's reservation:
    //: free_bytes − Σ(declared − received over every open session) −
    //: declared ≥ floor_bytes. `s.id` and `s.storage_path` etc. are set by the
    //: caller; created_at/expires_at come back from the database clock.
    virtual UploadResult<UploadSession> upload_insert(const UploadSession& s, const UploadLimits& limits,
                                                      uint64_t free_bytes, uint64_t floor_bytes) {
        (void)s; (void)limits; (void)free_bytes; (void)floor_bytes;
        return UploadResult<UploadSession>::fail(UploadError::Unavailable, "chunked uploads not supported");
    }
    //: The session and its received parts — only while open or committing,
    //: and only for this tenant + owner.
    virtual UploadResult<UploadStatus> upload_get(const std::string& id, const std::string& tenant,
                                                  const std::string& owner) {
        (void)id; (void)tenant; (void)owner;
        return UploadResult<UploadStatus>::fail(UploadError::Unavailable, "chunked uploads not supported");
    }
    //: Record a part as received and push the expiry out by the session's own ttl. Refused with
    //: Conflict unless the session is still open.
    virtual UploadResult<bool> upload_record_part(const std::string& id, const std::string& tenant,
                                                  const UploadPartRecord& part) {
        (void)id; (void)tenant; (void)part;
        return UploadResult<bool>::fail(UploadError::Unavailable, "chunked uploads not supported");
    }
    //: Forget a part before it is rewritten, so a rewrite that fails half-way
    //: cannot leave the old record vouching for half-new bytes.
    virtual UploadResult<bool> upload_forget_part(const std::string& id, const std::string& tenant, uint32_t n) {
        (void)id; (void)tenant; (void)n;
        return UploadResult<bool>::fail(UploadError::Unavailable, "chunked uploads not supported");
    }
    //: Compare-and-set the state. value=false when the session was not in `from`.
    virtual UploadResult<bool> upload_transition(const std::string& id, const std::string& tenant,
                                                 const std::string& from, const std::string& to) {
        (void)id; (void)tenant; (void)from; (void)to;
        return UploadResult<bool>::fail(UploadError::Unavailable, "chunked uploads not supported");
    }
    virtual UploadResult<bool> upload_delete(const std::string& id, const std::string& tenant) {
        (void)id; (void)tenant;
        return UploadResult<bool>::fail(UploadError::Unavailable, "chunked uploads not supported");
    }
    //: Open sessions past their expiry, and commits stuck in `committing` for
    //: longer than stuck_commit_seconds (a crash mid-commit), across tenants.
    virtual UploadResult<std::vector<UploadSession>> upload_list_stale(int64_t stuck_commit_seconds, int limit) {
        (void)stuck_commit_seconds; (void)limit;
        return UploadResult<std::vector<UploadSession>>::fail(UploadError::Unavailable, "chunked uploads not supported");
    }

    struct UploadCommitArgs {
        std::string upload_id;
        std::string tenant;
        bool create_file = false;
        std::string file_uid;
        std::string parent_uid;          // create_file
        std::string name;                // create_file
        std::string owner;
        int permissions = 0644;          // create_file
        std::vector<AclGrant> grants;    // create_file
        std::string version_timestamp;
        int64_t size = 0;
        std::string storage_path;
        std::string revised_by;
        std::string if_match;            // empty = unconditional
        bool encrypted = true;
        std::string declared_sha256;     // kept on the version for the background check
    };
    //: The commit transaction (§4.3 step 7): under the file's head lock (and,
    //: for a new file, the parent+name lock) — name-clash check and file row +
    //: ACLs, or the if_match head check; the version row and its transform
    //: (v2, uncompressed); size and mtime; and the session's removal. All or
    //: nothing. NameClash carries the existing uid in `error`; HeadMoved the head.
    virtual UploadResult<UploadCommitResult> upload_commit(const UploadCommitArgs& a) {
        (void)a;
        return UploadResult<UploadCommitResult>::fail(UploadError::Unavailable, "chunked uploads not supported");
    }

    //: Per-version content hash (D2), written by the background pass.
    //: `mismatch` records that a client-declared hash disagreed.
    virtual Result<void> set_version_content_hash(const std::string& file_uid, const std::string& version_timestamp,
                                                  const std::string& sha256_hex, bool mismatch,
                                                  const std::string& tenant) {
        (void)file_uid; (void)version_timestamp; (void)sha256_hex; (void)mismatch; (void)tenant;
        return Result<void>::err("content hashes not supported");
    }
    struct VersionContentHash {
        std::string sha256;              // empty = not computed (yet)
        std::string declared_sha256;
        bool mismatch = false;
    };
    virtual Result<VersionContentHash> get_version_content_hash(const std::string& file_uid,
                                                                const std::string& version_timestamp,
                                                                const std::string& tenant) {
        (void)file_uid; (void)version_timestamp; (void)tenant;
        return Result<VersionContentHash>::err("content hashes not supported");
    }
};

} // namespace fileengine