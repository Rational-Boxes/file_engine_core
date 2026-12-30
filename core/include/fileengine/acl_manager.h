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
#include <string>
#include "accountability.h"
#include "IDatabase.h"
#include <vector>
#include <memory>
#include <map>
#include <atomic>
#include <chrono>
#include <mutex>
#include <set>

namespace fileengine {

enum class Permission {
    ERASE = 0x4000,         // True delete: destroy a file's content, every
                            // version, and everything derived from it, keeping
                            // only the fact that it existed. Irreversible,
                            // compliance-driven, and the most destructive
                            // operation on a file — so it gets its own bit
                            // rather than riding on CULL_VERSIONS, which exists
                            // for routine housekeeping and is far more widely
                            // held. See PROPOSAL_accountability_record.md §5.4.
                            //
                            // The erasure OPERATION is not implemented yet (that
                            // proposal scopes it as separate, larger work, most
                            // of it outside the core). The bit and its gating
                            // land here because the gating is what makes the
                            // permission mean anything, and because getting it
                            // wrong is a false compliance claim.
                            //
                            // Deliberately excluded from kAllPermissions below,
                            // and never granted by inheritance — granting it on
                            // a folder must not confer it on every descendant;
                            // blast radius is the whole point.
    CULL_VERSIONS = 0x2000, // Permanently purge old versions — the routine
                            // destroy-data operation. Never granted by default;
                            // must be granted explicitly. See plan §2.5.
    ACL_INHERIT = 0x1000, // Marks a rule for parent->child propagation
    MANAGE_ACL = 0x800, // Grant/revoke permissions on this resource
    READ = 0x400,     // Read permission
    WRITE = 0x200,    // Write permission
    DELETE = 0x100,   // Delete permission
    LIST_DELETED = 0x080, // List deleted items permission
    UNDELETE = 0x040, // Undelete permission
    VIEW_VERSIONS = 0x020, // View versions permission
    RETRIEVE_BACK_VERSION = 0x010, // Retrieve back version permission
    RESTORE_TO_VERSION = 0x008, // Restore to version permission
    EXECUTE = 0x001   // Execute permission (kept for compatibility)
};

// Define operators for Permission enum to enable bitwise operations
inline Permission operator|(Permission left, Permission right) {
    return static_cast<Permission>(static_cast<int>(left) | static_cast<int>(right));
}

inline Permission operator&(Permission left, Permission right) {
    return static_cast<Permission>(static_cast<int>(left) & static_cast<int>(right));
}

inline int operator&(Permission left, int right) {
    return static_cast<int>(left) & right;
}

inline int operator|(Permission left, int right) {
    return static_cast<int>(left) | right;
}

// The two DESTROY-DATA bits. Both irreversibly destroy committed data, so both
// are GATED TO erasure_admin (or system_admin): for any other caller a grant of
// either is inert — AclManager::check_permission refuses it and
// get_effective_permissions does not report it. Within the gate the role alone
// suffices for both (kErasureAdminPermissions). See kTenantAdminPermissions.
inline constexpr int kDestroyDataPermissions =
      static_cast<int>(Permission::ERASE)
    | static_cast<int>(Permission::CULL_VERSIONS);

// The union of every permission bit — a **system_admin's** effective permission
// set, mirroring the check_permission bypass (which passes for any required
// permission) for that role and that role only. Control bits (ACL_INHERIT) are
// included so that (kAllPermissions & required) == required holds for every
// possible `required` — for system_admin.
//
// It does NOT hold for tenant_admin: see kTenantAdminPermissions, which is what
// that role actually gets.
inline constexpr int kAllPermissions =
      static_cast<int>(Permission::ERASE)
    | static_cast<int>(Permission::CULL_VERSIONS)
    | static_cast<int>(Permission::ACL_INHERIT)
    | static_cast<int>(Permission::MANAGE_ACL)
    | static_cast<int>(Permission::READ)
    | static_cast<int>(Permission::WRITE)
    | static_cast<int>(Permission::DELETE)
    | static_cast<int>(Permission::LIST_DELETED)
    | static_cast<int>(Permission::UNDELETE)
    | static_cast<int>(Permission::VIEW_VERSIONS)
    | static_cast<int>(Permission::RETRIEVE_BACK_VERSION)
    | static_cast<int>(Permission::RESTORE_TO_VERSION)
    | static_cast<int>(Permission::EXECUTE);

// What a **tenant_admin** gets from the bypass: everything except the
// destroy-data bits, which require an explicit grant.
//
// The bypass used to hand tenant_admin kAllPermissions, which quietly included
// CULL_VERSIONS — so every tenant administrator already held version-purge
// authority the proto documents as "destroy-data op; must be granted
// explicitly". Those two statements cannot both be true, and this is the one
// that gives way. (PROPOSAL_accountability_record.md §5.4.9.)
//
// The distinction that makes this the right split: system_admin is a
// break-glass deployment-operator identity, deliberately few. tenant_admin maps
// from a tenant's `administrators` LDAP group — a normal operational
// population. A new ERASE bit checked through the normal path would otherwise
// be satisfied automatically for exactly the population it exists to exclude,
// and would gate nothing while appearing to.
//
// A tenant administrator remains fully able to run their tenant. Irreversibly
// destroying data within it takes membership of the tenant's erasure_admins
// group — a visible act in the directory — rather than riding along with
// administration. An ACL grant alone no longer suffices for anyone.
inline constexpr int kTenantAdminPermissions = kAllPermissions & ~kDestroyDataPermissions;

// What an **erasure_admin** gets: everything a tenant_admin gets, plus BOTH
// destroy-data bits — i.e. every bit, scoped to its own tenant.
//
// The role exists because erasure is a legal obligation somebody has to be able
// to discharge. Requiring a per-file ACL grant is right for an ordinary
// administrator — it keeps an irreversible power from riding along with an LDAP
// group — but it is unworkable as the ONLY path, because the person answering a
// right-to-erasure request needs to act on any object in the tenant, including
// files they do not own and cannot self-grant on. Without this role the
// obligation is technically unmeetable, which §5.4 is explicit is itself the
// violation.
//
// CULL_VERSIONS is included too (policy, 2026-10-20): every data-destruction
// operation is gated to this one group, and membership alone is sufficient for
// each of them. It was previously withheld — on the grounds that erasure and
// storage housekeeping are separate reasons — which left members needing a
// per-file grant before the purge was usable at all. What keeps CULL_VERSIONS
// from riding along silently, the failure tenant_admin had, is unchanged: it
// comes from a group someone deliberately put you in, never from administration.
inline constexpr int kErasureAdminPermissions =
      kTenantAdminPermissions | kDestroyDataPermissions;

enum class PrincipalType {
    USER,
    ROLE,      // Role-based permissions. Roles ARE the group mechanism —
               // LDAP groups are resolved to role names upstream, so a "group"
               // grant is just a ROLE grant. There is no separate group type.
    GROUP,     // RESERVED / UNUSED. Kept only so the enum's integer values stay
               // wire/DB-stable (USER=0, ROLE=1, GROUP=2, OTHER=3, CLAIM=4);
               // removing it would renumber OTHER/CLAIM and corrupt stored rows.
               // Redundant with ROLE (roles are groups); no code path creates it,
               // and the evaluator treats it as no-match (fail-closed).
    OTHER,
    CLAIM      // ABAC: matches a principal whose auth claims contain a
               // specific key=value pair. The stored `principal` is the
               // bare "key=value" string (the "claim:" wire prefix is
               // stripped at the gRPC boundary). See plan §6.4.
};

// ALLOW (default) contributes bits; DENY subtracts them at evaluation time.
// Resolution is hierarchical (USER > CLAIM > ROLE > OTHER > read-default):
// DENY is absolute *within its tier*, but a more specific tier that settles a
// bit wins over a less specific DENY (see calculate_effective_permissions). The
// integer values are wire-stable — they map directly to the DB `effect` column
// and the proto AclEffect enum.
enum class AclEffect {
    ALLOW = 0,
    DENY  = 1
};

struct ACLRule {
    std::string principal;      // user id, role name, "key=value" claim, or "everyone"
    PrincipalType type;         // USER, ROLE, CLAIM, or OTHER (GROUP is reserved/unused)
    int permissions;            // Bitmask of permissions
    std::string resource_uid;   // Resource this ACL applies to
    AclEffect effect = AclEffect::ALLOW;
};

class IDatabase;

// Decides whether an ACL row with an unknown effect is logged, so the warning
// cannot flood: each (tenant, resource, row id) is logged ONCE. The set of rows
// already reported is bounded (kMaxRows); past that, at most one warning per
// kInterval for rows not yet seen, the rest counted as suppressed. A stray row
// is re-read on every ACL cache miss, so without this a single bad row on a
// busy folder would log once per request.
class UnknownEffectLogLimiter {
public:
    static constexpr std::size_t kMaxRows = 4096;
    static constexpr std::chrono::seconds kInterval{60};

    // True if this row's warning should be emitted now. `suppressed` (optional)
    // receives how many warnings were withheld since the last emitted one.
    bool should_log(const std::string& key, std::chrono::steady_clock::time_point now,
                    std::size_t* suppressed = nullptr);

private:
    std::mutex mu_;
    std::set<std::string> seen_;
    std::chrono::steady_clock::time_point last_overflow_log_{};
    bool overflow_logged_ = false;
    std::size_t suppressed_ = 0;
};

// Reserved role names. A user whose effective roles (request_roles ∪ DB-stored
// roles) contain either of these bypasses all ACL checks for the resource. There
// is no enable flag — the trust model is that upstream authentication only
// attaches these roles to legitimately privileged requests.
//
//   kSystemAdminRole — a GLOBAL platform operator. Reserved for deployment
//     operators; the bridges grant it only from an explicit operators group,
//     never from a per-tenant "administrators" group.
//   kTenantAdminRole — admin of the CALLER'S OWN tenant only. Its bypass is
//     inherently tenant-scoped: this AclManager resolves against a single
//     tenant's schema (db_), so a tenant_admin can never reach another tenant's
//     resources. The bridges map a tenant's "administrators" group to this role.
//   kErasureAdminRole — a tenant_admin who may additionally ERASE. Tenant-scoped
//     by the same mechanism. Mapped from its own per-tenant group, deliberately
//     separate from "administrators" so that being an administrator does not
//     confer it: the whole point is that this is a smaller population who have
//     been given a specific legal authority, and moving someone into it is a
//     visible act in the directory rather than a side effect of an admin role.
//
// Separating them contains the blast radius of a per-tenant admin (finding
// H2): a mis-placed or attacker-created "administrators" group grants control of
// one tenant, not the whole deployment — and now, not the ability to
// irreversibly destroy its contents either.
inline constexpr const char* kSystemAdminRole = "system_admin";
inline constexpr const char* kTenantAdminRole = "tenant_admin";
inline constexpr const char* kErasureAdminRole = "erasure_admin";

// The dedicated reader role for the accountability chain
// (PROPOSAL_accountability_record.md §4.3.1).
//
// It is NOT one of the admin roles and confers no other access: the chain is the
// most sensitive dataset in the system — reading it across tenants reconstructs
// who did what to whom platform-wide — so least privilege applies even inside
// the trust boundary. A service that legitimately holds gRPC access does not
// thereby hold the security log; it has to be given this role specifically.
//
// audit_service is the intended holder. A system_admin also qualifies, because
// break-glass would otherwise be locked out of the one dataset an incident needs.
inline constexpr const char* kAccountabilityReaderRole = "accountability_reader";

// Human-facing name for the "everyone" principal. A rule whose PrincipalType
// is OTHER matches every principal regardless of the stored principal string,
// so a rule on this name targets all users. Grant DENY READ to
// {kEveryonePrincipal, PrincipalType::OTHER} to hide a resource (and, via parent
// traversal, its whole subtree) from everyone — overriding the read-by-default
// baseline. Note a more specific tier (USER/CLAIM/ROLE ALLOW) still resolves
// before this everyone-tier DENY. See plan §2.4.
inline constexpr const char* kEveryonePrincipal = "everyone";

class AclManager {
public:
    AclManager(std::shared_ptr<IDatabase> db);

    // Toggle whether apply_default_acls grants OTHER->READ on new resources.
    // Defaults to false (private-by-default).
    void set_default_world_readable(bool enabled) { default_world_readable_ = enabled; }
    bool default_world_readable() const { return default_world_readable_; }

    // Read-by-default. When enabled (the default), every principal holds a
    // baseline READ on every resource, so an entity with no specific ACL is
    // readable by any user. The baseline is cleared by any matching DENY READ
    // (e.g. DENY to the everyone/OTHER principal), and a resource is only
    // reachable if its parent container chain is also readable — see
    // check_permission's path traversal. Set false for a strict
    // private-by-default deployment.
    void set_default_read(bool enabled) { default_read_ = enabled; }
    bool default_read() const { return default_read_; }

    // Returns true iff the user (via request roles or DB-stored roles) holds
    // kSystemAdminRole (the global platform operator).
    bool is_system_admin(const std::string& user,
                         const std::vector<std::string>& request_roles,
                         const std::string& tenant = "");

    // Returns true iff the user holds kTenantAdminRole (admin of THIS tenant).
    bool is_tenant_admin(const std::string& user,
                         const std::vector<std::string>& request_roles,
                         const std::string& tenant = "");

    // Returns true iff the user is an admin of this tenant by EITHER role
    // (system_admin OR tenant_admin). Use this for in-tenant admin gates (e.g.
    // root-directory creation) where both should qualify.
    bool is_admin(const std::string& user,
                  const std::vector<std::string>& request_roles,
                  const std::string& tenant = "");

    // Request-scoped ACL lookup cache. Within the lifetime of a CacheScope,
    // repeat get_acls_for_resource lookups for the same (resource, tenant)
    // tuple on the same thread are served from memory instead of re-hitting
    // Postgres. Any grant/revoke through this AclManager invalidates the
    // affected entry, so the cache is consistent for the lifetime of one
    // gRPC handler. See plan §6.3.
    class CacheScope {
    public:
        explicit CacheScope(AclManager& m) : mgr_(&m) { mgr_->enter_cache_scope(); }
        ~CacheScope() { mgr_->exit_cache_scope(); }
        CacheScope(const CacheScope&) = delete;
        CacheScope& operator=(const CacheScope&) = delete;
        CacheScope(CacheScope&&) = delete;
        CacheScope& operator=(CacheScope&&) = delete;
    private:
        AclManager* mgr_;
    };
    
    // Grant permission to a principal (user/role/claim/everyone) on a resource.
    // `ctx` names who is acting; it replaces the old free-standing performed_by
    // and drives the accountability record the DB layer writes in the same
    // transaction as the grant. ctx.actor must not be empty. effect defaults to
    // ALLOW; pass DENY to add bits to the deny set instead (DENY wins within its
    // tier).
    Result<void> grant_permission(const std::string& resource_uid,
                                  const std::string& principal,
                                  PrincipalType type,
                                  int permissions,
                                  const std::string& tenant,
                                  const AccountabilityContext& ctx,
                                  AclEffect effect = AclEffect::ALLOW);

    // Revoke permission from a principal (user/role/claim/everyone) on a
    // resource. The effect arg
    // selects which row (ALLOW or DENY) the bits come out of.
    Result<void> revoke_permission(const std::string& resource_uid,
                                   const std::string& principal,
                                   PrincipalType type,
                                   int permissions,
                                   const std::string& tenant,
                                   const AccountabilityContext& ctx,
                                   AclEffect effect = AclEffect::ALLOW);

    // Apply a grant/revoke to `root_uid` AND every descendant, as ONE database
    // operation. Returns the number of ACL rows written.
    //
    // The per-node alternative is not merely slower, it does not finish: a
    // caller walking a 50,000-node tree issues that many grants (times the
    // number of permission bits, before masks were accepted) inside one
    // request, and a timeout leaves the tree half-applied with no record of
    // where it stopped. This is a set operation and belongs in the set engine.
    //
    // ONE accountability record is written, naming the root and the number of
    // nodes reached — not one per node. Per-node expansion is derivable from
    // the ACL table; what the record captures is who widened access, to what,
    // and how far.
    Result<int> grant_permission_subtree(const std::string& root_uid,
                                         const std::string& principal,
                                         PrincipalType type,
                                         int permissions,
                                         const std::string& tenant,
                                         const AccountabilityContext& ctx,
                                         AclEffect effect = AclEffect::ALLOW);

    Result<int> revoke_permission_subtree(const std::string& root_uid,
                                          const std::string& principal,
                                          PrincipalType type,
                                          int permissions,
                                          const std::string& tenant,
                                          const AccountabilityContext& ctx,
                                          AclEffect effect = AclEffect::ALLOW);
    
    // Check if a user has specific permissions on a resource. `claims` are the
    // principal's auth claims (key->value); they let CLAIM-type (ABAC) rules
    // match. Defaulted + last so existing positional callers are unaffected.
    Result<bool> check_permission(const std::string& resource_uid,
                                  const std::string& user,
                                  const std::vector<std::string>& roles,
                                  int required_permissions,
                                  const std::string& tenant = "",
                                  const std::map<std::string, std::string>& claims = {});
    
    // Get all ACLs for a resource
    Result<std::vector<ACLRule>> get_acls_for_resource(const std::string& resource_uid, 
                                                       const std::string& tenant = "");
    
    // Get effective permissions for a user on a resource. `claims` (last,
    // defaulted) feed CLAIM-type (ABAC) rule matching.
    Result<int> get_effective_permissions(const std::string& resource_uid,
                                         const std::string& user,
                                         const std::vector<std::string>& roles,
                                         const std::string& tenant = "",
                                         const std::map<std::string, std::string>& claims = {});
    
    // Apply default ACLs when creating a new resource
    Result<void> apply_default_acls(const std::string& resource_uid, 
                                   const std::string& creator, 
                                   const std::string& tenant = "");
    
    // Copy ACL_INHERIT-marked rules from parent to child. The bit is
    // preserved on the child so inheritance cascades. Fail-loud — any rule
    // copy failure aborts and returns the underlying error. performed_by
    // is recorded on the inherited rows + in the audit log.
    //
    // `child_owner` is who the new resource belongs to. It decides one thing
    // only: whether an inherited ERASE survives the copy — see §5.4.9 and the
    // implementation. Empty means "nobody owns this", and ERASE is stripped for
    // every principal, which is the safe reading.
    Result<void> inherit_acls(const std::string& parent_uid,
                             const std::string& child_uid,
                             const std::string& tenant = "",
                             const std::string& performed_by = "",
                             const std::string& child_owner = "");

    // The rules a new child of `parent_uid` takes from it, as they should be
    // written on the child: every rule marked ACL_INHERIT (the bit kept, so
    // inheritance cascades), its effect preserved, and ERASE kept only on the
    // child owner's own USER rule (§5.4.9 — see the implementation).
    //
    // An EMPTY parent_uid is the tenant ROOT, and it is a parent like any
    // other: its rules are stored under resource '' (the file_services grant
    // the workers depend on lives there). Both creation paths — inherit_acls
    // and FileSystem::compute_initial_acl_grants — take their answer from
    // here, so they cannot drift apart again.
    Result<std::vector<ACLRule>> inheritable_rules_for_child(const std::string& parent_uid,
                                                            const std::string& child_owner,
                                                            const std::string& tenant = "");

    // True iff the parent has at least one rule with ACL_INHERIT set.
    // Used by callers to decide between inherit_acls and apply_default_acls.
    bool parent_has_inheritable_acls(const std::string& parent_uid,
                                     const std::string& tenant = "");

    // Reachability by deletion: true iff any STRICT ancestor (parent chain, not
    // the node itself) is soft-deleted. A soft-deleted folder hides its whole
    // subtree WITHOUT touching each descendant's own `deleted` flag, so delete/
    // undelete of a parent never rewrites a child's independent state. Used by
    // the permission path and by exists()/listdir() so descendants of a deleted
    // folder never leak into any surface (listing, direct UID, search, dashboard).
    // A node with no record or an empty parent is root-level, hence not hidden.
    bool has_deleted_ancestor(const std::string& resource_uid,
                              const std::string& tenant = "");

    // How many unknown-effect warnings this manager has emitted (for tests and
    // diagnostics; see UnknownEffectLogLimiter).
    std::size_t unknown_effect_warnings() const { return unknown_effect_warnings_.load(); }

private:
    std::shared_ptr<IDatabase> db_;
    bool default_world_readable_ = false;
    bool default_read_ = true;
    UnknownEffectLogLimiter unknown_effect_limiter_;
    std::atomic<std::size_t> unknown_effect_warnings_{0};

    // Converts a stored row to a rule. An effect that is neither ALLOW nor DENY
    // is kept as is (calculate_effective_permissions evaluates it as DENY) and
    // logged, rate-limited, with tenant, resource and row id.
    ACLRule rule_from_row(const IDatabase::AclEntry& row, const std::string& resource_uid,
                          const std::string& tenant);
    
    // Internal helper to get user permissions from the database
    Result<std::vector<ACLRule>> get_user_acls(const std::string& resource_uid, 
                                               const std::string& user, 
                                               const std::string& tenant);
    
    // Internal helper to calculate effective permissions. `claims` are matched
    // against CLAIM-type rules (ABAC).
    int calculate_effective_permissions(const std::vector<ACLRule>& rules,
                                      const std::string& user,
                                      const std::vector<std::string>& roles,
                                      const std::map<std::string, std::string>& claims);

    // Path traversal: returns true iff every ancestor container of
    // `resource_uid` grants READ to the principal. A DENY READ on any ancestor
    // (e.g. a DENY to everyone on a folder) makes the whole subtree
    // unreachable, naturally respecting parent-container permissions. A
    // resource with no file record or an empty parent is treated as
    // root-level, hence reachable. `roles` are already-resolved effective
    // roles. Fails closed if an ancestor's ACLs cannot be resolved.
    bool ancestors_readable(const std::string& resource_uid,
                            const std::string& user,
                            const std::vector<std::string>& roles,
                            const std::map<std::string, std::string>& claims,
                            const std::string& tenant);

    // Union request-supplied roles with DB-stored roles for the user (deduped).
    // Request roles support federated IdP setups; DB roles support local
    // server-side role management.
    std::vector<std::string> resolve_effective_roles(const std::string& user,
                                                     const std::vector<std::string>& request_roles,
                                                     const std::string& tenant);

    // CacheScope hooks. Implementation uses a thread-local optional map so a
    // single AclManager instance can serve multiple concurrent requests, each
    // with its own private cache.
    void enter_cache_scope();
    void exit_cache_scope();
    bool try_get_cached_acls(const std::string& cache_key,
                             std::vector<ACLRule>& out) const;
    void put_cached_acls(const std::string& cache_key,
                         const std::vector<ACLRule>& acls) const;
    void invalidate_cache_entry(const std::string& resource_uid,
                                const std::string& tenant) const;
    void invalidate_all_cached(const std::string& tenant) const;
};

} // namespace fileengine