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

// Security semantics regression tests for AclManager — the single choke point
// every permission-gated operation funnels through. These drive AclManager with
// an in-memory mock DB (no live database) and pin the authorization guarantees
// the rest of the system relies on:
//
//   * permission BITS are independent — WRITE does not confer DELETE / UNDELETE /
//     RESTORE_TO_VERSION / VIEW_VERSIONS / MANAGE_ACL / CULL_VERSIONS
//   * MANAGE_ACL is not implied by WRITE (no write->ACL self-escalation)
//   * CULL_VERSIONS (destroy history) is never granted by default
//   * within a tier, a DENY beats an ALLOW ("deny wins in-tier")
//   * system_admin is a role-based bypass (revoking the role revokes access)
//   * CLAIM (ABAC) rules match only the exact key=value presented
//   * strict mode (default_read=false) denies principals with no matching rule
//
// It also pins the hierarchical resolution order (finding M1, resolved as an
// intended identity hierarchy): the most specific tier that touches a bit
// settles it — USER > CLAIM > ROLE/GROUP > OTHER — then read-only default. DENY
// is absolute only within a tier, so a more specific ALLOW overrides a less
// specific DENY.
//
// Hermetic: links fileengine_core + mock DB; run via `ctest -R test_security_acl`.

#include <algorithm>
#include <cassert>
#include <chrono>
#include <iostream>
#include <map>
#include <memory>
#include <optional>
#include <sstream>
#include <string>
#include <vector>

#include "fileengine/IDatabase.h"
#include "fileengine/acl_manager.h"
#include "fileengine/types.h"

#include "fuzz_support.h"

// A stand-in acting identity for the mock-backed suites. The real path refuses
// an operation whose actor is empty (PROPOSAL_accountability_record.md §5.1), so
// tests have to name one even though the mocks record nothing.
static const fileengine::AccountabilityContext kTestCtx = [] {
    fileengine::AccountabilityContext c;
    c.actor = "test";
    c.source_iface = "test";
    return c;
}();

using namespace fileengine;

// ---------------------------------------------------------------------------
// Minimal in-memory IDatabase. Only the ACL/file-lookup methods carry behavior;
// everything else is an unused no-op (mirrors tests/test_deleted_reachability).
// ---------------------------------------------------------------------------
class MockDatabase : public IDatabase {
public:
    struct Node { std::string parent; bool is_dir; bool deleted; };
    std::map<std::string, Node> tree_;
    std::map<std::string, std::vector<AclEntry>> acls_;

    void add_node(const std::string& uid, const std::string& parent, bool is_dir) {
        tree_[uid] = Node{parent, is_dir, false};
    }

    FileInfo make_info(const std::string& uid, const Node& n) {
        FileInfo info;
        info.uid = uid;
        info.name = uid;
        info.parent_uid = n.parent;
        info.type = n.is_dir ? FileType::DIRECTORY : FileType::REGULAR_FILE;
        info.deleted = n.deleted;
        return info;
    }

    Result<std::optional<FileInfo>> get_file_by_uid(const std::string& uid, const std::string& = "") override {
        auto it = tree_.find(uid);
        if (it == tree_.end() || it->second.deleted)
            return Result<std::optional<FileInfo>>::ok(std::nullopt);
        return Result<std::optional<FileInfo>>::ok(make_info(uid, it->second));
    }
    Result<std::optional<FileInfo>> get_file_by_uid_include_deleted(const std::string& uid, const std::string& = "") override {
        auto it = tree_.find(uid);
        if (it == tree_.end())
            return Result<std::optional<FileInfo>>::ok(std::nullopt);
        return Result<std::optional<FileInfo>>::ok(make_info(uid, it->second));
    }
    Result<std::vector<AclEntry>> get_acls_for_resource(const std::string& resource_uid, const std::string& = "") override {
        auto it = acls_.find(resource_uid);
        if (it != acls_.end()) return Result<std::vector<AclEntry>>::ok(it->second);
        return Result<std::vector<AclEntry>>::ok(std::vector<AclEntry>{});
    }
    Result<std::vector<std::string>> get_roles_for_user(const std::string&, const std::string& = "") override {
        return Result<std::vector<std::string>>::ok(std::vector<std::string>{});
    }

    // ---- everything below is an unused no-op for these tests ----
    bool connect() override { return true; }
    void disconnect() override {}
    bool is_connected() const override { return true; }
    Result<void> create_schema() override { return Result<void>::ok(); }
    Result<void> drop_schema() override { return Result<void>::ok(); }
    Result<std::string> insert_file(const std::string& uid, const std::string&, const std::string&, const std::string&, FileType, const std::string&, int, const std::string& = "") override { return Result<std::string>::ok(uid); }
    Result<std::string> create_file_with_acls(const std::string& uid, const std::string&, const std::string&, const std::string&, FileType, const std::string&, int, const std::vector<AclGrant>&, const std::string& = "") override { return Result<std::string>::ok(uid); }
    Result<void> update_file_modified(const std::string&, const std::string& = "") override { return Result<void>::ok(); }
    Result<void> update_file_current_version(const std::string&, const std::string&, const std::string& = "") override { return Result<void>::ok(); }
    Result<bool> delete_file(const std::string&, const std::string& = "") override { return Result<bool>::ok(true); }
    Result<bool> undelete_file(const std::string&, const std::string& = "") override { return Result<bool>::ok(true); }
    Result<std::optional<FileInfo>> get_file_by_path(const std::string&, const std::string& = "") override { return Result<std::optional<FileInfo>>::ok(std::nullopt); }
    Result<void> update_file_name(const std::string&, const std::string&, const std::string& = "") override { return Result<void>::ok(); }
    Result<std::vector<FileInfo>> list_files_in_directory(const std::string&, const std::string& = "") override { return Result<std::vector<FileInfo>>::ok({}); }
    Result<std::vector<FileInfo>> list_files_in_directory_with_deleted(const std::string&, const std::string& = "") override { return Result<std::vector<FileInfo>>::ok({}); }
    Result<std::vector<FileInfo>> list_all_files(const std::string& = "") override { return Result<std::vector<FileInfo>>::ok({}); }
    Result<std::optional<FileInfo>> get_file_by_name_and_parent(const std::string&, const std::string&, const std::string& = "") override { return Result<std::optional<FileInfo>>::ok(std::nullopt); }
    Result<std::optional<FileInfo>> get_file_by_name_and_parent_include_deleted(const std::string&, const std::string&, const std::string& = "") override { return Result<std::optional<FileInfo>>::ok(std::nullopt); }
    Result<int64_t> get_file_size(const std::string&, const std::string& = "") override { return Result<int64_t>::ok(0); }
    Result<int64_t> get_directory_size(const std::string&, const std::string& = "") override { return Result<int64_t>::ok(0); }
    Result<void> update_file_parent(const std::string&, const std::string&, const std::string& = "") override { return Result<void>::ok(); }
    Result<std::string> path_to_uid(const std::string&, const std::string& = "") override { return Result<std::string>::ok(""); }
    Result<std::vector<std::string>> uid_to_path(const std::string&, const std::string& = "") override { return Result<std::vector<std::string>>::ok({}); }
    Result<int64_t> insert_version(const std::string&, const std::string&, int64_t, const std::string&, const std::string& = "", const std::string& = "") override { return Result<int64_t>::ok(0); }
    Result<std::optional<std::string>> get_version_storage_path(const std::string&, const std::string&, const std::string& = "") override { return Result<std::optional<std::string>>::ok(std::nullopt); }
    Result<std::vector<std::string>> list_versions(const std::string&, const std::string& = "") override { return Result<std::vector<std::string>>::ok({}); }
    Result<std::vector<VersionInfo>> list_versions_detailed(const std::string&, const std::string& = "") override { return Result<std::vector<VersionInfo>>::ok({}); }
    Result<bool> restore_to_version(const std::string&, const std::string&, const std::string&, const std::string& = "") override { return Result<bool>::ok(true); }
    Result<void> set_metadata(const std::string&, const std::string&, const std::string&, const std::string&, const std::string& = "") override { return Result<void>::ok(); }
    Result<std::optional<std::string>> get_metadata(const std::string&, const std::string&, const std::string&, const std::string& = "") override { return Result<std::optional<std::string>>::ok(std::nullopt); }
    Result<std::map<std::string, std::string>> get_all_metadata(const std::string&, const std::string&, const std::string& = "") override { return Result<std::map<std::string, std::string>>::ok({}); }
    Result<void> delete_metadata(const std::string&, const std::string&, const std::string&, const std::string& = "") override { return Result<void>::ok(); }
    Result<void> execute(const std::string&, const std::string& = "") override { return Result<void>::ok(); }
    Result<std::vector<std::vector<std::string>>> query(const std::string&, const std::string& = "") override { return Result<std::vector<std::vector<std::string>>>::ok({}); }
    Result<void> update_file_access_stats(const std::string&, const std::string&, const std::string& = "") override { return Result<void>::ok(); }
    Result<std::vector<std::string>> get_least_accessed_files(int = 10, const std::string& = "") override { return Result<std::vector<std::string>>::ok({}); }
    Result<std::vector<std::string>> get_infrequently_accessed_files(int = 30, const std::string& = "") override { return Result<std::vector<std::string>>::ok({}); }
    Result<int64_t> get_storage_usage(const std::string& = "") override { return Result<int64_t>::ok(0); }
    Result<int64_t> get_storage_capacity(const std::string& = "") override { return Result<int64_t>::ok(0); }
    Result<void> create_tenant_schema(const std::string&, const AccountabilityContext&) override { return Result<void>::ok(); }
    Result<bool> tenant_schema_exists(const std::string&) override { return Result<bool>::ok(true); }
    Result<void> cleanup_tenant_data(const std::string&, const AccountabilityContext&) override { return Result<void>::ok(); }
    Result<std::vector<std::string>> list_tenants() override { return Result<std::vector<std::string>>::ok({}); }
    Result<int> add_acl_subtree(const std::string& root_uid, const std::string& principal,
                                int type, int permissions,
                                const std::string& tenant,
                                const AccountabilityContext& ctx,
                                int effect = 0) override {
        auto r = add_acl(root_uid, principal, type, permissions, tenant, ctx, effect);
        return r.success ? Result<int>::ok(1) : Result<int>::err(r.error);
    }
    Result<int> remove_acl_subtree(const std::string& root_uid, const std::string& principal,
                                   int type, int permissions,
                                   const std::string& tenant,
                                   const AccountabilityContext& ctx,
                                   int effect = 0) override {
        auto r = remove_acl(root_uid, principal, type, permissions, tenant, ctx, effect);
        return r.success ? Result<int>::ok(1) : Result<int>::err(r.error);
    }

    Result<void> add_acl(const std::string& r, const std::string& p, int t, int perm, const std::string&, const AccountabilityContext&, int eff = 0) override { AclEntry e; e.resource_uid = r; e.principal = p; e.type = t; e.permissions = perm; e.effect = eff; acls_[r].push_back(e); return Result<void>::ok(); }
    Result<void> remove_acl(const std::string&, const std::string&, int, int, const std::string&, const AccountabilityContext&, int = 0) override { return Result<void>::ok(); }
    Result<std::vector<AclEntry>> get_user_acls(const std::string& r, const std::string& p, int t, const std::string& = "") override { std::vector<AclEntry> out; auto it = acls_.find(r); if (it != acls_.end()) for (auto& e : it->second) if (e.principal == p && e.type == t) out.push_back(e); return Result<std::vector<AclEntry>>::ok(out); }
    Result<std::vector<std::string>> list_claims(const std::string&, int, const std::string& = "") override { return Result<std::vector<std::string>>::ok({}); }
    Result<void> create_role(const std::string&, const std::string&, const AccountabilityContext&) override { return Result<void>::ok(); }
    Result<void> delete_role(const std::string&, const std::string&, const AccountabilityContext&) override { return Result<void>::ok(); }
    Result<void> assign_user_to_role(const std::string&, const std::string&,
                                     const std::string&, const AccountabilityContext&) override { return Result<void>::ok(); }
    Result<void> remove_user_from_role(const std::string&, const std::string&,
                                       const std::string&, const AccountabilityContext&) override { return Result<void>::ok(); }
    Result<std::vector<std::string>> get_users_for_role(const std::string&, const std::string& = "") override { return Result<std::vector<std::string>>::ok({}); }
    Result<std::vector<std::string>> get_all_roles(const std::string& = "") override { return Result<std::vector<std::string>>::ok({}); }
};

static int g_checks = 0;
#define CHECK(cond, msg)                                                        \
    do {                                                                        \
        ++g_checks;                                                             \
        if (!(cond)) {                                                          \
            std::cerr << "  ✗ FAILED: " << (msg) << " (line " << __LINE__ << ")\n"; \
            std::exit(1);                                                       \
        }                                                                       \
    } while (0)

namespace {
const int P_READ    = static_cast<int>(Permission::READ);
const int P_WRITE   = static_cast<int>(Permission::WRITE);
const int P_DELETE  = static_cast<int>(Permission::DELETE);
const int P_UNDEL   = static_cast<int>(Permission::UNDELETE);
const int P_VIEWV   = static_cast<int>(Permission::VIEW_VERSIONS);
const int P_RESTORE = static_cast<int>(Permission::RESTORE_TO_VERSION);
const int P_MANAGE  = static_cast<int>(Permission::MANAGE_ACL);
const int P_CULL    = static_cast<int>(Permission::CULL_VERSIONS);
const int P_ERASE   = static_cast<int>(Permission::ERASE);

bool can(AclManager& acl, const std::string& uid, const std::string& user,
         const std::vector<std::string>& roles, int perm,
         const std::map<std::string, std::string>& claims = {}) {
    return acl.check_permission(uid, user, roles, perm, "", claims).value;
}
}  // namespace

// A WRITE-only grant must NOT confer any of the dedicated destructive/version
// permissions. This is the ACL-layer invariant behind finding H1. The gRPC
// handlers + FileSystem layer now gate RemoveFile/RemoveDirectory on DELETE,
// UndeleteFile on UNDELETE, RestoreToVersion on RESTORE_TO_VERSION, and
// ListVersions/GetVersion on VIEW_VERSIONS/RETRIEVE_BACK_VERSION (H1 fixed), so
// these bits are real gates — this test proves they are genuinely independent
// of WRITE. Resource creators keep full control (apply_default_acls grants them
// the whole set); only narrowly-granted WRITE-only collaborators are affected.
void test_write_does_not_imply_destructive() {
    std::cout << "test_write_does_not_imply_destructive\n";
    auto db = std::make_shared<MockDatabase>();
    db->add_node("F", "", false);
    AclManager acl(db);
    acl.set_default_read(false);  // strict: only explicit grants count
    acl.grant_permission("F", "alice", PrincipalType::USER, P_WRITE, "", kTestCtx);

    CHECK(can(acl, "F", "alice", {}, P_WRITE),  "WRITE grant confers WRITE");
    CHECK(!can(acl, "F", "alice", {}, P_DELETE),  "WRITE must NOT confer DELETE");
    CHECK(!can(acl, "F", "alice", {}, P_UNDEL),   "WRITE must NOT confer UNDELETE");
    CHECK(!can(acl, "F", "alice", {}, P_RESTORE), "WRITE must NOT confer RESTORE_TO_VERSION");
    CHECK(!can(acl, "F", "alice", {}, P_VIEWV),   "WRITE must NOT confer VIEW_VERSIONS");
    CHECK(!can(acl, "F", "alice", {}, P_READ),    "WRITE must NOT confer READ in strict mode");
}

// MANAGE_ACL is the guard against write->ACL self-escalation: a user who can
// write must not be able to rewrite the resource's ACLs.
void test_write_does_not_imply_manage_acl() {
    std::cout << "test_write_does_not_imply_manage_acl\n";
    auto db = std::make_shared<MockDatabase>();
    db->add_node("F", "", false);
    AclManager acl(db);
    acl.set_default_read(false);
    acl.grant_permission("F", "alice", PrincipalType::USER, P_WRITE | P_READ, "", kTestCtx);
    CHECK(!can(acl, "F", "alice", {}, P_MANAGE), "WRITE+READ must NOT confer MANAGE_ACL");
}

// The one irreversibly destructive permission (destroy version history) must
// never be handed out by the default-ACL path granted to a resource creator.
void test_cull_never_default() {
    std::cout << "test_cull_never_default\n";
    auto db = std::make_shared<MockDatabase>();
    db->add_node("F", "", false);
    AclManager acl(db);
    acl.apply_default_acls("F", "creator");
    CHECK(!can(acl, "F", "creator", {}, P_CULL),
          "creator default ACLs must NOT include CULL_VERSIONS");
    CHECK(!can(acl, "F", "outsider", {}, P_CULL),
          "a non-creator must NOT have CULL_VERSIONS");
}

// FileSystem::purge_old_versions (and the PurgeOldVersions RPC) validate the
// dedicated CULL_VERSIONS bit at the FileSystem layer, not just the gRPC edge,
// so no in-process caller can bypass the destroy-history gate. This pins the
// authorization that guard relies on: a fully-privileged resource creator
// (apply_default_acls grants WRITE/DELETE/RESTORE_TO_VERSION/VIEW_VERSIONS/...)
// is still denied the purge, and only an explicit CULL_VERSIONS grant authorizes
// it.
void test_purge_requires_cull_versions() {
    std::cout << "test_purge_requires_cull_versions\n";
    auto db = std::make_shared<MockDatabase>();
    db->add_node("F", "", false);
    AclManager acl(db);
    acl.apply_default_acls("F", "owner");

    // The owner holds the full default set of non-history-destroying bits...
    CHECK(can(acl, "F", "owner", {}, P_WRITE),   "owner has WRITE");
    CHECK(can(acl, "F", "owner", {}, P_DELETE),  "owner has DELETE");
    CHECK(can(acl, "F", "owner", {}, P_RESTORE), "owner has RESTORE_TO_VERSION");
    // ...but the FS-layer purge guard still denies CULL_VERSIONS.
    CHECK(!can(acl, "F", "owner", {}, P_CULL),
          "owner must NOT be able to purge without CULL_VERSIONS");

    // The dedicated grant is necessary but, on its own, NOT sufficient: every
    // destroy-data operation is gated to erasure_admin as well.
    acl.grant_permission("F", "owner", PrincipalType::USER, P_CULL, "", kTestCtx);
    CHECK(!can(acl, "F", "owner", {}, P_CULL),
          "a CULL_VERSIONS grant to a non-erasure_admin authorizes nothing");
    CHECK(!(acl.get_effective_permissions("F", "owner", {}, "").value & P_CULL),
          "and the inert grant is not reported in the effective set");
    CHECK(can(acl, "F", "owner", {"erasure_admin"}, P_CULL),
          "erasure_admin authorizes purge");
}

// The role gate covers ERASE the same way: a granted ERASE — including the one
// home provisioning places on a user's own folder — does nothing without it.
void test_erase_grant_inert_without_erasure_admin() {
    std::cout << "test_erase_grant_inert_without_erasure_admin\n";
    auto db = std::make_shared<MockDatabase>();
    db->add_node("F", "", false);
    AclManager acl(db);
    acl.grant_permission("F", "alice", PrincipalType::USER, P_ERASE | P_READ, "", kTestCtx);
    CHECK(!can(acl, "F", "alice", {"users"}, P_ERASE),
          "an ERASE grant to a non-erasure_admin authorizes nothing");
    CHECK(!(acl.get_effective_permissions("F", "alice", {"users"}, "").value & P_ERASE),
          "and the inert grant is not reported in the effective set");
    CHECK(can(acl, "F", "alice", {"users"}, P_READ), "the rest of the grant still applies");
}

// Within one tier, a DENY overrides an ALLOW for the same bit ("deny wins
// in-tier"). This is the property the ACL model leans on for lockdowns.
void test_deny_wins_within_tier() {
    std::cout << "test_deny_wins_within_tier\n";
    auto db = std::make_shared<MockDatabase>();
    db->add_node("F", "", false);
    AclManager acl(db);
    acl.grant_permission("F", "alice", PrincipalType::USER, P_WRITE, "", kTestCtx, AclEffect::ALLOW);
    acl.grant_permission("F", "alice", PrincipalType::USER, P_WRITE, "", kTestCtx, AclEffect::DENY);
    CHECK(!can(acl, "F", "alice", {}, P_WRITE),
          "same-tier DENY must override same-tier ALLOW");
}

// system_admin is a role-based bypass: access follows the role. Dropping the
// role must drop the bypass (so a stale grant can't linger).
void test_system_admin_is_role_scoped() {
    std::cout << "test_system_admin_is_role_scoped\n";
    auto db = std::make_shared<MockDatabase>();
    db->add_node("F", "", false);
    AclManager acl(db);
    acl.set_default_read(false);  // no ambient access
    CHECK(can(acl, "F", "root", {"system_admin"}, P_CULL),
          "system_admin role bypasses ACL checks");
    CHECK(!can(acl, "F", "root", {}, P_CULL),
          "same user WITHOUT the role has no bypass");
}

// CLAIM (ABAC) rules match only the exact key=value presented in the request.
void test_claim_abac_exact_match() {
    std::cout << "test_claim_abac_exact_match\n";
    auto db = std::make_shared<MockDatabase>();
    db->add_node("F", "", false);
    AclManager acl(db);
    acl.set_default_read(false);
    acl.grant_permission("F", "department=eng", PrincipalType::CLAIM, P_READ, "", kTestCtx);
    CHECK(can(acl,  "F", "bob", {}, P_READ, {{"department", "eng"}}),
          "matching claim grants access");
    CHECK(!can(acl, "F", "bob", {}, P_READ, {{"department", "sales"}}),
          "wrong claim value denies");
    CHECK(!can(acl, "F", "bob", {}, P_READ, {}),
          "absent claim denies");
}

// Strict mode (default_read=false) denies a principal with no matching rule,
// while the default read-by-default mode grants READ on undecided bits.
void test_default_read_toggle() {
    std::cout << "test_default_read_toggle\n";
    auto db = std::make_shared<MockDatabase>();
    db->add_node("F", "", false);

    AclManager strict(db);
    strict.set_default_read(false);
    CHECK(!can(strict, "F", "nobody", {}, P_READ),
          "strict mode denies READ with no matching rule");

    AclManager lenient(db);  // default_read defaults to true
    CHECK(can(lenient, "F", "nobody", {}, P_READ),
          "read-by-default grants READ on undecided bits");
}

// Hierarchical precedence (finding M1, resolved as an intended identity
// hierarchy): the most specific tier that touches a bit settles it —
// USER > CLAIM > ROLE/GROUP > OTHER — then read-only default. DENY is absolute
// only within a tier, so a more specific ALLOW overrides a less specific DENY.
// Each sub-case uses a distinct resource uid so grants don't accumulate.
void test_hierarchical_precedence() {
    std::cout << "test_hierarchical_precedence\n";
    auto db = std::make_shared<MockDatabase>();
    AclManager acl(db);
    acl.set_default_read(false);

    // USER ALLOW overrides ROLE DENY (USER tier 0 settles before ROLE tier 2).
    db->add_node("u_over_r", "", false);
    acl.grant_permission("u_over_r", "alice", PrincipalType::USER, P_WRITE, "", kTestCtx, AclEffect::ALLOW);
    acl.grant_permission("u_over_r", "contractors", PrincipalType::ROLE, P_WRITE, "", kTestCtx, AclEffect::DENY);
    CHECK(can(acl, "u_over_r", "alice", {"contractors"}, P_WRITE),
          "USER ALLOW overrides ROLE DENY");

    // CLAIM ALLOW overrides ROLE DENY (CLAIM tier 1 more specific than ROLE tier 2).
    db->add_node("c_over_r", "", false);
    acl.grant_permission("c_over_r", "dept=eng", PrincipalType::CLAIM, P_WRITE, "", kTestCtx, AclEffect::ALLOW);
    acl.grant_permission("c_over_r", "contractors", PrincipalType::ROLE, P_WRITE, "", kTestCtx, AclEffect::DENY);
    CHECK(can(acl, "c_over_r", "bob", {"contractors"}, P_WRITE, {{"dept", "eng"}}),
          "CLAIM ALLOW overrides ROLE DENY");

    // USER DENY overrides CLAIM ALLOW (USER is the most specific tier).
    db->add_node("u_deny", "", false);
    acl.grant_permission("u_deny", "carol", PrincipalType::USER, P_WRITE, "", kTestCtx, AclEffect::DENY);
    acl.grant_permission("u_deny", "dept=eng", PrincipalType::CLAIM, P_WRITE, "", kTestCtx, AclEffect::ALLOW);
    CHECK(!can(acl, "u_deny", "carol", {}, P_WRITE, {{"dept", "eng"}}),
          "USER DENY overrides CLAIM ALLOW");

    // ROLE ALLOW overrides everyone(OTHER) DENY; a user without the role is still denied.
    db->add_node("r_over_o", "", false);
    acl.grant_permission("r_over_o", "staff", PrincipalType::ROLE, P_READ, "", kTestCtx, AclEffect::ALLOW);
    acl.grant_permission("r_over_o", "everyone", PrincipalType::OTHER, P_READ, "", kTestCtx, AclEffect::DENY);
    CHECK(can(acl, "r_over_o", "dave", {"staff"}, P_READ),
          "ROLE ALLOW overrides everyone(OTHER) DENY");
    CHECK(!can(acl, "r_over_o", "eve", {}, P_READ),
          "a user without the role is denied by everyone DENY");
}

// H2 — tenant-scoped superuser boundary. tenant_admin grants full control within
// the caller's OWN tenant but is NOT the global system_admin operator, so a
// per-tenant admin can never inherit global-operator capabilities.
void test_tenant_admin_is_scoped_not_global() {
    std::cout << "test_tenant_admin_is_scoped_not_global\n";
    auto db = std::make_shared<MockDatabase>();
    db->add_node("F", "", false);
    AclManager acl(db);

    // A tenant_admin is a tenant admin + an admin — but NOT a global system_admin.
    CHECK(acl.is_tenant_admin("carol", {"tenant_admin"}, "acme"), "tenant_admin -> is_tenant_admin");
    CHECK(acl.is_admin("carol", {"tenant_admin"}, "acme"),        "tenant_admin -> is_admin");
    CHECK(!acl.is_system_admin("carol", {"tenant_admin"}, "acme"),
          "tenant_admin must NOT be a global system_admin (H2 boundary)");

    // A system_admin is a global operator + admin, but not the tenant role.
    CHECK(acl.is_system_admin("root", {"system_admin"}, "acme"),  "system_admin -> is_system_admin");
    CHECK(acl.is_admin("root", {"system_admin"}, "acme"),         "system_admin -> is_admin");
    CHECK(!acl.is_tenant_admin("root", {"system_admin"}, "acme"), "system_admin is not tenant_admin");

    // A plain user is neither.
    CHECK(!acl.is_admin("bob", {"users"}, "acme"), "plain user is not an admin");
}

// The admin bypass is SPLIT (PROPOSAL_accountability_record.md §5.4.9).
//
// system_admin still passes every check — break-glass, unchanged. tenant_admin
// passes everything EXCEPT the destroy-data bits, which need an explicit grant.
//
// This test previously asserted the opposite for CULL_VERSIONS, which is the
// finding: kAllPermissions included CULL_VERSIONS while the proto documents that
// permission as "destroy-data op; must be granted explicitly", and tenant_admin
// maps from a tenant's `administrators` LDAP group — a normal operational
// population. Both statements could not be true; this is which one gave way.
void test_admin_roles_bypass_within_tenant() {
    std::cout << "test_admin_roles_bypass_within_tenant\n";
    auto db = std::make_shared<MockDatabase>();
    db->add_node("F", "", false);   // no grants at all
    AclManager acl(db);
    acl.set_default_read(false);    // strict: nothing allowed without a grant

    // Ordinary administration: both roles pass without any grant.
    CHECK(can(acl, "F", "carol", {"tenant_admin"}, P_MANAGE), "tenant_admin bypasses to MANAGE_ACL");
    CHECK(can(acl, "F", "carol", {"tenant_admin"}, P_DELETE), "tenant_admin bypasses to DELETE");
    CHECK(can(acl, "F", "root",  {"system_admin"}, P_MANAGE), "system_admin bypasses to MANAGE_ACL");

    // Destroy-data bits: system_admin yes, tenant_admin no.
    CHECK(can(acl, "F", "root",  {"system_admin"}, P_CULL),  "system_admin bypasses to CULL");
    CHECK(can(acl, "F", "root",  {"system_admin"}, P_ERASE), "system_admin bypasses to ERASE");
    CHECK(!can(acl, "F", "carol", {"tenant_admin"}, P_CULL),
          "tenant_admin must NOT reach CULL_VERSIONS by bypass");
    CHECK(!can(acl, "F", "carol", {"tenant_admin"}, P_ERASE),
          "tenant_admin must NOT reach ERASE by bypass");

    int eff = acl.get_effective_permissions("F", "carol", {"tenant_admin"}, "acme").value;
    CHECK((eff & P_MANAGE) && (eff & P_DELETE),
          "tenant_admin effective set still carries the ordinary admin bits");
    CHECK(!(eff & P_CULL) && !(eff & P_ERASE),
          "tenant_admin effective set excludes the destroy-data bits");

    // An explicit grant does not open the door either: destruction is gated to
    // erasure_admin, and a tenant_admin is not one by being an administrator.
    acl.grant_permission("F", "carol", PrincipalType::USER, P_CULL | P_ERASE, "", kTestCtx);
    CHECK(!can(acl, "F", "carol", {"tenant_admin"}, P_CULL),
          "tenant_admin with an explicit CULL grant still may not cull");
    CHECK(!can(acl, "F", "carol", {"tenant_admin"}, P_ERASE),
          "tenant_admin with an explicit ERASE grant still may not erase");
    int eff2 = acl.get_effective_permissions("F", "carol", {"tenant_admin"}, "").value;
    CHECK(!(eff2 & P_CULL) && !(eff2 & P_ERASE),
          "the inert grant is not reported, matching check_permission");

    // a plain user with no grant is denied in strict mode
    CHECK(!can(acl, "F", "bob", {"users"}, P_READ), "plain user denied without a grant");
}

// The tenant ROOT is a parent like any other for inheritance. Production,
// 2026-10: the file_services grant the workers rely on is provisioned at the
// root with ACL_INHERIT, and creation skipped inheritance for an empty
// parent_uid — so every top-level folder made after the grant, and everything
// in it, was closed to the workers (difference refused every 15 minutes).
void test_root_rules_are_inherited_by_top_level_children() {
    std::cout << "test_root_rules_are_inherited_by_top_level_children\n";
    auto db = std::make_shared<MockDatabase>();
    db->add_node("TOP", "", true);
    AclManager acl(db);
    acl.set_default_read(false);
    const int fs_mask = 0x1730;   // inherit | read | write | delete | versions
    acl.grant_permission("", "file_services", PrincipalType::ROLE, fs_mask, "", kTestCtx);

    auto rules = acl.inheritable_rules_for_child("", "alice", "");
    CHECK(rules.success && rules.value.size() == 1 && rules.value[0].principal == "file_services"
          && rules.value[0].permissions == fs_mask,
          "the root's inheritable rule is offered to a top-level child");

    CHECK(acl.inherit_acls("", "TOP", "", "alice", "alice").success, "inherit from the root succeeds");
    CHECK(can(acl, "TOP", "svc-difference", {"file_services"}, P_VIEWV),
          "a worker holding file_services can list versions of a new top-level folder");
}

void test_inherited_rules_strip_erase_except_for_the_owner_and_keep_deny() {
    std::cout << "test_inherited_rules_strip_erase_except_for_the_owner_and_keep_deny\n";
    auto db = std::make_shared<MockDatabase>();
    AclManager acl(db);
    const int inherit = static_cast<int>(Permission::ACL_INHERIT);
    acl.grant_permission("P", "alice", PrincipalType::USER, P_READ | P_ERASE | inherit, "", kTestCtx);
    acl.grant_permission("P", "bob", PrincipalType::USER, P_READ | P_ERASE | inherit, "", kTestCtx);
    acl.grant_permission("P", "mallory", PrincipalType::USER, P_READ | inherit, "", kTestCtx, AclEffect::DENY);
    acl.grant_permission("P", "carol", PrincipalType::USER, P_READ, "", kTestCtx);  // not inheritable

    auto rules = acl.inheritable_rules_for_child("P", "alice", "").value;
    auto find = [&](const std::string& who) -> const ACLRule* {
        for (const auto& r : rules) if (r.principal == who) return &r;
        return nullptr;
    };
    CHECK(find("alice") && (find("alice")->permissions & P_ERASE), "the owner keeps an inherited ERASE");
    CHECK(find("bob") && !(find("bob")->permissions & P_ERASE), "anyone else's ERASE is stripped");
    CHECK(find("mallory") && find("mallory")->effect == AclEffect::DENY, "an inherited DENY stays a DENY");
    CHECK(!find("carol"), "a rule without ACL_INHERIT is not inherited");
}

// erasure_admin — the role that exists so a legal erasure obligation is
// dischargeable at all.
//
// Requiring a per-file ACL grant is right for an ordinary administrator: it keeps
// an irreversible power from riding along with an LDAP group. But as the ONLY
// path it is unworkable, because the person answering a right-to-erasure request
// has to act on any object in the tenant — including files they neither own nor
// can self-grant on. §5.4 is explicit that being technically unable to erase is
// itself the violation.
void test_erasure_admin_may_erase_anything_in_its_tenant() {
    std::cout << "test_erasure_admin_may_erase_anything_in_its_tenant\n";
    auto db = std::make_shared<MockDatabase>();
    db->add_node("F", "", false);   // somebody else's file, no grants for us
    AclManager acl(db);
    acl.set_default_read(false);

    CHECK(can(acl, "F", "dpo", {"erasure_admin"}, P_ERASE),
          "erasure_admin may erase without owning the file or holding a grant");
    CHECK(can(acl, "F", "dpo", {"erasure_admin"}, P_MANAGE), "erasure_admin still administers");
    CHECK(can(acl, "F", "dpo", {"erasure_admin"}, P_DELETE), "erasure_admin still deletes");
}

void test_erasure_admin_may_cull_without_a_grant() {
    std::cout << "test_erasure_admin_may_cull_without_a_grant\n";
    auto db = std::make_shared<MockDatabase>();
    db->add_node("F", "", false);   // somebody else's file, no grants for us
    AclManager acl(db);
    acl.set_default_read(false);

    // Membership alone is sufficient for every destroy-data operation.
    CHECK(can(acl, "F", "dpo", {"erasure_admin"}, P_CULL),
          "erasure_admin may cull without owning the file or holding a grant");
    CHECK(can(acl, "F", "dpo", {"erasure_admin"}, P_CULL | P_ERASE),
          "and both destroy-data bits together");
}

void test_being_an_administrator_does_not_confer_erasure_admin() {
    std::cout << "test_being_an_administrator_does_not_confer_erasure_admin\n";
    auto db = std::make_shared<MockDatabase>();
    db->add_node("F", "", false);
    AclManager acl(db);
    acl.set_default_read(false);

    // The point of a separate role: an administrator GRANTS it by managing that
    // group's membership, and does not hold it by being an administrator.
    CHECK(!can(acl, "F", "carol", {"tenant_admin"}, P_ERASE),
          "tenant_admin alone still cannot erase");
    CHECK(can(acl, "F", "carol", {"tenant_admin", "erasure_admin"}, P_ERASE),
          "holding both roles — the normal case — gets the wider set");
}

void test_erasure_admin_effective_set_matches_the_check() {
    std::cout << "test_erasure_admin_effective_set_matches_the_check\n";
    auto db = std::make_shared<MockDatabase>();
    db->add_node("F", "", false);
    AclManager acl(db);
    acl.set_default_read(false);

    // This drives the UI. Under-reporting hides an affordance the user has;
    // over-reporting offers one the check then refuses.
    int eff = acl.get_effective_permissions("F", "dpo", {"erasure_admin"}, "acme").value;
    CHECK((eff & P_ERASE), "the effective set reports ERASE");
    CHECK((eff & P_CULL), "the effective set reports CULL_VERSIONS");
    CHECK((eff & P_MANAGE) && (eff & P_DELETE), "and still carries the ordinary admin bits");
}

// The boundary is STRUCTURAL: each tenant has its own AclManager + data store, so
// the same tenant_admin role, evaluated by a different tenant's manager, only ever
// sees that tenant's data. Two isolated mocks stand in for two tenant schemas.
void test_tenant_admin_boundary_is_per_manager() {
    std::cout << "test_tenant_admin_boundary_is_per_manager\n";
    auto tenantA = std::make_shared<MockDatabase>();
    auto tenantB = std::make_shared<MockDatabase>();
    tenantA->add_node("docA", "", false);
    tenantB->add_node("docB", "", false);
    AclManager aclA(tenantA), aclB(tenantB);
    aclA.set_default_read(false);
    aclB.set_default_read(false);
    aclB.grant_permission("docB", "secret=1", PrincipalType::CLAIM, P_READ, "", kTestCtx);  // a grant only in tenant B

    // A tenant_admin has full control of the tenant whose manager handles the
    // request (here, tenant A's own node):
    CHECK(can(aclA, "docA", "carol", {"tenant_admin"}, P_DELETE),
          "tenant_admin controls its own tenant's node");
    // ...and tenant A's manager holds NONE of tenant B's ACL data — the schemas do
    // not bleed. (In production, M3 also ensures a tenant_admin request is only
    // ever routed to their own tenant's manager.)
    CHECK(aclA.get_acls_for_resource("docB").value.empty(),
          "tenant A's manager has no ACL data for tenant B's node (boundary)");
    CHECK(!aclB.get_acls_for_resource("docB").value.empty(),
          "tenant B's manager does hold its own node's ACL");
}

// GROUP is a reserved/unused principal type — roles are the group mechanism, so
// no code path creates a GROUP row. Should a stray one appear (e.g. a manual DB
// insert), it must match NOBODY (fail-closed), never everyone. (M2 + cleanup.)
void test_group_type_matches_nobody() {
    std::cout << "test_group_type_matches_nobody\n";
    auto db = std::make_shared<MockDatabase>();
    db->add_node("F", "", false);
    AclManager acl(db);
    acl.set_default_read(false);
    const int GROUP = static_cast<int>(PrincipalType::GROUP);
    const int USER  = static_cast<int>(PrincipalType::USER);

    // A GROUP ALLOW READ injected directly must grant no one.
    db->add_acl("F", "anygroup", GROUP, P_READ, "", kTestCtx, 0 /*ALLOW*/);
    CHECK(!can(acl, "F", "alice", {}, P_READ), "GROUP ALLOW grants nobody (fail-closed)");
    CHECK(!can(acl, "F", "bob", {"anygroup"}, P_READ),
          "GROUP ALLOW grants nobody even when a role of the same name is held");

    // A GROUP DENY must affect no one — a legitimately granted user still passes.
    db->add_acl("F", "carol", USER,  P_READ, "", kTestCtx, 0 /*ALLOW*/);
    db->add_acl("F", "anygrp", GROUP, P_READ, "", kTestCtx, 1 /*DENY*/);
    CHECK(can(acl, "F", "carol", {}, P_READ), "GROUP DENY affects nobody; USER ALLOW stands");
}

// Only system_admin's bypass reaches bits outside the defined permission set
// (acl_manager.h: "(kAllPermissions & required) == required holds ... for
// system_admin"). An erasure_admin who is also a tenant_admin — the normal
// case — must not have an UNDEFINED bit satisfied by a bypass, destroy bit or
// not. (Added to kill mutant M04: without it, dropping the destroy-data guard
// from the tenant_admin arm was undetectable.)
void test_no_bypass_but_system_admin_grants_undefined_bits() {
    std::cout << "test_no_bypass_but_system_admin_grants_undefined_bits\n";
    auto db = std::make_shared<MockDatabase>();
    db->add_node("F", "", false);
    AclManager acl(db);
    const int kUndefined = 0x10000;   // above ERASE (0x4000); no Permission uses it
    CHECK((kAllPermissions & kUndefined) == 0, "test premise: 0x10000 is not a defined bit");
    const std::vector<std::string> both = {"tenant_admin", "erasure_admin"};
    CHECK(!can(acl, "F", "eve", both, P_ERASE | kUndefined),
          "tenant_admin+erasure_admin: ERASE plus an undefined bit is refused");
    CHECK(!can(acl, "F", "eve", both, P_CULL | kUndefined),
          "tenant_admin+erasure_admin: CULL plus an undefined bit is refused");
    // NB: tenant_admin ALONE does pass a non-destroy request carrying an
    // undefined bit (its arm tests only for destroy bits), so the check is
    // wider than kTenantAdminPermissions, which get_effective_permissions
    // reports. Harmless while no operation checks an undefined bit; recorded
    // in TESTING_REPORT.md rather than asserted.
    CHECK(can(acl, "F", "eve", both, P_ERASE), "tenant_admin+erasure_admin: ERASE alone passes");
    CHECK(can(acl, "F", "root", {"system_admin"}, P_ERASE | kUndefined), "system_admin passes any bit");
}

// ---------------------------------------------------------------------------
// Seeded fuzzing of check_permission against an INDEPENDENT oracle.
//
// The oracle is written from the documented rules (acl_manager.h /
// calculate_effective_permissions' header comment), bit by bit rather than
// mask-at-a-time, so it shares no code shape with the implementation:
//   system_admin passes everything; destroy-data bits need erasure_admin;
//   erasure_admin passes kErasureAdminPermissions; tenant_admin passes every
//   non-destroy bit; otherwise, per bit, the most specific tier (USER > CLAIM >
//   ROLE > OTHER) that mentions it decides (DENY wins in-tier), else READ by
//   default; and every strict ancestor must grant READ, and none be deleted.
// Out-of-range inputs mixed in: masks -1/0/INT_MIN/INT_MAX, required -1/0,
// principal homoglyphs, case and whitespace variants, NUL bytes, 100k-char
// names, unknown principal-type numbers, malformed claims ("=x", "k", "k=").
// FUZZ_ITERATIONS / FUZZ_SEED as everywhere (fuzz_support.h).
// ---------------------------------------------------------------------------
namespace acl_fuzz {

struct Case {
    std::vector<IDatabase::AclEntry> rules;
};

bool rule_matches_tier(const IDatabase::AclEntry& e, const std::string& user,
                       const std::vector<std::string>& roles,
                       const std::map<std::string, std::string>& claims, int& tier) {
    switch (e.type) {
        case 0: tier = 0; return e.principal == user;                       // USER
        case 4: {                                                          // CLAIM
            tier = 1;
            const auto eq = e.principal.find('=');
            if (eq == std::string::npos) return false;
            auto it = claims.find(e.principal.substr(0, eq));
            return it != claims.end() && it->second == e.principal.substr(eq + 1);
        }
        case 1: tier = 2;                                                  // ROLE
            return std::find(roles.begin(), roles.end(), e.principal) != roles.end();
        case 3: tier = 3; return true;                                     // OTHER
        default: return false;                                             // GROUP, unknown
    }
}

bool bit_allowed(const std::vector<IDatabase::AclEntry>& rules, unsigned bit, const std::string& user,
                 const std::vector<std::string>& roles, const std::map<std::string, std::string>& claims,
                 bool default_read) {
    const unsigned mask = 1u << bit;
    for (int want_tier = 0; want_tier < 4; ++want_tier) {
        bool any = false, allow = false, deny = false;
        for (const auto& e : rules) {
            int tier = -1;
            if (!rule_matches_tier(e, user, roles, claims, tier) || tier != want_tier) continue;
            if ((static_cast<unsigned>(e.permissions) & mask) == 0) continue;
            any = true;
            (e.effect == 0 ? allow : deny) = true;   // only ALLOW grants; unknown = DENY
        }
        if (any) return allow && !deny;
    }
    return default_read && mask == static_cast<unsigned>(P_READ);
}

bool all_bits(const std::vector<IDatabase::AclEntry>& rules, int required, const std::string& user,
              const std::vector<std::string>& roles, const std::map<std::string, std::string>& claims,
              bool default_read) {
    for (unsigned b = 0; b < 32; ++b)
        if ((static_cast<unsigned>(required) >> b) & 1u)
            if (!bit_allowed(rules, b, user, roles, claims, default_read)) return false;
    return true;
}

bool has(const std::vector<std::string>& v, const char* x) {
    return std::find(v.begin(), v.end(), std::string(x)) != v.end();
}

std::string pick(std::mt19937_64& r, const std::vector<std::string>& v) { return v[r() % v.size()]; }

int random_mask(std::mt19937_64& r) {
    if (r() % 6 == 0) return static_cast<int>(fuzz::adversarial_ints()[r() % fuzz::adversarial_ints().size()]);
    static const int bits[] = {P_READ, P_WRITE, P_DELETE, P_UNDEL, P_VIEWV, P_RESTORE, P_MANAGE, P_CULL, P_ERASE,
                               static_cast<int>(Permission::ACL_INHERIT), static_cast<int>(Permission::EXECUTE)};
    int m = 0;
    const int n = 1 + static_cast<int>(r() % 3);
    for (int k = 0; k < n; ++k) m |= bits[r() % (sizeof bits / sizeof bits[0])];
    return m;
}

}  // namespace acl_fuzz

void test_fuzz_check_permission_matches_oracle() {
    using namespace acl_fuzz;
    std::cout << "test_fuzz_check_permission_matches_oracle\n";
    const std::string T = "check_permission";
    auto r = fuzz::rng_for(T);
    const std::vector<std::string> users = {
        "alice", "\xd0\xb0lice" /* Cyrillic a */, "alice ", "ALICE", "", std::string("alice\0x", 7),
        std::string(100000, 'a'), "bob", "../alice", "%61lice"};
    const std::vector<std::string> roles_pool = {
        "users", "editors", "system_admin", "tenant_admin", "erasure_admin", "System_Admin", "system_admin ",
        std::string("tenant_admin\0", 13), "\xd1\x95ystem_admin" /* Cyrillic s */, "", "administrators"};
    const std::vector<std::string> claim_principals = {"dept=eng", "dept=", "=eng", "dept", "dept=eng=x",
                                                       "DEPT=eng", "dept=ops"};
    const int types[] = {0, 1, 2, 3, 4, 4, 0, 1, 3, 7, -1};   // incl. GROUP(2) and unknown numbers

    const int n = fuzz::iterations();
    for (int i = 0; i < n; ++i) {
        auto db = std::make_shared<MockDatabase>();
        // Chain root -> A -> B -> F (F is the resource); random deleted ancestors.
        db->add_node("root", "", true);
        db->add_node("A", "root", true);
        db->add_node("B", "A", true);
        db->add_node("F", "B", false);
        const bool del_a = r() % 10 == 0, del_b = r() % 10 == 0;
        db->tree_["A"].deleted = del_a;
        db->tree_["B"].deleted = del_b;
        std::map<std::string, std::vector<IDatabase::AclEntry>> rules;
        for (const char* node : {"root", "A", "B", "F"}) {
            const int nr = static_cast<int>(r() % (std::string(node) == "F" ? 6 : 3));
            for (int k = 0; k < nr; ++k) {
                IDatabase::AclEntry e;
                e.resource_uid = node;
                e.type = types[r() % (sizeof types / sizeof types[0])];
                e.principal = e.type == 4 ? pick(r, claim_principals)
                            : e.type == 1 ? pick(r, roles_pool)
                            : e.type == 3 ? std::string("everyone") : pick(r, users);
                e.permissions = random_mask(r);
                static const int effects[] = {0, 1, 0, 1, 0, 1, 2, -1};  // incl. unknown values (B5)
                e.effect = effects[r() % (sizeof effects / sizeof effects[0])];
                rules[node].push_back(e);
            }
        }
        db->acls_ = rules;

        AclManager acl(db);
        const bool default_read = r() % 4 != 0;
        acl.set_default_read(default_read);
        const std::string user = r() % 3 ? std::string("alice") : pick(r, users);
        std::vector<std::string> roles;
        for (int k = 0, nrl = static_cast<int>(r() % 3); k < nrl; ++k) roles.push_back(pick(r, roles_pool));
        std::map<std::string, std::string> claims;
        if (r() % 2) claims["dept"] = r() % 2 ? "eng" : "ops";
        if (r() % 5 == 0) claims[""] = "eng";
        const int required = (r() % 8 == 0) ? static_cast<int>(fuzz::adversarial_ints()[r() % 3]) : random_mask(r);

        // ---- oracle ----
        bool want;
        const bool erasure = has(roles, kErasureAdminRole);
        if (has(roles, kSystemAdminRole)) want = true;
        else if ((required & kDestroyDataPermissions) && !erasure) want = false;
        else if (erasure && (required & ~kErasureAdminPermissions) == 0) want = true;
        else if (has(roles, kTenantAdminRole) && (required & kDestroyDataPermissions) == 0) want = true;
        else {
            want = all_bits(rules["F"], required, user, roles, claims, default_read) && !del_a && !del_b;
            // Traversal: every strict ancestor grants READ. The walk stops at a
            // deleted ancestor (already refused above).
            for (const char* anc : {"B", "A", "root"})
                if (want && !all_bits(rules[anc], P_READ, user, roles, claims, default_read)) want = false;
        }

        const auto got = acl.check_permission("F", user, roles, required, "", claims);
        std::ostringstream desc;
        desc << "user=" << fuzz::printable(user, 20) << " roles=" << roles.size() << " required=" << required
             << " default_read=" << default_read << " del=" << del_a << del_b << " rules=";
        for (const auto& [node, v] : rules)
            for (const auto& e : v)
                desc << node << ":" << e.type << "/" << fuzz::printable(e.principal, 12) << "/" << e.permissions
                     << "/" << e.effect << " ";
        FUZZ_CHECK(got.success && got.value == want, T, i,
                   std::string("check_permission=") + (got.value ? "true" : "false") + ", oracle=" +
                       (want ? "true" : "false"),
                   desc.str());
    }
    CHECK(fuzz::g_fuzz_failures == 0, "check_permission agrees with the documented-rules oracle (see FUZZ FAIL lines)");
}

// B5 (TESTING_REPORT.md, fixed on fix/hardening-findings): an ACL row whose
// `effect` is neither 0 (ALLOW) nor 1 (DENY) used to be evaluated as ALLOW.
// Only an explicit ALLOW grants; any other value is a DENY in its tier, so a
// stray or corrupt row fails closed (the schema now also refuses new ones with
// CHECK acls_effect_valid ... NOT VALID).
void test_unknown_effect_fails_closed() {
    std::cout << "test_unknown_effect_fails_closed\n";
    for (int effect : {2, -1, 7, 0x7fffffff, static_cast<int>(0x80000000u)}) {
        auto db = std::make_shared<MockDatabase>();
        db->add_node("F", "", false);
        AclManager acl(db);
        acl.set_default_read(false);
        db->add_acl("F", "mallory", 0 /*USER*/, P_WRITE | P_READ, "", kTestCtx, effect);
        CHECK(!can(acl, "F", "mallory", {}, P_WRITE),
              "an ACL row with effect=" + std::to_string(effect) + " grants nothing");
        // It is a DENY in the USER tier: it also beats a less specific ALLOW,
        // and blocks the read-by-default fall-through.
        db->add_acl("F", "everyone", 3 /*OTHER*/, P_READ, "", kTestCtx, 0);
        CHECK(!can(acl, "F", "mallory", {}, P_READ), "an unknown-effect USER row overrides an OTHER ALLOW");
        acl.set_default_read(true);
        CHECK(!can(acl, "F", "mallory", {}, P_READ), "an unknown-effect row is not undone by read-by-default");
        CHECK(can(acl, "F", "bob", {}, P_READ), "an unknown-effect row for mallory does not touch bob");
    }
}

// Decision 4 (2026-12-30): an unknown effect is DENY and is LOGGED, with the
// tenant, resource and row id, once per row. ACL rows are re-read from the
// database on every check outside a request scope, so an unlimited warning
// would be one log line per request touching the resource.
void test_unknown_effect_is_logged_once_per_row() {
    std::cout << "test_unknown_effect_is_logged_once_per_row\n";
    auto db = std::make_shared<MockDatabase>();
    db->add_node("F", "", false);
    db->add_node("G", "", false);
    AclManager acl(db);
    IDatabase::AclEntry bad;
    bad.resource_uid = "F"; bad.principal = "mallory"; bad.type = 0; bad.permissions = P_WRITE;
    bad.effect = 2; bad.id = 41;
    db->acls_["F"].push_back(bad);
    for (int i = 0; i < 50; ++i) (void)can(acl, "F", "mallory", {}, P_WRITE);
    CHECK(acl.unknown_effect_warnings() == 1, "50 checks over one bad row log ONE warning, got " +
                                               std::to_string(acl.unknown_effect_warnings()));
    CHECK(!can(acl, "F", "mallory", {}, P_WRITE), "the row is still evaluated as DENY after the warning");
    bad.id = 42; bad.effect = -1;
    db->acls_["F"].push_back(bad);
    (void)can(acl, "F", "mallory", {}, P_WRITE);
    (void)can(acl, "F", "mallory", {}, P_WRITE);
    CHECK(acl.unknown_effect_warnings() == 2, "a second bad row gets its own single warning");
    bad.resource_uid = "G"; bad.id = 41;    // same id, another resource: another row
    db->acls_["G"].push_back(bad);
    (void)can(acl, "G", "mallory", {}, P_WRITE);
    CHECK(acl.unknown_effect_warnings() == 3, "rows are keyed by resource as well as id");
    IDatabase::AclEntry good = bad; good.resource_uid = "F"; good.effect = 1; good.id = 43;
    db->acls_["F"].push_back(good);
    good.effect = 0; good.id = 44;
    db->acls_["F"].push_back(good);
    (void)can(acl, "F", "mallory", {}, P_WRITE);
    CHECK(acl.unknown_effect_warnings() == 3, "ALLOW and DENY rows are never logged");
}

// The limiter's bound: past kMaxRows distinct rows it falls back to one
// warning per kInterval, so even a table full of bad rows cannot flood.
void test_unknown_effect_limiter_is_bounded() {
    std::cout << "test_unknown_effect_limiter_is_bounded\n";
    UnknownEffectLogLimiter lim;
    auto t = std::chrono::steady_clock::now();
    std::size_t emitted = 0;
    for (std::size_t i = 0; i < UnknownEffectLogLimiter::kMaxRows; ++i)
        emitted += lim.should_log("row" + std::to_string(i), t) ? 1 : 0;
    CHECK(emitted == UnknownEffectLogLimiter::kMaxRows, "each of the first kMaxRows rows logs once");
    CHECK(!lim.should_log("row0", t), "a row already logged is not logged again");
    std::size_t suppressed = 99;
    CHECK(lim.should_log("over0", t, &suppressed), "the first row past the bound logs (rate-limited)");
    CHECK(suppressed == 0, "nothing was suppressed before it");
    int more = 0;
    for (int i = 1; i < 1000; ++i) more += lim.should_log("over" + std::to_string(i), t) ? 1 : 0;
    CHECK(more == 0, "past the bound, no more than one warning per interval");
    CHECK(lim.should_log("late", t + UnknownEffectLogLimiter::kInterval, &suppressed),
          "after the interval one more warning is allowed");
    CHECK(suppressed == 999, "and it reports how many were suppressed, got " + std::to_string(suppressed));
}

// B6 (fixed): check_permission on a SOFT-DELETED resource used to skip parent
// traversal, because ancestors_readable walked with get_file_by_uid(), which
// hides deleted rows. The documented rule (fileengine-acl-defaults: "a DENY
// READ on a folder hides its whole subtree"; SECURITY_REVIEW_2026-07: "parent
// traversal ... fails closed") has no exception for deleted items, so a user
// DENIED READ on the folder may not UNDELETE / VIEW_VERSIONS a file inside it.
void test_deleted_resource_keeps_traversal() {
    std::cout << "test_deleted_resource_keeps_traversal\n";
    auto db = std::make_shared<MockDatabase>();
    db->add_node("D", "", true);
    db->add_node("F", "D", false);
    AclManager acl(db);
    db->add_acl("D", "alice", 0 /*USER*/, P_READ, "", kTestCtx, 1 /*DENY*/);
    db->add_acl("F", "alice", 0 /*USER*/, P_READ | P_UNDEL | P_VIEWV, "", kTestCtx, 0);
    db->add_acl("F", "bob", 0 /*USER*/, P_READ | P_UNDEL, "", kTestCtx, 0);
    CHECK(!can(acl, "F", "alice", {}, P_UNDEL), "live file under a DENY-READ folder is refused");
    db->tree_["F"].deleted = true;
    CHECK(!can(acl, "F", "alice", {}, P_UNDEL), "a DELETED file under a DENY-READ folder is refused too");
    CHECK(!can(acl, "F", "alice", {}, P_VIEWV), "... for VIEW_VERSIONS as well");
    CHECK(can(acl, "F", "bob", {}, P_UNDEL), "a user who can read the folder may still undelete the file");
    // A deleted folder still hides its subtree (unchanged).
    db->tree_["F"].deleted = false;
    db->tree_["D"].deleted = true;
    CHECK(!can(acl, "F", "bob", {}, P_UNDEL), "a file under a deleted folder stays hidden");
}

int main(int argc, char** argv) {
    (void)argc;
    (void)argv;
    std::cout << "=== AclManager security semantics ===\n";
    test_write_does_not_imply_destructive();
    test_write_does_not_imply_manage_acl();
    test_cull_never_default();
    test_purge_requires_cull_versions();
    test_deny_wins_within_tier();
    test_system_admin_is_role_scoped();
    test_claim_abac_exact_match();
    test_default_read_toggle();
    test_hierarchical_precedence();
    test_tenant_admin_is_scoped_not_global();
    test_admin_roles_bypass_within_tenant();
    test_erase_grant_inert_without_erasure_admin();
    test_root_rules_are_inherited_by_top_level_children();
    test_inherited_rules_strip_erase_except_for_the_owner_and_keep_deny();
    test_erasure_admin_may_erase_anything_in_its_tenant();
    test_erasure_admin_may_cull_without_a_grant();
    test_being_an_administrator_does_not_confer_erasure_admin();
    test_erasure_admin_effective_set_matches_the_check();
    test_tenant_admin_boundary_is_per_manager();
    test_group_type_matches_nobody();
    test_unknown_effect_fails_closed();
    test_unknown_effect_is_logged_once_per_row();
    test_unknown_effect_limiter_is_bounded();
    test_deleted_resource_keeps_traversal();
    test_no_bypass_but_system_admin_grants_undefined_bits();
    test_fuzz_check_permission_matches_oracle();
    std::cout << "\nAll " << g_checks << " checks passed.\n";
    return 0;
}
