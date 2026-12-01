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

// Role membership for the CLI, read from the directory (LDAP).
//
// Membership lives in LDAP (cn=<role>,ou=<tenant>,<tenant_base>, groupOfNames,
// `member` = user DNs). The core never stores it — roles travel on each
// request — so its role table is empty and `list_users` / `list_roles` /
// `list_all_roles` against the core answered "nobody". This is the CLI's own
// client of the directory; the server (fileengine_core) does not link LDAP.
//
// The rules are the HTTP bridge's (http_bridge/include/tenant_role_policy.h)
// and the SDKs' (python_interface/fileengine/directory.py,
// javascript_interface/directory.ts); the four must agree.
#pragma once

#include <map>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

namespace cli::directory {

// ── the rules (pure; unit-tested) ──────────────────────────────────────────
std::string normaliseRoleName(const std::string& name);
bool isReservedRole(const std::string& name);
//: Group names -> roles as sign-in gives them: reserved dropped, derived added.
std::vector<std::string> effectiveRoles(const std::vector<std::string>& groups);
//: The group whose members hold `role`, or "" when nobody can.
std::string groupForRole(const std::string& role);
//: A member DN to list: strictly under the user base, and not the bind DN.
bool isPersonDn(const std::string& dn, const std::string& user_base, const std::string& bind_dn);
std::string escapeFilter(const std::string& v);
std::string escapeRdn(const std::string& v);

constexpr int kDefaultMemberLimit = 500;
constexpr int kMaxMemberLimit = 1000;

struct Config {
    std::string endpoint;
    std::string bind_dn;
    std::string bind_password;
    std::string user_base = "ou=users,dc=rationalboxes,dc=com";
    std::string tenant_base = "ou=tenants,dc=rationalboxes,dc=com";
    int timeout_s = 10;

    //: From the shared FILEENGINE_LDAP_* keys (the CLI's loaded config, then
    //: the environment). Empty when no endpoint is set.
    static std::optional<Config> from(const std::map<std::string, std::string>& cfg);
};

struct Members {
    std::vector<std::string> users;
    bool truncated = false;
};

//: Thrown when the directory cannot be reached or answers with an error.
struct Error : std::runtime_error {
    using std::runtime_error::runtime_error;
};

class Directory {
public:
    explicit Directory(Config cfg) : cfg_(std::move(cfg)) {}
    std::vector<std::string> rolesForUser(const std::string& user, const std::string& tenant) const;
    Members usersForRole(const std::string& role, const std::string& tenant,
                         int limit = kDefaultMemberLimit) const;
    std::vector<std::string> allRoles(const std::string& tenant) const;

private:
    Config cfg_;
};

}  // namespace cli::directory
