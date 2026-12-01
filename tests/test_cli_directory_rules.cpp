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

// The CLI's role lookups read the directory with the HTTP bridge's rules
// (cli/src/cli_directory.cpp). These are the pure parts: no directory needed.
#include <cstdlib>
#include <iostream>
#include <map>
#include <string>
#include <vector>

#include "cli_directory.h"

using namespace cli::directory;

static int failures = 0;
#define CHECK(cond) do { if (!(cond)) { ++failures; std::cerr << "FAIL " #cond "\n"; } } while (0)

int main() {
    for (const char* n : {"system_admin", "System_Admin", "tenant_admin", "erasure_admin",
                          "accountability_reader", " SYSTEM_x "})
        CHECK(isReservedRole(n));
    for (const char* n : {"users", "administrators", "erasure_admins", "", "systems"})
        CHECK(!isReservedRole(n));

    CHECK((effectiveRoles({"users", "administrators", "system_admin", "tenant_admin", "erasure_admins", "users"}) ==
           std::vector<std::string>{"administrators", "erasure_admin", "erasure_admins", "tenant_admin", "users"}));
    CHECK(effectiveRoles({"system_admin"}).empty());

    CHECK(groupForRole("tenant_admin") == "administrators");
    CHECK(groupForRole("Erasure_Admin") == "erasure_admins");
    CHECK(groupForRole("system_admin").empty());
    CHECK(groupForRole("accountability_reader").empty());
    CHECK(groupForRole("  Users ") == "users");

    const std::string ub = "ou=users,dc=rationalboxes,dc=com", bind = "cn=admin,dc=rationalboxes,dc=com";
    CHECK(isPersonDn("uid=a,ou=users,dc=rationalboxes,dc=com", ub, bind));
    CHECK(isPersonDn("UID=A,OU=Users,DC=rationalboxes,DC=com", ub, bind));
    CHECK(!isPersonDn(bind, ub, bind));
    CHECK(!isPersonDn("uid=svc,ou=services,dc=rationalboxes,dc=com", ub, bind));
    CHECK(!isPersonDn("uid=a,ou=xusers,dc=rationalboxes,dc=com", ub, bind));
    CHECK(!isPersonDn(ub, ub, bind));

    CHECK(escapeFilter("a*(b)\\") == "a\\2a\\28b\\29\\5c");
    CHECK(escapeRdn("a,b=c") == "a\\,b\\=c");
    CHECK(escapeRdn("#x") == "\\#x");

    unsetenv("FILEENGINE_LDAP_ENDPOINT");
    unsetenv("FILEENGINE_LDAP_BIND_DN");
    unsetenv("FILEENGINE_LDAP_TENANT_BASE");
    unsetenv("FILEENGINE_LDAP_USER_BASE");
    CHECK(!Config::from({}).has_value());
    auto c = Config::from({{"FILEENGINE_LDAP_ENDPOINT", "ldap://x:389"}, {"FILEENGINE_LDAP_BIND_DN", "cn=b"},
                           {"FILEENGINE_LDAP_TENANT_BASE", "ou=t"}});
    CHECK(c && c->endpoint == "ldap://x:389" && c->bind_dn == "cn=b" && c->tenant_base == "ou=t" &&
          c->user_base == ub);
    setenv("FILEENGINE_LDAP_ENDPOINT", "ldap://env:389", 1);           // the environment wins
    c = Config::from({{"FILEENGINE_LDAP_ENDPOINT", "ldap://x:389"}});
    CHECK(c && c->endpoint == "ldap://env:389");

    if (failures) { std::cerr << failures << " failed\n"; return 1; }
    std::cout << "cli directory rules: all passed\n";
    return 0;
}
