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
#include "fuzz_support.h"

#include <algorithm>

using namespace cli::directory;

static int failures = 0;
#define CHECK(cond) do { if (!(cond)) { ++failures; std::cerr << "FAIL " #cond "\n"; } } while (0)

// ── seeded fuzzing (FUZZ_ITERATIONS / FUZZ_SEED, see fuzz_support.h) ────────
static std::string unescapeFilter(const std::string& e, bool& ok) {
    std::string out;
    ok = true;
    for (size_t i = 0; i < e.size(); ++i) {
        if (e[i] != '\\') { out.push_back(e[i]); continue; }
        if (i + 2 >= e.size() || !std::isxdigit(static_cast<unsigned char>(e[i + 1])) ||
            !std::isxdigit(static_cast<unsigned char>(e[i + 2]))) { ok = false; return out; }
        out.push_back(static_cast<char>(std::stoi(e.substr(i + 1, 2), nullptr, 16)));
        i += 2;
    }
    return out;
}

static std::string unescapeRdn(const std::string& e, bool& ok) {
    std::string out;
    ok = true;
    for (size_t i = 0; i < e.size(); ++i) {
        if (e[i] != '\\') { out.push_back(e[i]); continue; }
        if (i + 1 >= e.size()) { ok = false; return out; }
        if (e.compare(i + 1, 2, "00") == 0) { out.push_back('\0'); i += 2; continue; }
        out.push_back(e[++i]);
    }
    return out;
}

static void fuzz_directory_rules() {
    auto r = fuzz::rng_for("cli_directory");
    const std::vector<std::string> seeds = {"alice", "a*b", "(uid=*)", "x)(|(uid=*", "ou=t,dc=x", "#hash",
                                            " lead", "trail ", "a+b;c<d>e\"f\\", "system_admin", "Tenant_Admin"};
    const int n = fuzz::iterations();
    for (int i = 0; i < n; ++i) {
        const std::string v = (i < static_cast<int>(fuzz::adversarial_strings().size()))
                                  ? fuzz::adversarial_strings()[i]
                                  : fuzz::mutate(r, seeds[r() % seeds.size()]);
        // Filter escaping: no raw filter metacharacter survives, and it is lossless.
        const std::string f = escapeFilter(v);
        bool ok = true;
        FUZZ_CHECK(std::none_of(f.begin(), f.end(), [](char c) { return c == '*' || c == '(' || c == ')' || c == '\0'; }),
                   "escapeFilter", i, "a raw filter metacharacter survived escaping", v);
        FUZZ_CHECK(unescapeFilter(f, ok) == v && ok, "escapeFilter", i, "escaping is not lossless", v);

        // RDN escaping: lossless, and no unescaped separator remains.
        const std::string d = escapeRdn(v);
        FUZZ_CHECK(unescapeRdn(d, ok) == v && ok, "escapeRdn", i, "escaping is not lossless", v);
        bool bare_special = false;
        for (size_t k = 0; k < d.size(); ++k) {
            if (d[k] == '\\') { ++k; continue; }
            if (std::string(",+\"<>;=").find(d[k]) != std::string::npos || d[k] == '\0') bare_special = true;
        }
        FUZZ_CHECK(!bare_special, "escapeRdn", i, "an unescaped RDN separator remains", v);
        if (!v.empty()) {
            FUZZ_CHECK(!(d[0] == '#' || d[0] == ' '), "escapeRdn", i, "leading # or space not escaped", v);
            FUZZ_CHECK(!(v.size() > 1 && v.back() == ' ' && d.size() >= 2 && d[d.size() - 2] != '\\'),
                       "escapeRdn", i, "trailing space not escaped", v);
        }

        // Reserved roles never come out of sign-in, however they are spelled.
        std::vector<std::string> groups;
        for (int k = 0, m = static_cast<int>(r() % 5); k < m; ++k) groups.push_back(fuzz::mutate(r, seeds[r() % seeds.size()]));
        groups.push_back(r() % 2 ? "  SYSTEM_admin " : "erasure_admin");
        for (const auto& role : effectiveRoles(groups)) {
            FUZZ_CHECK(!isReservedRole(role), "effectiveRoles", i, "a reserved role was passed through", role);
            FUZZ_CHECK(!role.empty(), "effectiveRoles", i, "an empty role was emitted", role);
        }
        FUZZ_CHECK(groupForRole(v).empty() || !isReservedRole(groupForRole(v)), "groupForRole", i,
                   "a reserved role maps to a grantable group", v);
    }
}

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

    fuzz_directory_rules();
    failures += fuzz::g_fuzz_failures;
    if (failures) { std::cerr << failures << " failed\n"; return 1; }
    std::cout << "cli directory rules: all passed\n";
    return 0;
}
