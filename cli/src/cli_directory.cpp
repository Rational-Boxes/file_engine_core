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

#include "cli_directory.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <set>

#define LDAP_DEPRECATED 0
#include <ldap.h>

namespace cli::directory {

namespace {

std::string lower(std::string v) {
    for (char& c : v) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return v;
}

std::string trim(const std::string& v) {
    const auto b = v.find_first_not_of(" \t\r\n");
    if (b == std::string::npos) return "";
    const auto e = v.find_last_not_of(" \t\r\n");
    return v.substr(b, e - b + 1);
}

const std::vector<std::pair<std::string, std::string>>& aliases() {
    static const std::vector<std::pair<std::string, std::string>> k = {
        {"administrators", "tenant_admin"}, {"erasure_admins", "erasure_admin"}};
    return k;
}

//: One service bind per call, closed on scope exit.
class Session {
public:
    explicit Session(const Config& cfg) {
        if (ldap_initialize(&ld_, cfg.endpoint.c_str()) != LDAP_SUCCESS || !ld_)
            throw Error("the directory endpoint is not usable: " + cfg.endpoint);
        int version = LDAP_VERSION3;
        ldap_set_option(ld_, LDAP_OPT_PROTOCOL_VERSION, &version);
        ldap_set_option(ld_, LDAP_OPT_REFERRALS, LDAP_OPT_OFF);
        struct timeval tv{cfg.timeout_s, 0};
        ldap_set_option(ld_, LDAP_OPT_NETWORK_TIMEOUT, &tv);
        ldap_set_option(ld_, LDAP_OPT_TIMEOUT, &tv);
        timeout_ = tv;
        struct berval cred{};
        cred.bv_val = const_cast<char*>(cfg.bind_password.c_str());
        cred.bv_len = cfg.bind_password.size();
        const int rc = ldap_sasl_bind_s(ld_, cfg.bind_dn.empty() ? nullptr : cfg.bind_dn.c_str(),
                                        LDAP_SASL_SIMPLE, &cred, nullptr, nullptr, nullptr);
        if (rc != LDAP_SUCCESS) {
            const std::string why = ldap_err2string(rc);
            ldap_unbind_ext_s(ld_, nullptr, nullptr);
            ld_ = nullptr;
            throw Error("the directory is unreachable: " + why);
        }
    }
    ~Session() { if (ld_) ldap_unbind_ext_s(ld_, nullptr, nullptr); }
    Session(const Session&) = delete;
    Session& operator=(const Session&) = delete;

    //: (dn, values of `attr`) per entry. A missing base is an empty answer.
    std::vector<std::pair<std::string, std::vector<std::string>>>
    search(const std::string& base, int scope, const std::string& filter, const char* attr) {
        char* attrs[] = {const_cast<char*>(attr), nullptr};
        LDAPMessage* res = nullptr;
        struct timeval tv = timeout_;
        const int rc = ldap_search_ext_s(ld_, base.c_str(), scope, filter.c_str(), attrs, 0,
                                         nullptr, nullptr, &tv, LDAP_NO_LIMIT, &res);
        std::vector<std::pair<std::string, std::vector<std::string>>> out;
        if (rc == LDAP_NO_SUCH_OBJECT) {
            if (res) ldap_msgfree(res);
            return out;
        }
        if (rc != LDAP_SUCCESS && rc != LDAP_SIZELIMIT_EXCEEDED) {
            if (res) ldap_msgfree(res);
            throw Error(std::string("directory lookup failed: ") + ldap_err2string(rc));
        }
        for (LDAPMessage* e = ldap_first_entry(ld_, res); e; e = ldap_next_entry(ld_, e)) {
            std::string dn;
            if (char* d = ldap_get_dn(ld_, e)) { dn = d; ldap_memfree(d); }
            std::vector<std::string> vals;
            if (struct berval** bv = ldap_get_values_len(ld_, e, attr)) {
                for (int i = 0; bv[i]; ++i) vals.emplace_back(bv[i]->bv_val, bv[i]->bv_len);
                ldap_value_free_len(bv);
            }
            out.emplace_back(std::move(dn), std::move(vals));
        }
        if (res) ldap_msgfree(res);
        return out;
    }

private:
    LDAP* ld_ = nullptr;
    struct timeval timeout_{10, 0};
};

std::string tenantDn(const Config& cfg, const std::string& tenant) {
    return "ou=" + escapeRdn(tenant.empty() ? "default" : tenant) + "," + cfg.tenant_base;
}

}  // namespace

// ── rules ───────────────────────────────────────────────────────────────────
std::string normaliseRoleName(const std::string& name) {
    std::string out;
    bool pendingSpace = false;
    for (unsigned char c : name) {
        if (std::isspace(c)) { pendingSpace = !out.empty(); continue; }
        if (pendingSpace) { out.push_back(' '); pendingSpace = false; }
        out.push_back(static_cast<char>(std::tolower(c)));
    }
    return out;
}

bool isReservedRole(const std::string& name) {
    const std::string n = normaliseRoleName(name);
    if (n.empty()) return false;
    return n.rfind("system_", 0) == 0 || n == "tenant_admin" || n == "erasure_admin" ||
           n == "accountability_reader";
}

std::vector<std::string> effectiveRoles(const std::vector<std::string>& groups) {
    std::set<std::string> out;
    for (const auto& g : groups) {
        if (g.empty() || isReservedRole(g)) continue;
        out.insert(g);
        for (const auto& [group, role] : aliases())
            if (normaliseRoleName(g) == group) out.insert(role);
    }
    return {out.begin(), out.end()};
}

std::string groupForRole(const std::string& role) {
    const std::string n = normaliseRoleName(role);
    for (const auto& [group, derived] : aliases())
        if (n == derived) return group;
    if (n.empty() || isReservedRole(n)) return "";
    return n;
}

bool isPersonDn(const std::string& dn, const std::string& user_base, const std::string& bind_dn) {
    const std::string d = lower(trim(dn)), base = lower(trim(user_base));
    if (d.empty() || base.empty() || d == lower(trim(bind_dn))) return false;
    const std::string suffix = "," + base;
    return d.size() > suffix.size() && d.compare(d.size() - suffix.size(), suffix.size(), suffix) == 0;
}

std::string escapeFilter(const std::string& v) {
    std::string out;
    for (unsigned char c : v) {
        if (c == '\\' || c == '*' || c == '(' || c == ')' || c == 0) {
            char buf[4];
            std::snprintf(buf, sizeof buf, "\\%02x", c);
            out += buf;
        } else {
            out.push_back(static_cast<char>(c));
        }
    }
    return out;
}

std::string escapeRdn(const std::string& v) {
    std::string out;
    for (size_t i = 0; i < v.size(); ++i) {
        const char c = v[i];
        if (c == '\0') { out += "\\00"; continue; }
        const bool special = c == '\\' || c == ',' || c == '+' || c == '"' || c == '<' ||
                             c == '>' || c == ';' || c == '=';
        const bool edge = (i == 0 && (c == '#' || c == ' ')) || (i + 1 == v.size() && c == ' ' && i > 0);
        if (special || edge) out.push_back('\\');
        out.push_back(c);
    }
    return out;
}

std::optional<Config> Config::from(const std::map<std::string, std::string>& cfg) {
    auto get = [&](const char* key) -> std::string {
        if (const char* env = std::getenv(key); env && *env) return env;
        const auto it = cfg.find(key);
        return it == cfg.end() ? std::string() : it->second;
    };
    Config c;
    c.endpoint = trim(get("FILEENGINE_LDAP_ENDPOINT"));
    if (c.endpoint.empty()) return std::nullopt;
    c.bind_dn = get("FILEENGINE_LDAP_BIND_DN");
    c.bind_password = get("FILEENGINE_LDAP_BIND_PASSWORD");
    if (auto v = get("FILEENGINE_LDAP_USER_BASE"); !v.empty()) c.user_base = v;
    if (auto v = get("FILEENGINE_LDAP_TENANT_BASE"); !v.empty()) c.tenant_base = v;
    return c;
}

// ── lookups ─────────────────────────────────────────────────────────────────
std::vector<std::string> Directory::rolesForUser(const std::string& user,
                                                 const std::string& tenant) const {
    const std::string ident = trim(user);
    if (ident.empty()) return {};
    Session s(cfg_);
    const std::string q = escapeFilter(ident);
    auto people = s.search(cfg_.user_base, LDAP_SCOPE_SUBTREE,
                           "(|(uid=" + q + ")(mail=" + q + "))", "uid");
    if (people.empty()) return {};
    auto groups = s.search(tenantDn(cfg_, tenant), LDAP_SCOPE_SUBTREE,
                           "(&(objectClass=groupOfNames)(member=" + escapeFilter(people[0].first) + "))",
                           "cn");
    std::vector<std::string> names;
    for (const auto& [dn, cns] : groups) names.insert(names.end(), cns.begin(), cns.end());
    return effectiveRoles(names);
}

Members Directory::usersForRole(const std::string& role, const std::string& tenant,
                                int limit) const {
    const std::string group = groupForRole(role);
    if (group.empty()) return {};
    limit = std::max(1, std::min(limit <= 0 ? kDefaultMemberLimit : limit, kMaxMemberLimit));
    Session s(cfg_);
    auto groups = s.search(tenantDn(cfg_, tenant), LDAP_SCOPE_SUBTREE,
                           "(&(objectClass=groupOfNames)(cn=" + escapeFilter(group) + "))", "member");
    std::vector<std::string> dns;
    for (const auto& [gdn, members] : groups)
        for (const auto& m : members)
            if (std::find(dns.begin(), dns.end(), m) == dns.end() &&
                isPersonDn(m, cfg_.user_base, cfg_.bind_dn))
                dns.push_back(m);
    std::set<std::string> uids;
    Members out;
    for (const auto& dn : dns) {
        if (static_cast<int>(uids.size()) >= limit) { out.truncated = true; break; }
        // A dangling member (deleted user) finds nothing and is skipped.
        auto e = s.search(dn, LDAP_SCOPE_BASE, "(objectClass=*)", "uid");
        if (!e.empty() && !e[0].second.empty() && !e[0].second[0].empty()) uids.insert(e[0].second[0]);
    }
    out.users.assign(uids.begin(), uids.end());
    return out;
}

std::vector<std::string> Directory::allRoles(const std::string& tenant) const {
    Session s(cfg_);
    auto groups = s.search(tenantDn(cfg_, tenant), LDAP_SCOPE_SUBTREE, "(objectClass=groupOfNames)", "cn");
    std::set<std::string> names;
    for (const auto& [dn, cns] : groups)
        for (const auto& cn : cns)
            if (!cn.empty() && !isReservedRole(cn)) names.insert(cn);
    std::vector<std::string> out(names.begin(), names.end());
    if (out.size() > static_cast<size_t>(kMaxMemberLimit)) out.resize(kMaxMemberLimit);
    return out;
}

}  // namespace cli::directory
