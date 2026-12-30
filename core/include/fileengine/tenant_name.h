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

// The tenant-name rule, the same in every door and in the core: a tenant name
// taken from a request is valid only if it fully matches [a-z0-9_]+ (the
// console's tenant-id rule). A value that is only a case variant is lower-cased
// first; anything else is refused, never passed through.
//
// Why the core needs it although the doors apply it: the tenant becomes a
// schema name ("tenant_" + name, which used to be sanitised by DELETING the
// characters it did not like, so "acme." and "ac-me" both addressed tenant
// acme's schema), a local storage directory and an object-store key prefix
// (both used the name raw, so "../x" left the tenant's tree), and a row in
// public.tenants (the core registers any tenant it is asked about).

#include <string>

namespace fileengine {

// True iff `name` is a tenant name as stored: non-empty, [a-z0-9_] only.
inline bool is_valid_tenant_name(const std::string& name) {
    if (name.empty()) return false;
    for (char c : name) {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_';
        if (!ok) return false;
    }
    return true;
}

// The stored form of a requested tenant name: ASCII lower-cased, then checked.
// Returns "" when it is not a tenant name (callers refuse the request).
inline std::string normalize_tenant_name(const std::string& name) {
    std::string out = name;
    for (char& c : out) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return is_valid_tenant_name(out) ? out : std::string();
}

}  // namespace fileengine
