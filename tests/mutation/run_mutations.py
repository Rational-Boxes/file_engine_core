#!/usr/bin/env python3
# Copyright (C) 2026 James Hickman
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.
"""Curated mutation harness for file_engine_core.

Each case names a source file, an exact text that must occur exactly ONCE, the
mutant text, and the ctest test(s) expected to FAIL. For every case the harness:

  1. refuses to start if the target file has uncommitted changes;
  2. applies the mutant in the working tree;
  3. rebuilds only the killing tests' targets (make -j4 in the existing build
     directory) and runs only those tests with ctest (serially);
  4. records KILLED (a selected test failed, or the mutant did not compile —
     reported separately as COMPILE-ERROR), or SURVIVED;
  5. ALWAYS restores the original bytes (try/finally), and at the end rebuilds
     the touched targets so no mutant is left in a binary either.

Usage:
  python3 tests/mutation/run_mutations.py              # every case
  python3 tests/mutation/run_mutations.py M05 M13      # selected ids
  BUILD_DIR=/path/to/build python3 tests/mutation/run_mutations.py
"""
from __future__ import annotations

import os
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
BUILD = Path(os.environ.get("BUILD_DIR", REPO / "build"))


@dataclass
class Case:
    id: str
    file: str
    old: str
    new: str
    tests: list[str]                 # ctest names (exact)
    why: str = ""
    targets: list[str] = field(default_factory=list)   # make targets; default = tests' executables


ACL = "core/src/acl_manager.cpp"

CASES: list[Case] = [
    Case("M01", "core/src/service_credential.cpp",
         "out.valid = !out.service_id.empty() && !out.secret.empty();",
         "out.valid = !out.service_id.empty() || !out.secret.empty();",
         ["fuzz_parsers_tests", "service_credential_tests"],
         "token with an empty half accepted"),
    Case("M02", "core/src/service_credential.cpp",
         "if (a.size() != b.size() || a.empty()) return false;",
         "if (a.size() != b.size()) return false;",
         ["fuzz_parsers_tests"],
         "empty digest matches itself (fail-closed rule dropped)"),
    Case("M03", ACL,
         "if ((required_permissions & kDestroyDataPermissions) != 0 && !is_erasure_admin_caller) {",
         "if (false && (required_permissions & kDestroyDataPermissions) != 0 && !is_erasure_admin_caller) {",
         ["test_security_acl"],
         "destroy-data gate to erasure_admin removed"),
    Case("M04", ACL,
         "    if (is_tenant_admin_caller &&\n        (required_permissions & kDestroyDataPermissions) == 0) {",
         "    if (is_tenant_admin_caller) {",
         ["test_security_acl"],
         "tenant_admin bypass covers ERASE/CULL"),
    Case("M05", ACL,
         "result |= (allow[t] & ~deny[t]) & undecided;",
         "result |= allow[t] & undecided;",
         ["test_security_acl"],
         "DENY no longer wins within a tier"),
    Case("M06", ACL,
         "undecided &= ~(allow[t] | deny[t]);",
         "undecided &= ~allow[t];",
         ["test_security_acl"],
         "a DENY no longer settles the bit; a less specific ALLOW overrides it"),
    Case("M07", ACL,
         "return rule.principal == user ? 0 : -1;",
         "return rule.principal != user ? 0 : -1;",
         ["test_security_acl"],
         "USER rules match everyone but the named user"),
    Case("M08", ACL,
         "return (it != claims.end() && it->second == value) ? 1 : -1;",
         "return (it != claims.end()) ? 1 : -1;",
         ["test_security_acl"],
         "CLAIM rule matches on key alone"),
    Case("M09", ACL,
         "                return -1;\n            case PrincipalType::OTHER:",
         "                return 3;\n            case PrincipalType::OTHER:",
         ["test_security_acl"],
         "GROUP rows match everyone (fail-open)"),
    Case("M10", ACL,
         "        if ((eff & read_bit) != read_bit) {\n            return false; // an ancestor denies READ",
         "        if (false) {\n            return false; // an ancestor denies READ",
         ["test_security_acl"],
         "parent traversal no longer enforced"),
    Case("M11", ACL,
         "return true; // a strict ancestor is soft-deleted -> subtree hidden",
         "return false; // a strict ancestor is soft-deleted -> subtree hidden",
         ["test_deleted_reachability"],
         "deleted ancestor no longer hides the subtree"),
    Case("M12", ACL,
         "result |= static_cast<int>(Permission::READ) & undecided;",
         "result |= static_cast<int>(Permission::READ);",
         ["test_security_acl"],
         "read-by-default overrides an explicit DENY READ"),
    Case("M13", "core/src/filesystem.cpp",
         "return versions_newest_first.empty() ? std::string() : versions_newest_first.front();",
         "return versions_newest_first.empty() ? std::string() : versions_newest_first.back();",
         ["test_version_selection"],
         "newest_version returns the OLDEST (assert()-based test: only killable with asserts live)"),
    Case("M14", "core/src/filesystem.cpp",
         "[0-9a-fA-F]{4}-[0-9a-fA-F]{12})?\\\\.csv$",
         "[0-9a-fA-F]{4}-[0-9a-fA-F]{11,12})?\\\\.csv$",
         ["test_unversioned_sidecar"],
         "history-destroying sidecar rule widened to an 11-hex tail"),
    Case("M15", "core/src/version_id.cpp",
         "return n == 0 ? base : base + \"-\" + std::to_string(n);",
         "return n < 0 ? base : base + \"-\" + std::to_string(n);",
         ["version_id_unit"],
         "first claim gets a -0 suffix"),
    Case("M16", "core/src/storage_format_v2.cpp",
         "if (offset > total || (offset == total && total > 0)) {",
         "if (offset > total) {",
         ["storage_format_v2_tests"],
         "offset == size no longer unsatisfiable"),
    Case("M17", "core/src/storage_format_v2.cpp",
         "if (length == 0 || length > total - offset) length = total - offset;",
         "if (length > total - offset) length = total - offset;",
         ["storage_format_v2_tests"],
         "length 0 no longer means 'to the end'"),
    Case("M18", "core/src/compression_policy.cpp",
         "if (saved >= cfg.min_gain) {",
         "if (saved <= cfg.min_gain) {",
         ["compression_policy_tests"],
         "min-gain decision inverted"),
    Case("M19", "core/src/accountability.cpp",
         "if (hi < 0 || lo < 0) break;",
         "if (hi < 0) break;",
         ["accountability_tests", "fuzz_parsers_tests"],
         "bytea parser accepts a non-hex low nibble"),
    Case("M20", "core/src/accountability.cpp",
         "if (!rec.ctx.valid()) {",
         "if (false) {",
         ["accountability_tests"],
         "record with no actor accepted"),
    Case("M21", "cli/src/cli_directory.cpp",
         "if (c == '\\\\' || c == '*' || c == '(' || c == ')' || c == 0) {",
         "if (c == '\\\\' || c == '(' || c == ')' || c == 0) {",
         ["test_cli_directory_rules"],
         "LDAP filter escaping drops '*' (the testuser* injection)"),
    Case("M22", "core/include/fileengine/connection_router.h",
         "    if (cur.primary_available && !primary_reachable) {",
         "    if (cur.primary_available && primary_reachable) {",
         ["test_connection_router"],
         "failover never trips (assert()-based test)"),
    Case("M23", "core/src/file_culler.cpp",
         "        return Result<bool>::ok(false);  // could not verify (store error) -> never cull",
         "        return Result<bool>::ok(true);  // could not verify (store error) -> never cull",
         ["file_culler_tests"],
         "culler fails OPEN on an object-store error (assert()-based test)"),
    Case("M24", "core/include/fileengine/transfer_tracker.h",
         "    void record_completed(std::uint64_t bytes) {",
         "    void record_completed(std::uint64_t bytes) { return;",
         ["transfer_tracker_tests"],
         "completed transfers are not counted (assert()-based test)"),
    Case("M25", "core/src/s3_storage.cpp",
         "    return Result<void>::err(\"Clearing S3 storage is not supported - S3 objects are immutable\");",
         "    return Result<void>::ok();",
         ["test_s3_integration"],
         "S3 clear_storage succeeds (the rewritten test used to print and exit 0)"),
    Case("M26", "core/src/config_loader.cpp",
         "                value = value.substr(1, value.length() - 2);",
         "                value = value.substr(1, value.length() - 1);",
         ["test_config_precedence"],
         ".env quote stripping keeps the closing quote (caught by the config fuzz)"),
    # ---- fix/hardening-findings: one mutant per fixed bug (B1-B6) ----
    Case("M27", ACL,
         "if (rule.effect == AclEffect::ALLOW) allow[t] |= rule.permissions;\n        else deny[t] |= rule.permissions;",
         "if (rule.effect == AclEffect::DENY) deny[t] |= rule.permissions;\n        else allow[t] |= rule.permissions;",
         ["test_security_acl"],
         "B5: an unknown ACL effect is evaluated as ALLOW again (fail-open)"),
    Case("M28", ACL,
         "auto file = db_->get_file_by_uid_include_deleted(current, tenant);\n        // No file record",
         "auto file = db_->get_file_by_uid(current, tenant);\n        // No file record",
         ["test_security_acl"],
         "B6: traversal skipped again for a soft-deleted resource"),
    Case("M29", "core/src/storage_format_v2.cpp",
         "if (length == 0 || length > total - offset) length = total - offset;",
         "if (length == 0 || offset + length > total) length = total - offset;",
         ["regression_v2_range_length_overflow"],
         "B1: offset + length wraps and skips the clamp again"),
    Case("M30", "core/src/accountability.cpp",
         "v.get<std::uint64_t>() > static_cast<std::uint64_t>(INT64_MAX)) {",
         "false) {",
         ["regression_detail_int_overflow"],
         "B2: integers above INT64_MAX wrap through get<int64_t>() again"),
    Case("M31", "core/src/accountability.cpp",
         "(cp >= 0xD800u && cp <= 0xDFFFu) ||",
         "false ||",
         ["regression_canonical_invalid_utf8"],
         "B3: encoded surrogates come out as lone \\ud800 again"),
    Case("M32", "core/src/config_loader.cpp",
         "if (v.empty() || ec != std::errc() || end != last || n < r.min || n > r.max) bad_numeric(key, raw, want);",
         "if (v.empty() || ec != std::errc() || n < r.min || n > r.max) bad_numeric(key, raw, want);",
         ["regression_config_numeric_validation"],
         "B4: trailing junk ('5434abc') accepted again"),
    Case("M33", "core/src/config_loader.cpp",
         "if (v.empty() || ec != std::errc() || end != last || n < r.min || n > r.max) bad_numeric(key, raw, want);",
         "if (v.empty() || ec != std::errc() || end != last) bad_numeric(key, raw, want);",
         ["regression_config_numeric_validation"],
         "B4: out-of-range numbers (port 70000, -1 for a size) accepted again"),
    # Decision 4 (2026-12-30): an unknown ACL effect is logged, once per row.
    Case("M34", ACL,
         "    if (seen_.count(key)) return false;                // once per row\n",
         "",
         ["test_security_acl"],
         "D4: the unknown-effect warning is emitted on every read of the row (log flood)"),
    Case("M35", ACL,
         "if (overflow_logged_ && now - last_overflow_log_ < kInterval) {",
         "if (false) {",
         ["test_security_acl"],
         "D4: past the bounded row set, unknown-effect warnings are no longer rate-limited"),
    Case("M36", ACL,
         "        if (unknown_effect_limiter_.should_log(key, std::chrono::steady_clock::now(), &suppressed)) {\n"
         "            ++unknown_effect_warnings_;\n",
         "        if (unknown_effect_limiter_.should_log(key, std::chrono::steady_clock::now(), &suppressed)) {\n",
         ["test_security_acl"],
         "D4: an unknown effect is no longer logged"),
    # Decision 1 (2026-12-30): the tenant-name rule in the core.
    Case("M37", "core/include/fileengine/tenant_name.h",
         "|| c == '_';", "|| c == '_' || c == '-' || c == '.';",
         ["fuzz_parsers_tests", "tenant_name_interceptor_tests"],
         "D1: '-' and '.' are accepted in a tenant name",
         targets=["fuzz_parsers_tests", "tenant_name_interceptor_tests"]),
    Case("M38", "core/src/service_auth_interceptor.cpp",
         'if (f->message_type()->name() != "AuthenticationContext") continue;', "continue;",
         ["fuzz_parsers_tests", "tenant_name_interceptor_tests"],
         "D1: the AuthenticationContext tenant is not checked"),
    Case("M39", "core/src/service_auth_interceptor.cpp",
         "if (named != raw) r->SetString(&m, f, named);", "",
         ["fuzz_parsers_tests", "tenant_name_interceptor_tests"],
         "D1: a case variant reaches the handler un-lower-cased"),
    Case("M40", "core/src/service_auth_interceptor.cpp",
         "                CallerContext::set_verdict(tenant_status);\n", "",
         ["tenant_name_interceptor_tests"],
         "D1: the interceptor's tenant refusal never reaches the handler's guard"),
    Case("M41", "core/src/database.cpp",
         "    if (!is_valid_tenant_name(tenant)) {\n        return kInvalidTenantSchema;",
         "    if (false) {\n        return kInvalidTenantSchema;",
         ["tenant_state_live_tests"],
         "D1: a non-name is sanitised into another tenant's schema again (\"<a>.\" reads tenant a)"),
    Case("M42", "core/src/database.cpp",
         "    if (!tenant.empty() && !is_valid_tenant_name(tenant)) {\n        connection_pool_->release(conn);",
         "    if (false) {\n        connection_pool_->release(conn);",
         ["tenant_state_live_tests"],
         "D1: create_tenant_schema auto-registers a non-name again"),
    Case("M43", "core/src/tenant_manager.cpp",
         "    if (!is_valid_tenant_name(actual_tenant_id)) {\n        SERVER_LOG_WARN",
         "    if (false) {\n        SERVER_LOG_WARN",
         ["tenant_state_live_tests"],
         "D1: the tenant manager builds a context (and a storage dir) for a non-name"),
    Case("M44", "core/src/service_auth_interceptor.cpp",
         "request.GetReflection()->GetString(request, top) == kGlobalChainKey) {",
         "request.GetReflection()->GetString(request, top) == std::string(\"x-never\")) {",
         ["tenant_name_interceptor_tests"],
         "the global accountability chain key is refused, so audit cannot drain the global chain"),
]

# ctest name -> make target (only where they differ)
TARGET_OF = {
    "version_id_unit": "version_id_clash_tests",
    "pool_lifecycle": "test_pool_lifecycle",
    "regression_v2_range_length_overflow": "known_bugs_tests",
    "regression_detail_int_overflow": "known_bugs_tests",
    "regression_canonical_invalid_utf8": "known_bugs_tests",
    "regression_config_numeric_validation": "known_bugs_tests",
}


def sh(cmd: list[str], cwd: Path, timeout: int = 1800) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          text=True, timeout=timeout)


def dirty(rel: str) -> bool:
    out = sh(["git", "status", "--porcelain", "--", rel], REPO).stdout.strip()
    return bool(out)


def targets_for(case: Case) -> list[str]:
    return case.targets or [TARGET_OF.get(t, t) for t in case.tests]


def run_case(case: Case) -> tuple[str, str]:
    path = REPO / case.file
    original = path.read_bytes()
    text = original.decode("utf-8")
    count = text.count(case.old)
    if count != 1:
        return "INVALID", f"anchor occurs {count} times"
    try:
        path.write_bytes(text.replace(case.old, case.new, 1).encode("utf-8"))
        build = sh(["make", "-j4", *targets_for(case)], BUILD)
        if build.returncode != 0:
            return "COMPILE-ERROR", build.stdout[-400:]
        regex = "^(" + "|".join(case.tests) + ")$"
        test = sh(["ctest", "-R", regex, "--output-on-failure", "--timeout", "300"], BUILD)
        failed = "tests failed" in test.stdout and " 0 tests failed" not in test.stdout
        if test.returncode != 0 or failed:
            lines = [l for l in test.stdout.splitlines() if "Failed" in l or "FAIL" in l]
            return "KILLED", (lines[0].strip() if lines else "nonzero ctest exit")[:160]
        return "SURVIVED", "all selected tests passed"
    finally:
        path.write_bytes(original)


def main(argv: list[str]) -> int:
    selected = [c for c in CASES if not argv or c.id in argv]
    if not (BUILD / "CTestTestfile.cmake").exists():
        print(f"no configured build directory at {BUILD}", file=sys.stderr)
        return 2
    for c in selected:
        if dirty(c.file):
            print(f"refusing: {c.file} has uncommitted changes (case {c.id})", file=sys.stderr)
            return 2
    results = []
    touched: set[str] = set()
    for c in selected:
        t0 = time.time()
        status, detail = run_case(c)
        touched.update(targets_for(c))
        results.append((c, status, detail))
        print(f"{c.id:4} {status:13} {time.time() - t0:6.1f}s  {c.file}: {c.why}  [{', '.join(c.tests)}]  {detail}",
              flush=True)
    # Rebuild with the restored sources so no binary keeps a mutant.
    rebuild = sh(["make", "-j4", *sorted(touched)], BUILD)
    if rebuild.returncode != 0:
        print("WARNING: post-run rebuild failed:\n" + rebuild.stdout[-800:], file=sys.stderr)
    for c in selected:
        if dirty(c.file):
            print(f"ERROR: {c.file} still differs from HEAD after restore", file=sys.stderr)
            return 3
    killed = sum(1 for _, s, _ in results if s == "KILLED")
    survived = [c.id for c, s, _ in results if s == "SURVIVED"]
    other = [c.id for c, s, _ in results if s not in ("KILLED", "SURVIVED")]
    print(f"\nkilled {killed}/{len(results)}; survived {survived or 'none'}; invalid/compile-error {other or 'none'}")
    return 1 if survived or other else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
