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

// Configuration precedence: environment > .env > .conf > built-in default.
//
// The merge used to decide "did the operator set this?" by comparing the parsed
// value against the built-in default, which quietly broke two whole classes of
// setting and gave no sign that it had:
//
//   * A value that HAPPENS TO EQUAL the default could not override a file.
//     FILEENGINE_HTTP_THREAD_POOL=10 was indistinguishable from unset, so a .env
//     saying 4 won and the environment was ignored.
//   * Booleans became one-way switches. Whichever way the default pointed, the
//     other value looked like "not set" — so encryption could be turned on but
//     never off, and sync off but never on.
//
// Both are the sort of thing that surfaces as "I set the variable and nothing
// happened", which is why they are pinned here.
//
// These run against a temporary working directory holding a crafted .env, so the
// repository's own .env is never read or written.

#include "fileengine/config_loader.h"
#include "fuzz_support.h"

#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>

namespace fs = std::filesystem;

namespace {

int failures = 0;

void check(bool ok, const std::string& what) {
    std::cout << (ok ? "  [ok]   " : "  [FAIL] ") << what << "\n";
    if (!ok) ++failures;
}

/// Run the loader with `cwd` as the working directory, so it reads that .env.
fileengine::Config load_in(const fs::path& dir) {
    const fs::path previous = fs::current_path();
    fs::current_path(dir);
    char arg0[] = "test_config_precedence";
    char* argv[] = {arg0, nullptr};
    fileengine::Config cfg = fileengine::ConfigLoader::load_config(1, argv);
    fs::current_path(previous);
    return cfg;
}

void write_env(const fs::path& dir, const std::string& body) {
    std::ofstream out(dir / ".env");
    out << body;
}

} // namespace

int main() {
    const fs::path dir = fs::temp_directory_path() / "fe_config_precedence_test";
    fs::remove_all(dir);
    fs::create_directories(dir);

    std::cout << "configuration precedence\n";

    // --- .env beats the built-in default ---------------------------------
    write_env(dir, "FILEENGINE_HTTP_THREAD_POOL=4\n");
    unsetenv("FILEENGINE_HTTP_THREAD_POOL");
    check(load_in(dir).thread_pool_size == 4, ".env overrides the built-in default");

    // --- environment beats .env ------------------------------------------
    setenv("FILEENGINE_HTTP_THREAD_POOL", "7", 1);
    check(load_in(dir).thread_pool_size == 7, "the environment overrides .env");

    // --- THE REGRESSION --------------------------------------------------
    // 10 is the built-in default for this setting. Under the old merge that made
    // it indistinguishable from unset, so the .env value (4) won and the operator's
    // explicit 10 was silently discarded.
    setenv("FILEENGINE_HTTP_THREAD_POOL", "10", 1);
    check(load_in(dir).thread_pool_size == 10,
          "an environment value EQUAL to the default still overrides .env");
    unsetenv("FILEENGINE_HTTP_THREAD_POOL");

    // --- booleans must work in BOTH directions ---------------------------
    // encrypt_data defaults false: the old merge could turn it on and never off.
    write_env(dir, "FILEENGINE_ENCRYPT_DATA=true\n");
    check(load_in(dir).encrypt_data, ".env can turn a false-by-default flag on");
    setenv("FILEENGINE_ENCRYPT_DATA", "false", 1);
    check(!load_in(dir).encrypt_data,
          "the environment can turn a flag back OFF, not just on");
    unsetenv("FILEENGINE_ENCRYPT_DATA");

    // sync_enabled defaults true: the mirror image of the case above.
    write_env(dir, "FILEENGINE_S3_SYNC_SUPPORT=false\n");
    check(!load_in(dir).sync_enabled, ".env can turn a true-by-default flag off");
    setenv("FILEENGINE_S3_SYNC_SUPPORT", "true", 1);
    check(load_in(dir).sync_enabled,
          "the environment can turn a flag back ON, not just off");
    unsetenv("FILEENGINE_S3_SYNC_SUPPORT");

    // --- FILEENGINE_ROLE_TABLE_WRITES: off unless asked for ---------------
    // Off, the role write RPCs refuse (membership lives in the directory). It
    // takes three edits to wire a key here; miss one and it is silently ignored.
    write_env(dir, "");
    unsetenv("FILEENGINE_ROLE_TABLE_WRITES");
    check(!load_in(dir).role_table_writes, "role-table writes are OFF by default");
    setenv("FILEENGINE_ROLE_TABLE_WRITES", "true", 1);
    check(load_in(dir).role_table_writes, "the environment can turn role-table writes on");
    unsetenv("FILEENGINE_ROLE_TABLE_WRITES");
    write_env(dir, "FILEENGINE_ROLE_TABLE_WRITES=true\n");
    check(load_in(dir).role_table_writes, ".env can turn role-table writes on");
    setenv("FILEENGINE_ROLE_TABLE_WRITES", "false", 1);
    check(!load_in(dir).role_table_writes, "the environment can turn them back off over .env");
    unsetenv("FILEENGINE_ROLE_TABLE_WRITES");

    // --- chunked upload limits (PROPOSAL_chunked_uploads.md §10) ----------
    // Limits against size-based denial of service (D5): they must reach the
    // core from every configuration source, or the deployment runs on the
    // built-in numbers while believing it set its own.
    write_env(dir, "");
    for (const char* k : {"FILEENGINE_UPLOAD_PART_SIZE_MB", "FILEENGINE_UPLOAD_MAX_FILE_MB",
                          "FILEENGINE_UPLOAD_MAX_INFLIGHT_MB_PER_USER", "FILEENGINE_UPLOAD_MAX_OPEN_SESSIONS_PER_USER",
                          "FILEENGINE_UPLOAD_DISK_FLOOR_MB", "FILEENGINE_UPLOAD_DISK_FLOOR_PERCENT",
                          "FILEENGINE_UPLOAD_SESSION_TTL_SECONDS"}) unsetenv(k);
    {
        auto c = load_in(dir);
        check(c.upload_part_size_mb == 64 && c.upload_max_file_mb == 16384 &&
              c.upload_max_inflight_mb_per_user == 32768 && c.upload_max_open_sessions_per_user == 20 &&
              c.upload_disk_floor_mb == 10240 && c.upload_disk_floor_percent == 10 &&
              c.upload_session_ttl_seconds == 86400,
              "upload limits default to the proposal's numbers");
    }
    setenv("FILEENGINE_UPLOAD_MAX_FILE_MB", "2048", 1);
    setenv("FILEENGINE_UPLOAD_PART_SIZE_MB", "32", 1);
    setenv("FILEENGINE_UPLOAD_SESSION_TTL_SECONDS", "3600", 1);
    {
        auto c = load_in(dir);
        check(c.upload_max_file_mb == 2048 && c.upload_part_size_mb == 32 && c.upload_session_ttl_seconds == 3600,
              "the environment sets upload limits");
    }
    unsetenv("FILEENGINE_UPLOAD_MAX_FILE_MB");
    unsetenv("FILEENGINE_UPLOAD_PART_SIZE_MB");
    unsetenv("FILEENGINE_UPLOAD_SESSION_TTL_SECONDS");
    write_env(dir, "FILEENGINE_UPLOAD_MAX_INFLIGHT_MB_PER_USER=1000\nFILEENGINE_UPLOAD_DISK_FLOOR_PERCENT=5\n"
                   "FILEENGINE_UPLOAD_MAX_OPEN_SESSIONS_PER_USER=3\nFILEENGINE_UPLOAD_DISK_FLOOR_MB=100\n");
    {
        auto c = load_in(dir);
        check(c.upload_max_inflight_mb_per_user == 1000 && c.upload_disk_floor_percent == 5 &&
              c.upload_max_open_sessions_per_user == 3 && c.upload_disk_floor_mb == 100,
              ".env sets upload limits");
    }
    setenv("FILEENGINE_UPLOAD_DISK_FLOOR_PERCENT", "20", 1);
    check(load_in(dir).upload_disk_floor_percent == 20, "the environment overrides .env for upload limits");
    unsetenv("FILEENGINE_UPLOAD_DISK_FLOOR_PERCENT");
    write_env(dir, "");

    // --- a string whose value equals its default -------------------------
    write_env(dir, "FILEENGINE_S3_REGION=eu-west-2\n");
    setenv("FILEENGINE_S3_REGION", "us-east-1", 1);   // the built-in default
    check(load_in(dir).s3_region == "us-east-1",
          "a string set to its default value still overrides .env");
    unsetenv("FILEENGINE_S3_REGION");

    // --- unset means unset -----------------------------------------------
    write_env(dir, "");
    check(load_in(dir).thread_pool_size == 10,
          "with nothing set anywhere, the built-in default stands");

    // --- fuzz: a string value read from .env ----------------------------
    // Oracle (parse_env_file's documented rules): split at the FIRST '=',
    // trim " \t\r\n" from both ends, strip one pair of matching quotes. Junk
    // lines (no '=', comments, NUL bytes, invalid UTF-8, 100k chars) around it
    // must not disturb it. String keys only: numeric keys are a pinned bug
    // (known_bug_config_numeric_validation).
    {
        unsetenv("FILEENGINE_PG_HOST");
        auto r = fuzz::rng_for("config_env_string");
        const int n = std::max(1, fuzz::iterations() / 2);   // each case is a file write + full load
        int fuzz_fail = 0;
        for (int i = 0; i < n; ++i) {
            std::string v = fuzz::mutate(r, r() % 2 ? "db.internal" : "\"quoted host\"");
            v.erase(std::remove(v.begin(), v.end(), '\n'), v.end());   // a line is a line
            if (r() % 4 == 0) v = "  " + v + "\t ";
            std::string want = v;
            want.erase(0, want.find_first_not_of(" \t\r\n"));
            want.erase(want.find_last_not_of(" \t\r\n") + 1);
            if (want.size() >= 2 && ((want.front() == '"' && want.back() == '"') ||
                                     (want.front() == '\'' && want.back() == '\'')))
                want = want.substr(1, want.size() - 2);
            std::string junk = fuzz::adversarial_string(r);
            junk.erase(std::remove(junk.begin(), junk.end(), '='), junk.end());
            junk.erase(std::remove(junk.begin(), junk.end(), '\n'), junk.end());
            write_env(dir, "# comment=FILEENGINE_PG_HOST=nope\n" + junk + "\nFILEENGINE_PG_HOST=" + v + "\n" +
                               (r() % 2 ? "; FILEENGINE_PG_HOST=also-nope\n" : ""));
            const std::string got = load_in(dir).db_host;
            if (!want.empty() && got != want) {
                ++fuzz_fail;
                std::cerr << "FUZZ FAIL [config_env_string] seed=" << fuzz::seed() << " iter=" << i
                          << ": db_host=" << fuzz::printable(got) << " want " << fuzz::printable(want) << "\n";
            }
        }
        check(fuzz_fail == 0, "fuzz: FILEENGINE_PG_HOST from .env follows the documented parse rules (" +
                                  std::to_string(n) + " cases)");
    }

    fs::remove_all(dir);
    std::cout << (failures == 0 ? "PASS" : "FAIL") << " (" << failures << " failure(s))\n";
    return failures == 0 ? 0 : 1;
}
