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

// KNOWN PRODUCT BUGS, pinned so they flip when fixed.
//
// Each mode asserts the CORRECT (documented) behaviour and therefore FAILS
// today. ctest registers every mode with WILL_FAIL, so today's failure reports
// as a pass — and the day a fix lands, the mode passes, ctest reports it
// FAILED, and whoever fixed it removes the WILL_FAIL (and this mode moves into
// the ordinary suite). Found by the seeded fuzzing in fuzz_parsers_tests.cpp,
// 2026-12-30. See TESTING_REPORT.md "Product bugs found".
//
//   known_bugs_tests <mode>
//     v2_range_length_overflow   Reader::read_range wraps offset+length
//     detail_int_overflow        detail_from_json wraps integers > INT64_MAX
//     canonical_invalid_utf8     json_quote passes invalid UTF-8 through as bad \u escapes
//     config_numeric_validation  numeric config keys are not range-checked or validated

#include "fileengine/accountability.h"
#include "fileengine/config_loader.h"
#include "fileengine/storage_format_v2.h"

#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <unistd.h>
#include <vector>

using namespace fileengine;

namespace {

int failures = 0;
void expect(bool ok, const std::string& what) {
    std::cout << (ok ? "  [ok]   " : "  [BUG]  ") << what << "\n";
    if (!ok) ++failures;
}

// The header promises read_range is "half-open, clamped to the end". With
// offset > 0 and a length near UINT64_MAX, `offset + length` wraps, the clamp
// is skipped, and the read returns nothing or fails "block N unreadable".
// Not reachable through FileSystem::get_stream today (it refuses negative
// int64 lengths, and offset + INT64_MAX cannot wrap), so latent — but it is a
// public API whose contract is broken.
int v2_range_length_overflow() {
    const std::string key = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    v2::VersionIdentity id{"f", "20261230_120000.000"};
    std::vector<uint8_t> pt(300), blob;
    for (size_t i = 0; i < pt.size(); ++i) pt[i] = static_cast<uint8_t>(i);
    v2::Options o;
    o.block_size = 64;
    if (v2::encode(pt, key, id, blob, o)) { std::cerr << "encode failed\n"; return 2; }
    for (uint64_t off : {1ull, 5ull, 299ull}) {
        std::vector<uint8_t> out;
        auto e = v2::decode_range(blob, key, id, off, UINT64_MAX, out);
        expect(!e && out == std::vector<uint8_t>(pt.begin() + static_cast<long>(off), pt.end()),
               "decode_range(off=" + std::to_string(off) + ", len=UINT64_MAX) clamps to the end");
    }
    return failures ? 1 : 0;
}

// "Fails rather than flattens if a value is not a scalar" — and an integer
// that does not fit int64 is silently turned into a different number
// (2^64-1 -> -1, 2^63 -> INT64_MIN), so a re-hash would attest a value the
// stored row does not hold. The core only ever writes int64, so latent.
int detail_int_overflow() {
    for (const char* text : {"{\"mask\":18446744073709551615}", "{\"mask\":9223372036854775808}"}) {
        auto r = detail_from_json(text);
        const bool preserved = r.success && r.value.canonical_json() == text;
        expect(!r.success || preserved,
               std::string("detail_from_json(") + text + ") refuses or preserves, got " +
                   (r.success ? r.value.canonical_json() : r.error));
    }
    return failures ? 1 : 0;
}

// accountability.cpp documents: "A byte that is not valid UTF-8 is emitted as
// U+FFFD ... so the canonical form is always valid ASCII JSON". The decoder
// does not check overlong forms, encoded surrogates or code points above
// U+10FFFF, so these come out as \u0000, a lone \ud800, or an out-of-order
// surrogate pair — JSON a strict parser rejects. Latent while every value
// reaching it has been through a Postgres UTF8 column.
int canonical_invalid_utf8() {
    for (const std::string& bad : {std::string("\xc0\x80"), std::string("\xed\xa0\x80"),
                                   std::string("\xf4\x90\x80\x80"), std::string("\xf5\x80\x80\x80")}) {
        AccountabilityDetail d;
        d.set("k", bad);
        const std::string cj = d.canonical_json();
        expect(cj.find("\\ufffd") != std::string::npos, "invalid UTF-8 becomes U+FFFD, got " + cj);
    }
    return failures ? 1 : 0;
}

// Every numeric key goes through bare std::stoi/stoul/stod. So a port of 70000
// or -5 is accepted, "-1" for a size_t wraps to SIZE_MAX, "5434abc" is read as
// 5434, and "abc" throws std::invalid_argument("stoi") out of load_config —
// the server dies at startup with a message that names no key.
int config_numeric_validation() {
    namespace fs = std::filesystem;
    const fs::path dir = fs::temp_directory_path() / ("fe_known_bug_cfg_" + std::to_string(::getpid()));
    fs::create_directories(dir);
    ::unsetenv("FILEENGINE_PG_PORT");
    ::unsetenv("FILEENGINE_MAX_CACHE_SIZE_MB");
    const fs::path previous = fs::current_path();

    auto load = [&](const std::string& body, std::string& thrown) {
        { std::ofstream(dir / ".env") << body; }
        fs::current_path(dir);
        char arg0[] = "known_bugs_tests";
        char* argv[] = {arg0, nullptr};
        Config c;
        try { c = ConfigLoader::load_config(1, argv); } catch (const std::exception& e) { thrown = e.what(); }
        fs::current_path(previous);
        return c;
    };

    for (const char* port : {"70000", "-5", "0", "5434abc"}) {
        std::string thrown;
        Config c = load(std::string("FILEENGINE_PG_PORT=") + port + "\n", thrown);
        expect(!thrown.empty() ? thrown.find("FILEENGINE_PG_PORT") != std::string::npos
                               : std::to_string(c.db_port) != std::string(port) && c.db_port == 5432,
               std::string("FILEENGINE_PG_PORT=") + port + " is refused (got db_port " +
                   std::to_string(c.db_port) + (thrown.empty() ? "" : ", threw " + thrown) + ")");
    }
    {
        std::string thrown;
        Config c = load("FILEENGINE_MAX_CACHE_SIZE_MB=-1\n", thrown);
        expect(!thrown.empty() || c.max_cache_size_mb == 1024,
               "FILEENGINE_MAX_CACHE_SIZE_MB=-1 is refused (got " + std::to_string(c.max_cache_size_mb) + ")");
    }
    {
        std::string thrown;
        load("FILEENGINE_PG_PORT=abc\n", thrown);
        expect(thrown.find("FILEENGINE_PG_PORT") != std::string::npos,
               "a non-numeric FILEENGINE_PG_PORT is reported by key (threw: " + thrown + ")");
    }
    fs::remove_all(dir);
    return failures ? 1 : 0;
}

}  // namespace

int main(int argc, char** argv) {
    const std::string mode = argc > 1 ? argv[1] : "";
    if (mode == "v2_range_length_overflow") return v2_range_length_overflow();
    if (mode == "detail_int_overflow") return detail_int_overflow();
    if (mode == "canonical_invalid_utf8") return canonical_invalid_utf8();
    if (mode == "config_numeric_validation") return config_numeric_validation();
    std::cerr << "usage: known_bugs_tests <mode>\n";
    return 2;
}
