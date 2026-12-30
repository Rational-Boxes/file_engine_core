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

// Seeded, bounded random-input fuzzing for the hermetic unit tests.
//
//   FUZZ_ITERATIONS   iterations per target (default 200)
//   FUZZ_SEED         PRNG seed (default 20261230)
//
// Every failure message carries the seed and the iteration, so
//   FUZZ_SEED=<seed> FUZZ_ITERATIONS=<n> ./<test>
// reproduces it exactly. No dependency beyond the standard library: the
// generator is std::mt19937_64, and every target mixes deliberately
// out-of-range inputs (see adversarial_string / adversarial_int) in with the
// plausible ones rather than relying on randomness to find the edges.
#pragma once

#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <limits>
#include <random>
#include <sstream>
#include <string>
#include <vector>

namespace fuzz {

inline std::uint64_t seed() {
    static const std::uint64_t s = [] {
        const char* v = std::getenv("FUZZ_SEED");
        return v && *v ? std::strtoull(v, nullptr, 10) : 20261230ull;
    }();
    return s;
}

inline int iterations(int dflt = 200) {
    const char* v = std::getenv("FUZZ_ITERATIONS");
    if (v && *v) {
        long n = std::strtol(v, nullptr, 10);
        if (n > 0 && n < 10'000'000) return static_cast<int>(n);
    }
    return dflt;
}

// One generator per target, derived from the seed and the target's name, so
// adding a target does not shift every other target's sequence.
inline std::mt19937_64 rng_for(const std::string& target) {
    std::uint64_t h = 1469598103934665603ull;
    for (unsigned char c : target) { h ^= c; h *= 1099511628211ull; }
    return std::mt19937_64(seed() ^ h);
}

inline int g_fuzz_failures = 0;

// Report (and count) a property violation. `what` should name the property;
// `input` is rendered escaped and truncated so a 100k-char case stays readable.
inline std::string printable(const std::string& s, size_t max = 160) {
    std::ostringstream o;
    size_t n = 0;
    for (unsigned char c : s) {
        if (n++ >= max) { o << "...(" << s.size() << " bytes)"; break; }
        if (c >= 0x20 && c < 0x7f && c != '\\') o << c;
        else { char b[8]; std::snprintf(b, sizeof b, "\\x%02x", c); o << b; }
    }
    return o.str();
}

#define FUZZ_CHECK(cond, target, iter, what, input)                                     \
    do {                                                                                \
        if (!(cond)) {                                                                  \
            ++::fuzz::g_fuzz_failures;                                                  \
            std::cerr << "FUZZ FAIL [" << (target) << "] seed=" << ::fuzz::seed()       \
                      << " iter=" << (iter) << ": " << (what) << "\n    input: "        \
                      << ::fuzz::printable(input) << "\n";                              \
        }                                                                               \
    } while (0)

inline std::string random_bytes(std::mt19937_64& r, size_t n) {
    std::string s(n, '\0');
    for (auto& c : s) c = static_cast<char>(r() & 0xFF);
    return s;
}

inline std::string random_from(std::mt19937_64& r, const std::string& alphabet, size_t n) {
    std::string s;
    s.reserve(n);
    for (size_t i = 0; i < n; ++i) s.push_back(alphabet[r() % alphabet.size()]);
    return s;
}

// The out-of-range string classes every target is required to see. Returned
// in a fixed order so `adversarial_string(r, k)` for k = 0..count-1 visits
// each class at least once per run.
inline const std::vector<std::string>& adversarial_strings() {
    static const std::vector<std::string> v = [] {
        std::vector<std::string> a;
        a.push_back("");                                         // empty
        a.push_back(std::string(100000, 'A'));                   // very long
        a.push_back(std::string("a\0b", 3));                     // embedded NUL
        a.push_back(std::string(1, '\0'));                       // NUL alone
        a.push_back("\xff\xfe\xfd");                             // invalid UTF-8
        a.push_back("\xc0\x80");                                 // overlong NUL
        a.push_back("\xed\xa0\x80");                             // UTF-8-encoded lone surrogate
        a.push_back("\xf5\x80\x80\x80");                         // > U+10FFFF lead byte
        a.push_back("\xe2\x82");                                 // truncated sequence
        a.push_back("../../etc/passwd");                         // traversal
        a.push_back("/etc/passwd");                              // absolute path
        a.push_back("%2e%2e%2f%2e%2e%2f");                       // encoded traversal
        a.push_back("..\\..\\windows");                          // backslash traversal
        a.push_back("\xd0\xb0udience.csv");                      // Cyrillic 'a' homoglyph
        a.push_back("\xef\xbd\x81");                             // fullwidth 'a'
        a.push_back("-1");
        a.push_back("0");
        a.push_back("9223372036854775808");                      // 2**63
        a.push_back("18446744073709551616");                     // 2**64
        a.push_back("-9223372036854775809");                     // below INT64_MIN
        a.push_back("NaN");
        a.push_back("Infinity");
        a.push_back("1e309");
        a.push_back(" ");
        a.push_back("\r\n");
        a.push_back("null");
        a.push_back("[]");
        a.push_back(std::string(10000, '[') + std::string(10000, ']'));   // deep nesting
        return a;
    }();
    return v;
}

inline std::string adversarial_string(std::mt19937_64& r) {
    const auto& v = adversarial_strings();
    return v[r() % v.size()];
}

inline const std::vector<std::int64_t>& adversarial_ints() {
    static const std::vector<std::int64_t> v = {
        0, -1, 1, -2, std::numeric_limits<std::int32_t>::max(),
        static_cast<std::int64_t>(std::numeric_limits<std::int32_t>::max()) + 1,
        std::numeric_limits<std::int32_t>::min(),
        std::numeric_limits<std::int64_t>::max(), std::numeric_limits<std::int64_t>::min(),
    };
    return v;
}

// A plausible string with a random out-of-range splice: prefix, suffix, or
// replace — so a parser sees adversarial bytes in every position.
inline std::string mutate(std::mt19937_64& r, const std::string& base) {
    std::string s = base;
    switch (r() % 8) {
        case 0: return adversarial_string(r);
        case 1: return adversarial_string(r) + s;
        case 2: return s + adversarial_string(r);
        case 3: if (!s.empty()) s[r() % s.size()] = static_cast<char>(r() & 0xFF); return s;
        case 4: if (!s.empty()) s.erase(r() % s.size(), 1); return s;
        case 5: s.insert(s.begin() + (s.empty() ? 0 : r() % s.size()), static_cast<char>(r() & 0xFF)); return s;
        case 6: return s + s;
        default: return random_bytes(r, r() % 64);
    }
}

inline int report(const std::string& suite) {
    if (g_fuzz_failures) {
        std::cerr << suite << ": " << g_fuzz_failures << " fuzz propert(y/ies) violated (FUZZ_SEED="
                  << seed() << ", FUZZ_ITERATIONS=" << iterations() << ")\n";
        return 1;
    }
    std::cout << suite << ": fuzz targets clean (FUZZ_SEED=" << seed()
              << ", FUZZ_ITERATIONS=" << iterations() << ")\n";
    return 0;
}

}  // namespace fuzz
