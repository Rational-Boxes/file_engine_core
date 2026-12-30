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

// Seeded, bounded fuzzing of the core's pure parsing / validation units.
// Hermetic: no database, no object store, no network.
//
//   FUZZ_ITERATIONS=<n>  (default 200)   FUZZ_SEED=<s>  (default 20261230)
//
// Each target asserts a PROPERTY of the output (round-trip, an independent
// oracle, a bound), not merely "did not throw", and every target is fed the
// out-of-range classes from fuzz_support.h: empty, 100k chars, NUL bytes,
// invalid UTF-8 / encoded surrogates, traversal, homoglyphs, huge and negative
// numbers, deep nesting.

#include "fuzz_support.h"

#include "fileengine/accountability.h"
#include "fileengine/compression_policy.h"
#include "fileengine/crypto_utils.h"
#include "fileengine/filesystem.h"
#include "fileengine/service_auth_interceptor.h"
#include "fileengine/service_credential.h"
#include "fileengine/tenant_name.h"
#include "fileengine/storage_format_v2.h"
#include "fileengine/version_id.h"

#include "json.hpp"
#include "fileservice.pb.h"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <string>
#include <vector>

using namespace fileengine;

namespace {

// ── 1. service token parsing ───────────────────────────────────────────────
// Oracle: valid iff "fesvc_" prefix, a '.' after it, and both halves
// non-empty; service_id is everything up to the FIRST dot.
void fuzz_parse_service_token() {
    const std::string T = "parse_service_token";
    auto r = fuzz::rng_for(T);
    const std::vector<std::string> seeds = {
        "fesvc_http_bridge.abcDEF-_123", "fesvc_.x", "fesvc_x.", "fesvc_", "fesvc_a.b.c",
        "FESVC_a.b", "fesk_a.b", " fesvc_a.b", "fesvc_a_b", "fesvc_\xd0\xb0.b",
    };
    const int n = fuzz::iterations();
    for (int i = 0; i < n; ++i) {
        std::string tok = (i < static_cast<int>(fuzz::adversarial_strings().size()))
                              ? "fesvc_" + fuzz::adversarial_strings()[i]
                              : fuzz::mutate(r, seeds[r() % seeds.size()]);
        if (r() % 4 == 0) tok = fuzz::adversarial_string(r);
        const ParsedToken p = parse_service_token(tok);

        bool want = false;
        std::string want_id, want_secret;
        if (tok.size() >= 6 && tok.compare(0, 6, "fesvc_") == 0) {
            const size_t dot = tok.find('.', 6);
            if (dot != std::string::npos) {
                want_id = tok.substr(6, dot - 6);
                want_secret = tok.substr(dot + 1);
                want = !want_id.empty() && !want_secret.empty();
            }
        }
        FUZZ_CHECK(p.valid == want, T, i, "validity disagrees with the format oracle", tok);
        if (p.valid) {
            FUZZ_CHECK(p.service_id == want_id && p.secret == want_secret, T, i,
                       "split at the wrong dot", tok);
            FUZZ_CHECK(p.service_id.find('.') == std::string::npos, T, i,
                       "service_id contains a dot", tok);
            // Round trip through the formatter.
            const ParsedToken back = parse_service_token(format_service_token(p.service_id, p.secret));
            FUZZ_CHECK(back.valid && back.service_id == p.service_id && back.secret == p.secret, T, i,
                       "format_service_token does not round-trip", tok);
        }
    }
}

// ── 2. capability classification ────────────────────────────────────────────
// Only an exact classified method name maps to a capability; any perturbation
// (case, whitespace, homoglyph, traversal, NUL) must map to NOTHING
// (default deny). parse_capability accepts only exact wire names.
void fuzz_capabilities() {
    const std::string T = "capability_for_method";
    auto r = fuzz::rng_for(T);
    const auto& methods = classified_methods();
    const int n = fuzz::iterations();
    for (int i = 0; i < n; ++i) {
        const std::string& base = methods[r() % methods.size()];
        Capability c{};
        FUZZ_CHECK(capability_for_method(base, c), T, i, "a classified method is unclassified", base);

        std::string m = fuzz::mutate(r, base);
        const bool is_classified = std::find(methods.begin(), methods.end(), m) != methods.end();
        Capability got{};
        FUZZ_CHECK(capability_for_method(m, got) == is_classified, T, i,
                   "a non-classified method name resolved to a capability (default deny broken)", m);

        // Capability wire names: exact match only.
        const Capability any = all_capabilities()[r() % all_capabilities().size()];
        const std::string name = to_string(any);
        Capability parsed{};
        FUZZ_CHECK(parse_capability(name, parsed) && parsed == any, T, i,
                   "capability name does not round-trip", name);
        const std::string bad = fuzz::mutate(r, name);
        Capability parsed_bad{};
        if (parse_capability(bad, parsed_bad)) {
            FUZZ_CHECK(std::string(to_string(parsed_bad)) == bad, T, i,
                       "parse_capability accepted a non-exact name", bad);
        }
    }
}

// ── 3. constant_time_equals ───────────────────────────────────────────────
void fuzz_constant_time_equals() {
    const std::string T = "constant_time_equals";
    auto r = fuzz::rng_for(T);
    const int n = fuzz::iterations();
    for (int i = 0; i < n; ++i) {
        const size_t la = (r() % 5 == 0) ? 0 : r() % 40;
        std::vector<std::uint8_t> a(la);
        for (auto& b : a) b = static_cast<std::uint8_t>(r());
        std::vector<std::uint8_t> b = a;
        switch (r() % 4) {
            case 0: break;                                              // equal
            case 1: if (!b.empty()) b[r() % b.size()] ^= static_cast<std::uint8_t>(1u << (r() % 8)); break;
            case 2: b.push_back(static_cast<std::uint8_t>(r())); break; // longer
            case 3: if (!b.empty()) b.pop_back(); break;                // shorter (prefix)
        }
        // Documented fail-closed rule: an EMPTY digest never matches, even itself.
        FUZZ_CHECK(constant_time_equals(a, b) == (a == b && !a.empty()), T, i,
                   "disagrees with (a == b && non-empty)",
                   std::string(a.begin(), a.end()));
    }
}

// ── 4. storage format v2: round trip, range clamping, corruption ───────────
const std::string KEY = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

void fuzz_storage_v2() {
    const std::string T = "storage_format_v2";
    auto r = fuzz::rng_for(T);
    const int n = std::max(1, fuzz::iterations() / 4);   // each case encodes; keep it quick
    for (int i = 0; i < n; ++i) {
        const uint32_t bs = 64u << (r() % 4);              // 64..512
        const size_t sizes[] = {0, 1, bs - 1u, bs, bs + 1u, static_cast<size_t>(r() % (bs * 5))};
        const size_t size = sizes[r() % 6];
        std::vector<uint8_t> pt(size);
        for (auto& b : pt) b = static_cast<uint8_t>(r() % ((r() & 1) ? 256 : 4));  // mix (in)compressible
        v2::VersionIdentity id{"file-" + std::to_string(i), "20261230_120000.000"};
        v2::Options o;
        o.block_size = bs;
        o.encrypt = r() % 4 != 0;
        o.compress = r() % 2 == 0;
        std::vector<uint8_t> blob;
        auto e = v2::encode(pt, KEY, id, blob, o);
        const std::string label = "size=" + std::to_string(size) + " bs=" + std::to_string(bs);
        FUZZ_CHECK(!e, T, i, "encode failed: " + e.detail, label);
        if (e) continue;
        FUZZ_CHECK(v2::is_v2(blob.data(), blob.size()), T, i, "encoded blob not recognised as v2", label);

        std::vector<uint8_t> back;
        e = v2::decode(blob, KEY, id, back);
        FUZZ_CHECK(!e && back == pt, T, i, "round trip failed", label);

        // Ranges, including out-of-range offsets and lengths.
        const uint64_t total = pt.size();
        const uint64_t offs[] = {0, total ? total - 1 : 0, total, total + 1,
                                 static_cast<uint64_t>(r() % (total + 2)), UINT64_MAX};
        // Lengths stay within what a door can send (int64 >= 0; negative is
        // refused upstream in FileSystem::get_stream). Lengths whose
        // offset+length wraps uint64 are a separate, pinned bug:
        // known_bugs_tests v2_range_length_overflow.
        const uint64_t lens[] = {0, 1, static_cast<uint64_t>(r() % (total + 3)), total + 1,
                                 static_cast<uint64_t>(INT64_MAX) / 2, static_cast<uint64_t>(INT64_MAX)};
        for (uint64_t off : offs) {
            for (uint64_t len : lens) {
                std::vector<uint8_t> got;
                auto re = v2::decode_range(blob, KEY, id, off, len, got);
                const std::string rl = label + " off=" + std::to_string(off) + " len=" + std::to_string(len);
                const bool unsatisfiable = off > total || (off == total && total > 0);
                if (unsatisfiable) {
                    FUZZ_CHECK(re.status == v2::Status::RangeNotSatisfiable, T, i,
                               "out-of-range offset not refused as RangeNotSatisfiable", rl);
                    continue;
                }
                // Expected: [off, min(total, off+len)) with saturating arithmetic; len 0 = to end.
                const uint64_t avail = total - off;
                const uint64_t take = (len == 0 || len > avail) ? avail : len;
                FUZZ_CHECK(!re, T, i, "satisfiable range refused: " + re.detail, rl);
                FUZZ_CHECK(got.size() == take &&
                               std::equal(got.begin(), got.end(), pt.begin() + static_cast<long>(off)),
                           T, i, "range bytes wrong (size " + std::to_string(got.size()) + " want " +
                                     std::to_string(take) + ")", rl);
            }
        }

        // Wrong key, wrong identity: refused, never garbage. (Only meaningful
        // when encrypted / identity-bound.)
        if (o.encrypt) {
            std::vector<uint8_t> out;
            auto we = v2::decode(blob, "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100", id, out);
            FUZZ_CHECK(static_cast<bool>(we), T, i, "decoded under the wrong key", label);
        }
        {
            std::vector<uint8_t> out;
            v2::VersionIdentity other{id.file_uid + "x", id.version_timestamp};
            auto ie = v2::decode(blob, KEY, other, out);
            FUZZ_CHECK(static_cast<bool>(ie), T, i, "decoded under another version's identity", label);
        }
        // Malformed keys: refused, never a crash.
        for (const std::string& badkey : {std::string(), std::string("zz"), std::string(100000, 'f'),
                                          std::string(64, '\0'), KEY.substr(0, 63)}) {
            std::vector<uint8_t> out;
            bool threw = false;
            v2::Error be;
            try { be = v2::decode(blob, badkey, id, out); } catch (...) { threw = true; }
            FUZZ_CHECK(!threw, T, i, "malformed key threw instead of returning an error", fuzz::printable(badkey, 16));
            if (o.encrypt && !threw)
                FUZZ_CHECK(static_cast<bool>(be), T, i, "decoded with a malformed key", fuzz::printable(badkey, 16));
        }

        // Corruption. Encrypted: a flipped byte may only ever yield an error or
        // the ORIGINAL plaintext — never different bytes reported as Ok. (Not
        // "always an error": the footer's 4 reserved bytes and the tag of an
        // empty final block are unread, which changes no output.) Unencrypted
        // v2 carries no MAC, so there only "no crash" is asserted. A
        // truncation must be refused in every mode.
        if (!blob.empty()) {
            std::vector<uint8_t> bad = blob;
            const size_t at = r() % bad.size();
            bad[at] ^= static_cast<uint8_t>(1u + r() % 255);
            std::vector<uint8_t> out;
            auto ce = v2::decode(bad, KEY, id, out);
            if (o.encrypt)
                FUZZ_CHECK(static_cast<bool>(ce) || out == pt, T, i,
                           "flipped byte at " + std::to_string(at) + " returned DIFFERENT plaintext as Ok", label);

            std::vector<uint8_t> cut(blob.begin(), blob.begin() + static_cast<long>(r() % blob.size()));
            auto te = v2::decode(cut, KEY, id, out);
            FUZZ_CHECK(static_cast<bool>(te), T, i, "truncated blob (" + std::to_string(cut.size()) + " of " +
                                                        std::to_string(blob.size()) + ") decoded", label);
        }
    }
    // Pure garbage, including empty and too-short heads.
    for (int i = 0; i < fuzz::iterations(); ++i) {
        std::string g = (i % 3 == 0) ? fuzz::adversarial_string(r) : fuzz::random_bytes(r, r() % 200);
        if (i % 5 == 0) g = std::string("FEV2", 4) + g;      // valid magic, garbage after
        std::vector<uint8_t> blob(g.begin(), g.end()), out;
        auto e = v2::decode(blob, KEY, {"f", "v"}, out);
        FUZZ_CHECK(static_cast<bool>(e), T, i, "garbage decoded as a valid v2 blob", g);
        (void)v2::is_v2(blob.data(), std::min<size_t>(blob.size(), r() % 40));
    }
}

// ── 5. accountability: bytea hex, detail JSON, canonical escaping ──────────
bool is_valid_utf8(const std::string& s) {
    size_t i = 0;
    while (i < s.size()) {
        unsigned char c = s[i];
        size_t len; uint32_t cp;
        if (c < 0x80) { ++i; continue; }
        else if ((c & 0xE0) == 0xC0) { len = 2; cp = c & 0x1F; }
        else if ((c & 0xF0) == 0xE0) { len = 3; cp = c & 0x0F; }
        else if ((c & 0xF8) == 0xF0) { len = 4; cp = c & 0x07; }
        else return false;
        if (i + len > s.size()) return false;
        for (size_t k = 1; k < len; ++k) {
            unsigned char cc = s[i + k];
            if ((cc & 0xC0) != 0x80) return false;
            cp = (cp << 6) | (cc & 0x3F);
        }
        if ((len == 2 && cp < 0x80) || (len == 3 && cp < 0x800) || (len == 4 && cp < 0x10000)) return false;
        if (cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) return false;
        i += len;
    }
    return true;
}

void fuzz_accountability() {
    const std::string T = "accountability";
    auto r = fuzz::rng_for(T);
    const int n = fuzz::iterations();
    for (int i = 0; i < n; ++i) {
        // bytea hex round trip, and garbage never over-produces.
        std::vector<std::uint8_t> bytes(r() % 64);
        for (auto& b : bytes) b = static_cast<std::uint8_t>(r());
        FUZZ_CHECK(parse_bytea_hex(bytea_hex(bytes)) == bytes, T, i, "bytea hex does not round-trip",
                   bytea_hex(bytes));
        const std::string junk = fuzz::mutate(r, bytea_hex(bytes));
        FUZZ_CHECK(parse_bytea_hex(junk).size() <= junk.size() / 2, T, i, "bytea parse over-produced", junk);
        {   // Oracle: optional "\\x" prefix, then whole hex pairs up to the first non-hex.
            std::vector<std::uint8_t> want;
            size_t k = junk.compare(0, 2, "\\x") == 0 ? 2 : 0;
            auto hexv = [](char c) { return std::isxdigit(static_cast<unsigned char>(c)) ?
                                         std::stoi(std::string(1, c), nullptr, 16) : -1; };
            for (; k + 1 < junk.size() && hexv(junk[k]) >= 0 && hexv(junk[k + 1]) >= 0; k += 2)
                want.push_back(static_cast<std::uint8_t>(hexv(junk[k]) * 16 + hexv(junk[k + 1])));
            FUZZ_CHECK(parse_bytea_hex(junk) == want, T, i, "bytea parse disagrees with the oracle", junk);
        }

        // Detail values: canonical JSON is always pure printable ASCII, and a
        // VALID UTF-8 value survives the canonical -> parse round trip.
        std::string v = (r() % 3 == 0) ? fuzz::adversarial_string(r)
                                       : fuzz::random_from(r, "ab\"\\\n\t\x01/\xc3\xa9\xe2\x82\xac\xf0\x9f\x98\x80", r() % 30);
        AccountabilityDetail d;
        d.set("principal_type", v);
        d.set("mask", static_cast<std::int64_t>(fuzz::adversarial_ints()[r() % fuzz::adversarial_ints().size()]));
        d.set("row_removed", r() % 2 == 0);
        const std::string cj = d.canonical_json();
        bool ascii = std::all_of(cj.begin(), cj.end(), [](char c) {
            unsigned char u = static_cast<unsigned char>(c);
            return u >= 0x20 && u < 0x7f;
        });
        FUZZ_CHECK(ascii, T, i, "canonical_json is not printable ASCII", v);
        if (is_valid_utf8(v)) {
            auto rt = detail_from_json(cj);
            FUZZ_CHECK(rt.success && rt.value.canonical_json() == cj, T, i,
                       "canonical detail does not round-trip through detail_from_json", v);
            if (rt.success && v.size() < 1000) {
                auto parsed = nlohmann::json::parse(cj);
                FUZZ_CHECK(parsed["principal_type"].get<std::string>() == v, T, i,
                           "escaped value does not decode to the original", v);
            }
        }

        // detail_from_json on hostile text: never throws; success means every
        // value was a scalar and the result is idempotent.
        std::string text;
        switch (r() % 6) {
            case 0: text = fuzz::adversarial_string(r); break;
            case 1: text = "{\"a\":" + std::string(2000, '[') + std::string(2000, ']') + "}"; break;
            case 2: text = "{\"a\":{\"b\":1}}"; break;
            case 3: text = "{\"a\":1.5}"; break;
            case 4: text = "{\"a\":null}"; break;
            default: text = fuzz::mutate(r, "{\"mask\":7,\"effect\":\"allow\",\"x\":true}"); break;
        }
        bool threw = false;
        Result<AccountabilityDetail> res = Result<AccountabilityDetail>::err("unset");
        try { res = detail_from_json(text); } catch (...) { threw = true; }
        FUZZ_CHECK(!threw, T, i, "detail_from_json threw", text);
        if (!threw && res.success && !text.empty()) {
            auto again = detail_from_json(res.value.canonical_json());
            FUZZ_CHECK(again.success && again.value.canonical_json() == res.value.canonical_json(), T, i,
                       "re-canonicalization not idempotent", text);
            auto j = nlohmann::json::parse(text, nullptr, false);
            if (!j.is_discarded() && j.is_object())
                for (auto it = j.begin(); it != j.end(); ++it)
                    FUZZ_CHECK(!it.value().is_structured() && !it.value().is_null() && !it.value().is_number_float(),
                               T, i, "a non-scalar value was accepted", text);
        }

        // validate_record: an action outside the enumerated set is refused,
        // whatever its spelling.
        AccountabilityRecord rec;
        rec.ctx.actor = (r() % 5 == 0) ? std::string() : "alice";
        rec.action = fuzz::mutate(r, accountability_action::kAclGrant);
        rec.category = AccountabilityCategory::Authorization;
        auto vr = validate_record(rec);
        const bool known = rec.action == accountability_action::kAclGrant ||
                           rec.action == accountability_action::kAclRevoke ||
                           rec.action == accountability_action::kAclGrantSubtree ||
                           rec.action == accountability_action::kAclRevokeSubtree ||
                           rec.action == accountability_action::kRoleCreate ||
                           rec.action == accountability_action::kRoleDelete ||
                           rec.action == accountability_action::kRoleAssign ||
                           rec.action == accountability_action::kRoleRemove;
        if (rec.ctx.actor.empty() || !known)
            FUZZ_CHECK(!vr.success, T, i, "an unnamed actor or out-of-scope action was accepted", rec.action);
    }
}

// ── 6. the non-versioned sidecar name rule ─────────────────────────────────
// Independent oracle (no regex): exactly "audience.csv" or
// "audience-" + canonical 8-4-4-4-12 hex UUID + ".csv".
bool sidecar_oracle(const std::string& s) {
    if (s == "audience.csv") return true;
    const std::string pre = "audience-", suf = ".csv";
    if (s.size() != pre.size() + 36 + suf.size()) return false;
    if (s.compare(0, pre.size(), pre) != 0 || s.compare(s.size() - 4, 4, suf) != 0) return false;
    const std::string u = s.substr(pre.size(), 36);
    for (size_t k = 0; k < 36; ++k) {
        const bool dash = k == 8 || k == 13 || k == 18 || k == 23;
        if (dash ? u[k] != '-' : !std::isxdigit(static_cast<unsigned char>(u[k]))) return false;
    }
    return true;
}

void fuzz_sidecar_names() {
    const std::string T = "is_unversioned_sidecar_name";
    auto r = fuzz::rng_for(T);
    const std::vector<std::string> seeds = {
        "audience.csv", "audience-3f1c2b7e-9a4d-4c55-8e21-0b6f3a9d7c12.csv", "Audience.csv",
        "audience-3F1C2B7E-9A4D-4C55-8E21-0B6F3A9D7C12.csv", "../audience.csv", "audience.csv/",
    };
    const int n = fuzz::iterations();
    for (int i = 0; i < n; ++i) {
        std::string name = fuzz::mutate(r, seeds[r() % seeds.size()]);
        if (r() % 6 == 0) {   // a random well-formed UUID name, so true cases are common too
            const std::string hex = "0123456789abcdefABCDEF";
            name = "audience-" + fuzz::random_from(r, hex, 8) + "-" + fuzz::random_from(r, hex, 4) + "-" +
                   fuzz::random_from(r, hex, 4) + "-" + fuzz::random_from(r, hex, 4) + "-" +
                   fuzz::random_from(r, hex, 12) + ".csv";
        }
        FUZZ_CHECK(FileSystem::is_unversioned_sidecar_name(name) == sidecar_oracle(name), T, i,
                   "sidecar rule disagrees with the oracle", name);
    }
}

// ── 7. version id suffixes and newest_version ───────────────────────────────
void fuzz_version_ids() {
    const std::string T = "version_id";
    auto r = fuzz::rng_for(T);
    const int n = fuzz::iterations();
    for (int i = 0; i < n; ++i) {
        char base[32], next[32];
        const int ms = static_cast<int>(r() % 999);
        std::snprintf(base, sizeof base, "2026%02d%02d_%02d%02d%02d.%03d", 1 + static_cast<int>(r() % 12),
                      1 + static_cast<int>(r() % 28), static_cast<int>(r() % 24), static_cast<int>(r() % 60),
                      static_cast<int>(r() % 60), ms);
        std::snprintf(next, sizeof next, "%.16s%03d", base, ms + 1);
        // Every claimable id sorts in claim order and between its bare
        // timestamp and the next millisecond (version_id.h).
        for (int k = 0; k < version_id::kMaxSuffix; ++k) {
            const std::string a = version_id::with_suffix(base, k), b = version_id::with_suffix(base, k + 1);
            FUZZ_CHECK(a < b, T, i, "suffix " + std::to_string(k) + " does not sort before " + std::to_string(k + 1), a);
            FUZZ_CHECK(b < std::string(next), T, i, "suffixed id sorts after the next millisecond", b);
        }
        FUZZ_CHECK(version_id::with_suffix(base, 0) == base, T, i, "suffix 0 is not the bare timestamp", base);
        // Out of range: the documented reason the suffix stops at 9.
        FUZZ_CHECK(version_id::with_suffix(base, 10) < version_id::with_suffix(base, 9), T, i,
                   "the -10 ordering hazard version_id.h documents has changed; revisit kMaxSuffix", base);

        // newest_version is the FRONT of a newest-first list, for any list.
        std::vector<std::string> list(r() % 5);
        for (auto& v : list) v = fuzz::mutate(r, base);
        const std::string got = FileSystem::newest_version(list);
        FUZZ_CHECK(list.empty() ? got.empty() : got == list.front(), T, i, "newest_version is not front()",
                   list.empty() ? std::string("<empty>") : list.front());
    }
}

// ── 8. compression policy ──────────────────────────────────────────────────
void fuzz_compression_policy() {
    const std::string T = "compression_policy";
    auto r = fuzz::rng_for(T);
    const std::vector<std::string> sigs = {
        std::string("\x1f\x8b\x08", 3), std::string("PK\x03\x04", 4), std::string("\x89PNG\r\n\x1a\n", 8),
        std::string("\xff\xd8\xff", 3), std::string("%PDF-1.7", 8), std::string("\x28\xb5\x2f\xfd", 4),
    };
    const int n = fuzz::iterations();
    for (int i = 0; i < n; ++i) {
        std::string head;
        switch (r() % 4) {
            case 0: head = fuzz::adversarial_string(r); break;
            case 1: head = sigs[r() % sigs.size()] + fuzz::random_bytes(r, r() % 100); break;
            case 2: head = fuzz::random_bytes(r, r() % 300); break;
            default: head = std::string(r() % 5000, static_cast<char>('a' + r() % 3)); break;
        }
        const auto* p = reinterpret_cast<const uint8_t*>(head.data());
        // A prefix may be any length, including shorter than every signature.
        const size_t cut = head.empty() ? 0 : r() % (head.size() + 1);
        const bool known = looks_already_compressed(p, cut);
        FUZZ_CHECK(known == !matched_signature(p, cut).empty(), T, i,
                   "looks_already_compressed disagrees with matched_signature", head.substr(0, cut));
        CompressionPolicyConfig cfg;
        cfg.enabled = r() % 5 != 0;
        const auto d = decide_compression(p, cut, cfg);
        if (cut == 0)
            FUZZ_CHECK(d.reason == CompressionDecisionReason::NoData || d.reason == CompressionDecisionReason::Disabled,
                       T, i, std::string("empty payload decided as ") + d.reason_name(), head);
        if (!cfg.enabled && cut > 0)
            FUZZ_CHECK(!d.compress && d.reason == CompressionDecisionReason::Disabled, T, i,
                       std::string("disabled policy still decided ") + d.reason_name(), head);
        if (cfg.enabled && cut > 0 && known)
            FUZZ_CHECK(!d.compress && d.reason == CompressionDecisionReason::KnownCompressed, T, i,
                       std::string("known-compressed signature decided ") + d.reason_name(), head.substr(0, cut));
        if (d.reason == CompressionDecisionReason::MeasuredGood || d.reason == CompressionDecisionReason::MeasuredPoor) {
            FUZZ_CHECK(d.sample_ratio >= 0.0 && std::isfinite(d.sample_ratio), T, i, "trial ratio out of range", head);
            FUZZ_CHECK(d.compress == (d.reason == CompressionDecisionReason::MeasuredGood), T, i,
                       "measured decision contradicts its reason", head);
            FUZZ_CHECK(d.compress == ((1.0 - d.sample_ratio) >= cfg.min_gain), T, i,
                       "decision contradicts the 10% minimum-gain rule", head.substr(0, 64));
        }
    }
}

// ── 9. hex / base64 helpers ────────────────────────────────────────────────
void fuzz_hex_base64() {
    const std::string T = "crypto_utils_hex_base64";
    auto r = fuzz::rng_for(T);
    const int n = fuzz::iterations();
    for (int i = 0; i < n; ++i) {
        std::vector<uint8_t> bytes(r() % 64);
        for (auto& b : bytes) b = static_cast<uint8_t>(r());
        const std::string hex = CryptoUtils::bytes_to_hex_string(bytes);
        FUZZ_CHECK(hex.size() == bytes.size() * 2, T, i, "hex length", hex);
        FUZZ_CHECK(CryptoUtils::hex_string_to_bytes(hex) == bytes, T, i, "hex does not round-trip", hex);
        // Hostile input: no crash, and never more bytes than input/2 (+1 for
        // an odd trailing nibble) or input*3/4 (+3) for base64.
        const std::string junk = (r() % 2) ? fuzz::mutate(r, hex) : fuzz::adversarial_string(r);
        bool threw = false;
        size_t hn = 0, bn = 0;
        try { hn = CryptoUtils::hex_string_to_bytes(junk).size(); } catch (const std::exception&) { threw = true; }
        try { bn = CryptoUtils::base64_decode(junk).size(); } catch (const std::exception&) { threw = true; }
        (void)threw;   // a std::exception is an acceptable refusal; a crash is not
        FUZZ_CHECK(hn <= junk.size() / 2 + 1, T, i, "hex decode over-produced", junk);
        FUZZ_CHECK(bn <= junk.size() * 3 / 4 + 3, T, i, "base64 decode over-produced", junk);
    }
}

}  // namespace

// ── 10. the tenant-name rule (decision 1, 2026-12-30) ───────────────────────
// Oracle: ASCII-lower-case the input; it is a tenant name iff the result is
// non-empty and only [a-z0-9_]. check_request_tenants applies that to the
// auth context's tenant and to a top-level `tenant` field, lower-casing a case
// variant in place and refusing anything else; empty stays empty.
std::string tenant_oracle(const std::string& in) {
    std::string l = in;
    for (char& c : l) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + 32);
    if (l.empty()) return "";
    for (char c : l) if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_')) return "";
    return l;
}

void fuzz_tenant_names() {
    const std::string T = "tenant_name";
    auto r = fuzz::rng_for(T);
    const std::vector<std::string> seeds = {"acme", "ACME", "acme_2", "acme-drive", "x,ou=other", "../acme",
                                            "acme.", "default", "a b", std::string("a\0b", 3), "caf\xc3\xa9"};
    const int n = fuzz::iterations();
    for (int i = 0; i < n; ++i) {
        std::string in;
        switch (r() % 4) {
            case 0: in = fuzz::mutate(r, seeds[r() % seeds.size()]); break;
            case 1: in = fuzz::random_bytes(r, r() % 12); break;                       // every byte 0..255
            case 2: in = fuzz::random_from(r, "abcxyzABCXYZ019_", 1 + r() % 10); break; // valid-ish
            default: in = fuzz::adversarial_string(r); break;                          // 100k, NUL, UTF-8...
        }
        const std::string want = tenant_oracle(in);
        FUZZ_CHECK(normalize_tenant_name(in) == want, T, i, "normalize_tenant_name disagrees with the oracle", in);
        FUZZ_CHECK(is_valid_tenant_name(in) == (!in.empty() && want == in), T, i,
                   "is_valid_tenant_name accepts a non-stored form", in);

        fileengine_rpc::MakeDirectoryRequest md;
        md.mutable_auth()->set_tenant(in);
        md.mutable_auth()->set_user("alice");
        const grpc::Status st = check_request_tenants(md);
        if (in.empty() || !want.empty()) {
            FUZZ_CHECK(st.ok(), T, i, "a valid (or empty) auth tenant was refused", in);
            FUZZ_CHECK(md.auth().tenant() == want, T, i, "the auth tenant was not stored lower-cased", in);
        } else {
            FUZZ_CHECK(st.error_code() == grpc::StatusCode::INVALID_ARGUMENT, T, i,
                       "a non-name auth tenant was not refused", in);
        }
        FUZZ_CHECK(md.auth().user() == "alice", T, i, "the check touched another field", in);

        // A top-level tenant field as well as the auth one (TenantStateRequest).
        fileengine_rpc::TenantStateRequest ts;
        ts.set_tenant(in);
        ts.mutable_auth()->set_tenant("acme");
        const grpc::Status st2 = check_request_tenants(ts);
        FUZZ_CHECK(st2.ok() == (in.empty() || !want.empty()), T, i, "top-level tenant field verdict is wrong", in);
        if (st2.ok()) FUZZ_CHECK(ts.tenant() == want, T, i, "top-level tenant not lower-cased", in);
    }
    // Fixed cases the property must include.
    fileengine_rpc::TenantStateRequest ok;
    ok.set_tenant("ACME");
    ok.mutable_auth()->set_tenant("x,ou=other");
    FUZZ_CHECK(check_request_tenants(ok).error_code() == grpc::StatusCode::INVALID_ARGUMENT, T, -1,
               "a bad auth tenant behind a good top-level one was accepted", "x,ou=other");
    fileengine_rpc::GetFileRequest none;   // no auth set at all: nothing to check
    FUZZ_CHECK(check_request_tenants(none).ok(), T, -1, "a request without an auth context was refused", "");
}

int main() {
    std::cout << "fuzz_parsers_tests (FUZZ_SEED=" << fuzz::seed() << ", FUZZ_ITERATIONS="
              << fuzz::iterations() << ")\n";
    fuzz_parse_service_token();
    fuzz_capabilities();
    fuzz_constant_time_equals();
    fuzz_storage_v2();
    fuzz_accountability();
    fuzz_sidecar_names();
    fuzz_version_ids();
    fuzz_compression_policy();
    fuzz_hex_base64();
    fuzz_tenant_names();
    return fuzz::report("fuzz_parsers_tests");
}
