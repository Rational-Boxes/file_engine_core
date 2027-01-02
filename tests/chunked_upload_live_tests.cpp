// Chunked, resumable uploads — live against Postgres and local storage.
// design_documents/PROPOSAL_chunked_uploads.md §11 (core).
//
// Skips (exit 77) when no database is reachable, like the other *_live_tests.
// Block size is the real 1 MiB and the part size the smallest the core allows
// (1 MiB here, lowered from the 8 MiB client minimum through UploadLimits), so
// multi-part and remainder cases stay a few megabytes.

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <set>
#include <string>
#include <thread>
#include <unistd.h>
#include <vector>

#include "fileengine/acl_manager.h"
#include "fileengine/chunked_upload.h"
#include "fileengine/database.h"
#include "fileengine/filesystem.h"
#include "fileengine/storage_format_v2.h"
#include "fileengine/tenant_manager.h"
#include "fileengine/utils.h"

#include <openssl/sha.h>

using namespace fileengine;

static int g_checks = 0;
static int g_failures = 0;

static void check(bool cond, const std::string& what) {
    ++g_checks;
    if (!cond) {
        ++g_failures;
        std::cerr << "  FAIL: " << what << std::endl;
    }
}

template <typename T>
static void check_code(const UploadResult<T>& r, UploadError want, const std::string& what) {
    ++g_checks;
    if (r.code != want) {
        ++g_failures;
        std::cerr << "  FAIL: " << what << " — expected " << upload_error_name(want) << ", got "
                  << upload_error_name(r.code) << " (" << r.error << ")" << std::endl;
    }
}

static std::string env_or(const char* key, const std::string& dflt) {
    const char* v = std::getenv(key);
    return (v && *v) ? std::string(v) : dflt;
}

static const std::string ADMIN = "upload-admin";
static const std::vector<std::string> ADMIN_ROLES = {"tenant_admin"};
static constexpr uint64_t MiB = 1ull << 20;

static std::vector<uint8_t> noise(size_t n, uint64_t seed) {
    std::vector<uint8_t> v(n);
    uint64_t x = seed | 1;
    for (auto& b : v) {
        x ^= x << 13; x ^= x >> 7; x ^= x << 17;
        b = static_cast<uint8_t>(x);
    }
    return v;
}

static std::string sha256_hex(const uint8_t* p, size_t n) {
    unsigned char d[SHA256_DIGEST_LENGTH];
    SHA256(p, n, d);
    static const char* hx = "0123456789abcdef";
    std::string s;
    for (unsigned char c : d) { s.push_back(hx[c >> 4]); s.push_back(hx[c & 15]); }
    return s;
}

struct Fixture {
    std::shared_ptr<Database> db;
    std::shared_ptr<TenantManager> tm;
    std::unique_ptr<FileSystem> fs;
    TenantConfig cfg;
    std::string tenant;
    std::string root;
    std::string folder;   // a working folder under the tenant root
};

static UploadLimits test_limits() {
    UploadLimits l;
    l.part_size = MiB;
    l.min_part_size = MiB;
    l.max_part_size = 8 * MiB;
    l.max_file_bytes = 64 * MiB;
    l.max_inflight_bytes_per_user = 256 * MiB;
    l.max_open_sessions_per_user = 50;
    l.disk_floor_bytes = 0;       // the floor is exercised explicitly below
    l.disk_floor_fraction = 0.0;
    return l;
}

static bool make_fs(Fixture& f) {
    f.fs = std::make_unique<FileSystem>(f.tm);
    f.fs->set_acl_manager(std::make_shared<AclManager>(f.db));
    f.fs->set_upload_limits(test_limits());
    return true;
}

static bool make_fixture(Fixture& f, bool encrypt, const std::string& suffix) {
    TenantConfig& cfg = f.cfg;
    cfg.db_host = env_or("FILEENGINE_PG_HOST", env_or("FE_TEST_PG_HOST", "localhost"));
    cfg.db_port = std::stoi(env_or("FILEENGINE_PG_PORT", env_or("FE_TEST_PG_PORT", "5434")));
    cfg.db_name = env_or("FILEENGINE_PG_DATABASE", env_or("FE_TEST_PG_DB", "fileengine"));
    cfg.db_user = env_or("FILEENGINE_PG_USER", env_or("FE_TEST_PG_USER", "postgres"));
    cfg.db_password = env_or("FILEENGINE_PG_PASSWORD", env_or("FE_TEST_PG_PASSWORD", "postgres"));
    f.root = "/tmp/fe_chunked_" + std::to_string(::getpid()) + "_" + suffix;
    cfg.storage_base_path = f.root;
    cfg.s3_endpoint = cfg.s3_region = cfg.s3_bucket = cfg.s3_access_key = cfg.s3_secret_key = "";
    cfg.s3_path_style = true;
    cfg.encrypt_data = encrypt;
    cfg.compress_data = true;           // uploads must still never compress (D1)
    cfg.storage_write_format = 2;
    cfg.storage_selective_compression = true;
    cfg.encryption_key = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

    f.tenant = "chk_" + std::to_string(::getpid()) + "_" + suffix;
    f.db = std::make_shared<Database>(cfg.db_host, cfg.db_port, cfg.db_name, cfg.db_user,
                                      cfg.db_password, /*pool_size=*/8);
    if (!f.db->connect()) return false;
    if (!f.db->create_schema().success) return false;
    f.tm = std::make_shared<TenantManager>(cfg, f.db);
    if (!f.tm->initialize_tenant(f.tenant)) return false;
    make_fs(f);
    auto d = f.fs->mkdir("", "work", ADMIN, ADMIN_ROLES, 0755, f.tenant);
    if (!d.success) { std::cerr << "mkdir: " << d.error << std::endl; return false; }
    f.folder = d.value;
    return true;
}

static void destroy_fixture(Fixture& f) {
    f.fs.reset();
    f.tm.reset();
    std::error_code ec;
    std::filesystem::remove_all(f.root, ec);
}

// Upload every part of `data` in `order` (all parts when empty).
static bool send_parts(FileSystem& fs, const UploadSession& s, const std::vector<uint8_t>& data,
                       const std::string& user, const std::string& tenant,
                       std::vector<uint32_t> order = {}) {
    if (order.empty()) for (uint32_t i = 0; i < s.part_count(); ++i) order.push_back(i);
    for (uint32_t n : order) {
        const uint64_t off = static_cast<uint64_t>(n) * s.part_size;
        const uint64_t len = s.part_length(n);
        // Feed it in awkward 100 KiB pieces: the door's chunking must not matter.
        uint64_t pos = 0;
        auto next = [&](std::vector<uint8_t>& out) -> bool {
            out.clear();
            if (pos >= len) return false;
            const uint64_t take = std::min<uint64_t>(100 * 1024, len - pos);
            out.assign(data.begin() + off + pos, data.begin() + off + pos + take);
            pos += take;
            return true;
        };
        auto r = fs.upload_part(s.id, n, next, "", user, tenant);
        if (!r.ok()) {
            std::cerr << "  part " << n << ": " << upload_error_name(r.code) << " " << r.error << std::endl;
            return false;
        }
    }
    return true;
}

static std::vector<uint8_t> read_back(FileSystem& fs, const std::string& uid, const std::string& tenant) {
    std::vector<uint8_t> out;
    fs.get_stream(uid, [&](const uint8_t* p, size_t n) { out.insert(out.end(), p, p + n); return true; },
                  ADMIN, ADMIN_ROLES, tenant);
    return out;
}

static bool listed(FileSystem& fs, const std::string& dir, const std::string& name, const std::string& tenant) {
    auto l = fs.listdir(dir, ADMIN, ADMIN_ROLES, tenant);
    if (!l.success) return false;
    for (const auto& e : l.value) if (e.name == name) return true;
    return false;
}

// ---------------------------------------------------------------------------

static void test_new_file_roundtrip(Fixture& f) {
    std::cout << "new file: sizes across part/block boundaries, parts out of order..." << std::endl;
    int i = 0;
    for (uint64_t n : {uint64_t(0), uint64_t(1), MiB - 1, MiB, MiB + 1, 3 * MiB + 123}) {
        const std::string name = "new-" + std::to_string(i++) + ".bin";
        auto data = noise(n, n + 7);
        CreateUploadRequest req;
        req.parent_uid = f.folder;
        req.name = name;
        req.size = n;
        auto c = f.fs->create_upload(req, ADMIN, ADMIN_ROLES, f.tenant);
        check_code(c, UploadError::None, "create " + name);
        if (!c.ok()) continue;
        check(c.value.create_file, "a new file is created at commit");
        check(c.value.part_size == MiB && c.value.block_size == v2::kDefaultBlockSize,
              "server part size and v2 block size");
        check(c.value.part_count() == (n == 0 ? 1u : static_cast<uint32_t>((n + MiB - 1) / MiB)),
              "part count");

        std::vector<uint32_t> order;
        for (uint32_t p = c.value.part_count(); p-- > 0;) order.push_back(p);
        check(send_parts(*f.fs, c.value, data, ADMIN, f.tenant, order), "parts accepted");
        check(!listed(*f.fs, f.folder, name, f.tenant), "nothing is listed before commit");

        auto done = f.fs->complete_upload(c.value.id, {}, ADMIN, ADMIN_ROLES, f.tenant);
        check_code(done, UploadError::None, "complete " + name);
        if (!done.ok()) continue;
        check(done.value.created && !done.value.reencoded, "created in place");
        check(done.value.file_uid == c.value.file_uid, "the uid chosen at create is the file's uid");
        check(done.value.version == c.value.version_timestamp, "the version reserved at create");
        check(listed(*f.fs, f.folder, name, f.tenant), "listed after commit");
        check(read_back(*f.fs, done.value.file_uid, f.tenant) == data, "bytes identical (" + name + ")");
        auto st = f.fs->stat(done.value.file_uid, ADMIN, ADMIN_ROLES, f.tenant);
        check(st.success && st.value.size == static_cast<int64_t>(n), "stat size");
        auto vers = f.fs->list_versions(done.value.file_uid, ADMIN, ADMIN_ROLES, f.tenant);
        check(vers.success && vers.value.size() == 1, "exactly one version");
        check(!std::filesystem::exists(c.value.storage_path + ".upload"), "upload file renamed away");
        check(f.fs->get_upload(c.value.id, ADMIN, f.tenant).code == UploadError::NotFound,
              "the session is gone after commit");
    }
}

static void test_multi_block_parts(Fixture& f) {
    std::cout << "parts of several blocks each (the production shape: 64 MiB parts of 1 MiB blocks)..." << std::endl;
    // Every other test here uses 1-block parts. A part that spans several
    // blocks exercises the in-part block loop — where a reused seal buffer
    // once wrote each block's predecessor into its slot.
    auto data = noise(7 * MiB + 4321, 99);
    CreateUploadRequest req;
    req.parent_uid = f.folder; req.name = "multi-block.bin"; req.size = data.size(); req.part_size = 3 * MiB;
    auto c = f.fs->create_upload(req, ADMIN, ADMIN_ROLES, f.tenant);
    check_code(c, UploadError::None, "create with 3 MiB parts");
    if (!c.ok()) return;
    check(c.value.part_size == 3 * MiB && c.value.part_count() == 3, "three parts of three blocks");
    check(send_parts(*f.fs, c.value, data, ADMIN, f.tenant, {2, 0, 1}), "parts");
    auto done = f.fs->complete_upload(c.value.id, {}, ADMIN, ADMIN_ROLES, f.tenant);
    check_code(done, UploadError::None, "complete");
    check(done.ok() && read_back(*f.fs, done.value.file_uid, f.tenant) == data, "exact content");
    check(f.fs->wait_for_upload_hashes(10000), "the verification pass drains");
    auto h = f.fs->version_content_sha256(done.value.file_uid, done.value.version, f.tenant);
    check(h.success && h.value == sha256_hex(data.data(), data.size()),
          "the full verification pass succeeds and stores the hash");
}

static void test_stored_as_v2_uncompressed(Fixture& f) {
    std::cout << "stored blob: ordinary v2, uncompressed, uniform (D1)..." << std::endl;
    auto data = std::vector<uint8_t>(2 * MiB + 5, 'a');     // highly compressible on purpose
    CreateUploadRequest req;
    req.parent_uid = f.folder; req.name = "compressible.txt"; req.size = data.size();
    auto c = f.fs->create_upload(req, ADMIN, ADMIN_ROLES, f.tenant);
    check_code(c, UploadError::None, "create");
    if (!c.ok()) return;
    check(send_parts(*f.fs, c.value, data, ADMIN, f.tenant), "parts");
    auto done = f.fs->complete_upload(c.value.id, {}, ADMIN, ADMIN_ROLES, f.tenant);
    check_code(done, UploadError::None, "complete");
    std::error_code ec;
    const auto sz = std::filesystem::file_size(c.value.storage_path, ec);
    check(!ec && sz > data.size(), "stored larger than the plaintext: nothing was compressed");
    check(read_back(*f.fs, c.value.file_uid, f.tenant) == data, "reads back");
}

static void test_existing_file_and_if_match(Fixture& f) {
    std::cout << "existing file: new version; if_match holds, then is lost..." << std::endl;
    auto t = f.fs->touch(f.folder, "existing.bin", ADMIN, ADMIN_ROLES, f.tenant);
    check(t.success, "touch");
    const std::string uid = t.value;
    check(f.fs->put(uid, noise(1000, 1), ADMIN, ADMIN_ROLES, f.tenant).success, "first version");
    auto v1 = f.fs->list_versions(uid, ADMIN, ADMIN_ROLES, f.tenant);
    std::string head = v1.value.empty() ? "" : v1.value.front();
    for (const auto& v : v1.value) head = std::max(head, v);

    // Held: nobody wrote meanwhile.
    auto data = noise(2 * MiB + 10, 2);
    CreateUploadRequest req;
    req.target_file_uid = uid; req.size = data.size(); req.if_match = head;
    auto c = f.fs->create_upload(req, ADMIN, ADMIN_ROLES, f.tenant);
    check_code(c, UploadError::None, "create for an existing file");
    if (!c.ok()) return;
    check(!c.value.create_file && c.value.file_uid == uid, "targets the file");
    check(send_parts(*f.fs, c.value, data, ADMIN, f.tenant), "parts");
    auto done = f.fs->complete_upload(c.value.id, {}, ADMIN, ADMIN_ROLES, f.tenant);
    check_code(done, UploadError::None, "complete with if_match held");
    check(read_back(*f.fs, uid, f.tenant) == data, "the new version is current");

    // Lost: another write lands between create and complete.
    auto data2 = noise(MiB + 3, 3);
    req.if_match = done.value.version;
    req.size = data2.size();
    auto c2 = f.fs->create_upload(req, ADMIN, ADMIN_ROLES, f.tenant);
    check_code(c2, UploadError::None, "create 2");
    if (!c2.ok()) return;
    check(send_parts(*f.fs, c2.value, data2, ADMIN, f.tenant), "parts 2");
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
    check(f.fs->put(uid, noise(50, 4), ADMIN, ADMIN_ROLES, f.tenant).success, "interleaved write");
    auto lost = f.fs->complete_upload(c2.value.id, {}, ADMIN, ADMIN_ROLES, f.tenant);
    check_code(lost, UploadError::HeadMoved, "if_match lost");
    auto still = f.fs->get_upload(c2.value.id, ADMIN, f.tenant);
    check_code(still, UploadError::None, "the session survives a lost if_match");
    check(still.ok() && still.value.session.state == "open" && still.value.parts.size() == 2,
          "its parts are kept for a retry");
    CompleteUploadOptions force;
    force.ignore_if_match = true;
    auto forced = f.fs->complete_upload(c2.value.id, force, ADMIN, ADMIN_ROLES, f.tenant);
    check_code(forced, UploadError::None, "an explicit retry past if_match commits");
    // It started before the interleaved write, so it is a BACK version
    // (write-start time is authoritative): the interleaved write stays current.
    auto cur = read_back(*f.fs, uid, f.tenant);
    check(cur == noise(50, 4), "the later-started write stays current");
    auto vs = f.fs->list_versions(uid, ADMIN, ADMIN_ROLES, f.tenant);
    check(vs.success && vs.value.size() == 4, "four versions");
}

static void test_name_resolution(Fixture& f) {
    std::cout << "names: existing at create -> that file; appearing mid-upload -> clash or re-encode..." << std::endl;
    // Exists at create, replace (default): the session targets the existing file.
    auto t = f.fs->touch(f.folder, "named.bin", ADMIN, ADMIN_ROLES, f.tenant);
    check(f.fs->put(t.value, noise(10, 9), ADMIN, ADMIN_ROLES, f.tenant).success, "seed");
    CreateUploadRequest req;
    req.parent_uid = f.folder; req.name = "named.bin"; req.size = 10;
    auto c = f.fs->create_upload(req, ADMIN, ADMIN_ROLES, f.tenant);
    check_code(c, UploadError::None, "create onto an existing name");
    check(c.ok() && !c.value.create_file && c.value.file_uid == t.value, "resolved to the existing file");
    if (c.ok()) f.fs->abort_upload(c.value.id, ADMIN, f.tenant);
    // Exists at create, replace=false: refused up front.
    req.replace = false;
    check_code(f.fs->create_upload(req, ADMIN, ADMIN_ROLES, f.tenant), UploadError::NameClash,
               "replace=false refuses an existing name at create");

    // Appears during the upload.
    auto data = noise(MiB + 77, 10);
    CreateUploadRequest r2;
    r2.parent_uid = f.folder; r2.name = "late.bin"; r2.size = data.size();
    auto c2 = f.fs->create_upload(r2, ADMIN, ADMIN_ROLES, f.tenant);
    check_code(c2, UploadError::None, "create late.bin");
    if (!c2.ok()) return;
    check(send_parts(*f.fs, c2.value, data, ADMIN, f.tenant), "parts");
    auto other = f.fs->touch(f.folder, "late.bin", ADMIN, ADMIN_ROLES, f.tenant);
    check(other.success && f.fs->put(other.value, noise(5, 11), ADMIN, ADMIN_ROLES, f.tenant).success,
          "a same-named file appears");
    CompleteUploadOptions no_replace;
    no_replace.replace = false;
    check_code(f.fs->complete_upload(c2.value.id, no_replace, ADMIN, ADMIN_ROLES, f.tenant),
               UploadError::NameClash, "commit refuses the clash without replace");
    auto rep = f.fs->complete_upload(c2.value.id, {}, ADMIN, ADMIN_ROLES, f.tenant);
    check_code(rep, UploadError::None, "commit with replace");
    check(rep.ok() && rep.value.file_uid == other.value && rep.value.reencoded && !rep.value.created,
          "re-encoded into the file that appeared");
    check(read_back(*f.fs, other.value, f.tenant) == data, "the upload is its current content");
    check(!std::filesystem::exists(c2.value.storage_path + ".upload") &&
          !std::filesystem::exists(c2.value.storage_path),
          "the orphaned blob and its claim are removed");
}

static void test_part_validation(Fixture& f) {
    std::cout << "parts: wrong lengths, bad indices, hash mismatch, missing parts..." << std::endl;
    auto data = noise(2 * MiB + 100, 20);
    CreateUploadRequest req;
    req.parent_uid = f.folder; req.name = "validate.bin"; req.size = data.size();
    auto c = f.fs->create_upload(req, ADMIN, ADMIN_ROLES, f.tenant);
    check_code(c, UploadError::None, "create");
    if (!c.ok()) return;
    const auto& s = c.value;
    auto feed = [](std::vector<uint8_t> bytes) {
        auto done = std::make_shared<bool>(false);
        return [bytes, done](std::vector<uint8_t>& out) {
            if (*done) { out.clear(); return false; }
            out = bytes; *done = true; return true;
        };
    };
    check_code(f.fs->upload_part(s.id, 0, feed(std::vector<uint8_t>(MiB - 1, 1)), "", ADMIN, f.tenant),
               UploadError::BadRequest, "a short middle part");
    check_code(f.fs->upload_part(s.id, 0, feed(std::vector<uint8_t>(MiB + 1, 1)), "", ADMIN, f.tenant),
               UploadError::BadRequest, "a long middle part (refused mid-stream)");
    check_code(f.fs->upload_part(s.id, 2, feed(std::vector<uint8_t>(101, 1)), "", ADMIN, f.tenant),
               UploadError::BadRequest, "a long final part");
    check_code(f.fs->upload_part(s.id, 3, feed(std::vector<uint8_t>(1, 1)), "", ADMIN, f.tenant),
               UploadError::BadRequest, "an index past the end");
    std::vector<uint8_t> p1(data.begin() + MiB, data.begin() + 2 * MiB);
    check_code(f.fs->upload_part(s.id, 1, feed(p1), std::string(64, '0'), ADMIN, f.tenant),
               UploadError::BadRequest, "a declared part hash that does not match");
    auto good = f.fs->upload_part(s.id, 1, feed(p1), sha256_hex(p1.data(), p1.size()), ADMIN, f.tenant);
    check_code(good, UploadError::None, "a matching part hash");
    check(good.ok() && good.value.sha256 == sha256_hex(p1.data(), p1.size()), "the part's hash is returned");
    auto st = f.fs->get_upload(s.id, ADMIN, f.tenant);
    check(st.ok() && st.value.parts.size() == 1 && st.value.parts[0].n == 1,
          "failed parts were not recorded");
    check(st.ok() && st.value.session.bytes_received == MiB, "bytes received");
    auto missing = f.fs->complete_upload(s.id, {}, ADMIN, ADMIN_ROLES, f.tenant);
    check_code(missing, UploadError::Conflict, "complete with parts missing");
    check(missing.error.find("0") != std::string::npos && missing.error.find("2") != std::string::npos,
          "names the missing parts");
    // Re-PUT of a part replaces it (idempotent retries), and the result is exact.
    check(send_parts(*f.fs, s, data, ADMIN, f.tenant, {0, 2, 1}), "all parts, part 1 again");
    auto done = f.fs->complete_upload(s.id, {}, ADMIN, ADMIN_ROLES, f.tenant);
    check_code(done, UploadError::None, "complete");
    check(done.ok() && read_back(*f.fs, done.value.file_uid, f.tenant) == data, "exact content");
}

static void test_ownership(Fixture& f) {
    std::cout << "ownership: another user or tenant sees nothing..." << std::endl;
    CreateUploadRequest req;
    req.parent_uid = f.folder; req.name = "mine.bin"; req.size = 10;
    auto c = f.fs->create_upload(req, ADMIN, ADMIN_ROLES, f.tenant);
    check_code(c, UploadError::None, "create");
    if (!c.ok()) return;
    auto one = [](std::vector<uint8_t>& out) { static int k = 0; out.assign(10, 1); return (k++ % 2) == 0; };
    check_code(f.fs->get_upload(c.value.id, "someone-else", f.tenant), UploadError::NotFound, "get");
    check_code(f.fs->upload_part(c.value.id, 0, one, "", "someone-else", f.tenant), UploadError::NotFound, "part");
    check_code(f.fs->complete_upload(c.value.id, {}, "someone-else", ADMIN_ROLES, f.tenant),
               UploadError::NotFound, "complete, even as an admin of the tenant");
    check_code(f.fs->abort_upload(c.value.id, "someone-else", f.tenant), UploadError::NotFound, "abort");
    check_code(f.fs->get_upload(c.value.id, ADMIN, "default"), UploadError::NotFound, "another tenant");
    check_code(f.fs->get_upload("not-a-session", ADMIN, f.tenant), UploadError::NotFound, "unknown id");
    check_code(f.fs->abort_upload(c.value.id, ADMIN, f.tenant), UploadError::None, "the owner aborts");
}

static void test_permissions(Fixture& f) {
    std::cout << "permissions: WRITE at create, and again at commit..." << std::endl;
    CreateUploadRequest req;
    req.parent_uid = f.folder; req.name = "perm.bin"; req.size = 10;
    check_code(f.fs->create_upload(req, "outsider", {}, f.tenant), UploadError::PermissionDenied,
               "no WRITE on the parent: refused at create");

    check(f.fs->grant_permission(f.folder, "writer", static_cast<int>(Permission::WRITE), ADMIN,
                                 ADMIN_ROLES, f.tenant).success, "grant WRITE");
    auto c = f.fs->create_upload(req, "writer", {}, f.tenant);
    check_code(c, UploadError::None, "WRITE granted: create");
    if (!c.ok()) return;
    auto data = noise(10, 30);
    check(send_parts(*f.fs, c.value, data, "writer", f.tenant), "parts");
    check(f.fs->revoke_permission(f.folder, "writer", static_cast<int>(Permission::WRITE), ADMIN,
                                  ADMIN_ROLES, f.tenant).success, "revoke WRITE mid-upload");
    check_code(f.fs->complete_upload(c.value.id, {}, "writer", {}, f.tenant), UploadError::PermissionDenied,
               "commit re-checks WRITE");
    check_code(f.fs->get_upload(c.value.id, "writer", f.tenant), UploadError::NotFound,
               "a denied commit aborts the session");
    check(!listed(*f.fs, f.folder, "perm.bin", f.tenant), "nothing was created");
}

static void test_limits(Fixture& f) {
    std::cout << "limits: per file, per user in flight, open sessions, disk floor..." << std::endl;
    CreateUploadRequest req;
    req.parent_uid = f.folder; req.name = "big.bin";
    req.size = 64 * MiB + 1;
    check_code(f.fs->create_upload(req, ADMIN, ADMIN_ROLES, f.tenant), UploadError::TooLarge, "over max_file_bytes");

    auto l = test_limits();
    l.max_inflight_bytes_per_user = 10 * MiB;
    l.max_open_sessions_per_user = 3;
    f.fs->set_upload_limits(l);
    std::vector<std::string> opened;
    req.size = 4 * MiB;
    for (int i = 0; i < 2; ++i) {
        req.name = "inflight-" + std::to_string(i);
        auto c = f.fs->create_upload(req, "limited", ADMIN_ROLES, f.tenant);
        check_code(c, UploadError::None, "within the in-flight cap");
        if (c.ok()) opened.push_back(c.value.id);
    }
    req.name = "inflight-x";
    check_code(f.fs->create_upload(req, "limited", ADMIN_ROLES, f.tenant), UploadError::InflightExceeded,
               "8 MiB open + 4 MiB > 10 MiB");
    req.size = 1 * MiB;
    auto c3 = f.fs->create_upload(req, "limited", ADMIN_ROLES, f.tenant);
    check_code(c3, UploadError::None, "a small one still fits");
    if (c3.ok()) opened.push_back(c3.value.id);
    req.name = "inflight-y";
    check_code(f.fs->create_upload(req, "limited", ADMIN_ROLES, f.tenant), UploadError::TooManySessions,
               "the open-session cap");
    check_code(f.fs->create_upload(req, "other-user", ADMIN_ROLES, f.tenant), UploadError::None,
               "another user's budget is separate");
    for (const auto& id : opened) f.fs->abort_upload(id, "limited", f.tenant);
    req.name = "inflight-z";
    auto after = f.fs->create_upload(req, "limited", ADMIN_ROLES, f.tenant);
    check_code(after, UploadError::None, "abort releases the budget");
    if (after.ok()) f.fs->abort_upload(after.value.id, "limited", f.tenant);

    l = test_limits();
    l.disk_floor_bytes = 1ull << 60;   // no volume is this large
    f.fs->set_upload_limits(l);
    req.name = "floor.bin";
    check_code(f.fs->create_upload(req, ADMIN, ADMIN_ROLES, f.tenant), UploadError::InsufficientStorage,
               "the disk floor");
    f.fs->set_upload_limits(test_limits());

    req.name = "bad-part-size"; req.part_size = 3 * MiB + 1;
    auto odd = f.fs->create_upload(req, ADMIN, ADMIN_ROLES, f.tenant);
    check(odd.ok() && odd.value.part_size == MiB, "a part size off the block grid gets the default");
    if (odd.ok()) f.fs->abort_upload(odd.value.id, ADMIN, f.tenant);
    req.part_size = 2 * MiB;
    auto ok2 = f.fs->create_upload(req, ADMIN, ADMIN_ROLES, f.tenant);
    check(ok2.ok() && ok2.value.part_size == 2 * MiB, "a requested part size within range is honoured");
    if (ok2.ok()) f.fs->abort_upload(ok2.value.id, ADMIN, f.tenant);

    CreateUploadRequest both;
    both.parent_uid = f.folder; both.name = "x"; both.target_file_uid = f.folder; both.size = 1;
    check_code(f.fs->create_upload(both, ADMIN, ADMIN_ROLES, f.tenant), UploadError::BadRequest,
               "both a file and a parent+name");
    CreateUploadRequest none;
    none.size = 1;
    check_code(f.fs->create_upload(none, ADMIN, ADMIN_ROLES, f.tenant), UploadError::BadRequest, "neither");
    CreateUploadRequest bad_hash;
    bad_hash.parent_uid = f.folder; bad_hash.name = "h"; bad_hash.size = 1; bad_hash.sha256 = "xyz";
    check_code(f.fs->create_upload(bad_hash, ADMIN, ADMIN_ROLES, f.tenant), UploadError::BadRequest,
               "a malformed whole-file hash");
    CreateUploadRequest onto_dir;
    onto_dir.target_file_uid = f.folder; onto_dir.size = 1;
    check_code(f.fs->create_upload(onto_dir, ADMIN, ADMIN_ROLES, f.tenant), UploadError::BadRequest,
               "a directory as the target");
}

static void test_abort_and_expiry(Fixture& f) {
    std::cout << "abort and expiry release everything..." << std::endl;
    auto data = noise(2 * MiB, 40);
    CreateUploadRequest req;
    req.parent_uid = f.folder; req.name = "abort.bin"; req.size = data.size();
    auto c = f.fs->create_upload(req, ADMIN, ADMIN_ROLES, f.tenant);
    check_code(c, UploadError::None, "create");
    if (!c.ok()) return;
    check(send_parts(*f.fs, c.value, data, ADMIN, f.tenant, {0}), "one part");
    check(std::filesystem::exists(c.value.storage_path + ".upload"), "data file exists mid-upload");
    check(std::filesystem::exists(c.value.storage_path), "the version id is claimed mid-upload");
    check_code(f.fs->abort_upload(c.value.id, ADMIN, f.tenant), UploadError::None, "abort");
    check(!std::filesystem::exists(c.value.storage_path + ".upload") &&
          !std::filesystem::exists(c.value.storage_path), "abort removes the data and the claim");
    check_code(f.fs->get_upload(c.value.id, ADMIN, f.tenant), UploadError::NotFound, "gone after abort");
    check_code(f.fs->abort_upload(c.value.id, ADMIN, f.tenant), UploadError::NotFound, "abort twice");

    auto l = test_limits();
    l.session_ttl_seconds = 1;
    f.fs->set_upload_limits(l);
    req.name = "expire.bin";
    auto e = f.fs->create_upload(req, ADMIN, ADMIN_ROLES, f.tenant);
    check_code(e, UploadError::None, "create (ttl 1s)");
    f.fs->set_upload_limits(test_limits());
    if (!e.ok()) return;
    check(send_parts(*f.fs, e.value, data, ADMIN, f.tenant, {1}), "one part");
    std::this_thread::sleep_for(std::chrono::milliseconds(2500));
    check(f.fs->sweep_expired_uploads() >= 1, "the sweep finds it");
    check(!std::filesystem::exists(e.value.storage_path + ".upload") &&
          !std::filesystem::exists(e.value.storage_path), "expiry removes the data and the claim");
    check_code(f.fs->get_upload(e.value.id, ADMIN, f.tenant), UploadError::NotFound, "gone after expiry");
}

static void test_scanners_skip_uploads(Fixture& f) {
    std::cout << "the local-storage scan never offers an in-progress upload for backup..." << std::endl;
    auto data = noise(MiB + 1, 50);
    CreateUploadRequest req;
    req.parent_uid = f.folder; req.name = "scan.bin"; req.size = data.size();
    auto c = f.fs->create_upload(req, ADMIN, ADMIN_ROLES, f.tenant);
    check_code(c, UploadError::None, "create");
    if (!c.ok()) return;
    check(send_parts(*f.fs, c.value, data, ADMIN, f.tenant, {0}), "a part");
    check(upload_paths::is_upload_artifact(c.value.storage_path + ".upload"), ".upload is an artifact");
    check(upload_paths::is_upload_artifact(c.value.storage_path), "the empty claim is an artifact");
    auto ctx = f.tm->get_tenant_context(f.tenant);
    auto paths = ctx->storage->get_local_file_paths(f.tenant);
    check(paths.success, "scan");
    for (const auto& p : paths.value) {
        check(p.find(c.value.file_uid) == std::string::npos, "scan skips " + p);
    }
    f.fs->abort_upload(c.value.id, ADMIN, f.tenant);
}

static void test_resume_after_restart(Fixture& f) {
    std::cout << "restart mid-upload: sessions and parts are durable..." << std::endl;
    auto data = noise(3 * MiB + 9, 60);
    CreateUploadRequest req;
    req.parent_uid = f.folder; req.name = "restart.bin"; req.size = data.size();
    auto c = f.fs->create_upload(req, ADMIN, ADMIN_ROLES, f.tenant);
    check_code(c, UploadError::None, "create");
    if (!c.ok()) return;
    check(send_parts(*f.fs, c.value, data, ADMIN, f.tenant, {0, 2}), "half the parts");
    f.fs.reset();       // the core goes away
    make_fs(f);         // and comes back
    auto st = f.fs->get_upload(c.value.id, ADMIN, f.tenant);
    check_code(st, UploadError::None, "the session survived");
    check(st.ok() && st.value.parts.size() == 2, "its parts survived");
    check(send_parts(*f.fs, c.value, data, ADMIN, f.tenant, {3, 1}), "the rest, from the new process");
    auto done = f.fs->complete_upload(c.value.id, {}, ADMIN, ADMIN_ROLES, f.tenant);
    check_code(done, UploadError::None, "complete");
    check(done.ok() && read_back(*f.fs, done.value.file_uid, f.tenant) == data, "exact content");
}

static void test_parallel_parts(Fixture& f) {
    std::cout << "parts in parallel..." << std::endl;
    auto data = noise(8 * MiB + 321, 70);
    CreateUploadRequest req;
    req.parent_uid = f.folder; req.name = "parallel.bin"; req.size = data.size();
    auto c = f.fs->create_upload(req, ADMIN, ADMIN_ROLES, f.tenant);
    check_code(c, UploadError::None, "create");
    if (!c.ok()) return;
    std::atomic<int> failures{0};
    std::vector<std::thread> ts;
    for (int t = 0; t < 3; ++t) {
        ts.emplace_back([&, t] {
            std::vector<uint32_t> mine;
            for (uint32_t n = t; n < c.value.part_count(); n += 3) mine.push_back(n);
            if (!send_parts(*f.fs, c.value, data, ADMIN, f.tenant, mine)) ++failures;
        });
    }
    for (auto& t : ts) t.join();
    check(failures == 0, "every part accepted");
    auto done = f.fs->complete_upload(c.value.id, {}, ADMIN, ADMIN_ROLES, f.tenant);
    check_code(done, UploadError::None, "complete");
    check(done.ok() && read_back(*f.fs, done.value.file_uid, f.tenant) == data, "exact content");
}

static void test_background_hash(Fixture& f) {
    std::cout << "whole-file SHA-256 is computed after commit and stored on the version (D2)..." << std::endl;
    auto data = noise(2 * MiB + 17, 80);
    const std::string want = sha256_hex(data.data(), data.size());
    CreateUploadRequest req;
    req.parent_uid = f.folder; req.name = "hashed.bin"; req.size = data.size(); req.sha256 = want;
    auto c = f.fs->create_upload(req, ADMIN, ADMIN_ROLES, f.tenant);
    check_code(c, UploadError::None, "create");
    if (!c.ok()) return;
    check(send_parts(*f.fs, c.value, data, ADMIN, f.tenant), "parts");
    auto done = f.fs->complete_upload(c.value.id, {}, ADMIN, ADMIN_ROLES, f.tenant);
    check_code(done, UploadError::None, "complete");
    check(f.fs->wait_for_upload_hashes(10000), "the hash queue drains");
    auto h = f.fs->version_content_sha256(done.value.file_uid, done.value.version, f.tenant);
    check(h.success && h.value == want, "stored hash = sha256 of the content");

    // A declared hash that is wrong still commits (the parts were verified and
    // the data is what was sent) but the mismatch is recorded, not lost.
    req.name = "wrong-hash.bin"; req.sha256 = std::string(64, 'a');
    auto w = f.fs->create_upload(req, ADMIN, ADMIN_ROLES, f.tenant);
    check_code(w, UploadError::None, "create");
    if (!w.ok()) return;
    check(send_parts(*f.fs, w.value, data, ADMIN, f.tenant), "parts");
    auto wd = f.fs->complete_upload(w.value.id, {}, ADMIN, ADMIN_ROLES, f.tenant);
    check_code(wd, UploadError::None, "complete");
    check(f.fs->wait_for_upload_hashes(10000), "drains");
    auto wh = f.fs->version_content_sha256(wd.value.file_uid, wd.value.version, f.tenant);
    check(wh.success && wh.value == want, "the REAL hash is stored, not the declared one");
    auto mm = f.fs->version_hash_mismatch(wd.value.file_uid, wd.value.version, f.tenant);
    check(mm.success && mm.value, "the declared-hash mismatch is recorded");
    auto ok_mm = f.fs->version_hash_mismatch(done.value.file_uid, done.value.version, f.tenant);
    check(ok_mm.success && !ok_mm.value, "a matching declared hash is not flagged");
}

static void test_commit_race(Fixture& f) {
    std::cout << "two completes of one session: exactly one commits..." << std::endl;
    auto data = noise(MiB + 5, 90);
    CreateUploadRequest req;
    req.parent_uid = f.folder; req.name = "race.bin"; req.size = data.size();
    auto c = f.fs->create_upload(req, ADMIN, ADMIN_ROLES, f.tenant);
    check_code(c, UploadError::None, "create");
    if (!c.ok()) return;
    check(send_parts(*f.fs, c.value, data, ADMIN, f.tenant), "parts");
    std::atomic<int> oks{0};
    std::thread a([&] { if (f.fs->complete_upload(c.value.id, {}, ADMIN, ADMIN_ROLES, f.tenant).ok()) ++oks; });
    std::thread b([&] { if (f.fs->complete_upload(c.value.id, {}, ADMIN, ADMIN_ROLES, f.tenant).ok()) ++oks; });
    a.join(); b.join();
    check(oks == 1, "exactly one complete succeeds");
    auto vs = f.fs->list_versions(c.value.file_uid, ADMIN, ADMIN_ROLES, f.tenant);
    check(vs.success && vs.value.size() == 1, "one version");
}

static void test_put_stream_abort_leaves_no_version(Fixture& f) {
    std::cout << "put_stream: an input that fails mid-way commits nothing (truncation is not an ending)..." << std::endl;
    auto t = f.fs->touch(f.folder, "truncated.bin", ADMIN, ADMIN_ROLES, f.tenant);
    check(t.success, "touch");
    check(f.fs->put(t.value, noise(100, 5), ADMIN, ADMIN_ROLES, f.tenant).success, "a good first version");
    for (int fail_at : {0, 2}) {
        int calls = 0;
        auto next = [&](std::vector<uint8_t>& out) -> bool {
            if (calls++ == fail_at) throw std::runtime_error("client went away");
            out.assign(64 * 1024, static_cast<uint8_t>(calls));
            return true;
        };
        auto r = f.fs->put_stream(t.value, next, ADMIN, ADMIN_ROLES, f.tenant);
        check(!r.success, "the write fails (failure at chunk " + std::to_string(fail_at) + ")");
        auto vs = f.fs->list_versions(t.value, ADMIN, ADMIN_ROLES, f.tenant);
        check(vs.success && vs.value.size() == 1, "no version was added");
        check(read_back(*f.fs, t.value, f.tenant) == noise(100, 5), "the good version is still current");
    }
}

int main() {
    for (bool encrypt : {true, false}) {
        Fixture f;
        if (!make_fixture(f, encrypt, encrypt ? "enc" : "plain")) {
            std::cerr << "SKIP: no database for chunked upload live tests" << std::endl;
            return 77;
        }
        std::cout << "== " << (encrypt ? "encrypted" : "unencrypted") << " tenant " << f.tenant << std::endl;
        test_new_file_roundtrip(f);
        test_stored_as_v2_uncompressed(f);
        test_multi_block_parts(f);
        test_existing_file_and_if_match(f);
        test_name_resolution(f);
        test_part_validation(f);
        test_ownership(f);
        test_permissions(f);
        test_limits(f);
        test_abort_and_expiry(f);
        test_scanners_skip_uploads(f);
        test_resume_after_restart(f);
        test_parallel_parts(f);
        test_background_hash(f);
        test_commit_race(f);
        test_put_stream_abort_leaves_no_version(f);
        destroy_fixture(f);
    }
    std::cout << "chunked_upload_live_tests: " << g_checks << " checks, " << g_failures << " failures" << std::endl;
    return g_failures == 0 ? 0 : 1;
}
