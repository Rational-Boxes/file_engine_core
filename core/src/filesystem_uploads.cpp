// Chunked, resumable uploads — FileSystem side.
// design_documents/PROPOSAL_chunked_uploads.md; types in chunked_upload.h.
//
// Layout on disk, for an upload of version V of file F:
//
//   <F>/<V>          the version id's O_EXCL claim, EMPTY until commit
//   <F>/<V>.upload   the blob being built: header at 0, each part's sealed
//                    blocks at their arithmetic offsets (D1)
//
// Commit appends the trailer + footer to `.upload`, fsyncs, and renames it over
// the claim — the rename is the moment the bytes reach the version path, and
// the database transaction that follows is the moment anyone can see them.
//
// Why not write straight into <F>/<V>: ObjectStoreSync walks the storage tree
// and backs up any version-shaped file the object store lacks, database row or
// not. A half-written blob there would be copied into a write-once bucket.
// The scan skips `*.upload` and an empty claim with a `.upload` sibling
// (upload_paths::is_upload_artifact); the cull only ever sees committed
// versions, because only commit records a file with the storage tracker.

#include "fileengine/filesystem.h"

#include "fileengine/chunked_upload.h"
#include "fileengine/server_logger.h"
#include "fileengine/storage_format_v2.h"
#include "fileengine/utils.h"
#include "fileengine/version_id.h"

#include <openssl/sha.h>

#include <fcntl.h>
#include <sys/statvfs.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <filesystem>

namespace fileengine {

const char* upload_error_name(UploadError e) {
    switch (e) {
        case UploadError::None: return "None";
        case UploadError::NotFound: return "NotFound";
        case UploadError::BadRequest: return "BadRequest";
        case UploadError::PermissionDenied: return "PermissionDenied";
        case UploadError::TooLarge: return "TooLarge";
        case UploadError::InflightExceeded: return "InflightExceeded";
        case UploadError::TooManySessions: return "TooManySessions";
        case UploadError::InsufficientStorage: return "InsufficientStorage";
        case UploadError::Conflict: return "Conflict";
        case UploadError::HeadMoved: return "HeadMoved";
        case UploadError::NameClash: return "NameClash";
        case UploadError::Unavailable: return "Unavailable";
        case UploadError::Internal: return "Internal";
    }
    return "Unknown";
}

namespace upload_paths {

std::string data_path(const std::string& version_path) { return version_path + kSuffix; }

bool is_upload_artifact(const std::string& path) {
    const std::string suffix = kSuffix;
    if (path.size() >= suffix.size() &&
        path.compare(path.size() - suffix.size(), suffix.size(), suffix) == 0) {
        return true;
    }
    // The empty claim an upload holds. Only EMPTY ones: a committed version is
    // never empty under v2 (an empty payload is still header + trailer), and
    // requiring the sibling means an ordinary empty v1 file is untouched.
    std::error_code ec;
    if (std::filesystem::file_size(path, ec) != 0 || ec) return false;
    return std::filesystem::exists(data_path(path), ec);
}

} // namespace upload_paths

namespace {

using std::chrono::steady_clock;

constexpr const char* kStateOpen = "open";
constexpr const char* kStateCommitting = "committing";
constexpr const char* kStateAborted = "aborted";
// A commit still `committing` after this long belongs to a process that died
// mid-commit; the sweep puts it back to `open` so the client can retry.
constexpr int64_t kStuckCommitSeconds = 600;
// Plaintext window used when re-reading a blob (hash, re-encode): bounded, so
// a 16 GiB upload costs the same memory as a 1 MiB one.
constexpr uint64_t kReadWindow = 4ull << 20;

std::string to_hex(const uint8_t* p, size_t n) {
    static const char* hx = "0123456789abcdef";
    std::string s;
    s.reserve(n * 2);
    for (size_t i = 0; i < n; ++i) { s.push_back(hx[p[i] >> 4]); s.push_back(hx[p[i] & 15]); }
    return s;
}

bool from_hex(const std::string& h, std::vector<uint8_t>& out) {
    if (h.size() % 2) return false;
    out.clear();
    out.reserve(h.size() / 2);
    auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (size_t i = 0; i < h.size(); i += 2) {
        const int a = nib(h[i]), b = nib(h[i + 1]);
        if (a < 0 || b < 0) return false;
        out.push_back(static_cast<uint8_t>(a << 4 | b));
    }
    return true;
}

std::string lower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return std::tolower(c); });
    return s;
}

bool is_sha256_hex(const std::string& s) {
    if (s.size() != 64) return false;
    return std::all_of(s.begin(), s.end(), [](unsigned char c) { return std::isxdigit(c); });
}

// Names go into the same column touch() writes; the same few refusals a door
// would make, so a session cannot be created for a name no commit could use.
bool acceptable_name(const std::string& n) {
    if (n.empty() || n.size() > 255 || n == "." || n == "..") return false;
    return n.find('/') == std::string::npos && n.find('\0') == std::string::npos;
}

// pwrite all of it, or say why not.
bool pwrite_all(int fd, const uint8_t* p, size_t n, uint64_t off, int& err) {
    while (n > 0) {
        const ssize_t w = ::pwrite(fd, p, n, static_cast<off_t>(off));
        if (w < 0) {
            if (errno == EINTR) continue;
            err = errno;
            return false;
        }
        p += w; n -= static_cast<size_t>(w); off += static_cast<uint64_t>(w);
    }
    return true;
}

struct Fd {
    int fd = -1;
    explicit Fd(int f) : fd(f) {}
    ~Fd() { if (fd >= 0) ::close(fd); }
    Fd(const Fd&) = delete;
    Fd& operator=(const Fd&) = delete;
};

v2::VersionIdentity identity_of(const UploadSession& s) {
    v2::VersionIdentity id;
    id.file_uid = s.file_uid;
    id.version_timestamp = s.version_timestamp;
    return id;
}

v2::Options sealer_options(const UploadSession& s) {
    v2::Options o;
    o.block_size = s.block_size;
    o.encrypt = s.encrypted;
    o.compress = false;   // D1
    return o;
}

// A v2 Reader over a local file, for the passes that re-read a blob.
struct LocalBlob {
    Fd fd{-1};
    uint64_t size = 0;
    v2::Reader reader;
    v2::Error open(const std::string& path, const std::string& key, const v2::VersionIdentity& id) {
        fd.fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
        if (fd.fd < 0) return v2::Error{v2::Status::ShortInput, "cannot open " + path + ": " + std::strerror(errno)};
        struct stat st {};
        if (::fstat(fd.fd, &st) != 0) return v2::Error{v2::Status::ShortInput, "cannot stat " + path};
        size = static_cast<uint64_t>(st.st_size);
        const int f = fd.fd;
        return reader.open([f](uint64_t off, size_t len, uint8_t* out) {
            size_t got = 0;
            while (got < len) {
                const ssize_t r = ::pread(f, out + got, len - got, static_cast<off_t>(off + got));
                if (r < 0 && errno == EINTR) continue;
                if (r <= 0) return false;
                got += static_cast<size_t>(r);
            }
            return true;
        }, size, key, id);
    }
};

} // namespace

// ---------------------------------------------------------------------------
// Limits and small helpers
// ---------------------------------------------------------------------------

void FileSystem::set_upload_limits(const UploadLimits& limits) {
    std::lock_guard<std::mutex> g(upload_limits_mu_);
    upload_limits_ = limits;
}

UploadLimits FileSystem::upload_limits() const {
    std::lock_guard<std::mutex> g(upload_limits_mu_);
    return upload_limits_;
}

bool FileSystem::part_claim(const std::string& id, uint32_t n) {
    std::lock_guard<std::mutex> g(upload_parts_mu_);
    return upload_parts_inflight_.insert(id + "/" + std::to_string(n)).second;
}

void FileSystem::part_release(const std::string& id, uint32_t n) {
    std::lock_guard<std::mutex> g(upload_parts_mu_);
    upload_parts_inflight_.erase(id + "/" + std::to_string(n));
}

bool FileSystem::parts_in_flight(const std::string& id) {
    std::lock_guard<std::mutex> g(upload_parts_mu_);
    const std::string prefix = id + "/";
    auto it = upload_parts_inflight_.lower_bound(prefix);
    return it != upload_parts_inflight_.end() && it->compare(0, prefix.size(), prefix) == 0;
}

void FileSystem::discard_upload_files(const UploadSession& s) {
    std::error_code ec;
    std::filesystem::remove(upload_paths::data_path(s.storage_path), ec);
    // The claim is removed only while it is still EMPTY: once a commit has
    // renamed the blob over it, it is a version, and nothing here may touch it.
    if (std::filesystem::exists(s.storage_path, ec) && std::filesystem::file_size(s.storage_path, ec) == 0 && !ec) {
        std::filesystem::remove(s.storage_path, ec);
    }
}

// ---------------------------------------------------------------------------
// Create
// ---------------------------------------------------------------------------

UploadResult<UploadSession> FileSystem::create_upload(const CreateUploadRequest& req, const std::string& user,
                                                      const std::vector<std::string>& roles,
                                                      const std::string& tenant) {
    using R = UploadResult<UploadSession>;
    auto context = get_tenant_context(tenant);
    if (!context || !context->db || !context->storage) {
        return R::fail(UploadError::Unavailable, "Database or storage not available for tenant: " + tenant);
    }
    const UploadLimits limits = upload_limits();

    const bool for_file = !req.target_file_uid.empty();
    const bool for_name = !req.name.empty();
    if (for_file == for_name) {
        return R::fail(UploadError::BadRequest, "give either a file, or a parent and a name — not both");
    }
    if (for_name && !acceptable_name(req.name)) return R::fail(UploadError::BadRequest, "invalid file name");
    if (!req.sha256.empty() && !is_sha256_hex(req.sha256)) {
        return R::fail(UploadError::BadRequest, "sha256 must be 64 hex digits");
    }
    if (req.size > limits.max_file_bytes) {
        return R::fail(UploadError::TooLarge, "file is larger than the " + std::to_string(limits.max_file_bytes) +
                                                  "-byte upload limit");
    }
    // Chunked writes need a key when the tenant encrypts, exactly as put_stream.
    const bool encrypt = context->storage->is_encryption_enabled();
    std::string key;
    if (encrypt) {
        key = context->config.encryption_key;
        if (key.empty()) return R::fail(UploadError::Internal, "Encryption key not available");
    }
    if (file_culler_ && !context->object_store) {
        return R::fail(UploadError::Unavailable,
                       "Cache culling requires object store configuration to prevent data loss");
    }

    // Resolve the target, checking WRITE where put_stream/touch would.
    std::string file_uid;
    bool create_file = false;
    auto write_ok = [&](const std::string& uid) {
        auto p = validate_user_permissions(uid, user, roles, static_cast<int>(Permission::WRITE), tenant);
        return p.success && p.value;
    };
    if (for_file) {
        auto fi = context->db->get_file_by_uid(req.target_file_uid, tenant);
        if (!fi.success || !fi.value.has_value() || fi.value->deleted) {
            return R::fail(UploadError::NotFound, "File does not exist");
        }
        if (fi.value->type == FileType::DIRECTORY) return R::fail(UploadError::BadRequest, "the target is a directory");
        if (!write_ok(req.target_file_uid)) {
            return R::fail(UploadError::PermissionDenied, "User does not have permission to write file");
        }
        file_uid = req.target_file_uid;
    } else {
        if (req.parent_uid.empty()) {
            if (!acl_manager_ || !acl_manager_->is_admin(user, roles, tenant)) {
                return R::fail(UploadError::PermissionDenied,
                               "Only an admin (system_admin or tenant_admin) can create in the root directory");
            }
        } else {
            auto parent = context->db->get_file_by_uid(req.parent_uid, tenant);
            if (!parent.success || !parent.value.has_value() || parent.value->deleted) {
                return R::fail(UploadError::NotFound, "Parent directory does not exist");
            }
            if (parent.value->type != FileType::DIRECTORY) {
                return R::fail(UploadError::BadRequest, "the parent is not a directory");
            }
            if (!write_ok(req.parent_uid)) {
                return R::fail(UploadError::PermissionDenied, "User does not have permission to create file");
            }
        }
        // A name that exists NOW is resolved now (§4.5): replace-on-name makes
        // this an upload of a new version of that file, bound to its uid from
        // the start, so the commit stays in place and zero-copy.
        auto existing = context->db->get_file_by_name_and_parent(req.name, req.parent_uid, tenant);
        if (existing.success && existing.value.has_value() && !existing.value->deleted) {
            if (!req.replace) return R::fail(UploadError::NameClash, existing.value->uid);
            if (existing.value->type == FileType::DIRECTORY) {
                return R::fail(UploadError::NameClash, existing.value->uid);
            }
            if (!write_ok(existing.value->uid)) {
                return R::fail(UploadError::PermissionDenied, "User does not have permission to write file");
            }
            file_uid = existing.value->uid;
        } else {
            file_uid = Utils::generate_uuid();
            create_file = true;
        }
    }

    // Part size: the server's, unless the client asked for one that is in
    // range and on the block grid (every part must seal to whole blocks).
    const uint64_t block = v2::kDefaultBlockSize;
    uint64_t part_size = limits.part_size;
    if (req.part_size && req.part_size >= limits.min_part_size && req.part_size <= limits.max_part_size &&
        req.part_size % block == 0) {
        part_size = req.part_size;
    }
    if (part_size == 0 || part_size % block != 0) {
        return R::fail(UploadError::Internal, "configured part size is not a multiple of the block size");
    }

    // Reserve the version id now: write-start time is authoritative (§4.4).
    auto reserved = version_id::reserve(*context->storage, file_uid, tenant);
    if (!reserved.success) return R::fail(UploadError::Internal, reserved.error);
    UploadSession s;
    s.id = Utils::generate_uuid();
    s.tenant = tenant;
    s.owner = user;
    s.file_uid = file_uid;
    s.create_file = create_file;
    s.parent_uid = for_name ? req.parent_uid : "";
    s.name = for_name ? req.name : "";
    s.declared_size = req.size;
    s.part_size = part_size;
    s.block_size = static_cast<uint32_t>(block);
    s.version_timestamp = reserved.value.version;
    s.storage_path = reserved.value.path;
    s.if_match = for_file ? req.if_match : "";
    s.declared_sha256 = lower(req.sha256);
    s.encrypted = encrypt;

    auto give_back = [&] { discard_upload_files(s); };

    v2::BlockSealer sealer(key, identity_of(s), s.declared_size, sealer_options(s));
    if (auto e = sealer.error()) {
        give_back();
        return R::fail(UploadError::Internal, std::string("v2 sealer: ") + v2::status_name(e.status) + " " + e.detail);
    }
    s.header_hex = to_hex(sealer.header_bytes().data(), sealer.header_bytes().size());

    // Admission needs the volume's free space and the floor.
    struct statvfs vfs {};
    const std::string dir = std::filesystem::path(s.storage_path).parent_path().string();
    if (::statvfs(dir.c_str(), &vfs) != 0) {
        give_back();
        return R::fail(UploadError::Internal, "cannot measure free space: " + std::string(std::strerror(errno)));
    }
    const uint64_t free_bytes = static_cast<uint64_t>(vfs.f_bavail) * vfs.f_frsize;
    const uint64_t volume = static_cast<uint64_t>(vfs.f_blocks) * vfs.f_frsize;
    const uint64_t floor_bytes = std::max<uint64_t>(
        limits.disk_floor_bytes, static_cast<uint64_t>(limits.disk_floor_fraction * static_cast<double>(volume)));

    // The data file, with its header. O_EXCL: the claim is ours, so a
    // pre-existing .upload would be someone else's leftovers — refuse it.
    {
        Fd f(::open(upload_paths::data_path(s.storage_path).c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600));
        int err = 0;
        if (f.fd < 0 || !pwrite_all(f.fd, sealer.header_bytes().data(), sealer.header_bytes().size(), 0, err)) {
            const std::string why = std::strerror(f.fd < 0 ? errno : err);
            give_back();
            return R::fail(UploadError::Internal, "cannot create upload file: " + why);
        }
    }

    auto ins = context->db->upload_insert(s, limits, free_bytes, floor_bytes);
    if (!ins.ok()) {
        give_back();
        return R::fail(ins.code, ins.error);
    }
    SERVER_LOG_INFO("FileSystem::create_upload", "upload " + ins.value.id + " for " + file_uid + " (" +
                    std::to_string(s.declared_size) + " bytes, " + std::to_string(ins.value.part_count()) +
                    " parts, " + (create_file ? "new file" : "new version") + ")");
    return ins;
}

// ---------------------------------------------------------------------------
// Parts
// ---------------------------------------------------------------------------

UploadResult<UploadPartRecord> FileSystem::upload_part(const std::string& upload_id, uint32_t n,
                                                       const std::function<bool(std::vector<uint8_t>&)>& next_chunk,
                                                       const std::string& expected_sha256, const std::string& user,
                                                       const std::string& tenant) {
    using R = UploadResult<UploadPartRecord>;
    auto context = get_tenant_context(tenant);
    if (!context || !context->db) return R::fail(UploadError::Unavailable, "Database not available for tenant: " + tenant);
    auto st = context->db->upload_get(upload_id, tenant, user);
    if (!st.ok()) return R::fail(st.code, st.error);
    const UploadSession& s = st.value.session;
    if (s.state != kStateOpen) return R::fail(UploadError::Conflict, "upload is " + s.state);
    if (n >= s.part_count()) {
        return R::fail(UploadError::BadRequest, "part " + std::to_string(n) + " is out of range (0.." +
                                                    std::to_string(s.part_count() - 1) + ")");
    }
    if (!expected_sha256.empty() && !is_sha256_hex(expected_sha256)) {
        return R::fail(UploadError::BadRequest, "part sha256 must be 64 hex digits");
    }
    if (!part_claim(upload_id, n)) {
        return R::fail(UploadError::Conflict, "part " + std::to_string(n) + " is already being written");
    }
    struct Release {
        FileSystem* fs; std::string id; uint32_t n;
        ~Release() { fs->part_release(id, n); }
    } release{this, upload_id, n};

    // Forget the old record BEFORE touching its bytes: from here until the
    // new record lands, the part counts as missing, which is the truth.
    auto forgot = context->db->upload_forget_part(upload_id, tenant, n);
    if (!forgot.ok()) return R::fail(forgot.code, forgot.error);

    std::vector<uint8_t> header;
    if (!from_hex(s.header_hex, header)) return R::fail(UploadError::Internal, "stored header is not hex");
    const std::string key = s.encrypted ? context->config.encryption_key : "";
    v2::BlockSealer sealer(key, identity_of(s), s.declared_size, header, sealer_options(s));
    if (auto e = sealer.error()) {
        return R::fail(UploadError::Internal, std::string("v2 sealer: ") + v2::status_name(e.status) + " " + e.detail);
    }

    Fd f(::open(upload_paths::data_path(s.storage_path).c_str(), O_WRONLY | O_CLOEXEC));
    if (f.fd < 0) return R::fail(UploadError::Internal, "upload file is missing: " + std::string(std::strerror(errno)));

    const uint64_t part_len = s.part_length(n);
    const uint32_t blocks_per_part = static_cast<uint32_t>(s.part_size / s.block_size);
    uint32_t idx = n * blocks_per_part;                   // first block of this part
    const uint32_t end_idx = std::min<uint32_t>(idx + blocks_per_part, sealer.block_count());
    uint64_t received = 0;
    std::vector<uint8_t> pending, sealed, chunk;
    pending.reserve(s.block_size);
    SHA256_CTX sha;
    SHA256_Init(&sha);

    auto flush = [&]() -> UploadResult<bool> {
        auto e = sealer.seal_block(idx, pending.data(), pending.size(), sealed);
        if (e) return UploadResult<bool>::fail(UploadError::Internal, std::string("seal: ") + e.detail);
        int err = 0;
        if (!pwrite_all(f.fd, sealed.data(), sealed.size(), sealer.block_stored_offset(idx), err)) {
            return UploadResult<bool>::fail(err == ENOSPC || err == EDQUOT ? UploadError::InsufficientStorage
                                                                           : UploadError::Internal,
                                            std::string("write failed: ") + std::strerror(err));
        }
        ++idx;
        pending.clear();
        return UploadResult<bool>::success(true);
    };

    bool more = true;
    while (more) {
        // An input that FAILS (rather than ends) fails the part. Nothing is
        // recorded, so the slot stays missing and the client re-sends it.
        try { more = next_chunk(chunk); } catch (const std::exception& e) {
            return R::fail(UploadError::BadRequest, std::string("part input failed: ") + e.what());
        }
        if (!more) break;
        if (chunk.empty()) continue;
        // Refused MID-STREAM, before the excess is written anywhere: a part is
        // never allowed to run past its slot into the next one.
        if (received + chunk.size() > part_len) {
            return R::fail(UploadError::BadRequest, "part " + std::to_string(n) + " is longer than " +
                                                        std::to_string(part_len) + " bytes");
        }
        SHA256_Update(&sha, chunk.data(), chunk.size());
        received += chunk.size();
        size_t off = 0;
        while (off < chunk.size()) {
            const size_t want = sealer.block_plaintext_len(idx);
            const size_t take = std::min(want - pending.size(), chunk.size() - off);
            pending.insert(pending.end(), chunk.begin() + off, chunk.begin() + off + take);
            off += take;
            if (pending.size() == want) {
                auto fl = flush();
                if (!fl.ok()) return R::fail(fl.code, fl.error);
            }
        }
    }
    if (received != part_len) {
        return R::fail(UploadError::BadRequest, "part " + std::to_string(n) + " has " + std::to_string(received) +
                                                    " bytes; it must have " + std::to_string(part_len));
    }
    // An empty upload is one empty final block, sealed here.
    while (idx < end_idx && sealer.block_plaintext_len(idx) == 0 && pending.empty()) {
        auto fl = flush();
        if (!fl.ok()) return R::fail(fl.code, fl.error);
    }
    if (idx != end_idx || !pending.empty()) {
        return R::fail(UploadError::Internal, "part " + std::to_string(n) + " did not fill its blocks");
    }
    uint8_t digest[SHA256_DIGEST_LENGTH];
    SHA256_Final(digest, &sha);
    UploadPartRecord rec;
    rec.n = n;
    rec.plaintext_len = received;
    rec.sha256 = to_hex(digest, sizeof digest);
    if (!expected_sha256.empty() && lower(expected_sha256) != rec.sha256) {
        return R::fail(UploadError::BadRequest, "part " + std::to_string(n) + " does not match its SHA-256");
    }
    // Durable before it is recorded: "received" must survive a crash (§9).
    if (::fdatasync(f.fd) != 0) {
        return R::fail(UploadError::Internal, "fsync failed: " + std::string(std::strerror(errno)));
    }
    auto recorded = context->db->upload_record_part(upload_id, tenant, rec);
    if (!recorded.ok()) return R::fail(recorded.code, recorded.error);
    return R::success(rec);
}

UploadResult<UploadStatus> FileSystem::get_upload(const std::string& upload_id, const std::string& user,
                                                  const std::string& tenant) {
    auto context = get_tenant_context(tenant);
    if (!context || !context->db) {
        return UploadResult<UploadStatus>::fail(UploadError::Unavailable, "Database not available for tenant: " + tenant);
    }
    return context->db->upload_get(upload_id, tenant, user);
}

UploadResult<bool> FileSystem::abort_upload(const std::string& upload_id, const std::string& user,
                                            const std::string& tenant) {
    using R = UploadResult<bool>;
    auto context = get_tenant_context(tenant);
    if (!context || !context->db) return R::fail(UploadError::Unavailable, "Database not available for tenant: " + tenant);
    auto st = context->db->upload_get(upload_id, tenant, user);
    if (!st.ok()) return R::fail(st.code, st.error);
    auto t = context->db->upload_transition(upload_id, tenant, kStateOpen, kStateAborted);
    if (!t.ok()) return R::fail(t.code, t.error);
    if (!t.value) return R::fail(UploadError::Conflict, "upload is being committed");
    // A part still streaming keeps writing into a file that is about to go;
    // its record is refused (state is no longer open), and the sweep removes
    // anything it recreates. Removing now is what releases the space.
    discard_upload_files(st.value.session);
    context->db->upload_delete(upload_id, tenant);
    SERVER_LOG_INFO("FileSystem::abort_upload", "upload " + upload_id + " aborted");
    return R::success(true);
}

// ---------------------------------------------------------------------------
// Commit
// ---------------------------------------------------------------------------

UploadResult<UploadCommitResult> FileSystem::complete_upload(const std::string& upload_id,
                                                             const CompleteUploadOptions& opts,
                                                             const std::string& user,
                                                             const std::vector<std::string>& roles,
                                                             const std::string& tenant) {
    using R = UploadResult<UploadCommitResult>;
    auto context = get_tenant_context(tenant);
    if (!context || !context->db || !context->storage) {
        return R::fail(UploadError::Unavailable, "Database or storage not available for tenant: " + tenant);
    }
    auto st = context->db->upload_get(upload_id, tenant, user);
    if (!st.ok()) return R::fail(st.code, st.error);
    const UploadSession s = st.value.session;

    // 1. Lock the session. A second complete finds it `committing` and stops.
    auto locked = context->db->upload_transition(upload_id, tenant, kStateOpen, kStateCommitting);
    if (!locked.ok()) return R::fail(locked.code, locked.error);
    if (!locked.value) return R::fail(UploadError::Conflict, "upload is already being committed");
    auto reopen = [&] { context->db->upload_transition(upload_id, tenant, kStateCommitting, kStateOpen); };

    if (parts_in_flight(upload_id)) {
        reopen();
        return R::fail(UploadError::Conflict, "parts are still being written");
    }
    // 2. Every part present — re-read under the lock, so a part recorded
    // between the first read and the transition is counted.
    auto fresh = context->db->upload_get(upload_id, tenant, user);
    if (!fresh.ok()) { reopen(); return R::fail(fresh.code, fresh.error); }
    {
        std::vector<bool> have(s.part_count(), false);
        for (const auto& p : fresh.value.parts) {
            if (p.n < have.size() && p.plaintext_len == s.part_length(p.n)) have[p.n] = true;
        }
        std::string missing;
        size_t count = 0;
        for (uint32_t i = 0; i < have.size(); ++i) {
            if (have[i]) continue;
            if (count++ < 50) missing += (missing.empty() ? "" : ",") + std::to_string(i);
        }
        if (count) {
            reopen();
            return R::fail(UploadError::Conflict, "missing parts: " + missing + (count > 50 ? ",..." : ""));
        }
    }

    // 3. WRITE again: ACLs may have changed during a long upload. A refusal
    // ends the session — the caller can no longer commit it, ever.
    auto denied = [&](const std::string& why) {
        context->db->upload_transition(upload_id, tenant, kStateCommitting, kStateAborted);
        discard_upload_files(s);
        context->db->upload_delete(upload_id, tenant);
        return R::fail(UploadError::PermissionDenied, why);
    };
    auto write_ok = [&](const std::string& uid) {
        auto p = validate_user_permissions(uid, user, roles, static_cast<int>(Permission::WRITE), tenant);
        return p.success && p.value;
    };
    if (s.create_file) {
        if (s.parent_uid.empty()) {
            if (!acl_manager_ || !acl_manager_->is_admin(user, roles, tenant)) {
                return denied("Only an admin (system_admin or tenant_admin) can create in the root directory");
            }
        } else if (!write_ok(s.parent_uid)) {
            return denied("User does not have permission to create file");
        }
        // A same-named file that appeared during the upload (§4.5).
        auto existing = context->db->get_file_by_name_and_parent(s.name, s.parent_uid, tenant);
        if (existing.success && existing.value.has_value() && !existing.value->deleted) {
            if (!opts.replace || existing.value->type == FileType::DIRECTORY) {
                reopen();
                return R::fail(UploadError::NameClash, existing.value->uid);
            }
            return reencode_upload_into(s, existing.value->uid, user, roles, tenant);
        }
    } else if (!write_ok(s.file_uid)) {
        return denied("User does not have permission to write file");
    }

    // 4-5. Trailer + footer, durable, then into place.
    const std::string key = s.encrypted ? context->config.encryption_key : "";
    std::vector<uint8_t> header, tail;
    if (!from_hex(s.header_hex, header)) { reopen(); return R::fail(UploadError::Internal, "stored header is not hex"); }
    v2::BlockSealer sealer(key, identity_of(s), s.declared_size, header, sealer_options(s));
    if (auto e = sealer.error(); e || (e = sealer.tail(tail))) {
        reopen();
        return R::fail(UploadError::Internal, std::string("v2 trailer: ") + v2::status_name(e.status) + " " + e.detail);
    }
    const std::string data_path = upload_paths::data_path(s.storage_path);
    {
        Fd f(::open(data_path.c_str(), O_WRONLY | O_CLOEXEC));
        int err = 0;
        if (f.fd < 0 || !pwrite_all(f.fd, tail.data(), tail.size(), sealer.tail_offset(), err) ||
            ::ftruncate(f.fd, static_cast<off_t>(sealer.stored_size())) != 0 || ::fsync(f.fd) != 0) {
            const std::string why = std::strerror(f.fd < 0 ? errno : (err ? err : errno));
            reopen();
            return R::fail(err == ENOSPC ? UploadError::InsufficientStorage : UploadError::Internal,
                           "cannot finish the upload file: " + why);
        }
    }
    // Cheap structural check before anything is visible: the footer, header
    // and trailer open and verify (every block is verified by the D2 pass).
    {
        LocalBlob blob;
        if (auto e = blob.open(data_path, key, identity_of(s))) {
            reopen();
            return R::fail(UploadError::Internal, std::string("assembled blob does not verify: ") +
                                                      v2::status_name(e.status) + " " + e.detail);
        }
        if (blob.reader.plaintext_size() != s.declared_size) {
            reopen();
            return R::fail(UploadError::Internal, "assembled blob has the wrong size");
        }
    }
    if (::rename(data_path.c_str(), s.storage_path.c_str()) != 0) {
        reopen();
        return R::fail(UploadError::Internal, "cannot move the upload into place: " + std::string(std::strerror(errno)));
    }
    auto put_back = [&] {
        // The version row did not commit: the bytes go back to being an upload,
        // and the (now empty again) claim keeps the version id reserved.
        if (::rename(s.storage_path.c_str(), data_path.c_str()) == 0) {
            int fd = ::open(s.storage_path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
            if (fd >= 0) ::close(fd);
        }
        reopen();
    };

    // 6. The transaction.
    IDatabase::UploadCommitArgs a;
    a.upload_id = upload_id;
    a.tenant = tenant;
    a.create_file = s.create_file;
    a.file_uid = s.file_uid;
    a.parent_uid = s.parent_uid;
    a.name = s.name;
    a.owner = user;
    a.permissions = 0644;
    if (s.create_file) a.grants = compute_initial_acl_grants(s.parent_uid, user, tenant);
    a.version_timestamp = s.version_timestamp;
    a.size = static_cast<int64_t>(s.declared_size);
    a.storage_path = s.storage_path;
    a.revised_by = user;
    a.if_match = opts.ignore_if_match ? "" : s.if_match;
    a.encrypted = s.encrypted;
    a.declared_sha256 = s.declared_sha256;
    auto committed = context->db->upload_commit(a);
    if (!committed.ok()) {
        put_back();
        if (committed.code == UploadError::NameClash && opts.replace) {
            // Lost the name race inside the transaction: same path as above.
            return reencode_upload_into(s, committed.error, user, roles, tenant);
        }
        if (committed.code == UploadError::HeadMoved) {
            return R::fail(UploadError::HeadMoved, "the file has changed since " + s.if_match + "; newest is " +
                                                       (committed.error.empty() ? "(none)" : committed.error));
        }
        return committed;
    }

    // 7. After commit: tracking, backup, events, the D2 hash.
    if (context->storage_tracker) {
        context->storage_tracker->record_file_creation(s.storage_path, s.declared_size, tenant);
    }
    if (context->object_store) {
        {
            std::lock_guard<std::mutex> lock(queue_mutex_);
            backup_queue_.push({s.file_uid, tenant, s.version_timestamp});
        }
        queue_cv_.notify_one();
    }
    // The same two events touch + PUT produce, so consumers see a chunked
    // upload exactly as they see the single-request path.
    if (s.create_file) emit_fs_event(tenant, FileEventType::FileCreated, s.file_uid, user);
    emit_fs_event(tenant, FileEventType::FileUpdated, s.file_uid, user);
    if (!s.create_file) {
        if (auto r = retire_superseded_sidecar_versions(s.file_uid, user, roles, tenant); !r.success) {
            SERVER_LOG_ERROR("FileSystem", "sidecar " + s.file_uid + " keeps superseded versions: " + r.error);
        }
    }
    {
        std::lock_guard<std::mutex> g(upload_maint_mu_);
        upload_hash_queue_.push_back({tenant, s.file_uid, s.version_timestamp, s.declared_sha256});
    }
    upload_maint_cv_.notify_one();
    SERVER_LOG_INFO("FileSystem::complete_upload", "upload " + upload_id + " committed as " + s.file_uid + "@" +
                    s.version_timestamp);
    return committed;
}

// A same-named file appeared during a new-file upload and replace was asked
// for. The sealed blocks are bound to the uid chosen at create (v2 AAD), so
// they cannot simply be attached to the other file: the content is re-read and
// written through put_stream — which checks WRITE on that file, reserves a
// fresh version id and does the ordinary bookkeeping — then the orphan goes.
UploadResult<UploadCommitResult> FileSystem::reencode_upload_into(const UploadSession& s,
                                                                  const std::string& target_uid,
                                                                  const std::string& user,
                                                                  const std::vector<std::string>& roles,
                                                                  const std::string& tenant) {
    using R = UploadResult<UploadCommitResult>;
    auto context = get_tenant_context(tenant);
    auto reopen = [&] { context->db->upload_transition(s.id, tenant, kStateCommitting, kStateOpen); };
    const std::string key = s.encrypted ? context->config.encryption_key : "";
    const std::string data_path = upload_paths::data_path(s.storage_path);
    std::vector<uint8_t> header, tail;
    if (!from_hex(s.header_hex, header)) { reopen(); return R::fail(UploadError::Internal, "stored header is not hex"); }
    v2::BlockSealer sealer(key, identity_of(s), s.declared_size, header, sealer_options(s));
    if (auto e = sealer.error(); e || (e = sealer.tail(tail))) {
        reopen();
        return R::fail(UploadError::Internal, std::string("v2 trailer: ") + e.detail);
    }
    {
        Fd f(::open(data_path.c_str(), O_WRONLY | O_CLOEXEC));
        int err = 0;
        if (f.fd < 0 || !pwrite_all(f.fd, tail.data(), tail.size(), sealer.tail_offset(), err) ||
            ::ftruncate(f.fd, static_cast<off_t>(sealer.stored_size())) != 0) {
            reopen();
            return R::fail(UploadError::Internal, "cannot finish the upload file");
        }
    }
    LocalBlob blob;
    if (auto e = blob.open(data_path, key, identity_of(s))) {
        reopen();
        return R::fail(UploadError::Internal, std::string("upload blob does not verify: ") + e.detail);
    }
    uint64_t pos = 0;
    std::string read_error;
    auto next = [&](std::vector<uint8_t>& out) -> bool {
        out.clear();
        if (pos >= s.declared_size) return false;
        const uint64_t len = std::min(kReadWindow, s.declared_size - pos);
        auto e = blob.reader.read_range(pos, len, [&](const uint8_t* p, size_t n) {
            out.insert(out.end(), p, p + n);
            return true;
        });
        if (e) { read_error = e.detail; out.clear(); return false; }
        pos += len;
        return true;
    };
    auto wrote = put_stream(target_uid, next, user, roles, tenant);
    if (!wrote.success || !read_error.empty() || pos != s.declared_size) {
        // A refused WRITE on the other file is final; anything else can retry.
        if (!wrote.success && wrote.error.find("permission") != std::string::npos) {
            context->db->upload_transition(s.id, tenant, kStateCommitting, kStateAborted);
            discard_upload_files(s);
            context->db->upload_delete(s.id, tenant);
            return R::fail(UploadError::PermissionDenied, wrote.error);
        }
        reopen();
        return R::fail(UploadError::Internal, "re-encode failed: " + (read_error.empty() ? wrote.error : read_error));
    }
    context->db->upload_transition(s.id, tenant, kStateCommitting, kStateAborted);
    discard_upload_files(s);
    context->db->upload_delete(s.id, tenant);
    auto fi = context->db->get_file_by_uid(target_uid, tenant);
    UploadCommitResult out;
    out.file_uid = target_uid;
    out.version = (fi.success && fi.value.has_value()) ? fi.value->version : "";
    out.created = false;
    out.reencoded = true;
    if (!out.version.empty()) {
        std::lock_guard<std::mutex> g(upload_maint_mu_);
        upload_hash_queue_.push_back({tenant, target_uid, out.version, s.declared_sha256});
    }
    upload_maint_cv_.notify_one();
    SERVER_LOG_INFO("FileSystem::complete_upload", "upload " + s.id + " re-encoded into " + target_uid +
                    " (a same-named file appeared during the upload)");
    return R::success(out);
}

// ---------------------------------------------------------------------------
// Sweep and background hashing
// ---------------------------------------------------------------------------

int FileSystem::sweep_expired_uploads() {
    if (!tenant_manager_) return 0;
    // Sessions are global: the shared database reaches every tenant's. (Going
    // through a tenant context would auto-register whichever tenant was named.)
    std::shared_ptr<IDatabase> db = tenant_manager_->shared_database();
    if (!db) return 0;
    auto stale = db->upload_list_stale(kStuckCommitSeconds, 500);
    if (!stale.ok()) {
        SERVER_LOG_ERROR("FileSystem::sweep_expired_uploads", stale.error);
        return 0;
    }
    int handled = 0;
    for (const auto& s : stale.value) {
        if (s.state == kStateCommitting) {
            // A process died mid-commit. If it got as far as the rename, the
            // bytes are at the version path with no row: move them back so the
            // client's retry of complete finds the upload intact.
            std::error_code ec;
            const std::string data_path = upload_paths::data_path(s.storage_path);
            if (!std::filesystem::exists(data_path, ec) && std::filesystem::exists(s.storage_path, ec) &&
                std::filesystem::file_size(s.storage_path, ec) > 0) {
                auto ctx = get_tenant_context(s.tenant);
                auto fi = ctx && ctx->db ? ctx->db->get_version_content_hash(s.file_uid, s.version_timestamp, s.tenant)
                                         : Result<IDatabase::VersionContentHash>::err("no db");
                if (!fi.success) {   // no version row: it really did not commit
                    if (::rename(s.storage_path.c_str(), data_path.c_str()) == 0) {
                        int fd = ::open(s.storage_path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
                        if (fd >= 0) ::close(fd);
                    }
                } else {
                    // It committed and only the session delete was lost.
                    db->upload_delete(s.id, s.tenant);
                    ++handled;
                    continue;
                }
            }
            db->upload_transition(s.id, s.tenant, kStateCommitting, kStateOpen);
            SERVER_LOG_WARN("FileSystem::sweep_expired_uploads", "upload " + s.id + " was stuck committing; reopened");
            ++handled;
            continue;
        }
        if (s.state == kStateOpen) {
            auto t = db->upload_transition(s.id, s.tenant, kStateOpen, kStateAborted);
            if (!t.ok() || !t.value) continue;   // a part or a commit got there first
            SERVER_LOG_INFO("FileSystem::sweep_expired_uploads", "upload " + s.id + " expired");
        }
        discard_upload_files(s);
        db->upload_delete(s.id, s.tenant);
        ++handled;
    }
    return handled;
}

void FileSystem::hash_uploaded_version(const UploadHashJob& job) {
    auto context = get_tenant_context(job.tenant);
    if (!context || !context->db || !context->storage) return;
    const std::string path = context->storage->get_storage_path(job.file_uid, job.version, job.tenant);
    auto tr = context->db->get_version_transform(job.file_uid, job.version, job.tenant);
    const bool encrypted = tr.success && tr.value.has_value() && tr.value->encrypted.value_or(false);
    const std::string key = encrypted ? context->config.encryption_key : "";
    v2::VersionIdentity id;
    id.file_uid = job.file_uid;
    id.version_timestamp = job.version;
    LocalBlob blob;
    if (auto e = blob.open(path, key, id)) {
        // Culled already, or a v1 re-encode target: not an error of the upload,
        // but worth saying — the hash is then simply absent.
        SERVER_LOG_WARN("FileSystem::hash_uploaded_version", "cannot hash " + job.file_uid + "@" + job.version +
                        ": " + v2::status_name(e.status) + " " + e.detail);
        return;
    }
    SHA256_CTX sha;
    SHA256_Init(&sha);
    // Reading every block also VERIFIES every block's tag — the full check
    // the commit skipped to stay fast (D2).
    auto e = blob.reader.read_all([&](const uint8_t* p, size_t n) { SHA256_Update(&sha, p, n); return true; });
    if (e) {
        SERVER_LOG_ERROR("FileSystem::hash_uploaded_version", "version " + job.file_uid + "@" + job.version +
                         " FAILED verification: " + v2::status_name(e.status) + " " + e.detail);
        return;
    }
    uint8_t d[SHA256_DIGEST_LENGTH];
    SHA256_Final(d, &sha);
    const std::string hex = to_hex(d, sizeof d);
    const bool mismatch = !job.declared_sha256.empty() && job.declared_sha256 != hex;
    if (mismatch) {
        SERVER_LOG_ERROR("FileSystem::hash_uploaded_version", "version " + job.file_uid + "@" + job.version +
                         " does not match the SHA-256 its uploader declared (stored " + hex + ")");
    }
    auto r = context->db->set_version_content_hash(job.file_uid, job.version, hex, mismatch, job.tenant);
    if (!r.success) SERVER_LOG_ERROR("FileSystem::hash_uploaded_version", r.error);
}

void FileSystem::start_upload_maintenance() {
    if (upload_maint_running_.exchange(true)) return;
    upload_maint_thread_ = std::thread(&FileSystem::upload_maintenance_loop, this);
}

void FileSystem::stop_upload_maintenance() {
    if (!upload_maint_running_.exchange(false)) return;
    upload_maint_cv_.notify_all();
    if (upload_maint_thread_.joinable()) upload_maint_thread_.join();
}

void FileSystem::upload_maintenance_loop() {
    auto next_sweep = steady_clock::now() + std::chrono::seconds(30);
    while (upload_maint_running_.load()) {
        UploadHashJob job;
        bool have = false;
        {
            std::unique_lock<std::mutex> lk(upload_maint_mu_);
            upload_maint_cv_.wait_until(lk, next_sweep, [&] {
                return !upload_maint_running_.load() || !upload_hash_queue_.empty();
            });
            if (!upload_maint_running_.load()) break;
            if (!upload_hash_queue_.empty()) {
                job = upload_hash_queue_.front();
                upload_hash_queue_.pop_front();
                ++upload_hash_busy_;
                have = true;
            }
        }
        if (have) {
            try { hash_uploaded_version(job); } catch (const std::exception& e) {
                SERVER_LOG_ERROR("FileSystem::upload_maintenance_loop", e.what());
            }
            std::lock_guard<std::mutex> g(upload_maint_mu_);
            --upload_hash_busy_;
            upload_hash_idle_cv_.notify_all();
        }
        if (steady_clock::now() >= next_sweep) {
            try { sweep_expired_uploads(); } catch (const std::exception& e) {
                SERVER_LOG_ERROR("FileSystem::upload_maintenance_loop", e.what());
            }
            next_sweep = steady_clock::now() + std::chrono::seconds(60);
        }
    }
}

bool FileSystem::wait_for_upload_hashes(int timeout_ms) {
    std::unique_lock<std::mutex> lk(upload_maint_mu_);
    return upload_hash_idle_cv_.wait_for(lk, std::chrono::milliseconds(timeout_ms), [&] {
        return upload_hash_queue_.empty() && upload_hash_busy_ == 0;
    });
}

Result<std::string> FileSystem::version_content_sha256(const std::string& file_uid, const std::string& version,
                                                       const std::string& tenant) {
    auto context = get_tenant_context(tenant);
    if (!context || !context->db) return Result<std::string>::err("Database not available for tenant: " + tenant);
    auto h = context->db->get_version_content_hash(file_uid, version, tenant);
    if (!h.success) return Result<std::string>::err(h.error);
    return Result<std::string>::ok(h.value.sha256);
}

Result<bool> FileSystem::version_hash_mismatch(const std::string& file_uid, const std::string& version,
                                               const std::string& tenant) {
    auto context = get_tenant_context(tenant);
    if (!context || !context->db) return Result<bool>::err("Database not available for tenant: " + tenant);
    auto h = context->db->get_version_content_hash(file_uid, version, tenant);
    if (!h.success) return Result<bool>::err(h.error);
    return Result<bool>::ok(h.value.mismatch);
}

} // namespace fileengine
