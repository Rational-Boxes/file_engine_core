#pragma once

// Chunked, resumable uploads for large files.
// design_documents/PROPOSAL_chunked_uploads.md
//
// An upload is a SESSION: created with the file's total size, fed parts in any
// order (possibly over days, possibly across core restarts), then committed
// once. Nothing is visible to any reader until the commit transaction — a new
// file has no row, an existing file has no new version — so a half-finished
// upload can never be listed, downloaded or backed up.
//
// Parts are sealed into finished v2 blocks as they arrive (v2::BlockSealer) and
// written IN PLACE at their arithmetic offsets in `<version path>.upload`; the
// commit appends the trailer and renames the file into place. No plaintext is
// ever at rest and there is no assembly copy (decision D1).

#include <cstdint>
#include <string>
#include <vector>

namespace fileengine {

//: Limits, all enforced at CREATE from the declared size, before a byte is
//: stored (§4.8, decision D5 — against size-based denial of service).
struct UploadLimits {
    //: Server-chosen part size. Always a multiple of the v2 block size, so each
    //: part seals to whole blocks on its own.
    uint64_t part_size = 64ull << 20;
    //: A client may ask for a part size in [min, max]; anything else gets the default.
    uint64_t min_part_size = 8ull << 20;
    uint64_t max_part_size = 512ull << 20;
    //: Per file.
    uint64_t max_file_bytes = 16ull << 30;
    //: Sum of the declared sizes of one user's open sessions.
    uint64_t max_inflight_bytes_per_user = 32ull << 30;
    //: Open sessions per user.
    int max_open_sessions_per_user = 20;
    //: Free space that must remain on the storage volume after every
    //: reservation: max(disk_floor_bytes, disk_floor_fraction × volume size).
    uint64_t disk_floor_bytes = 10ull << 30;
    double disk_floor_fraction = 0.10;
    //: Inactivity before a session expires; every part extends it.
    int64_t session_ttl_seconds = 24 * 3600;
};

enum class UploadError {
    None = 0,
    NotFound,            // no such session FOR THIS CALLER (another owner's is NotFound too)
    BadRequest,          // malformed request, wrong part length, hash mismatch
    PermissionDenied,
    TooLarge,            // declared size over max_file_bytes
    InflightExceeded,    // the user's open sessions would exceed the in-flight cap
    TooManySessions,
    InsufficientStorage, // the volume cannot hold it above the floor
    Conflict,            // parts missing, a part in progress, wrong state
    HeadMoved,           // if_match no longer names the newest version
    NameClash,           // a file of that name appeared and replace was not asked for
    Unavailable,         // read-only mode, no database
    Internal,
};

const char* upload_error_name(UploadError e);

template <typename T>
struct UploadResult {
    UploadError code = UploadError::None;
    std::string error;
    T value{};
    bool ok() const { return code == UploadError::None; }

    static UploadResult success(T v) { UploadResult r; r.value = std::move(v); return r; }
    static UploadResult fail(UploadError c, std::string msg) {
        UploadResult r; r.code = c; r.error = std::move(msg); return r;
    }
};

struct CreateUploadRequest {
    //: Exactly one of: target_file_uid (a new version of that file), or
    //: parent_uid + name (a new file, created at commit).
    std::string target_file_uid;
    std::string parent_uid;
    std::string name;
    uint64_t size = 0;
    //: Optional, whole-file, lowercase hex. Checked in the background after
    //: commit (D2): a mismatch is logged and recorded, never silently ignored.
    std::string sha256;
    //: Optional: the version the client last saw. Commit refuses (HeadMoved)
    //: when the file's newest version is no longer this one.
    std::string if_match;
    //: 0 = the server default.
    uint64_t part_size = 0;
    //: For parent+name: when a file of that name already exists, upload a new
    //: version of it (the SPA's replace-on-name rule) instead of refusing.
    bool replace = true;
};

struct UploadSession {
    std::string id;
    std::string tenant;
    std::string owner;
    //: The file the content is bound to. For a new file this uid is chosen at
    //: create — v2 binds the file uid into every block — and the row with that
    //: uid is inserted at commit.
    std::string file_uid;
    bool create_file = false;
    std::string parent_uid;
    std::string name;
    uint64_t declared_size = 0;
    uint64_t part_size = 0;
    uint32_t block_size = 0;
    std::string header_hex;         // the v2 header: salt, caps, identity
    std::string version_timestamp;  // reserved at create (write-start is authoritative)
    std::string storage_path;       // the reserved version path; data is at path + ".upload"
    std::string if_match;
    std::string declared_sha256;
    bool encrypted = true;
    uint64_t bytes_received = 0;
    int64_t created_at = 0;         // epoch seconds
    int64_t expires_at = 0;
    std::string state;              // open | committing | done | aborted

    uint32_t part_count() const {
        if (part_size == 0) return 0;
        if (declared_size == 0) return 1;
        return static_cast<uint32_t>((declared_size + part_size - 1) / part_size);
    }
    uint64_t part_length(uint32_t n) const {
        if (n + 1 < part_count()) return part_size;
        return declared_size - static_cast<uint64_t>(n) * part_size;
    }
};

struct UploadPartRecord {
    uint32_t n = 0;
    uint64_t plaintext_len = 0;
    std::string sha256;   // lowercase hex of the part's plaintext
};

struct UploadStatus {
    UploadSession session;
    std::vector<UploadPartRecord> parts;   // ascending by n
};

struct CompleteUploadOptions {
    //: A file of the same name appeared during the upload: add this content to
    //: it as a new version (true) or refuse with NameClash (false).
    bool replace = true;
    //: Commit even though if_match no longer holds — the client's explicit
    //: "I know, keep mine" after a HeadMoved.
    bool ignore_if_match = false;
};

struct UploadCommitResult {
    std::string file_uid;
    std::string version;
    bool created = false;    // a new file row was inserted
    //: The content had to be re-encoded into another file (a same-named file
    //: appeared during the upload and replace was asked for). Rare, and costs
    //: one sequential pass; reported so it is visible rather than silent.
    bool reencoded = false;
};

//: Storage-tree helpers shared with the scanners that must not treat an
//: in-progress upload as a version (ObjectStoreSync, the cull).
namespace upload_paths {
constexpr const char* kSuffix = ".upload";
std::string data_path(const std::string& version_path);
//: True for a `*.upload` file, and for the EMPTY claim file at a version path
//: whose `.upload` sibling exists (the version id an upload holds reserved).
bool is_upload_artifact(const std::string& path);
} // namespace upload_paths

} // namespace fileengine
