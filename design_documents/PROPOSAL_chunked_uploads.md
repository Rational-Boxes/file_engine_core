# Proposal: chunked, resumable uploads for large files (front and back end)

**Status:** DRAFT, 2027-01-01. All decisions (D1–D5) made by the owner (§12). Nothing built.
**Scope:** `file_engine_core` (upload sessions, v2 part encoding, commit), `http_bridge` (REST routes, caps), `frontend` (uploader). SDKs and the sync daemon follow (§13).
**Related:** `rsync_delta_updates.md` §11.1, §18.9 and §20, where this is the step-3 prerequisite; `storage_pipeline.md` §6 (format v2).

## 1. Where upload support stands today (checked 2027-01-01)

| Layer | What it does | Limit |
|---|---|---|
| SPA `uploadService.upload` | One `PUT /v1/files/{uid}/content` with the whole `File` as the body. Progress via XHR. A failure restarts from zero. | whatever the path below allows |
| nginx (prod) | `/api/` streams the body through (`proxy_request_buffering off`) | **4 GiB** `client_max_body_size` on `/api/` (the site default 1 GiB applies elsewhere). WebDAV: unlimited. |
| http_bridge `putContent` | Streams the body in 256 KiB reads into gRPC `StreamFileUpload`. Memory is flat. | **5 GiB** `HTTP_MAX_UPLOAD_BYTES`, enforced **only when `Content-Length` is declared** (§8.1) |
| core `StreamFileUpload` → `put_stream` | Streams compress → encrypt → disk (v2 blocks), reserves the version id at start, releases it on failure | none of its own |
| WebDAV | Streams PUT | unlimited at nginx |

So the REST interface **streams** (memory never scales with file size) but
does **not chunk**. An upload is one all-or-nothing HTTP request:

- nothing above 4 GiB can be uploaded through the web app or the REST API;
- a dropped connection, a laptop sleep, or a proxy timeout on a 3 GiB upload throws away all of it;
- there is no way to parallelise, or to resume after a page reload.

There is no chunked, multipart or resumable route anywhere: not in the bridge,
the core proto, the SPA, `python_interface` or `javascript_interface`. (The
"multipart" in the core is its own `CreateMultipartUpload` to S3 for
replication, not a client feature.)

## 2. Goals and non-goals

**Goals**
- Upload files of any size (bounded only by quota and a configurable per-file
  maximum) through REST and the web app, **in independent parts**.
- **Resume** after any interruption, part-granular: re-send only missing parts.
- **Atomic visibility:** the file, or the new version, appears only when the
  upload is complete and verified. No half-written version is ever readable.
- **No plaintext at rest**, including parts in flight. Parts are stored
  already encrypted in the final v2 format.
- Parallel part upload for throughput.
- The same primitive for the SPA, SDKs and the future sync daemon.

**Non-goals (this proposal)**
- tus or S3-API wire compatibility (§12, D4).
- Deduplication, delta (that is `rsync_delta_updates.md`), WebDAV changes.

## 3. REST protocol (http_bridge)

```text
POST /v1/uploads
  {"parent": "<dir uid>", "name": "report.mp4"}          new file, created on commit
  | {"file": "<file uid>"}                               new version of an existing file
  + "size": <bytes> (REQUIRED), "sha256": "<hex>" (optional, whole file),
    "if_match": "<version>" (optional, for existing files; see §4.6)
  201 {"upload_id": "...", "part_size": 67108864, "parts": 48,
       "expires_at": "...", "block_size": 1048576}

PUT  /v1/uploads/{id}/parts/{n}          n = 0..parts-1
  Content-Length: part_size (the last part: the remainder)
  X-Part-SHA256: <hex>                  (optional; verified if present)
  204 {ETag: "<part sha256>"}    re-PUT of the same n replaces it (idempotent retries)

GET  /v1/uploads/{id}                    → {"received": [0,1,2,5], "bytes_received": …,
                                            "expires_at": …, "state": "open"}
POST /v1/uploads/{id}/complete           → 201 {"uid": "...", "version": "..."}
                                           409 missing parts / if_match lost / name clash
DELETE /v1/uploads/{id}                  → 204, parts discarded, version id released
```

- `part_size` is chosen by the server (§10), always a **multiple of the 1 MiB v2
  block size**, so every part encodes to whole blocks independently (§4.2).
- Each part request is small (default 64 MiB), far under every cap. A
  retry costs at most one part. A part is streamed, never buffered whole.
- An upload belongs to its creator and tenant. Any other caller gets 404.
- The existing single-request `PUT …/content` stays for small files and old clients.

## 4. Core design

### 4.1 Upload sessions

New per-tenant table, with matching gRPC RPCs (`CreateUpload`, `UploadPart`
(client-streaming), `GetUpload`, `CompleteUpload`, `AbortUpload`):

```text
upload_session
  id, tenant, owner_uid, target_file_uid NULL, parent_uid NULL, name NULL,
  declared_size, part_size, block_size, header (v2 header bytes: salt, key_id, caps),
  version_timestamp   -- reserved at CREATE (see 4.4)
  if_match NULL, declared_sha256 NULL,
  created_at, expires_at, state (open|committing|done|aborted)
upload_part
  upload_id, n, stored_len, plaintext_len, sha256, block_index_slice (stored lengths)
```

Permission checks happen at create (WRITE on the file, or WRITE on the parent
for a new file) **and again at complete**, because ACLs may change during a long upload.

### 4.2 Parts are finished v2 blocks, not staged plaintext

The v2 format makes this possible.

- Blocks are independent.
- The nonce is `salt ‖ block_index`.
- Each block's AAD binds the header, the block index, the final-block flag and the version identity.

With the header fixed at create and the total size declared, the server knows, for
any part `n`, exactly which block indices it covers and which block is final. So
`UploadPart` runs the ordinary v2 block encoder over the part's plaintext,
starting at block index `n·part_size/block_size`, and writes **finished,
encrypted, authenticated blocks** to `…/<version>.upload/part-<n>`. Nothing in
flight is plaintext. The part's stored block lengths are recorded for the trailer index.

A part whose plaintext length disagrees with the declared size (wrong size for
a middle part, or wrong remainder for the last) is refused with 400 before the
upload is accepted.

### 4.3 Commit

`CompleteUpload`:
1. Lock the session (`state = committing`).
2. Verify every part is present.
3. Re-check WRITE, and `if_match` if set.
4. **Assemble** `header + part-0 … part-(N-1) + trailer + footer` into the reserved version path: one sequential local copy, or `copy_file_range`/reflink where the file system allows it. (D1 below removes the copy for uncompressed uploads.)
5. Write the trailer (block count, plaintext size, index from the part slices, trailer tag) and the footer.
6. Verify:
   - always: per-part SHA-256 (when the client sent them);
   - when `declared_sha256` is set: one sequential read-decrypt pass over the assembled version (see D2).
7. In **one transaction**:
   - create the file row (new file) or check the head (`if_match`);
   - `insert_version`;
   - record the storage transform.
8. Queue the object-store backup, emit `FileCreated`/`FileUpdated`, write the audit record (one `file.write`, with `method: chunked` and the part count).
9. Delete the part files and the session.

Until step 7 commits, no reader can see the file or version: **atomic visibility**.

### 4.4 Version id and ordering

The platform rule is "write-start time is authoritative", so the version id is
**reserved at create**, through the same O_EXCL claim `put_stream` uses.

- A long upload therefore sorts by when it started. If another write to the same file starts later and finishes first, the upload commits as a back version, exactly as two overlapping `PUT`s behave today.
- `if_match` (§4.6) is how a client says "only if nobody else wrote meanwhile".
- Abort or expiry releases the claim.

### 4.5 New files are created at commit, not before

Today the SPA does `touch` then `PUT`. A `touch` alone makes a visible file
with no version (its bytes 404) for the whole upload. That is acceptable for
seconds, and wrong for an hour-long upload. With `{"parent", "name"}` the file
row is created in the commit transaction.

- **Name clash at commit:** if a child of that name appeared meanwhile, follow the SPA's existing replace-on-name rule: add a new version to it when `replace: true` (the SPA default), else return 409.

### 4.6 Conditional commit

`if_match` (the version the client last saw) is checked in the commit
transaction, under a per-file advisory lock: the `insert_version_if_head`
primitive from `rsync_delta_updates.md` §7.2. Building it here makes it
available to `PUT …/content` and delta upload later.

### 4.7 Expiry and cleanup

- Sessions expire after `upload.session_ttl` (default 24 h) of inactivity. Each part PUT extends the expiry.
- A core sweep (the reconcile loop) aborts expired sessions, deletes part files and releases the version claims.
- **Disk:** parts live on the local cache volume. The cache cull must never touch `*.upload/` (they are not yet backed up), and free-space checks count in-flight parts. A create that would exceed free space or quota fails up front with 507/413.

### 4.8 Size limits and disk reservation (D5: limits are required, against size-based DoS)

An upload declares its size up front, so every limit is enforced **at create**,
before a byte is stored. Nothing is uploaded only to be refused at the end. The layers:

1. **Per file:** `upload.max_file_bytes` (deployment default 16 GiB; a tenant may be set lower).
2. **Per user, in flight:** the sum of `declared_size` over the user's open sessions ≤ `upload.max_inflight_bytes_per_user` (default 32 GiB), plus the session-count cap (§5).
3. **Disk reservation:** the core keeps a running total of declared-but-uncommitted bytes. Create is refused (507) unless `free space − reserved − declared_size ≥ floor`, where floor = max(10 GiB, 10% of the volume). A burst of sessions cannot jointly overcommit the disk, even within the per-user limits.
4. **Tenant storage quota** (when enforced): declared size plus current usage.
5. **Parts** beyond the declared size, or a part longer than its slot, are refused mid-stream (the §8.1 byte counting).

Reservations are released at commit (the bytes are then real), abort and expiry.
*Why these numbers:* production's content volume had 29 GB free of 158 GB on
2027-01-01, so a 100 GiB default (the first draft) would let one upload fill it.
The defaults are deliberately sized to the current host and are configuration,
not code.

## 5. http_bridge

- **Routes** as §3, thin over the RPCs.
  - Parts are read from the body in 256 KiB reads and streamed to `UploadPart`, as `putContent` does now.
  - Parts go under the streaming body cap, set to `part_size` plus slack. Everything else stays under the 100 MiB JSON cap.
- **§8.1 fix:** count bytes on every streaming body and stop at the cap, whether or not `Content-Length` was declared.
- Audit: create/abort as `upload.*` detail. The single `file.write` is emitted at commit (by the core's event and the door's audit), never one per part.
- Rate limit session creation per user. Cap concurrent open sessions per user (default 20).
- Capability: advertise `uploads: {chunked: true, part_size, max_file_bytes}` so clients can detect the feature, the same pattern as other optional features.

## 6. SPA

- `uploadService.upload(parent, file)`:
  - files under `chunkThreshold` (default 64 MiB) keep the single PUT;
  - larger files use the chunked path when the capability is present, else fall back to the single PUT with a clear message above 4 GiB.
- **Transfer:**
  - `file.slice()` per part, 3 parts in flight (configurable);
  - each part retried with back-off on network errors, 5xx and 429;
  - progress is the sum of bytes sent over all parts.
- **Resume:**
  - the upload id is kept in `localStorage`, keyed by parent + name + size + `lastModified`, per user (cleared with the session on sign-out, like the tenant pin);
  - after a reload or crash, the upload panel lists interrupted uploads;
  - the user re-selects the file (browsers cannot reopen it themselves). The SPA checks size + `lastModified`, asks `GET /v1/uploads/{id}` what is missing, and continues;
  - where the File System Access API exists, a retained handle avoids re-selection.
- **Cancel** → `DELETE`. Closing the tab mid-upload leaves the session to resume or expire. Say so in the panel.
- Optional part hashes: compute SHA-256 per part in a Web Worker (SubtleCrypto) only if it doesn't slow the upload noticeably. Measure first.
- Help topic: large uploads, resuming, the size limit.

## 7. Other clients

- `python_interface` / `javascript_interface`: an `upload_large(path|stream, …)` helper on the same REST routes. It becomes the transfer engine for the sync daemon and backup mode (`rsync_delta_updates.md` §18–§19).
- WebDAV is unchanged: it already streams without a cap, and WebDAV clients don't chunk. (Core sessions could later serve WebDAV's internal retries, but that isn't needed.)

## 8. Security

### 8.1 Found while checking: the bridge's cap has a gap

`http_server.cpp:314` refuses an over-cap body only when `Content-Length` is
declared. A `Transfer-Encoding: chunked` PUT has no declared length, and
`putContent` counts nothing, so it streams without limit.

- **Production is not exposed:** the bridge listens only on `127.0.0.1:8090`, and nginx enforces its 4 GiB limit on chunked bodies too.
- **Dev is exposed:** the bridge binds `0.0.0.0:8090` there.

Fix it with this work (count bytes in every streaming handler). It is also worth doing on its own.

### 8.2 The design

- Sessions are bound to creator + tenant. An id reveals nothing and works for nobody else.
- Part data is never plaintext at rest (§4.2).
- The final-block flag and the declared size in the AAD prevent truncation or extension at commit. The trailer tag covers the assembled index.
- Permissions are re-checked at commit.
- Resource-exhaustion limits: sessions per user, the declared-size cap, free space, expiry.
- Audit: the PII rule applies. The file is referenced by uid and the name never logged.

## 9. Failure modes

| Case | Result |
|---|---|
| Part fails mid-transfer | That part's file is discarded; client re-PUTs part n |
| Duplicate part PUT | Last complete one wins; part files are replaced atomically (write to temp, rename) |
| Commit with parts missing | 409 + list of missing parts |
| ACL revoked during upload | Commit 403; session aborted |
| Name created meanwhile | Replace-on-name (SPA default) or 409 |
| `if_match` lost | 409 with the current head; parts kept so the client can retry with `replace` |
| Session expired | 404 on any call; the client starts over (the SPA explains why) |
| Core restart mid-upload | Sessions and parts are durable; uploads resume |
| Disk fills mid-upload | Part PUT 507; the session stays open for later retry |

## 10. Configuration

| Key | Default | Notes |
|---|---|---|
| `upload.part_size` | 64 MiB | multiple of the v2 block size; the client may request 8–512 MiB |
| `upload.max_file_bytes` | 16 GiB | per file, at create; tenant may be lower (D5) |
| `upload.max_inflight_bytes_per_user` | 32 GiB | sum of open sessions' declared sizes |
| `upload.disk_floor` | max(10 GiB, 10%) | free space kept after all reservations |
| `upload.session_ttl` | 24 h | from the last activity |
| `upload.max_open_sessions_per_user` | 20 | bridge |
| bridge `HTTP_MAX_UPLOAD_BYTES` | 5 GiB | unchanged for the single PUT; parts use `part_size + 1 MiB` |
| nginx `/api/` | 4g | unchanged; could drop once clients move to parts |

## 11. Tests

- **Core:**
  - round-trip with random sizes (1 block, exact part multiples, remainders), parts out of order and in parallel;
  - bytes identical on read;
  - v2 verification passes;
  - a truncated or reordered assembly fails the tag checks;
  - expiry releases the version claim and removes parts;
  - the cull never touches `*.upload/`;
  - `if_match` race;
  - create-on-commit visibility (nothing listed before commit);
  - restart mid-upload, then resume.
- **Bridge:** a live `tests/test_e2e_chunked_upload.sh` covering:
  - the §3 status codes;
  - ownership (another user gets 404);
  - the caps, including a `Transfer-Encoding: chunked` over-cap PUT refused (§8.1);
  - audit once per upload.
- **SPA:**
  - vitest for the part scheduler, retries and resume matching;
  - Playwright `e2e/chunked-upload.mjs`: a 300 MB file, with the network cut mid-upload and resumed; a reload followed by re-selecting the file; cancel; the fallback when the capability is absent.

## 12. Decisions for the owner

- **D1 — DECIDED: uncompressed, in place, zero-copy commit (compressible-MIME path later).** *Original question:* uncompressed large uploads, zero-copy commit?
  - If chunked uploads are always stored without compression (v2 `uniform-stored-length`), every block's stored offset is arithmetic. Parts can then be written in place into the final file, and commit only appends the trailer and footer: no assembly copy.
  - Most large files (video, archives, images, models) gain little from compression anyway, and `PROPOSAL_selective_compression.md` already leaves media uncompressed.
  - Alternative: compress when the MIME type is compressible, and pay one sequential local copy at commit.
  - *Recommend:* in place + uncompressed by default, with the compressible-MIME path as a follow-up.
- **D2 — DECIDED: per-part hashes always; whole-file SHA-256 computed in the background and stored on the version.** *Original question:* whole-file SHA-256 at commit. Verifying a declared whole-file hash needs one read pass, slow for 50 GB. Options:
  - verify synchronously;
  - commit first and verify in the background, flagging on mismatch;
  - rely on per-part hashes only.

  *Recommend:* per-part hashes always. Compute the whole-file hash in the background and store it on the version: the per-version content hash the sync work needs anyway.
- **D3 — DECIDED: 64 MiB × 3, tune after measurement.** *Original:* default part size and parallelism: 64 MiB × 3. Fine for broadband and the 4 GiB ingress; tune after measurement.
- **D4 — DECIDED 2027-01-01: our own protocol (§3).** The scope is the web app's upload first, where we write both ends, so tus's client ecosystem doesn't pay for losing parallel parts. Core sessions stay protocol-neutral, so a tus front end can be added later if third-party uploads become a goal. *Original question:* own protocol vs tus. tus (tus.io) is a standard resumable-upload protocol with clients for many languages. It is sequential by default; parallelism needs the "concatenation" extension. Its offset model fits our part model poorly.
  - *Recommend:* our own small protocol (§3), shaped like S3 multipart, which people already know. Revisit if third-party client compatibility becomes a goal.
- **D5 — DECIDED: limits are required, to prevent size-based DoS.** Implemented as the layered limits in §4.8 (per file, per user in flight, disk reservation with a floor, quota). Defaults sized to the current host.

## 13. Phasing

1. Core sessions + part encoding + commit (D1 in-place path) + expiry; `if_match` primitive.
2. Bridge routes + §8.1 cap fix + capability + audit.
3. SPA chunked uploader + resume UI + help.
4. SDK helpers; then the sync daemon / backup client reuse it (`rsync_delta_updates.md` §20 step 3).

## 14. As implemented (2027-01-01, branch `feat/chunked-upload` in core, http_bridge, frontend)

Where the build departs from the proposal above, and why.

- **Session tables are global, not per tenant.** `public.upload_session` and
  `public.upload_part` carry a `tenant` column, and every query filters by tenant
  AND owner. The disk reservation (§4.8) is a property of the storage volume,
  which all tenants share. Admission has to add up every open session on it under
  one lock, and per-tenant tables would have made that a query across every schema.
- **The parts are written in place.** `<F>/<V>` is created empty by the O_EXCL
  version claim, and the data goes to `<F>/<V>.upload` at the arithmetic offsets
  the `BlockSealer` gives. Commit writes the trailer, truncates, fsyncs, does a
  structural Reader open, then renames over the claim. The suffix exists because
  `ObjectStoreSync` backs up any version-shaped local file it finds, and S3 is
  write-once: a half-written blob under the version's own name would have been
  uploaded. `get_local_file_paths` now skips upload artifacts.
- **Conditional commit holds a real lock.** `insert_version` now takes a
  transaction advisory lock on the file's head, and `upload_commit` takes the
  same lock plus a name lock on parent+name. Before this, `if_match` was a read
  followed by a write with no lock between them.
- **A name can appear during an upload.** A new file's uid is fixed at create,
  because the block AAD binds it. If another file takes the name before commit,
  `replace=true` re-encodes the finished blob into that file via `put_stream`
  (`reencoded: true` in the reply), and `replace=false` is a 409 `name_clash`.
- **Limits.** Layer 4 (tenant quota) is N/A: the core has no tenant quota. The
  bridge keeps no session cap of its own, because the core enforces the
  per-user open-session count at admission. The TTL is stored per session, so
  each part extends the expiry by that session's TTL, not by the current config.
- **Hash.** The whole-file SHA-256 is computed by the core's maintenance thread
  after commit. It is stored on the version (`content_sha256`), and a mismatch
  with a client-declared `sha256` is recorded (`content_sha256_mismatch`). The
  same pass is a full authenticated read of the committed blob.
- **Audit.** One `write` at commit, detail `{"method":"chunked","parts":N,"bytes":B}`;
  no filename. Events: FileCreated (new file) + FileUpdated, as touch + PUT.
- **SPA.** Files of 64 MiB or more go chunked if `GET /v1/capabilities` says so.
  Parts go 3 at a time; network errors, 408, 429 and 5xx are retried with
  exponential back-off. A 409 "missing parts" at commit re-asks the server once.
  Resume records live in localStorage, keyed by a hash of the user and by
  parent+name+size+lastModified. Resuming means re-picking the same file. Cancel
  DELETEs the session, and sign-out discards this user's sessions while the
  token is still good. Without the capability, a file over 4 GiB is refused
  before anything is created.

### Bugs found while building it (all fixed on the branch)

1. **A truncated single PUT became the current version.** When a client
   disconnected mid-body, `StreamFileUpload`'s reader treated the failed `Read()`
   as end-of-stream, and the partial body was committed. It now throws when the
   call is cancelled. On the bridge, a Content-Length body that ends short is a
   400, and the stream is cancelled rather than finished with `WritesDone`.
2. **The core could terminate on the first chunk.** An exception from the first
   `next_chunk` in `put_stream`'s format probe was not caught.
3. **§8.1 (chunked-transfer bodies bypassing the cap).** Fixed as designed: every
   JSON body is read through a bounded reader (413), and a streamed body is counted.
4. **A reused seal buffer corrupted multi-block parts (caught by the live E2E).**
   `gcm_seal` appends to its output; `BlockSealer::seal_block` did not clear it.
   With one block per part (every unit test) this is invisible. With 8 MiB
   parts of 1 MiB blocks, each encrypted block's slot got its predecessor's
   ciphertext, and the download failed authentication at block 1. The
   verification pass caught it (`FAILED verification: bad-block`), so the file
   was never silently accepted. It now has a unit test and a multi-block live test.
