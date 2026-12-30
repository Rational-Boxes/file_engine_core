# file_engine_core — testing report (branch `test/hardening-mutation-fuzz`, 2026-12-30)

Only tests, test helpers and test CMake changed. No product source was modified.

## Scope and how to run

```bash
cd build && make -j4                      # existing Release build directory
ctest --output-on-failure                 # everything (serially; do NOT use ctest -j, see below)
ctest -L unit                             # no infrastructure
ctest -L fuzz                             # the seeded fuzz suite only
ctest -L regression                       # B1-B4 regressions (formerly the known_bug pins; none are left)
python3 tests/mutation/run_mutations.py   # curated mutation harness (all 43 cases)
python3 tests/mutation/run_mutations.py M05 M13   # selected cases
FUZZ_ITERATIONS=2000 FUZZ_SEED=7 ./build/tests/fuzz_parsers_tests
```

Fuzz environment variables (all fuzz targets, `tests/fuzz_support.h`): `FUZZ_ITERATIONS` (default 200),
`FUZZ_SEED` (default 20261230). Every failure line prints seed + iteration. No new dependencies: `std::mt19937_64`.

`ctest -j` is still unsafe (`accountability_live_tests` counts global records; known from earlier work).

## Baseline vs after (this machine, 2026-12-30)

| | registered | passed | failed | skipped |
|---|---|---|---|---|
| Baseline (main @ 3372fd9) | 39 | 25 | 0 | 14 |
| After | 46 | 30 | 0 | 16 |

The baseline's 25 passes included three tests that measured nothing (`pool_lifecycle`, `multipart_abort_integration`
and `test_s3_integration`; see below). Nine more evaluated none of their `assert()`s. After: +1 fuzz suite, +6 known-bug
pins. `pool_lifecycle` and `multipart_abort_integration` now report as SKIPPED, which is accurate.

**Not run here.** The brief said Postgres :5434 / MinIO :9000 / OpenLDAP :1389 would be up. They were not: only
another project's look-alikes were running (`postgres` on :6432, `gc-minio` on :9100, `openldap-gc` on :2389). The
fixtures were not started, per the brief's "start nothing". So every DB-backed suite skipped, each with a truthful
reason ("SKIP: no Postgres at localhost:5434"):
`storage_pipeline_live_tests`, `tenant_state_live_tests`, `acl_root_inheritance_live_tests`, `storage_range_live_tests`,
`storage_write_path_parity_live_tests`, `copy_restore_live_tests`, `version_id_clash_live_tests`, `pool_lifecycle`,
`accountability_live_tests`, `service_bootstrap_live_tests`, `service_bootstrap_e2e`, `acl_subtree_live_tests`,
`tenant_storage_live_tests` (need Postgres on :5434 or `FE_TEST_PG_*` / `FILEENGINE_PG_*`).
`multipart_abort_integration` needs `FILEENGINE_S3_ENDPOINT/_BUCKET/_ACCESS_KEY/_SECRET_KEY`.
`thread_lifecycle_stress` and `load_stress` need the whole stack. The shell suites (`test_permissions.sh`,
`test_acl_roles.sh`, `test_renditions.sh`, `tests/cli_full_integration.sh`) need a running core and were not run.

## Short-circuit findings

| # | file:line | problem | fix |
|---|---|---|---|
| 1 | `tests/CMakeLists.txt` (all targets) | `build/` is configured **Release** (`-O3 -DNDEBUG`), so every `assert()` compiled to nothing. Nine registered tests passed without checking a single condition: `transfer_tracker_tests`, `file_culler_tests`, `test_connection_router`, `crypto_stream_tests`, `test_acl_group_role_permissions`, `test_role_based_access_scenarios`, `test_comprehensive_acl_roles`, `test_version_selection` and `multipart_abort_integration`, about 220 asserts in all. | `add_compile_options(-UNDEBUG)` at the top of `tests/CMakeLists.txt`. Only test targets get it; the library and server keep their Release flags. All 9 still pass with asserts live. Mutants M13, M22, M23 and M24 show they can now fail; each of those mutants would have survived before. |
| 2 | `tests/test_pool_lifecycle.cpp:88` | Printed "[skip] no database" and returned 0, so ctest reported **Passed** for a run that never touched a pool. | Returns 77; `SKIP_RETURN_CODE 77` added. |
| 3 | `tests/multipart_abort_integration.cpp:80,87,96` | Same thing on three skip paths: no object store, running as root, store unreachable. | Returns 77; `SKIP_RETURN_CODE 77` added. |
| 4 | `tests/test_s3_integration.cpp` (whole file) | No assertion at all. It printed "correctly restricted" or "ERROR: ... should be restricted" and returned 0 either way. Every "restricted" line was really "not initialized" or a **31 s** network timeout against fake credentials. Its delete expectation is also stale: `delete_file` is now *meant* to work, because erasure must reach the bucket. | Rewritten to assert only what is deterministic without a server: every call is refused before `initialize()`; after it, tenant cleanup and clear are refused by policy and an empty tenant is refused. It sends no request (now 0.03 s). Exits 77 if built without the AWS SDK. M25 kills it. |
| 5 | 13 files in `tests/` never built: `acl_tests`, `basic_tests`, `cache_tests`, `database_tests`, `event_sink_smoke`, `filesystem_tests`, `object_store_sync_tests`, `query_builder_tests`, `s3_tests`, `storage_tests`, `storage_tracker_tests`, `tenant_tests`, `unit_tests` | Not in any CMake target, and full of `assert(true); // just ensure it doesn't crash`. Nothing runs them, so they cannot fail. The same applies to the ~20 `test_*.cpp` files at the repo root. | Not changed (not registered, not run). Recorded here. Recommend deleting them or porting the meaningful parts into registered suites. `CLAUDE.md` still says `test_s3_integration` is DISABLED, which is stale. |

## Mutation results (`tests/mutation/run_mutations.py`, final run: 26 killed / 0 survived)

The harness refuses a target file with uncommitted changes. It applies one mutant, rebuilds only the killing targets
(`make -j4`), runs only those tests through ctest, restores the original bytes in `finally`, and rebuilds the touched
targets at the end. `git status` showed `core/` and `cli/` clean after the run.

| id | file | mutation | killing test | result |
|---|---|---|---|---|
| M01 | service_credential.cpp | token valid if either half non-empty | service_credential_tests, fuzz_parsers_tests | killed |
| M02 | service_credential.cpp | empty digest matches itself | fuzz_parsers_tests | killed |
| M03 | acl_manager.cpp | destroy-data gate to erasure_admin removed | test_security_acl | killed |
| M04 | acl_manager.cpp | tenant_admin arm drops its destroy-bit guard | test_security_acl | **survived at first**; killed after adding `test_no_bypass_but_system_admin_grants_undefined_bits` |
| M05 | acl_manager.cpp | DENY no longer wins in-tier | test_security_acl | killed |
| M06 | acl_manager.cpp | DENY no longer settles a bit | test_security_acl | killed |
| M07 | acl_manager.cpp | USER rule matches everyone else | test_security_acl | killed |
| M08 | acl_manager.cpp | CLAIM matches on key only | test_security_acl | killed |
| M09 | acl_manager.cpp | GROUP rows match everyone | test_security_acl | killed |
| M10 | acl_manager.cpp | parent traversal skipped | test_security_acl | killed |
| M11 | acl_manager.cpp | deleted ancestor no longer hides | test_deleted_reachability | killed |
| M12 | acl_manager.cpp | read-by-default overrides DENY READ | test_security_acl | killed |
| M13 | filesystem.cpp | newest_version uses back() | test_version_selection (assert-based) | killed |
| M14 | filesystem.cpp | sidecar regex accepts 11-hex tail | test_unversioned_sidecar | killed |
| M15 | version_id.cpp | first id gets "-0" | version_id_unit | killed |
| M16 | storage_format_v2.cpp | offset == size satisfiable | storage_format_v2_tests | killed |
| M17 | storage_format_v2.cpp | length 0 no longer "to end" | storage_format_v2_tests | killed |
| M18 | compression_policy.cpp | min-gain test inverted | compression_policy_tests | killed |
| M19 | accountability.cpp | bytea parser accepts non-hex low nibble | fuzz_parsers_tests | **survived at first**; killed after adding a parse oracle to the bytea fuzz target |
| M20 | accountability.cpp | record without actor accepted | accountability_tests | killed |
| M21 | cli_directory.cpp | filter escaping drops `*` | test_cli_directory_rules | killed |
| M22 | connection_router.h | failover never trips | test_connection_router (assert-based) | killed |
| M23 | file_culler.cpp | culler fails open on store error | file_culler_tests (assert-based) | killed |
| M24 | transfer_tracker.h | completions not counted | transfer_tracker_tests (assert-based) | killed |
| M25 | s3_storage.cpp | clear_storage succeeds | test_s3_integration (rewritten) | killed |
| M26 | config_loader.cpp | quote strip keeps the closing quote | test_config_precedence (new fuzz) | killed |

## Fuzz targets

| target | where | iterations (default) | out-of-range classes | result |
|---|---|---|---|---|
| `parse_service_token` (+format round trip) vs format oracle | fuzz_parsers_tests | 200 | empty, 100k, NUL, invalid UTF-8, homoglyph, traversal, case, multiple dots | clean |
| `capability_for_method` / `parse_capability` (default deny, exact names) | fuzz_parsers_tests | 200 | case, whitespace, NUL, homoglyph, traversal, random bytes | clean |
| `constant_time_equals` vs `==` | fuzz_parsers_tests | 200 | empty, length ±1, single-bit flips | clean (empty never matches, by design) |
| storage v2 encode/decode, `decode_range`, corruption | fuzz_parsers_tests | 50 encodes, each with 36 ranges | offset = size, size+1, UINT64_MAX; length INT64_MAX; malformed keys (empty, 63 hex, 100k, NULs); wrong key/identity; bit flips; truncation; garbage with valid magic | clean; found bug B1 (lengths that wrap uint64) |
| accountability: bytea hex (oracle), detail canonical JSON, `detail_from_json`, `validate_record` | fuzz_parsers_tests | 200 | invalid UTF-8, encoded surrogates, deep nesting (10k / 2k), floats, null, int64 min/max, huge ints, empty actor | clean; found B2, B3 |
| `is_unversioned_sidecar_name` vs a regex-free oracle | fuzz_parsers_tests | 200 | homoglyph `а`, NUL, traversal, case, 100k, truncation | clean |
| `version_id::with_suffix` ordering, `newest_version` | fuzz_parsers_tests | 200 | suffix 10 (documented hazard), empty lists | clean |
| `decide_compression` / signatures | fuzz_parsers_tests | 200 | empty, 0-length prefix, signature + garbage, disabled policy | clean |
| `CryptoUtils` hex / base64 | fuzz_parsers_tests | 200 | odd length, non-hex, adversarial strings | clean |
| `AclManager::check_permission` vs an independent per-bit oracle written from the documented rules (random 4-level tree, random rules, deleted ancestors) | test_security_acl | 200 (also run at 3 × 3000) | masks -1/0/INT_MIN/INT_MAX, required -1/0, unknown principal types (7, -1), GROUP, homoglyph/case/space/NUL users and roles (`system_admin `, `System_Admin`, Cyrillic), 100k names, malformed claims | clean; also led to B5, B6 |
| `escapeFilter` / `escapeRdn` (lossless + no bare metacharacters), `effectiveRoles` never emits reserved roles | test_cli_directory_rules | 200 (also 5000) | all adversarial strings, injection seeds `x)(\|(uid=*` | clean |
| `.env` string value parse (FILEENGINE_PG_HOST) vs documented trim/quote rules, with junk lines | test_config_precedence | 100 | NUL, invalid UTF-8, 100k lines, comments containing the key | clean |

## Product bugs found (all six FIXED on `fix/hardening-findings`; see "Resolved" below)

Originally pinned with `PASS_REGULAR_EXPRESSION "\[BUG\]"`. The pins are gone: B1-B4 are now the ordinary
`regression_*` tests and B5/B6 are two normal cases inside `test_security_acl`. The table records the bugs as found.

| test | bug | severity / reachability |
|---|---|---|
| `known_bug_v2_range_length_overflow` | **B1** `v2::Reader::read_range` computes `offset + length` unchecked, so a length near UINT64_MAX wraps. The "clamped to the end" contract breaks: the read returns 0 bytes or "block N unreadable". | Latent. `FileSystem::get_stream` refuses negative int64 lengths, and offset + INT64_MAX cannot wrap. |
| `known_bug_detail_int_overflow` | **B2** `detail_from_json` reads an integer above INT64_MAX through `get<int64_t>()`: 2^64-1 becomes -1 and 2^63 becomes INT64_MIN. That breaks its own "fails rather than flattens" rule. | Latent. The core writes only int64. |
| `known_bug_canonical_invalid_utf8` | **B3** `json_quote` documents that invalid UTF-8 becomes U+FFFD, "always valid ASCII JSON". Instead, overlong forms, encoded surrogates and code points above U+10FFFF come out as `\u0000`, a lone `\ud800`, or surrogate pairs in the wrong order. | Latent while values come from Postgres UTF8 columns. It is a cross-repo hash contract. |
| `known_bug_config_numeric_validation` | **B4** Numeric config keys go through bare `stoi`/`stoul`. Port 70000, -5 or 0 is accepted. `5434abc` is read as 5434. `MAX_CACHE_SIZE_MB=-1` becomes SIZE_MAX. `PG_PORT=abc` throws an uncaught `std::invalid_argument("stoi")` out of `load_config`, naming no key. | Operator-supplied, but a typo kills startup with an unhelpful message. |
| `known_bug_acl_unknown-effect` | **B5** An ACL row with `effect` other than 0 or 1 is evaluated as **ALLOW**. The column has no CHECK constraint. GROUP rows were made to match nobody for exactly this "stray row" case, so this is inconsistent and fails open. | Needs a corrupt or manually inserted row. |
| `known_bug_acl_deleted-traversal` | **B6 (suspected)** `check_permission` on a **soft-deleted** resource skips parent traversal. `ancestors_readable` uses `get_file_by_uid`, which hides deleted rows, so the walk stops at the resource. A user DENIED READ on a folder is still authorized, for example UNDELETE (grpc_service.cpp:760), on a deleted file inside it. | Real code path. Confirm the intended semantics before fixing. |

Observation, not pinned: the tenant_admin bypass in `check_permission` passes a request that carries an *undefined*
permission bit, which is wider than `kTenantAdminPermissions` as reported by `get_effective_permissions`. Harmless while no
operation checks an undefined bit.

Format note, not a bug: unencrypted v2 blobs (`Options.encrypt=false`) carry no MAC, so in-place corruption is returned
silently. Encrypted blobs never returned different plaintext under 1-bit flips. The footer's 4 reserved bytes and an
empty final block's tag are unauthenticated, but changing them does not change the output.

## Remaining gaps / recommendations

- Delete the 13 unbuilt `tests/*.cpp` files and the root-level `test_*.cpp` files, or register them; update `CLAUDE.md`'s test table.
- The shell suites still depend on CLI output markers (the CLI exits 0 on refusal, a known open product decision).
- Mutation coverage is curated (33 cases). The gRPC handler layer (`grpc_service.cpp`) and `database.cpp` have no
  hermetic tests and no mutants, because they need a live DB or server.

## Resolved (fix/hardening-findings, 2026-12-30)

| bug | fix |
|---|---|
| **B5** (P0, fail-open) | `core/src/acl_manager.cpp` `calculate_effective_permissions`: only `effect == ALLOW` grants. Any other value, DENY or an unknown number, counts as a DENY in its tier. Schema: `core/src/database.cpp` adds `CHECK acls_effect_valid (effect IN (0,1)) NOT VALID`. It is additive and idempotent: `pg_constraint` is looked up first and `duplicate_object` is swallowed. It is also non-fatal like the other constraint migrations, and NOT VALID, so an existing stray row cannot make startup fail. |
| **B6** | `core/src/acl_manager.cpp` `ancestors_readable` walks with `get_file_by_uid_include_deleted`, so a soft-deleted resource is still subject to parent traversal. The documented model settles this: "a DENY READ on a folder hides its whole subtree" (ACL defaults) and "Parent-traversal ... fails closed" (`design_documents/SECURITY_REVIEW_2026-07.md`), with no exception for deleted items. Effect: a user denied READ on a folder can no longer UNDELETE or VIEW_VERSIONS a trashed file inside it. |
| **B4** | `core/src/config_loader.cpp`: every numeric key goes through `cfg_int`/`cfg_ll`/`cfg_size`/`cfg_fraction`. The whole trimmed value must be a number in the key's range, or `load_config` throws `invalid configuration: KEY='value' must be ...`. `core/src/server.cpp` and `cli/src/service_admin.cpp` catch it, print it and exit 1 instead of calling `terminate()`. |
| **B1** | `core/src/storage_format_v2.cpp` `Reader::read_range`: the clamp is `length > total - offset`, which cannot wrap. |
| **B2** | `core/src/accountability.cpp` `detail_from_json`: an unsigned integer above INT64_MAX is refused, not wrapped. |
| **B3** | `core/src/accountability.cpp` `json_quote`: overlong forms, encoded surrogates and code points above U+10FFFF become U+FFFD per byte, matching Python's `bytes.decode(errors="replace")` for these inputs. |

Tests: the 6 pins became normal tests. The ACL fuzz oracle now also draws effects 2 and -1, treated as DENY.
`regression_config_numeric_validation` also checks that valid values (`+50052`, padding, `0.5`, format `2`) are still
accepted, and `regression_canonical_invalid_utf8` checks the valid boundary code points either side of each refusal.
`tests/test_acl_rbac_comprehensive.cpp`'s mock returned nothing from `get_file_by_uid_include_deleted`, which would
have switched traversal off silently under the B6 fix. It now mirrors `get_file_by_uid`.
`tests/accountability_live_tests.cpp` `test_tenant_chains_are_independent` never registered its two tenants for
teardown, so every run leaked two schemas and two `public.tenants` rows. It now registers them. About 90 rows from
earlier runs are still in the dev DB and were left alone, because they were not created in this session.

Mutation: M17 was retargeted to the new clamp line, and M27-M33 were added (B5, B6, B1, B2, B3, and B4 twice:
trailing junk and range). **33/33 killed, 0 survived.**

Verified against the dev Postgres (:5434) with a throwaway schema `fixverify_fec_effect_<pid>`, which was dropped
afterwards. With an existing `effect=2` row present, the migration succeeds and the constraint is left unvalidated.
Running it a second time is a no-op. A new `effect=3` insert is refused and `effect=1` is accepted. The live suites'
own tenant schemas also showed the constraint after `create_tenant_schema`.

### Resolved by decision (2026-12-30)

Commit `04d9259` on `fix/hardening-findings`.

**Decision 4: an unknown ACL effect is DENY, and it is logged.** The evaluation was already DENY (B5). Now
`AclManager::rule_from_row` (`core/src/acl_manager.cpp`, used by both ACL reads) emits
`SERVER_LOG_WARN("AclManager", "ACL row with unknown effect N evaluated as DENY: tenant='t' resource_uid='u' acl_id=K ...")`.
The principal is not logged; the resource uid and row id identify the row. `IDatabase::AclEntry` now carries `id`
(`acls.id`, selected by `get_acls_for_resource` and `get_user_acls`). The log cannot flood: ACL rows are re-read on
every check outside a request-scoped cache, so `UnknownEffectLogLimiter` (`acl_manager.h`) logs each
(tenant, resource, row id) once. The set of reported rows is bounded at 4096; past that, at most one warning per 60 s,
carrying the count suppressed since the last one. The core had no rate-limit pattern to reuse, so this is new.
Tests: `test_unknown_effect_is_logged_once_per_row` (50 checks over one bad row give 1 warning; a second row, or the
same id on another resource, gets its own; ALLOW/DENY rows never log) and `test_unknown_effect_limiter_is_bounded`
(test_security_acl, 118 checks). Mutants M34 (warn on every read), M35 (no rate limit past the bound), M36 (no warning).

**Decision 1: one tenant-name rule, applied in the core too.** A tenant name taken from a request is valid only if,
lower-cased, it fully matches `[a-z0-9_]+` (new `core/include/fileengine/tenant_name.h`: `is_valid_tenant_name`,
`normalize_tenant_name`). What the core did with a tenant string before this, found by reading every path a request's
tenant reaches:

| where | before | now |
|---|---|---|
| gRPC `AuthenticationContext.tenant` (every RPC) and top-level `tenant` fields (`TenantStateRequest`, `StorageUsageRequest`, `TenantStorageRequest`, `TriggerSyncRequest`) | taken verbatim (`get_tenant_from_auth_context`); no check anywhere | `ServiceAuthInterceptor` checks every `/fileengine_rpc.FileService/` request at `POST_RECV_MESSAGE` by protobuf reflection (`check_request_tenants`, `core/src/service_auth_interceptor.cpp`). A case variant is lower-cased in place, so the handler, the permission check and the audit all see the stored form. Anything else gets `INVALID_ARGUMENT` ("auth.tenant is not a tenant name"), delivered through the existing verdict that every handler returns first, and never overwriting an earlier auth refusal. `StreamFileUpload` reads its messages inside the handler, so it checks its first message itself. `get_tenant_from_auth_context` applies the same normalisation as a second line. Empty is unchanged (default tenant / "all tenants"). |
| schema name (`Database::get_schema_prefix`, used by every tenant query) | `validate_schema_name("tenant_" + t)` **deleted** the bytes it rejected, so `acme.`, `ac-me`, `../acme` and `a.c.m.e` all addressed tenant **acme's** schema while being a different tenant to the registry and the tenant-state gate (aliasing, and a way past a suspension of `acme` for a trusted caller that sends such a name). Mixed case gave a separate quoted schema (`tenant_ACME`) | a non-name maps to `tenant_-invalid-`, which no valid tenant can produce and nothing creates: quoted it does not exist, unquoted it is a syntax error. The query fails and never reaches another tenant's rows |
| auto-registration (`Database::create_tenant_schema`, reached lazily from `TenantManager`; see admin_master_control-build memory: "the core registers any tenant it is asked about") | any string became a schema plus a `public.tenants` row in state `live` (prod has pre-rule rows such as `filenginetest-drive`) | refused with `invalid tenant name: expected [a-z0-9_]` and a WARN; no schema, no registry row |
| local storage directory (`Storage::create_tenant_directory`, `get_storage_path`: `base + "/" + tenant`) and S3 key prefix (`tenant + "/" + key`) | raw name: `../x` created a directory **outside** the storage root and an object key outside the tenant's prefix | not changed in `Storage`/`S3Storage` themselves; `TenantManager::get_tenant_context` now returns `nullptr` for a non-name (and `initialize_tenant` returns false), so no storage or object store is built for one. Every content path takes its storage from that context. Listed under Still open as a defence-in-depth gap |
| all-tenant sweeps (`list_pending_erasures`, object-store sync, `/v1/status`) | iterate `public.tenants` | unchanged; a pre-rule row now gets no context and is skipped (`continue`, as for any unreachable tenant) |

Tests:
- `tenant_name_interceptor_tests` (new, `unit`): a real in-process gRPC server on loopback with the production
  `ServiceAuthInterceptor` (migration mode, no DB) in front of a stub `FileService`. Unary, top-level-field and
  server-streaming requests with `x,ou=other`, `acme-drive`, `../acme`, `acme.`, `a b`, `a\0b` get INVALID_ARGUMENT;
  `ACME` arrives at the handler as `acme`; the call after a refusal on a reused worker thread is served normally.
  24 checks. This is the only test of the hook ordering, and it passes.
- `fuzz_parsers_tests` target `tenant_name`: random bytes 0..255, mutations of DN/traversal seeds, the 100k/NUL/UTF-8
  adversarial strings; an independent oracle predicts `normalize_tenant_name`, `is_valid_tenant_name` and the verdict and
  in-place lower-casing of `check_request_tenants` on `MakeDirectoryRequest` and `TenantStateRequest`.
- `tenant_state_live_tests` `test_tenant_name_rule` (dev Postgres): for `<a>.`, `<a>-drive`, `../<a>`, `<a> `,
  `x,ou=other<pid>`, `TS_<pid>_A`, `<a>\n` and a UTF-8 name, `create_tenant_schema` refuses, no registry row exists, and
  `get_file_by_uid` for a file seeded in tenant `<a>` does NOT find it (it did before: the sanitiser aliased the
  schema). A `TenantManager` over a throwaway storage root gives no context for `../escaped<pid>`, `<a>.`, `TNR<pid>-x`
  and creates no directory outside the root. 94 checks. The test removes any schema/registry row a mutant creates.
- `storage_range_live_tests` named its fixture tenants `rng_<pid>_v2-compressed` etc. The rule refuses those (4 fixtures
  failed), so the fixture now uses `_`. This is exactly the behaviour change in the deploy note below.

Mutants M37 (`-`/`.` accepted), M38 (auth tenant unchecked), M39 (no lower-casing), M40 (interceptor refusal dropped),
M41 (schema aliasing back), M42 (auto-registration back), M43 (tenant manager builds a context for a non-name).
Result over the whole harness: **43/43 killed, 0 survived**.

After (serial `ctest`, .env sourced for the S3 suites, dev Postgres/MinIO/Redis up, core stopped): 45 registered,
**42 passed, 0 failed, 3 skipped** (`thread_lifecycle_stress`, `load_stress` need the stack;
`service_bootstrap_live_tests` refuses the shared DB, as before). Fuzz clean at the default and at
`FUZZ_ITERATIONS=1000` with `FUZZ_SEED=7` and `424242` (`fuzz_parsers_tests`, `test_security_acl`,
`test_cli_directory_rules`, `test_config_precedence`). No `tenant_-invalid-` schema and no test registry row with a
non-name were left in the dev DB after the harness run.

Not covered by a test: the `StreamFileUpload` first-message check (it needs the full `GRPCFileService`; the
interceptor test's stub has no upload handler). The refusal WARN in the interceptor is not rate-limited. The gRPC port
is trusted-access (loopback / container network), so only a misbehaving door could produce volume.

### Test results after (serial `ctest`, dev Postgres :5434 + MinIO :9000 + Redis :6379 up, core/services stopped)

44 registered: **41 passed, 0 failed, 3 skipped.** Every live suite now passes:
`storage_pipeline`, `tenant_state`, `acl_root_inheritance`, `storage_range`, `storage_write_path_parity`,
`copy_restore`, `version_id_clash`, `accountability`, `acl_subtree`, `tenant_storage`, `service_bootstrap_e2e`,
`pool_lifecycle`, `multipart_abort_integration` and `test_s3_integration`. The skips:
`thread_lifecycle_stress` and `load_stress` need the running FileEngine stack, which was not started per the brief.
`service_bootstrap_live_tests` refuses the shared `fileengine` database because it empties the global credential
tables. That is correct here, since other suites rely on those tables. It needs a throwaway `FILEENGINE_PG_DATABASE`. Its e2e sibling passed.
Fuzz: default seed, plus `FUZZ_ITERATIONS=1000` with `FUZZ_SEED=7` and `FUZZ_SEED=424242`, all clean for
`fuzz_parsers_tests`, `test_security_acl`, `test_cli_directory_rules` and `test_config_precedence`.
The shell suites (`test_permissions.sh` and others) still need a running core and were not run.

### Deploy notes

- **Production config must parse.** The core, and `fileengine_cli service-token`, now REFUSE TO START on a malformed
  or out-of-range numeric setting. Before this change such a value was silently truncated, wrapped or zeroed. Check
  these keys in the production env (`.env`, `/etc/fileengine/core.conf`, container env):
  `FILEENGINE_PG_PORT`, `FILEENGINE_PG_REPLICA_PORT`, `FILEENGINE_GRPC_PORT`, `FILEENGINE_HTTP_METRICS_PORT`,
  `FILEENGINE_REDIS_PORT`/`REDDIS_PORT` (all 1-65535), `FILEENGINE_REDIS_DB`/`REDDIS_DB` (>= 0),
  `FILEENGINE_HTTP_THREAD_POOL` (1-4096), `FILEENGINE_STORAGE_WRITE_FORMAT` (1 or 2; `atoi` used to turn junk into 0,
  which wrote v1), `FILEENGINE_S3_RETRY_SECONDS` (>= 1), `FILEENGINE_SERVICE_TOKEN_PEPPER_VERSION`,
  `FILEENGINE_SERVICE_MAP_CACHE_TTL`, `FILEENGINE_LOG_RETENTION_DAYS` (>= 0), `FILEENGINE_LOG_ROTATION_SIZE_MB` (>= 1),
  `FILEENGINE_MAX_CACHE_SIZE_MB` (>= 0), `FILEENGINE_EVENTS_STREAM_MAXLEN`, `FILEENGINE_AUDIT_STREAM_MAXLEN`,
  `FILEENGINE_EVENTS_OUTBOX_CAPACITY` (>= 1), `FILEENGINE_CACHE_THRESHOLD` (finite, 0-1).
  `parse_env_file` does not strip inline comments, so `FILEENGINE_PG_PORT=5432 # db` used to read as 5432 and is now
  refused. A read-only check of `scripts/Ansible` (roles + inventory) found only plain values, for example
  `fileengine_core_storage_write_format: 2`, so it should pass. Production itself was not read.
- Schema: on first start each tenant's `acls` table gets `acls_effect_valid` (NOT VALID). The brief ALTER TABLE lock
  is taken once per tenant. To find pre-existing stray rows (the evaluator now treats them as DENY):
  `SELECT * FROM <schema>.acls WHERE effect NOT IN (0,1)`.
- **Tenant names (decision 1).** The core now answers `INVALID_ARGUMENT` for any request whose tenant (auth context
  or a `tenant` field) is not `[a-z0-9_]` once lower-cased. It no longer provisions such a tenant, and serves it
  nothing. Before deploying, list the registry rows this affects:
  `SELECT tenant_id FROM public.tenants WHERE tenant_id !~ '^[a-z0-9_]+$';` (prod is known to have pre-rule rows such
  as `filenginetest-drive`; their schemas, e.g. `tenant_filenginetestdrive`, stop being reached by anything, including
  the object-store sync and the erasure sweep). Also check for mixed-case rows
  (`WHERE tenant_id <> lower(tenant_id)`): such a tenant's data sits in a quoted mixed-case schema the core will no
  longer address. Deploy the doors' rule (http_bridge, webdav_bridge) together with this, so a client sees the door's
  400 rather than a core INVALID_ARGUMENT. Production was not read.
- **Logs.** A new WARN `ACL row with unknown effect ...` appears once per stray `acls` row (see the query above for
  `effect NOT IN (0,1)`), and `refused ... is not a tenant name` / `refused a tenant that is not a tenant name` when a
  non-name is sent.
- Behaviour: a user denied READ on a folder can no longer undelete, or list the versions of, a trashed file inside
  it (B6). Admin bypasses are unchanged.

### Decisions needed

- None open. The unknown-effect choice (DENY in its tier) was confirmed by decision 4 on 2026-12-30, which also asked
  for it to be logged; see below.

### Still open

- The tenant_admin bypass accepts undefined permission bits (observation above, unpinned). It is harmless while no
  operation checks an undefined bit. No fix was made because it is not a pinned bug and changing bypass semantics
  needs a decision.
- `json_quote` emits one U+FFFD per byte of a TRUNCATED multi-byte sequence (for example a lone `E2 82` at the end).
  Python's maximal-subpart rule emits one. This is a cross-repo hash detail that predates B3 and is unreachable from
  Postgres UTF8 columns.
- `Storage` / `S3Storage` still build paths and keys from the raw tenant string. Every caller now gets its storage from
  a `TenantManager` context, which a non-name cannot obtain, but the classes themselves do not refuse one
  (defence in depth; `multipart_abort_integration` still calls `S3Storage` directly with `itest-multipart-<pid>`).
- Restored (undeleted) folders still do not re-inherit root rules (separate known follow-up, not this branch).

## Found in the dev-stack integration run (2026-12-30)

- **The tenant-name interceptor refused the global accountability chain key.**
  audit_service asks `ListAccountabilityRecords` for tenant `*global*` (the
  tenant-lifecycle chain). The new interceptor refused it with INVALID_ARGUMENT,
  so the audit writer held entry 1784055952915-0 pending and the accountability
  poller failed every pass. Fixed in b5015ba: `*global*` is exempt in that one
  request's top-level `tenant` only. It is still refused as an auth-context
  tenant and on every other RPC. Covered by `tenant_name_interceptor_tests`
  (29 checks) and mutant **M44** (killed).
- **Observed, not fixed: SIGTERM took 94 s.** `grpc::Server::Shutdown` waited
  for about 49 handler threads queued on one mutex in `CacheManager::is_cached`
  while a background thread made S3 calls (`S3Storage::delete_file` ->
  `HeadObject`). The process drained and exited; it was not deadlocked. A held
  cache lock across network I/O is the likely cause. Not reproduced in a test.
- **Expected noise:** the 3 legacy hyphenated dev tenants (for example
  `fileenginetest-drive`) resolve to `tenant_-invalid-`, so background sweeps
  log `relation "tenant_-invalid-.files" does not exist` on each pass.
  Production has no such tenants.
- The full `ctest -LE stress` re-run after b5015ba was stopped by the host for
  low memory before it finished, so it has **no result**. The targeted tests
  and M44 passed.
