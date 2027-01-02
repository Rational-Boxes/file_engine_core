# assert() MUST stay live in tests, whatever the build type.
#
# The build directories are configured Release, which adds -DNDEBUG, and with
# that every assert() in these executables compiled to nothing: nine registered
# tests (transfer_tracker, file_culler, connection_router, crypto_stream, the
# three role/ACL suites, version_selection, multipart_abort) printed "passed"
# without evaluating a single one of their ~220 conditions. -UNDEBUG after the
# build-type flags re-enables them for every target in this directory only; the
# library and the server keep their Release flags.
add_compile_options(-UNDEBUG)

# Define test executables
add_executable(test_acl_group_role_permissions test_acl_group_role_permissions.cpp)

# Link libraries for the ACL test
target_link_libraries(test_acl_group_role_permissions
    fileengine_core
    ${LIBPQ_LIBRARIES}
    Threads::Threads
    ${CMAKE_DL_LIBS}
    ${GRPCPP_LIBRARIES}
    proto_lib
    ${UUID_LIBRARIES}
    ${CURL_LIBRARIES}
    ${CMAKE_THREAD_LIBS_INIT}
)

if(AWSSDK_FOUND)
    target_link_libraries(test_acl_group_role_permissions ${AWSSDK_LINK_LIBRARIES})
endif()

target_include_directories(test_acl_group_role_permissions PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../core/include
    ${CMAKE_CURRENT_BINARY_DIR}/../core/generated/fileengine
    ${LIBPQ_INCLUDE_DIRS}
    ${PROTOBUF_INCLUDE_DIRS}
    ${GRPCPP_INCLUDE_DIRS}
)

# Role-based access scenarios test
add_executable(test_role_based_access_scenarios test_role_based_access_scenarios.cpp)

target_link_libraries(test_role_based_access_scenarios
    fileengine_core
    ${LIBPQ_LIBRARIES}
    Threads::Threads
    ${CMAKE_DL_LIBS}
    ${GRPCPP_LIBRARIES}
    proto_lib
    ${UUID_LIBRARIES}
    ${CURL_LIBRARIES}
    ${CMAKE_THREAD_LIBS_INIT}
)

if(AWSSDK_FOUND)
    target_link_libraries(test_role_based_access_scenarios ${AWSSDK_LINK_LIBRARIES})
endif()

target_include_directories(test_role_based_access_scenarios PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../core/include
    ${CMAKE_CURRENT_BINARY_DIR}/../core/generated/fileengine
    ${LIBPQ_INCLUDE_DIRS}
    ${PROTOBUF_INCLUDE_DIRS}
    ${GRPCPP_INCLUDE_DIRS}
)

# Comprehensive ACL and role tests
add_executable(test_comprehensive_acl_roles test_comprehensive_acl_roles.cpp)

target_link_libraries(test_comprehensive_acl_roles
    fileengine_core
    ${LIBPQ_LIBRARIES}
    Threads::Threads
    ${CMAKE_DL_LIBS}
    ${GRPCPP_LIBRARIES}
    proto_lib
    ${UUID_LIBRARIES}
    ${CURL_LIBRARIES}
    ${CMAKE_THREAD_LIBS_INIT}
)

if(AWSSDK_FOUND)
    target_link_libraries(test_comprehensive_acl_roles ${AWSSDK_LINK_LIBRARIES})
endif()

target_include_directories(test_comprehensive_acl_roles PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../core/include
    ${CMAKE_CURRENT_BINARY_DIR}/../core/generated/fileengine
    ${LIBPQ_INCLUDE_DIRS}
    ${PROTOBUF_INCLUDE_DIRS}
    ${GRPCPP_INCLUDE_DIRS}
)

# Comprehensive ACL and RBAC test
add_executable(test_acl_rbac_comprehensive test_acl_rbac_comprehensive.cpp)

target_link_libraries(test_acl_rbac_comprehensive
    fileengine_core
    ${LIBPQ_LIBRARIES}
    Threads::Threads
    ${CMAKE_DL_LIBS}
    ${GRPCPP_LIBRARIES}
    proto_lib
    ${UUID_LIBRARIES}
    ${CURL_LIBRARIES}
    ${CMAKE_THREAD_LIBS_INIT}
)

if(AWSSDK_FOUND)
    target_link_libraries(test_acl_rbac_comprehensive ${AWSSDK_LINK_LIBRARIES})
endif()

target_include_directories(test_acl_rbac_comprehensive PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../core/include
    ${CMAKE_CURRENT_BINARY_DIR}/../core/generated/fileengine
    ${LIBPQ_INCLUDE_DIRS}
    ${PROTOBUF_INCLUDE_DIRS}
    ${GRPCPP_INCLUDE_DIRS}
)

# Include the existing S3 integration test
add_executable(test_s3_integration test_s3_integration.cpp)

target_link_libraries(test_s3_integration
    fileengine_core
    ${LIBPQ_LIBRARIES}
    Threads::Threads
    ${CMAKE_DL_LIBS}
    ${GRPCPP_LIBRARIES}
    proto_lib
    ${UUID_LIBRARIES}
    ${CURL_LIBRARIES}
    ${CMAKE_THREAD_LIBS_INIT}
)

if(AWSSDK_FOUND)
    target_link_libraries(test_s3_integration ${AWSSDK_LINK_LIBRARIES})
endif()

target_include_directories(test_s3_integration PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../core/include
    ${CMAKE_CURRENT_BINARY_DIR}/../core/generated/fileengine
    ${LIBPQ_INCLUDE_DIRS}
    ${PROTOBUF_INCLUDE_DIRS}
    ${GRPCPP_INCLUDE_DIRS}
)
# Streaming crypto primitives (CompressStream/EncryptStream + decrypt/decompress)
add_executable(crypto_stream_tests crypto_stream_tests.cpp)
target_link_libraries(crypto_stream_tests
    fileengine_core
    ${LIBPQ_LIBRARIES}
    Threads::Threads
    ${CMAKE_DL_LIBS}
    ${GRPCPP_LIBRARIES}
    proto_lib
    ${UUID_LIBRARIES}
    ${CURL_LIBRARIES}
    ${CMAKE_THREAD_LIBS_INIT}
)

if(AWSSDK_FOUND)
    target_link_libraries(crypto_stream_tests ${AWSSDK_LINK_LIBRARIES})
endif()

target_include_directories(crypto_stream_tests PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../core/include
    ${CMAKE_CURRENT_BINARY_DIR}/../core/generated/fileengine
    ${LIBPQ_INCLUDE_DIRS}
    ${PROTOBUF_INCLUDE_DIRS}
    ${GRPCPP_INCLUDE_DIRS}
)


# compression_policy_tests — storage_pipeline.md
add_executable(compression_policy_tests compression_policy_tests.cpp)
target_link_libraries(compression_policy_tests
    fileengine_core
    ${LIBPQ_LIBRARIES}
    Threads::Threads
    ${CMAKE_DL_LIBS}
    ${GRPCPP_LIBRARIES}
    proto_lib
    ${UUID_LIBRARIES}
    ${CURL_LIBRARIES}
    ${CMAKE_THREAD_LIBS_INIT}
)

if(AWSSDK_FOUND)
    target_link_libraries(compression_policy_tests ${AWSSDK_LINK_LIBRARIES})
endif()

target_include_directories(compression_policy_tests PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../core/include
    ${CMAKE_CURRENT_BINARY_DIR}/../core/generated/fileengine
    ${LIBPQ_INCLUDE_DIRS}
    ${PROTOBUF_INCLUDE_DIRS}
    ${GRPCPP_INCLUDE_DIRS}
)

# tenant_state_tests — storage_pipeline.md
add_executable(tenant_state_tests tenant_state_tests.cpp)
target_link_libraries(tenant_state_tests
    fileengine_core
    ${LIBPQ_LIBRARIES}
    Threads::Threads
    ${CMAKE_DL_LIBS}
    ${GRPCPP_LIBRARIES}
    proto_lib
    ${UUID_LIBRARIES}
    ${CURL_LIBRARIES}
    ${CMAKE_THREAD_LIBS_INIT}
)

if(AWSSDK_FOUND)
    target_link_libraries(tenant_state_tests ${AWSSDK_LINK_LIBRARIES})
endif()

target_include_directories(tenant_state_tests PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../core/include
    ${CMAKE_CURRENT_BINARY_DIR}/../core/generated/fileengine
    ${LIBPQ_INCLUDE_DIRS}
    ${PROTOBUF_INCLUDE_DIRS}
    ${GRPCPP_INCLUDE_DIRS}
)

# storage_format_v2_tests — storage_pipeline.md
add_executable(storage_format_v2_tests storage_format_v2_tests.cpp)
target_link_libraries(storage_format_v2_tests
    fileengine_core
    ${LIBPQ_LIBRARIES}
    Threads::Threads
    ${CMAKE_DL_LIBS}
    ${GRPCPP_LIBRARIES}
    proto_lib
    ${UUID_LIBRARIES}
    ${CURL_LIBRARIES}
    ${CMAKE_THREAD_LIBS_INIT}
)

if(AWSSDK_FOUND)
    target_link_libraries(storage_format_v2_tests ${AWSSDK_LINK_LIBRARIES})
endif()

target_include_directories(storage_format_v2_tests PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../core/include
    ${CMAKE_CURRENT_BINARY_DIR}/../core/generated/fileengine
    ${LIBPQ_INCLUDE_DIRS}
    ${PROTOBUF_INCLUDE_DIRS}
    ${GRPCPP_INCLUDE_DIRS}
)


# storage_pipeline_live_tests — storage_pipeline.md S0, against a real Postgres
add_executable(storage_pipeline_live_tests storage_pipeline_live_tests.cpp)
target_link_libraries(storage_pipeline_live_tests
    fileengine_core
    ${LIBPQ_LIBRARIES}
    Threads::Threads
    ${CMAKE_DL_LIBS}
    ${GRPCPP_LIBRARIES}
    proto_lib
    ${UUID_LIBRARIES}
    ${CURL_LIBRARIES}
    ${CMAKE_THREAD_LIBS_INIT}
)
if(AWSSDK_FOUND)
    target_link_libraries(storage_pipeline_live_tests ${AWSSDK_LINK_LIBRARIES})
endif()
target_include_directories(storage_pipeline_live_tests PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../core/include
    ${CMAKE_CURRENT_BINARY_DIR}/../core/generated/fileengine
    ${LIBPQ_INCLUDE_DIRS}
    ${PROTOBUF_INCLUDE_DIRS}
    ${GRPCPP_INCLUDE_DIRS}
)
add_test(NAME storage_pipeline_live_tests COMMAND storage_pipeline_live_tests)
set_tests_properties(storage_pipeline_live_tests PROPERTIES
    LABELS "live" TIMEOUT 300 SKIP_RETURN_CODE 77)
# tenant_state_live_tests — tenant lifecycle state, against a real Postgres
add_executable(tenant_state_live_tests tenant_state_live_tests.cpp)
target_link_libraries(tenant_state_live_tests
    fileengine_core
    ${LIBPQ_LIBRARIES}
    Threads::Threads
    ${CMAKE_DL_LIBS}
    ${GRPCPP_LIBRARIES}
    proto_lib
    ${UUID_LIBRARIES}
    ${CURL_LIBRARIES}
    ${CMAKE_THREAD_LIBS_INIT}
)
if(AWSSDK_FOUND)
    target_link_libraries(tenant_state_live_tests ${AWSSDK_LINK_LIBRARIES})
endif()
target_include_directories(tenant_state_live_tests PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../core/include
    ${CMAKE_CURRENT_BINARY_DIR}/../core/generated/fileengine
    ${LIBPQ_INCLUDE_DIRS}
    ${PROTOBUF_INCLUDE_DIRS}
    ${GRPCPP_INCLUDE_DIRS}
)
add_test(NAME tenant_state_live_tests COMMAND tenant_state_live_tests)
set_tests_properties(tenant_state_live_tests PROPERTIES
    LABELS "live" TIMEOUT 300 SKIP_RETURN_CODE 77)
# acl_root_inheritance_live_tests — creation-time inheritance from the tenant
# root through a real FileSystem + Postgres (the file_services gap, 2026-10).
add_executable(acl_root_inheritance_live_tests acl_root_inheritance_live_tests.cpp)
target_link_libraries(acl_root_inheritance_live_tests
    fileengine_core
    ${LIBPQ_LIBRARIES}
    Threads::Threads
    ${CMAKE_DL_LIBS}
    ${GRPCPP_LIBRARIES}
    proto_lib
    ${UUID_LIBRARIES}
    ${CURL_LIBRARIES}
    ${CMAKE_THREAD_LIBS_INIT}
)
if(AWSSDK_FOUND)
    target_link_libraries(acl_root_inheritance_live_tests ${AWSSDK_LINK_LIBRARIES})
endif()
target_include_directories(acl_root_inheritance_live_tests PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../core/include
    ${CMAKE_CURRENT_BINARY_DIR}/../core/generated/fileengine
    ${LIBPQ_INCLUDE_DIRS}
    ${PROTOBUF_INCLUDE_DIRS}
    ${GRPCPP_INCLUDE_DIRS}
)
add_test(NAME acl_root_inheritance_live_tests COMMAND acl_root_inheritance_live_tests)
set_tests_properties(acl_root_inheritance_live_tests PROPERTIES
    LABELS "live" TIMEOUT 300 SKIP_RETURN_CODE 77)

# storage_range_live_tests — storage_pipeline.md S3a byte ranges, end to end
add_executable(storage_range_live_tests storage_range_live_tests.cpp)
target_link_libraries(storage_range_live_tests
    fileengine_core
    ${LIBPQ_LIBRARIES}
    Threads::Threads
    ${CMAKE_DL_LIBS}
    ${GRPCPP_LIBRARIES}
    proto_lib
    ${UUID_LIBRARIES}
    ${CURL_LIBRARIES}
    ${CMAKE_THREAD_LIBS_INIT}
)
if(AWSSDK_FOUND)
    target_link_libraries(storage_range_live_tests ${AWSSDK_LINK_LIBRARIES})
endif()
target_include_directories(storage_range_live_tests PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../core/include
    ${CMAKE_CURRENT_BINARY_DIR}/../core/generated/fileengine
    ${LIBPQ_INCLUDE_DIRS}
    ${PROTOBUF_INCLUDE_DIRS}
    ${GRPCPP_INCLUDE_DIRS}
)
add_test(NAME storage_range_live_tests COMMAND storage_range_live_tests)
set_tests_properties(storage_range_live_tests PROPERTIES
    LABELS "live" TIMEOUT 600 SKIP_RETURN_CODE 77)

# chunked_upload_live_tests — PROPOSAL_chunked_uploads.md §11: sessions, in-place
# v2 sealing, commit, limits, expiry, restart, background hash. Needs Postgres.
find_package(OpenSSL REQUIRED)
add_executable(chunked_upload_live_tests chunked_upload_live_tests.cpp)
target_link_libraries(chunked_upload_live_tests
    fileengine_core
    ${LIBPQ_LIBRARIES}
    Threads::Threads
    ${CMAKE_DL_LIBS}
    ${GRPCPP_LIBRARIES}
    proto_lib
    ${UUID_LIBRARIES}
    ${CURL_LIBRARIES}
    ${CMAKE_THREAD_LIBS_INIT}
    OpenSSL::Crypto
)
if(AWSSDK_FOUND)
    target_link_libraries(chunked_upload_live_tests ${AWSSDK_LINK_LIBRARIES})
endif()
target_include_directories(chunked_upload_live_tests PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../core/include
    ${CMAKE_CURRENT_BINARY_DIR}/../core/generated/fileengine
    ${LIBPQ_INCLUDE_DIRS}
    ${PROTOBUF_INCLUDE_DIRS}
    ${GRPCPP_INCLUDE_DIRS}
)
add_test(NAME chunked_upload_live_tests COMMAND chunked_upload_live_tests)
set_tests_properties(chunked_upload_live_tests PROPERTIES
    LABELS "live" TIMEOUT 600 SKIP_RETURN_CODE 77)

# storage_write_path_parity_live_tests — put() and put_stream() must produce the
# SAME storage format. The regression this exists for shipped to production:
# put_stream hard-coded v1 while the deployment was configured for v2, and every
# other suite missed it by only ever calling put().
add_executable(storage_write_path_parity_live_tests storage_write_path_parity_live_tests.cpp)
target_link_libraries(storage_write_path_parity_live_tests
    fileengine_core
    ${LIBPQ_LIBRARIES}
    Threads::Threads
    ${CMAKE_DL_LIBS}
    ${GRPCPP_LIBRARIES}
    proto_lib
    ${UUID_LIBRARIES}
    ${CURL_LIBRARIES}
    ${CMAKE_THREAD_LIBS_INIT}
)
if(AWSSDK_FOUND)
    target_link_libraries(storage_write_path_parity_live_tests ${AWSSDK_LINK_LIBRARIES})
endif()
target_include_directories(storage_write_path_parity_live_tests PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../core/include
    ${CMAKE_CURRENT_BINARY_DIR}/../core/generated/fileengine
    ${LIBPQ_INCLUDE_DIRS}
    ${PROTOBUF_INCLUDE_DIRS}
    ${GRPCPP_INCLUDE_DIRS}
)
add_test(NAME storage_write_path_parity_live_tests COMMAND storage_write_path_parity_live_tests)
set_tests_properties(storage_write_path_parity_live_tests PROPERTIES
    LABELS "live" TIMEOUT 900 SKIP_RETURN_CODE 77)
# copy_restore_live_tests — copy() and restore_to_version() leave a file that
# reads back at its real size, under v1, v2 and a v1 history read after the
# switch to v2. Both used to reuse stored blobs, which v2 binds to their own
# {file_uid, version_timestamp}: production answered 500 "inflate failed".
add_executable(copy_restore_live_tests copy_restore_live_tests.cpp)
target_link_libraries(copy_restore_live_tests
    fileengine_core
    ${LIBPQ_LIBRARIES}
    Threads::Threads
    ${CMAKE_DL_LIBS}
    ${GRPCPP_LIBRARIES}
    proto_lib
    ${UUID_LIBRARIES}
    ${CURL_LIBRARIES}
    ${CMAKE_THREAD_LIBS_INIT}
)
if(AWSSDK_FOUND)
    target_link_libraries(copy_restore_live_tests ${AWSSDK_LINK_LIBRARIES})
endif()
target_include_directories(copy_restore_live_tests PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../core/include
    ${CMAKE_CURRENT_BINARY_DIR}/../core/generated/fileengine
    ${LIBPQ_INCLUDE_DIRS}
    ${PROTOBUF_INCLUDE_DIRS}
    ${GRPCPP_INCLUDE_DIRS}
)
add_test(NAME copy_restore_live_tests COMMAND copy_restore_live_tests)
set_tests_properties(copy_restore_live_tests PROPERTIES
    LABELS "live" TIMEOUT 900 SKIP_RETURN_CODE 77)
# version_id_clash_tests — two writes to one file in the same millisecond used to
# share one version id: one blob, two uploads interleaved, both told success.
# The id sequence is a unit test; the concurrent writes need Postgres.
add_executable(version_id_clash_tests version_id_clash_tests.cpp)
target_link_libraries(version_id_clash_tests
    fileengine_core
    ${LIBPQ_LIBRARIES}
    Threads::Threads
    ${CMAKE_DL_LIBS}
    ${GRPCPP_LIBRARIES}
    proto_lib
    ${UUID_LIBRARIES}
    ${CURL_LIBRARIES}
    ${CMAKE_THREAD_LIBS_INIT}
)
if(AWSSDK_FOUND)
    target_link_libraries(version_id_clash_tests ${AWSSDK_LINK_LIBRARIES})
endif()
target_include_directories(version_id_clash_tests PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../core/include
    ${CMAKE_CURRENT_BINARY_DIR}/../core/generated/fileengine
    ${LIBPQ_INCLUDE_DIRS}
)
add_test(NAME version_id_unit COMMAND version_id_clash_tests --unit-only)
set_tests_properties(version_id_unit PROPERTIES LABELS "unit" TIMEOUT 60)
add_test(NAME version_id_clash_live_tests COMMAND version_id_clash_tests)
set_tests_properties(version_id_clash_live_tests PROPERTIES
    LABELS "live" TIMEOUT 900 SKIP_RETURN_CODE 77)
# compression_corpus_tests — storage_pipeline.md the compression decision over the real local corpus
add_executable(compression_corpus_tests compression_corpus_tests.cpp)
target_link_libraries(compression_corpus_tests
    fileengine_core
    ${LIBPQ_LIBRARIES}
    Threads::Threads
    ${CMAKE_DL_LIBS}
    ${GRPCPP_LIBRARIES}
    proto_lib
    ${UUID_LIBRARIES}
    ${CURL_LIBRARIES}
    ${CMAKE_THREAD_LIBS_INIT}
)
if(AWSSDK_FOUND)
    target_link_libraries(compression_corpus_tests ${AWSSDK_LINK_LIBRARIES})
endif()
target_include_directories(compression_corpus_tests PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../core/include
    ${CMAKE_CURRENT_BINARY_DIR}/../core/generated/fileengine
    ${LIBPQ_INCLUDE_DIRS}
    ${PROTOBUF_INCLUDE_DIRS}
    ${GRPCPP_INCLUDE_DIRS}
)
add_test(NAME compression_corpus_tests COMMAND compression_corpus_tests)
set_tests_properties(compression_corpus_tests PROPERTIES
    LABELS "corpus" TIMEOUT 300 SKIP_RETURN_CODE 77)

# Read/write connection-routing failover unit test (header-only; no core link).
add_executable(test_connection_router test_connection_router.cpp)
target_include_directories(test_connection_router PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../core/include
)

# Leak-proof deleted-reachability unit test (AclManager + mock DB; no live DB).
add_executable(test_deleted_reachability test_deleted_reachability.cpp)
target_link_libraries(test_deleted_reachability
    fileengine_core
    ${LIBPQ_LIBRARIES}
    Threads::Threads
    ${CMAKE_DL_LIBS}
    ${GRPCPP_LIBRARIES}
    proto_lib
    ${UUID_LIBRARIES}
    ${CURL_LIBRARIES}
    ${CMAKE_THREAD_LIBS_INIT}
)
if(AWSSDK_FOUND)
    target_link_libraries(test_deleted_reachability ${AWSSDK_LINK_LIBRARIES})
endif()
target_include_directories(test_deleted_reachability PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../core/include
    ${CMAKE_CURRENT_BINARY_DIR}/../core/generated/fileengine
    ${LIBPQ_INCLUDE_DIRS}
    ${PROTOBUF_INCLUDE_DIRS}
    ${GRPCPP_INCLUDE_DIRS}
)

# File culler data-loss regression (mock IStorage/IObjectStore; no live DB).
# Proves culling fails closed: a local payload is never deleted unless the
# object store confirms a durable copy.
# Header-only tracker: no core link needed, just threads. Keeping it standalone
# means the counters stay testable without dragging in gRPC and libpq.
add_executable(transfer_tracker_tests transfer_tracker_tests.cpp)
target_link_libraries(transfer_tracker_tests Threads::Threads)
target_include_directories(transfer_tracker_tests PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../core/include
)
add_test(NAME transfer_tracker_tests COMMAND transfer_tracker_tests)
# Pure counters, no database, no object store, no network — it belongs in the
# suite a developer can run anywhere.
set_tests_properties(transfer_tracker_tests PROPERTIES LABELS "unit")

# Drives a real multipart upload into a failure so the abort guard actually
# runs. Needs an object store; skips cleanly without one. Labelled "integration"
# so `ctest -L unit` stays infrastructure-free.
add_executable(multipart_abort_integration multipart_abort_integration.cpp)
target_link_libraries(multipart_abort_integration
    fileengine_core
    ${LIBPQ_LIBRARIES}
    Threads::Threads
    ${CMAKE_DL_LIBS}
    ${GRPCPP_LIBRARIES}
    proto_lib
    ${UUID_LIBRARIES}
    ${CURL_LIBRARIES}
    ${CMAKE_THREAD_LIBS_INIT}
)
if(AWSSDK_FOUND)
    target_link_libraries(multipart_abort_integration ${AWSSDK_LINK_LIBRARIES})
endif()
target_include_directories(multipart_abort_integration PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../core/include
    ${CMAKE_CURRENT_BINARY_DIR}/../core/generated/fileengine
    ${LIBPQ_INCLUDE_DIRS}
    ${PROTOBUF_INCLUDE_DIRS}
    ${GRPCPP_INCLUDE_DIRS}
)
add_test(NAME multipart_abort_integration COMMAND multipart_abort_integration)
set_tests_properties(multipart_abort_integration PROPERTIES LABELS "integration" SKIP_RETURN_CODE 77)

add_executable(file_culler_tests file_culler_tests.cpp)
target_link_libraries(file_culler_tests
    fileengine_core
    ${LIBPQ_LIBRARIES}
    Threads::Threads
    ${CMAKE_DL_LIBS}
    ${GRPCPP_LIBRARIES}
    proto_lib
    ${UUID_LIBRARIES}
    ${CURL_LIBRARIES}
    ${CMAKE_THREAD_LIBS_INIT}
)
if(AWSSDK_FOUND)
    target_link_libraries(file_culler_tests ${AWSSDK_LINK_LIBRARIES})
endif()
target_include_directories(file_culler_tests PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../core/include
    ${CMAKE_CURRENT_BINARY_DIR}/../core/generated/fileengine
    ${LIBPQ_INCLUDE_DIRS}
    ${PROTOBUF_INCLUDE_DIRS}
    ${GRPCPP_INCLUDE_DIRS}
)

# Version-selection regression (FileSystem::newest_version; no live DB).
add_executable(test_version_selection test_version_selection.cpp)
target_link_libraries(test_version_selection
    fileengine_core
    ${LIBPQ_LIBRARIES}
    Threads::Threads
    ${CMAKE_DL_LIBS}
    ${GRPCPP_LIBRARIES}
    proto_lib
    ${UUID_LIBRARIES}
    ${CURL_LIBRARIES}
    ${CMAKE_THREAD_LIBS_INIT}
)
if(AWSSDK_FOUND)
    target_link_libraries(test_version_selection ${AWSSDK_LINK_LIBRARIES})
endif()
target_include_directories(test_version_selection PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../core/include
    ${CMAKE_CURRENT_BINARY_DIR}/../core/generated/fileengine
    ${LIBPQ_INCLUDE_DIRS}
    ${PROTOBUF_INCLUDE_DIRS}
    ${GRPCPP_INCLUDE_DIRS}
)

# Non-versioned sidecar name rule (MEDIA_SHARE.md §8.4; no live DB).
add_executable(test_unversioned_sidecar test_unversioned_sidecar.cpp)
target_link_libraries(test_unversioned_sidecar
    fileengine_core
    ${LIBPQ_LIBRARIES}
    Threads::Threads
    ${CMAKE_DL_LIBS}
    ${GRPCPP_LIBRARIES}
    proto_lib
    ${UUID_LIBRARIES}
    ${CURL_LIBRARIES}
    ${CMAKE_THREAD_LIBS_INIT}
)
if(AWSSDK_FOUND)
    target_link_libraries(test_unversioned_sidecar ${AWSSDK_LINK_LIBRARIES})
endif()
target_include_directories(test_unversioned_sidecar PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../core/include
    ${CMAKE_CURRENT_BINARY_DIR}/../core/generated/fileengine
    ${LIBPQ_INCLUDE_DIRS}
    ${PROTOBUF_INCLUDE_DIRS}
    ${GRPCPP_INCLUDE_DIRS}
)

# ACL security semantics unit test (AclManager + mock DB; no live DB).
add_executable(test_security_acl test_security_acl.cpp)
target_link_libraries(test_security_acl
    fileengine_core
    ${LIBPQ_LIBRARIES}
    Threads::Threads
    ${CMAKE_DL_LIBS}
    ${GRPCPP_LIBRARIES}
    proto_lib
    ${UUID_LIBRARIES}
    ${CURL_LIBRARIES}
    ${CMAKE_THREAD_LIBS_INIT}
)
if(AWSSDK_FOUND)
    target_link_libraries(test_security_acl ${AWSSDK_LINK_LIBRARIES})
endif()
target_include_directories(test_security_acl PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../core/include
    ${CMAKE_CURRENT_BINARY_DIR}/../core/generated/fileengine
    ${LIBPQ_INCLUDE_DIRS}
    ${PROTOBUF_INCLUDE_DIRS}
    ${GRPCPP_INCLUDE_DIRS}
)

# Connection-pool lifecycle: proves a returned connection wakes a waiting caller.
# Needs a live Postgres (FE_TEST_PG_*); skips cleanly when there isn't one.
add_executable(test_pool_lifecycle test_pool_lifecycle.cpp)
target_include_directories(test_pool_lifecycle PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../core/include
)
target_link_libraries(test_pool_lifecycle
    fileengine_core
    ${LIBPQ_LIBRARIES}
)
add_test(NAME pool_lifecycle COMMAND test_pool_lifecycle)
# Needs a database; skips cleanly without one, so it is safe in any environment.
set_tests_properties(pool_lifecycle PROPERTIES LABELS "lifecycle" TIMEOUT 120 SKIP_RETURN_CODE 77)

# Production-shaped stress: real uploads through the HTTP bridge while sampling
# the core's monitoring endpoint, asserting every request completed, every
# database connection came back, and the workers returned to waiting.
#
# Labelled `stress` because it needs the whole stack up
# (scripts/start_backend_services.sh) rather than just a database. Run the
# always-safe tests with:  ctest -L lifecycle
# and this one with:       ctest -L stress
add_test(NAME thread_lifecycle_stress
         COMMAND ${CMAKE_COMMAND} -E env
                 python3 ${CMAKE_CURRENT_SOURCE_DIR}/thread_lifecycle_probe.py
                 --files 200 --concurrency 32)
set_tests_properties(thread_lifecycle_stress PROPERTIES LABELS "stress;lifecycle" TIMEOUT 600 SKIP_RETURN_CODE 77)


# ---------------------------------------------------------------------------
# ctest registration
#
# These executables all existed and none were registered, so `ctest` ran nothing
# and every one of them was only ever run by hand — which is how a mock that no
# longer compiled, and a test that segfaults on exit, both went unnoticed.
#
# Labels select by what a test NEEDS, so a developer with no infrastructure can
# still run a meaningful suite:
#
#   ctest -L unit           no infrastructure; mocks only. Safe anywhere.
#   ctest -L lifecycle      needs a database (skips cleanly without one)
#   ctest -L stress         needs the whole stack up
#   ctest                   everything registered
# ---------------------------------------------------------------------------

# The CLI's directory rules (cli/src/cli_directory.cpp). Only this test and the
# CLI link LDAP; the server does not.
pkg_check_modules(CLI_LDAP REQUIRED ldap)
add_executable(test_cli_directory_rules test_cli_directory_rules.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/../cli/src/cli_directory.cpp)
target_include_directories(test_cli_directory_rules PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/../cli/src)
target_link_libraries(test_cli_directory_rules ${CLI_LDAP_LIBRARIES} lber)

# Pure unit tests — mocks and in-process logic, no database, no object store.
foreach(t
    test_acl_group_role_permissions
    test_role_based_access_scenarios
    test_comprehensive_acl_roles
    test_acl_rbac_comprehensive
    test_security_acl
    test_deleted_reachability
    test_connection_router
    test_version_selection
    test_unversioned_sidecar
    file_culler_tests
    crypto_stream_tests
    compression_policy_tests
    tenant_state_tests
    storage_format_v2_tests
    test_cli_directory_rules)
  add_test(NAME ${t} COMMAND ${t})
  set_tests_properties(${t} PROPERTIES LABELS "unit" TIMEOUT 120)
endforeach()

# S3 integration. Was DISABLED for segfaulting on exit; the cause turned out to
# be an ODR violation rather than anything in the test — USE_AWS_SDK was set with
# directory-scoped add_compile_definitions(), so the library compiled S3Storage
# WITH its AWS members and the tests compiled the same header WITHOUT them. The
# test allocated the smaller object and library code wrote past the end of it.
# The define is now PUBLIC on the fileengine_core target, so every consumer of
# the header agrees on the layout.
#
# Sends no request (asserts only refusals that need no server); skips (77)
# only when built without the AWS SDK.
add_test(NAME test_s3_integration COMMAND test_s3_integration)
set_tests_properties(test_s3_integration PROPERTIES
    LABELS "integration" TIMEOUT 120 SKIP_RETURN_CODE 77)

# Broader stress than thread_lifecycle_stress: this one hunts crashes and
# soft-locks (restart detection, monitoring answerable under load, descriptor
# and thread growth) rather than the request/connection lifecycle specifically.
# Same harness the bridges use, pointed at the core.
add_test(NAME load_stress
         COMMAND python3 ${CMAKE_CURRENT_SOURCE_DIR}/load_stress.py
                 --target core --requests 200 --concurrency 32)
set_tests_properties(load_stress PROPERTIES LABELS "stress" TIMEOUT 600 SKIP_RETURN_CODE 77)

# Service credentials and capability classification. The load-bearing test here
# enumerates the compiled service descriptor and fails if any RPC belongs to no
# capability — so a newly added method cannot ship unclassified, and central
# enforcement means coverage rather than someone's diligence.
add_executable(service_credential_tests service_credential_tests.cpp)
target_include_directories(service_credential_tests PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../core/include
    ${CMAKE_CURRENT_BINARY_DIR}/../core/generated/fileengine
    ${PROTOBUF_INCLUDE_DIRS}
    ${GRPCPP_INCLUDE_DIRS})
target_link_libraries(service_credential_tests
    fileengine_core proto_lib ${LIBPQ_LIBRARIES} ${GRPCPP_LIBRARIES} ${PROTOBUF_LIBRARIES})
add_test(NAME service_credential_tests COMMAND service_credential_tests)
set_tests_properties(service_credential_tests PROPERTIES LABELS "unit" TIMEOUT 60)

# The tenant-name rule at the gRPC door, through a real in-process server with
# the production ServiceAuthInterceptor (decision 1, 2026-12-30). Loopback only.
add_executable(tenant_name_interceptor_tests tenant_name_interceptor_tests.cpp)
target_include_directories(tenant_name_interceptor_tests PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../core/include
    ${CMAKE_CURRENT_BINARY_DIR}/../core/generated/fileengine
    ${PROTOBUF_INCLUDE_DIRS}
    ${GRPCPP_INCLUDE_DIRS})
target_link_libraries(tenant_name_interceptor_tests
    fileengine_core proto_lib ${LIBPQ_LIBRARIES} ${GRPCPP_LIBRARIES} ${PROTOBUF_LIBRARIES})
add_test(NAME tenant_name_interceptor_tests COMMAND tenant_name_interceptor_tests)
set_tests_properties(tenant_name_interceptor_tests PROPERTIES LABELS "unit" TIMEOUT 60)

# The logger's security-relevant behaviour: a SECURITY entry no configuration
# can silence, names that never reach the log in clear, and rotation/retention
# that actually run. No infrastructure — it writes to a scratch directory.
add_executable(logger_tests logger_tests.cpp)
target_include_directories(logger_tests PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../core/include)
target_link_libraries(logger_tests fileengine_core ${LIBPQ_LIBRARIES})
add_test(NAME logger_tests COMMAND logger_tests)
set_tests_properties(logger_tests PROPERTIES LABELS "unit" TIMEOUT 120)

# ---------------------------------------------------------------------------
# The guaranteed accountability record (PROPOSAL_accountability_record.md)
# ---------------------------------------------------------------------------

# Pure unit tests over the canonical byte form, the chain hash and the closed
# detail schema. No infrastructure. These pin a CROSS-REPO contract:
# audit_service re-derives the same canonical form and hash in Python to verify
# every record it reads, so a silent change here would not produce a subtle bug,
# it would fail every chain verification in the platform.
add_executable(accountability_tests accountability_tests.cpp)
target_include_directories(accountability_tests PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../core/include)
target_link_libraries(accountability_tests fileengine_core ${LIBPQ_LIBRARIES})
add_test(NAME accountability_tests COMMAND accountability_tests)
set_tests_properties(accountability_tests PROPERTIES LABELS "unit" TIMEOUT 60)

# The guarantees that only a real database can demonstrate: atomicity with the
# operation, fail-closed refusal, a gap-free commit-ordered seq under
# concurrency, a strictly monotonic ts across a backwards clock step, and the
# cursor read. Skips cleanly (exit 77) without Postgres.
add_executable(accountability_live_tests accountability_live_tests.cpp)
target_include_directories(accountability_live_tests PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../core/include)
target_link_libraries(accountability_live_tests
    fileengine_core ${LIBPQ_LIBRARIES} Threads::Threads)
add_test(NAME accountability_live_tests COMMAND accountability_live_tests)

# Bootstrap closure: a direct issue writes the marker, a startup backfills it,
# and an emptied map cannot reopen enrolment. Empties the global credential
# tables, so it refuses the shared 'fileengine' database (exit 77 = SKIPPED).
add_executable(service_bootstrap_live_tests service_bootstrap_live_tests.cpp)
target_include_directories(service_bootstrap_live_tests PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../core/include ${LIBPQ_INCLUDE_DIRS})
target_link_libraries(service_bootstrap_live_tests
    fileengine_core ${LIBPQ_LIBRARIES} Threads::Threads)
add_test(NAME service_bootstrap_live_tests COMMAND service_bootstrap_live_tests)
set_tests_properties(service_bootstrap_live_tests PROPERTIES SKIP_RETURN_CODE 77)
# The same, end to end: real fileengine_server + fileengine_cli, five server
# starts against a database it DROPS and recreates (fe_bootstrap_e2e).
add_test(NAME service_bootstrap_e2e
         COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/bootstrap_e2e.sh ${CMAKE_BINARY_DIR})
set_tests_properties(service_bootstrap_e2e PROPERTIES
    SKIP_RETURN_CODE 77 LABELS "e2e" TIMEOUT 300
    DEPENDS "service_bootstrap_live_tests")

add_executable(acl_subtree_live_tests acl_subtree_live_tests.cpp)
target_include_directories(acl_subtree_live_tests PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../core/include)
target_link_libraries(acl_subtree_live_tests
    fileengine_core ${LIBPQ_LIBRARIES} Threads::Threads)
add_test(NAME acl_subtree_live_tests COMMAND acl_subtree_live_tests)
set_tests_properties(acl_subtree_live_tests PROPERTIES SKIP_RETURN_CODE 77)
set_tests_properties(accountability_live_tests PROPERTIES
    LABELS "lifecycle" TIMEOUT 300 SKIP_RETURN_CODE 77)

# TenantManager: one tenant's first contact must not stall the others
# (measured 2027-01-02: ~2 s per tenant under one mutex after a core restart).
add_executable(tenant_context_live_tests tenant_context_live_tests.cpp)
target_include_directories(tenant_context_live_tests PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../core/include)
target_link_libraries(tenant_context_live_tests
    fileengine_core ${LIBPQ_LIBRARIES} Threads::Threads)
add_test(NAME tenant_context_live_tests COMMAND tenant_context_live_tests)
set_tests_properties(tenant_context_live_tests PROPERTIES
    LABELS "live" TIMEOUT 300 SKIP_RETURN_CODE 77)

# Configuration precedence: environment > .env > .conf > built-in default.
# Uses a temporary working directory, so the repository's own .env is untouched.
add_executable(test_config_precedence test_config_precedence.cpp)
target_include_directories(test_config_precedence PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/../core/include)
target_link_libraries(test_config_precedence fileengine_core ${LIBPQ_LIBRARIES})
add_test(NAME test_config_precedence COMMAND test_config_precedence)
set_tests_properties(test_config_precedence PROPERTIES LABELS "unit" TIMEOUT 60)

# Per-tenant storage figures for the System page (F4): the classification is one
# recursive SQL statement, so it is tested against a real database.
add_executable(tenant_storage_live_tests tenant_storage_live_tests.cpp)
target_include_directories(tenant_storage_live_tests PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../core/include)
target_link_libraries(tenant_storage_live_tests
    fileengine_core ${LIBPQ_LIBRARIES} Threads::Threads)
add_test(NAME tenant_storage_live_tests COMMAND tenant_storage_live_tests)
set_tests_properties(tenant_storage_live_tests PROPERTIES
    LABELS "lifecycle" SKIP_RETURN_CODE 77)

# ---------------------------------------------------------------------------
# Seeded, bounded fuzzing of the pure parsing/validation units (no
# infrastructure). FUZZ_ITERATIONS (default 200) and FUZZ_SEED (default
# 20261230) are read from the environment; failures print the seed.
# ---------------------------------------------------------------------------
add_executable(fuzz_parsers_tests fuzz_parsers_tests.cpp)
target_include_directories(fuzz_parsers_tests PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../core/include
    ${CMAKE_CURRENT_SOURCE_DIR}/../third_party
    ${CMAKE_CURRENT_BINARY_DIR}/../core/generated/fileengine
    ${LIBPQ_INCLUDE_DIRS} ${PROTOBUF_INCLUDE_DIRS} ${GRPCPP_INCLUDE_DIRS})
target_link_libraries(fuzz_parsers_tests
    fileengine_core proto_lib ${LIBPQ_LIBRARIES} ${GRPCPP_LIBRARIES} ${PROTOBUF_LIBRARIES} Threads::Threads)
if(AWSSDK_FOUND)
    target_link_libraries(fuzz_parsers_tests ${AWSSDK_LINK_LIBRARIES})
endif()
add_test(NAME fuzz_parsers_tests COMMAND fuzz_parsers_tests)
set_tests_properties(fuzz_parsers_tests PROPERTIES LABELS "unit;fuzz" TIMEOUT 300)

# ---------------------------------------------------------------------------
# REGRESSIONS for the product bugs B1-B4 found by the 2026-12-30 hardening
# (known_bugs_tests.cpp; TESTING_REPORT.md "Resolved"). They were pinned as
# known_bug with PASS_REGULAR_EXPRESSION "[BUG]"; fixed on fix/hardening-
# findings, so each mode is now an ordinary test that fails if its bug returns.
# B5/B6 (ACL) are part of test_security_acl's normal run.
# ---------------------------------------------------------------------------
add_executable(known_bugs_tests known_bugs_tests.cpp)
target_include_directories(known_bugs_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/../core/include)
target_link_libraries(known_bugs_tests fileengine_core ${LIBPQ_LIBRARIES})
foreach(mode v2_range_length_overflow detail_int_overflow canonical_invalid_utf8 config_numeric_validation)
  add_test(NAME regression_${mode} COMMAND known_bugs_tests ${mode})
  set_tests_properties(regression_${mode} PROPERTIES LABELS "unit;regression" TIMEOUT 60)
endforeach()
