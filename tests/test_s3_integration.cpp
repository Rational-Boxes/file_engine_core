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
// S3Storage's refusals, without needing an object store.
//
// This file used to print "correctly restricted" / "ERROR: ... should be
// restricted" and return 0 either way, so it could not fail. Worse, every
// "restricted" line it printed was really "S3 storage not initialized" or a
// 30-second network timeout against fake credentials, and the delete it
// expected to be refused is SUPPOSED to work now (erasure must reach the
// durable copy; see S3Storage::delete_file). It now asserts only what is
// deterministic without a server:
//   * before initialize(), every mutating call is refused;
//   * after initialize(), tenant cleanup and storage clearing are refused by
//     policy, and an empty tenant is refused outright.
// It never sends a request (initialize() builds a client but does not connect),
// so it no longer depends on, or waits for, anything at localhost:9000.

#include <iostream>
#include <memory>
#include <string>
#include <vector>
#include "fileengine/s3_storage.h"
#include "fileengine/object_store_sync.h"

static int g_failures = 0;
#define CHECK(cond, msg)                                                         \
    do {                                                                         \
        if (!(cond)) {                                                           \
            std::cerr << "FAIL: " << msg << " [" << __FILE__ << ":" << __LINE__  \
                      << "]\n";                                                  \
            ++g_failures;                                                        \
        } else {                                                                 \
            std::cout << "ok: " << msg << "\n";                                  \
        }                                                                        \
    } while (0)

static bool mentions(const std::string& haystack, const std::string& needle) {
    return haystack.find(needle) != std::string::npos;
}

int main() {
    std::cout << "Testing S3Storage refusals..." << std::endl;

  {   // Scope the S3Storage so it is destroyed — and with it the SDK guard it
      // holds — before main returns, rather than during static destruction.
    fileengine::S3Storage s3_storage(
        "http://127.0.0.1:1",     // nothing listens here; nothing is sent either
        "us-east-1", "test-bucket", "test-access-key", "test-secret-key",
        true);

    CHECK(!s3_storage.is_initialized(), "a fresh instance is not initialized");
    {
        auto r = s3_storage.delete_file("test/path", "test-tenant");
        CHECK(!r.success && mentions(r.error, "not initialized"),
              "delete before initialize() is refused as not initialized");
        r = s3_storage.cleanup_tenant_bucket("test-tenant");
        CHECK(!r.success && mentions(r.error, "not initialized"),
              "tenant cleanup before initialize() is refused as not initialized");
        r = s3_storage.clear_storage("test-tenant");
        CHECK(!r.success && mentions(r.error, "not initialized"),
              "clear before initialize() is refused as not initialized");
    }

    auto init_result = s3_storage.initialize();
    if (!init_result.success) {
        // Built without the AWS SDK: there is no initialized state to test.
        std::cout << "SKIP: S3Storage::initialize() failed (" << init_result.error
                  << ") — post-initialize refusals not measured\n";
        return g_failures ? 1 : 77;
    }
    CHECK(s3_storage.is_initialized(), "initialize() marks the instance initialized");

    {
        auto r = s3_storage.cleanup_tenant_bucket("");
        CHECK(!r.success && mentions(r.error, "cannot be empty"),
              "tenant cleanup with an empty tenant is refused");
        r = s3_storage.cleanup_tenant_bucket("test-tenant");
        CHECK(!r.success && mentions(r.error, "not supported"),
              "tenant cleanup is refused by policy once initialized");
        r = s3_storage.clear_storage("test-tenant");
        CHECK(!r.success && mentions(r.error, "not supported"),
              "clearing storage is refused by policy once initialized");
    }
  }

    std::cerr << "[probe] end of main" << std::endl;
    if (g_failures) {
        std::cerr << g_failures << " check(s) failed\n";
        return 1;
    }
    std::cout << "S3Storage refusal tests passed." << std::endl;
    return 0;
}
