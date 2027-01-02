// Copyright (C) 2027 James Hickman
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

// TenantManager: building one tenant's context must not stall everyone else.
//
// Measured on the dev stack 2027-01-02. After a core restart the context cache
// is cold, and each first contact with a tenant ran the schema migration and
// built an S3 client — ~2 s each, because the AWS SDK probed the EC2 metadata
// service for a region it already had — all under the ONE manager mutex that
// every get_tenant_context takes, even for a cached tenant. The audit poller
// walking 298 tenants made every RPC in the core wait up to 2 s for ~10 min.
//
// Against a real Postgres; skips (77) without one.

#include "fileengine/database.h"
#include "fileengine/tenant_manager.h"

#include <atomic>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <future>
#include <iostream>
#include <set>
#include <string>
#include <thread>
#include <unistd.h>
#include <vector>

using namespace fileengine;
using Clock = std::chrono::steady_clock;

static int g_checks = 0, g_failures = 0;
#define CHECK(cond, msg)                                                        \
    do {                                                                        \
        ++g_checks;                                                             \
        if (!(cond)) {                                                          \
            std::cout << "  FAIL: " << (msg) << "  [" << __FILE__ << ":"        \
                      << __LINE__ << "]\n";                                     \
            ++g_failures;                                                       \
        }                                                                       \
    } while (0)

namespace {

std::string env_or(const char* key, const std::string& fallback) {
    const char* v = std::getenv(key);
    return (v && *v) ? std::string(v) : fallback;
}

long ms_since(Clock::time_point t0) {
    return static_cast<long>(
        std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - t0).count());
}

const std::string kRun = std::to_string(static_cast<long>(::getpid()));
std::string tenant(const std::string& label) { return "tc" + label + "_" + kRun; }

// The real database, with a deliberately slow migration for "slow" tenants and
// a count of how many times each tenant was provisioned.
class SlowDatabase : public Database {
public:
    using Database::Database;
    std::atomic<int> slow_calls{0};
    std::atomic<int> same_calls{0};

    Result<void> create_tenant_schema(const std::string& t,
                                      const AccountabilityContext& ctx) override {
        if (t.rfind("tcslow", 0) == 0) {
            ++slow_calls;
            std::this_thread::sleep_for(std::chrono::milliseconds(1500));
        }
        if (t.rfind("tcsame", 0) == 0) {
            ++same_calls;
            std::this_thread::sleep_for(std::chrono::milliseconds(300));
        }
        return Database::create_tenant_schema(t, ctx);
    }
};

TenantConfig config_for(const std::string& storage) {
    TenantConfig c{};
    c.db_host = "unused"; c.db_port = 0;
    c.storage_base_path = storage;
    c.s3_endpoint = "127.0.0.1:1";     // never contacted: building a client is offline
    c.s3_region = "us-east-1";
    c.s3_bucket = "unused";
    c.s3_access_key = "k"; c.s3_secret_key = "s";
    c.s3_path_style = true;
    c.encrypt_data = false; c.compress_data = false;
    return c;
}

void test_a_slow_tenant_does_not_stall_a_cached_one(TenantManager& tm) {
    std::cout << "a slow tenant's first contact does not stall a cached tenant...\n";
    const std::string cached = tenant("cached");
    CHECK(tm.get_tenant_context(cached) != nullptr, "cached tenant provisions");

    auto slow = std::async(std::launch::async, [&] { return tm.get_tenant_context(tenant("slow")); });
    std::this_thread::sleep_for(std::chrono::milliseconds(200));   // the slow one is mid-build

    auto t0 = Clock::now();
    auto* ctx = tm.get_tenant_context(cached);
    const long waited = ms_since(t0);
    CHECK(ctx != nullptr, "the cached tenant is served");
    CHECK(waited < 200, "a cached tenant is served at once (waited " + std::to_string(waited) + " ms)");
    CHECK(slow.get() != nullptr, "the slow tenant provisions");
}

void test_a_slow_tenant_does_not_stall_another_new_one(TenantManager& tm, SlowDatabase& db) {
    std::cout << "a slow tenant's first contact does not stall another new tenant...\n";
    const int before = db.slow_calls.load();
    auto slow = std::async(std::launch::async, [&] { return tm.get_tenant_context(tenant("slow2")); });
    std::this_thread::sleep_for(std::chrono::milliseconds(200));

    auto t0 = Clock::now();
    auto* ctx = tm.get_tenant_context(tenant("other"));
    const long waited = ms_since(t0);
    CHECK(ctx != nullptr, "the other tenant provisions");
    CHECK(waited < 1100, "built alongside, not after, the slow one (took " + std::to_string(waited) + " ms)");
    CHECK(slow.get() != nullptr, "the slow tenant provisions");
    CHECK(db.slow_calls.load() == before + 1, "the slow tenant was provisioned once");
}

void test_concurrent_first_calls_build_one_context(TenantManager& tm, SlowDatabase& db) {
    std::cout << "concurrent first calls for one tenant build ONE context...\n";
    const std::string t = tenant("same");
    std::vector<std::future<TenantContext*>> calls;
    for (int i = 0; i < 8; ++i)
        calls.push_back(std::async(std::launch::async, [&] { return tm.get_tenant_context(t); }));
    std::set<TenantContext*> got;
    for (auto& f : calls) got.insert(f.get());
    CHECK(got.size() == 1 && *got.begin() != nullptr, "every caller got the same context");
    CHECK(db.same_calls.load() == 1,
          "the schema was provisioned once (" + std::to_string(db.same_calls.load()) + ")");
    CHECK(tm.get_tenant_context(t) == *got.begin(), "and it is the cached one afterwards");
}

void test_building_a_context_takes_no_seconds(TenantManager& tm) {
    std::cout << "a context's S3 client is built without probing for a region...\n";
    // The schema migration is real work (tens of ms); the 2 s per tenant was the
    // AWS SDK's EC2 metadata probe, made although the region was configured.
    auto t0 = Clock::now();
    for (int i = 0; i < 3; ++i)
        CHECK(tm.get_tenant_context(tenant("quick" + std::to_string(i))) != nullptr, "provisions");
    const long took = ms_since(t0);
    CHECK(took < 1500, "three new tenants in " + std::to_string(took) + " ms (was ~2 s each)");
}

void test_an_invalid_name_is_still_refused(TenantManager& tm) {
    std::cout << "an invalid tenant name is still refused...\n";
    CHECK(tm.get_tenant_context("Not-A-Tenant") == nullptr, "refused");
}

}  // namespace

int main() {
    std::cout << "=== tenant_context_live_tests ===\n";
    const std::string host = env_or("FILEENGINE_PG_HOST", "localhost");
    const int port = std::stoi(env_or("FILEENGINE_PG_PORT", "5434"));
    const std::string name = env_or("FILEENGINE_PG_DATABASE", "fileengine");
    const std::string user = env_or("FILEENGINE_PG_USER", "postgres");
    const std::string pass = env_or("FILEENGINE_PG_PASSWORD", "postgres");

    auto db = std::make_shared<SlowDatabase>(host, port, name, user, pass, /*pool_size=*/8);
    if (!db->connect()) {
        std::cout << "SKIP: no Postgres at " << host << ":" << port << "\n";
        return 77;
    }
    if (!db->create_schema().success) {
        std::cout << "SKIP: could not create/verify the global schema.\n";
        return 77;
    }
    const auto storage = std::filesystem::temp_directory_path() / ("tc_storage_" + kRun);
    std::filesystem::create_directories(storage);

    {
        TenantManager tm(config_for(storage.string()), db);
        test_a_slow_tenant_does_not_stall_a_cached_one(tm);
        test_a_slow_tenant_does_not_stall_another_new_one(tm, *db);
        test_concurrent_first_calls_build_one_context(tm, *db);
        test_building_a_context_takes_no_seconds(tm);
        test_an_invalid_name_is_still_refused(tm);
    }

    AccountabilityContext teardown = AccountabilityContext::system();
    for (const char* label : {"cached", "slow", "slow2", "other", "same", "quick0", "quick1", "quick2"})
        db->cleanup_tenant_data(tenant(label), teardown);
    std::filesystem::remove_all(storage);

    std::cout << "\n=== " << (g_checks - g_failures) << "/" << g_checks << " checks passed ===\n";
    return g_failures == 0 ? 0 : 1;
}
