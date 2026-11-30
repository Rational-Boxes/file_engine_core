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
//
// Per-tenant storage (F4), against a real database.
//
// The System page used to show the cache disk of the host, which every tenant
// shares, and invented 1 GB / 50% when no tracker was present. It now shows the
// tenant's own stored content, classified exactly as the console's usage
// accounting classifies it, so the page and the bill agree. The classification
// is one recursive SQL statement, so these tests run it for real.

#include "fileengine/accountability.h"
#include "fileengine/database.h"

#include <cstdlib>
#include <iostream>
#include <string>
#include <unistd.h>
#include <vector>

using namespace fileengine;

static int g_failures = 0;
static int g_checks = 0;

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

AccountabilityContext ctx_for(const std::string& actor) {
    AccountabilityContext c;
    c.actor        = actor;
    c.source_iface = "test";
    c.source_addr  = "127.0.0.1";
    return c;
}

std::vector<std::string>& created_tenants() {
    static std::vector<std::string> t;
    return t;
}

std::string new_tenant(Database& db, const char* label) {
    static const std::string run = std::to_string(static_cast<long>(::getpid()));
    static int counter = 0;
    const std::string tenant = std::string("tstore_") + label + "_" + run + "_" +
                               std::to_string(counter++);
    created_tenants().push_back(tenant);
    CHECK(db.create_tenant_schema(tenant, AccountabilityContext::system()).success,
          "tenant provisions");
    return tenant;
}

void mk(Database& db, const std::string& tenant, const std::string& uid,
        const std::string& parent, FileType type) {
    auto r = db.insert_file(uid, uid, "/" + uid, parent, type, "owner@example.com", 0, tenant);
    CHECK(r.success, "insert " + uid + (r.success ? "" : ": " + r.error));
}

void ver(Database& db, const std::string& tenant, const std::string& uid,
         const std::string& ts, std::int64_t size) {
    CHECK(db.insert_version(uid, ts, size, "/dev/null", "alice", tenant).success,
          "version " + ts + " of " + uid);
}

std::string s(const Database::TenantStorageClass& c) {
    return std::to_string(c.bytes) + "B/" + std::to_string(c.files) + "f/" +
           std::to_string(c.versions) + "v";
}

// ── the tests ───────────────────────────────────────────────────────────────

void test_an_empty_tenant_is_all_zero(Database& db) {
    std::cout << "- an empty tenant reports zero, not an invented figure\n";
    const std::string t = new_tenant(db, "empty");
    auto r = db.tenant_storage_summary(t);
    CHECK(r.success, "summary succeeds" + (r.success ? std::string() : ": " + r.error));
    CHECK(r.value.active.bytes == 0 && r.value.active.files == 0, "no active: " + s(r.value.active));
    CHECK(r.value.deleted.bytes == 0, "no deleted: " + s(r.value.deleted));
    CHECK(r.value.renditions.bytes == 0, "no renditions: " + s(r.value.renditions));
}

void test_every_version_counts_folders_do_not(Database& db) {
    std::cout << "- active counts every version of a live file; folders hold nothing\n";
    const std::string t = new_tenant(db, "active");
    const std::string p = t + "-";
    mk(db, t, p + "root", "", FileType::DIRECTORY);
    mk(db, t, p + "dir", p + "root", FileType::DIRECTORY);
    mk(db, t, p + "f1", p + "dir", FileType::REGULAR_FILE);
    mk(db, t, p + "f2", p + "root", FileType::REGULAR_FILE);
    ver(db, t, p + "f1", "20260101_000000.000", 100);
    ver(db, t, p + "f1", "20260102_000000.000", 50);
    ver(db, t, p + "f2", "20260101_000000.000", 7);

    auto r = db.tenant_storage_summary(t);
    CHECK(r.success, "summary succeeds");
    CHECK(r.value.active.bytes == 157, "157 bytes active, got " + s(r.value.active));
    CHECK(r.value.active.files == 2, "two files (folders not counted), got " + s(r.value.active));
    CHECK(r.value.active.versions == 3, "three versions, got " + s(r.value.active));
    CHECK(r.value.deleted.files == 0 && r.value.renditions.files == 0,
          "nothing else: " + s(r.value.deleted) + " " + s(r.value.renditions));
}

void test_the_bin_includes_everything_under_a_deleted_folder(Database& db) {
    std::cout << "- in the bin: a deleted file, and every file under a deleted folder\n";
    const std::string t = new_tenant(db, "bin");
    const std::string p = t + "-";
    mk(db, t, p + "root", "", FileType::DIRECTORY);
    mk(db, t, p + "gone", p + "root", FileType::DIRECTORY);
    mk(db, t, p + "sub", p + "gone", FileType::DIRECTORY);
    mk(db, t, p + "deep", p + "sub", FileType::REGULAR_FILE);   // only its ancestor is deleted
    mk(db, t, p + "trashed", p + "root", FileType::REGULAR_FILE);
    mk(db, t, p + "live", p + "root", FileType::REGULAR_FILE);
    ver(db, t, p + "deep", "20260101_000000.000", 30);
    ver(db, t, p + "trashed", "20260101_000000.000", 20);
    ver(db, t, p + "live", "20260101_000000.000", 5);
    CHECK(db.delete_file(p + "gone", t).success, "delete the folder");
    CHECK(db.delete_file(p + "trashed", t).success, "delete the file");

    auto r = db.tenant_storage_summary(t);
    CHECK(r.success, "summary succeeds");
    CHECK(r.value.deleted.bytes == 50, "50 bytes in the bin, got " + s(r.value.deleted));
    CHECK(r.value.deleted.files == 2, "two files in the bin, got " + s(r.value.deleted));
    CHECK(r.value.active.bytes == 5 && r.value.active.files == 1,
          "only the live file is active, got " + s(r.value.active));
}

void test_a_child_of_a_file_is_a_rendition(Database& db) {
    std::cout << "- a child of a FILE is a preview/rendition, even when its file is binned\n";
    const std::string t = new_tenant(db, "rend");
    const std::string p = t + "-";
    mk(db, t, p + "root", "", FileType::DIRECTORY);
    mk(db, t, p + "doc", p + "root", FileType::REGULAR_FILE);
    mk(db, t, p + "doc-preview", p + "doc", FileType::REGULAR_FILE);
    mk(db, t, p + "old", p + "root", FileType::REGULAR_FILE);
    mk(db, t, p + "old-preview", p + "old", FileType::REGULAR_FILE);
    ver(db, t, p + "doc", "20260101_000000.000", 1000);
    ver(db, t, p + "doc-preview", "20260101_000000.000", 40);
    ver(db, t, p + "old", "20260101_000000.000", 200);
    ver(db, t, p + "old-preview", "20260101_000000.000", 9);
    CHECK(db.delete_file(p + "old", t).success, "bin the second document");

    auto r = db.tenant_storage_summary(t);
    CHECK(r.success, "summary succeeds");
    CHECK(r.value.renditions.bytes == 49 && r.value.renditions.files == 2,
          "both previews are renditions, got " + s(r.value.renditions));
    CHECK(r.value.active.bytes == 1000, "the document is active, got " + s(r.value.active));
    CHECK(r.value.deleted.bytes == 200, "the binned document, got " + s(r.value.deleted));
}

void test_tenants_are_separate(Database& db) {
    std::cout << "- one tenant's figures never include another's\n";
    const std::string a = new_tenant(db, "sepa");
    const std::string b = new_tenant(db, "sepb");
    mk(db, a, a + "-f", "", FileType::REGULAR_FILE);
    ver(db, a, a + "-f", "20260101_000000.000", 123);
    auto r = db.tenant_storage_summary(b);
    CHECK(r.success && r.value.active.bytes == 0, "the other tenant is empty, got " + s(r.value.active));
}

}  // namespace

int main() {
    std::cout << "=== tenant storage live tests ===\n";

    const std::string host = env_or("FILEENGINE_PG_HOST", env_or("FE_TEST_PG_HOST", "localhost"));
    const int port = std::stoi(env_or("FILEENGINE_PG_PORT", env_or("FE_TEST_PG_PORT", "5434")));
    const std::string name = env_or("FILEENGINE_PG_DATABASE", env_or("FE_TEST_PG_DB", "fileengine"));
    const std::string user = env_or("FILEENGINE_PG_USER", env_or("FE_TEST_PG_USER", "postgres"));
    const std::string pass = env_or("FILEENGINE_PG_PASSWORD", env_or("FE_TEST_PG_PASSWORD", "postgres"));

    Database db(host, port, name, user, pass, /*pool_size=*/4);
    if (!db.connect()) {
        std::cout << "SKIP: no Postgres at " << host << ":" << port << "\n";
        return 77;
    }
    if (!db.create_schema().success) {
        std::cout << "SKIP: could not create/verify the global schema.\n";
        return 77;
    }

    test_an_empty_tenant_is_all_zero(db);
    test_every_version_counts_folders_do_not(db);
    test_the_bin_includes_everything_under_a_deleted_folder(db);
    test_a_child_of_a_file_is_a_rendition(db);
    test_tenants_are_separate(db);

    for (const auto& t : created_tenants()) {
        db.cleanup_tenant_data(t, ctx_for("test-teardown"));
    }

    std::cout << "\n" << (g_checks - g_failures) << "/" << g_checks << " checks passed\n";
    return g_failures == 0 ? 0 : 1;
}
