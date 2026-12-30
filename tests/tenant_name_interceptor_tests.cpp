// Copyright (C) 2026 James Hickman
//
// SPDX-License-Identifier: AGPL-3.0-or-later

// The tenant-name rule at the gRPC door (decision 1, 2026-12-30), through a
// REAL in-process gRPC server with the production ServiceAuthInterceptor in
// front of a stub FileService. Hermetic: loopback only, no database (service
// auth in migration mode, so no token is needed).
//
// What it proves that the pure tests cannot: the interceptor's POST_RECV_MESSAGE
// hook runs before the handler's guard for unary and server-streaming calls, a
// refusal reaches the client as INVALID_ARGUMENT, a case variant arrives at the
// handler lower-cased, and a refusal never leaks into the next call on a reused
// worker thread.

#include <grpcpp/grpcpp.h>
#include <grpcpp/support/server_interceptor.h>

#include <iostream>
#include <memory>
#include <string>
#include <vector>

#include "fileengine/service_auth_interceptor.h"
#include "fileservice.grpc.pb.h"

using namespace fileengine;

static int g_checks = 0, g_failures = 0;
static void check(bool cond, const std::string& what) {
    ++g_checks;
    if (!cond) { ++g_failures; std::cerr << "  FAIL: " << what << std::endl; }
}

namespace {
class StubService final : public fileengine_rpc::FileService::Service {
public:
    grpc::Status GetTenantState(grpc::ServerContext*, const fileengine_rpc::TenantStateRequest* req,
                                fileengine_rpc::TenantStateResponse* resp) override {
        if (auto denied = service_auth_guard(); !denied.ok()) return denied;
        resp->set_success(true);
        resp->set_error(req->tenant() + "|" + req->auth().tenant());   // echo what the handler saw
        return grpc::Status::OK;
    }
    grpc::Status ListAccountabilityRecords(grpc::ServerContext*,
                                           const fileengine_rpc::ListAccountabilityRecordsRequest* req,
                                           fileengine_rpc::ListAccountabilityRecordsResponse* resp) override {
        if (auto denied = service_auth_guard(); !denied.ok()) return denied;
        resp->set_success(true);
        resp->set_error(req->tenant());
        return grpc::Status::OK;
    }
    grpc::Status MakeDirectory(grpc::ServerContext*, const fileengine_rpc::MakeDirectoryRequest* req,
                               fileengine_rpc::MakeDirectoryResponse* resp) override {
        if (auto denied = service_auth_guard(); !denied.ok()) return denied;
        resp->set_success(true);
        resp->set_uid(req->auth().tenant());
        return grpc::Status::OK;
    }
    grpc::Status StreamFileDownload(grpc::ServerContext*, const fileengine_rpc::GetFileRequest* req,
                                    grpc::ServerWriter<fileengine_rpc::GetFileResponse>* writer) override {
        if (auto denied = service_auth_guard(); !denied.ok()) return denied;
        fileengine_rpc::GetFileResponse r;
        r.set_success(true);
        r.set_error(req->auth().tenant());
        writer->Write(r);
        return grpc::Status::OK;
    }
};
}  // namespace

int main() {
    std::cout << "=== tenant_name_interceptor_tests ===\n";
    StubService service;
    grpc::ServerBuilder builder;
    int port = 0;
    builder.AddListeningPort("127.0.0.1:0", grpc::InsecureServerCredentials(), &port);
    builder.RegisterService(&service);
    builder.SetSyncServerOption(grpc::ServerBuilder::SyncServerOption::NUM_CQS, 1);
    builder.SetSyncServerOption(grpc::ServerBuilder::SyncServerOption::MIN_POLLERS, 1);
    builder.SetSyncServerOption(grpc::ServerBuilder::SyncServerOption::MAX_POLLERS, 2);
    ServiceAuthConfig cfg;
    cfg.required = false;   // migration mode: no token, no database
    std::vector<std::unique_ptr<grpc::experimental::ServerInterceptorFactoryInterface>> ics;
    ics.push_back(std::make_unique<ServiceAuthInterceptorFactory>(nullptr, cfg));
    builder.experimental().SetInterceptorCreators(std::move(ics));
    auto server = builder.BuildAndStart();
    if (!server || port == 0) { std::cerr << "could not start the in-process server\n"; return 1; }

    auto channel = grpc::CreateChannel("127.0.0.1:" + std::to_string(port), grpc::InsecureChannelCredentials());
    auto stub = fileengine_rpc::FileService::NewStub(channel);

    auto tenant_state = [&](const std::string& top, const std::string& auth, std::string* seen) {
        grpc::ClientContext ctx;
        fileengine_rpc::TenantStateRequest req;
        fileengine_rpc::TenantStateResponse resp;
        req.set_tenant(top);
        req.mutable_auth()->set_tenant(auth);
        auto st = stub->GetTenantState(&ctx, req, &resp);
        if (seen) *seen = resp.error();
        return st;
    };
    auto mkdir = [&](const std::string& auth, std::string* seen) {
        grpc::ClientContext ctx;
        fileengine_rpc::MakeDirectoryRequest req;
        fileengine_rpc::MakeDirectoryResponse resp;
        req.mutable_auth()->set_tenant(auth);
        auto st = stub->MakeDirectory(&ctx, req, &resp);
        if (seen) *seen = resp.uid();
        return st;
    };

    std::string seen;
    auto st = mkdir("acme", &seen);
    check(st.ok() && seen == "acme", "a valid tenant reaches the handler unchanged");
    st = mkdir("ACME", &seen);
    check(st.ok() && seen == "acme", "a case variant reaches the handler lower-cased, saw '" + seen + "'");
    st = mkdir("", &seen);
    check(st.ok() && seen.empty(), "an empty tenant (the default) is not refused");
    for (const std::string& bad : std::vector<std::string>{"x,ou=other", "acme-drive", "../acme", "acme.", "a b", std::string("a\0b", 3)}) {
        st = mkdir(bad, nullptr);
        check(st.error_code() == grpc::StatusCode::INVALID_ARGUMENT,
              "auth tenant '" + bad + "' is refused INVALID_ARGUMENT, got " + std::to_string(st.error_code()));
        st = tenant_state(bad, "acme", nullptr);
        check(st.error_code() == grpc::StatusCode::INVALID_ARGUMENT, "top-level tenant '" + bad + "' is refused");
        // A refusal must not survive into the next call on a reused thread.
        st = mkdir("acme", &seen);
        check(st.ok() && seen == "acme", "the call after a refusal is served normally");
    }
    st = tenant_state("Beta", "ALPHA", &seen);
    check(st.ok() && seen == "beta|alpha", "both tenant fields are lower-cased, saw '" + seen + "'");

    {   // The global accountability chain key is the ONE non-name allowed, and
        // only as ListAccountabilityRecords' top-level tenant (audit_service
        // drains the global chain with it before every queued event).
        auto acct = [&](const std::string& top, const std::string& auth, std::string* seen_t) {
            grpc::ClientContext ctx;
            fileengine_rpc::ListAccountabilityRecordsRequest req;
            fileengine_rpc::ListAccountabilityRecordsResponse resp;
            req.set_tenant(top);
            req.mutable_auth()->set_tenant(auth);
            auto s2 = stub->ListAccountabilityRecords(&ctx, req, &resp);
            if (seen_t) *seen_t = resp.error();
            return s2;
        };
        st = acct("*global*", "default", &seen);
        check(st.ok() && seen == "*global*", "the global chain key reaches ListAccountabilityRecords unchanged");
        st = acct("Acme", "default", &seen);
        check(st.ok() && seen == "acme", "a tenant chain is still lower-cased there");
        st = acct("acme-drive", "default", nullptr);
        check(st.error_code() == grpc::StatusCode::INVALID_ARGUMENT, "a non-name chain is still refused there");
        st = acct("*global*", "*global*", nullptr);
        check(st.error_code() == grpc::StatusCode::INVALID_ARGUMENT, "the global key is never an auth tenant");
        st = tenant_state("*global*", "acme", nullptr);
        check(st.error_code() == grpc::StatusCode::INVALID_ARGUMENT, "the global key is refused on any other RPC");
    }
    {   // server-streaming: the request arrives with the call, like unary
        grpc::ClientContext ctx;
        fileengine_rpc::GetFileRequest req;
        req.mutable_auth()->set_tenant("x,ou=other");
        auto reader = stub->StreamFileDownload(&ctx, req);
        fileengine_rpc::GetFileResponse r;
        bool got = reader->Read(&r);
        auto s = reader->Finish();
        check(!got && s.error_code() == grpc::StatusCode::INVALID_ARGUMENT, "a streaming download is refused too");
    }
    {
        grpc::ClientContext ctx;
        fileengine_rpc::GetFileRequest req;
        req.mutable_auth()->set_tenant("Acme");
        auto reader = stub->StreamFileDownload(&ctx, req);
        fileengine_rpc::GetFileResponse r;
        bool got = reader->Read(&r);
        auto s = reader->Finish();
        check(got && s.ok() && r.error() == "acme", "and a valid streaming download is served lower-cased");
    }

    server->Shutdown();
    std::cout << "\n=== " << (g_checks - g_failures) << "/" << g_checks << " checks passed ===\n";
    return g_failures == 0 ? 0 : 1;
}
