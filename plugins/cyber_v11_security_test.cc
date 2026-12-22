/******************************************************************************
 * Copyright 2026 The CyberRT V11 Authors. All Rights Reserved.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *****************************************************************************/

#include <gtest/gtest.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#include "cyber/cyber.h"
#include "cyber/node/lifecycle_node.h"
#include "cyber/sysmo/watchdog.h"
#include "cyber/message/raw_message.h"
#include "cyber/node/node.h"
#include "cyber/parameter/parameter.h"
#include "cyber/parameter/parameter_client.h"
#include "cyber/parameter/parameter_server.h"
#include "cyber/transport/backend/transport_backend.h"
#include "cyber/transport/security/security_policy.h"

namespace apollo {
namespace cyber {
namespace {

using transport::HybridTransportRouter;
using transport::MessageInfo;
using transport::TransportRegistry;
using transport::security::AccessAction;
using transport::security::AclRule;
using transport::security::BuildZenohTlsJson5Entries;
using transport::security::MatchGlob;
using transport::security::MatchGlobPath;
using transport::security::ParseTlsConfigFromKv;
using transport::security::PolicyEffect;
using transport::security::ResourceType;
using transport::security::SecurityPolicy;
using transport::security::TlsConfig;
using transport::security::ValidateTlsConfig;

class ScopedPluginUnload {
 public:
  ~ScopedPluginUnload() {
    auto* reg = TransportRegistry::Instance();
    if (reg) reg->UnloadAllPlugins();
  }
};

class ScopedSecurityReset {
 public:
  ~ScopedSecurityReset() {
    auto* router = HybridTransportRouter::Global();
    if (router) {
      router->SetSecurityPolicy(nullptr);
      router->SetSecurityRole("");
    }
    auto g = SecurityPolicy::Global();
    if (g) {
      g->ClearRules();
      g->SetEnforce(false);
      g->SetDefaultRole("default");
      g->MutableCounters().Reset();
    }
  }
};

class ScopedRoute {
 public:
  ScopedRoute(HybridTransportRouter* router, std::string prefix,
              const std::string& backend)
      : router_(router), prefix_(std::move(prefix)) {
    if (router_) router_->AddRoute(prefix_, backend);
  }
  ~ScopedRoute() {
    if (router_) router_->RemoveRoute(prefix_);
  }

 private:
  HybridTransportRouter* router_;
  std::string prefix_;
};

class ScopedEnvVar {
 public:
  ScopedEnvVar(std::string key, const char* val) : key_(std::move(key)) {
    const char* prev = std::getenv(key_.c_str());
    if (prev) {
      had_prev_ = true;
      prev_ = prev;
    }
    if (val) {
      ::setenv(key_.c_str(), val, 1);
    } else {
      ::unsetenv(key_.c_str());
    }
  }
  ~ScopedEnvVar() {
    if (had_prev_) {
      ::setenv(key_.c_str(), prev_.c_str(), 1);
    } else {
      ::unsetenv(key_.c_str());
    }
  }

 private:
  std::string key_;
  bool had_prev_ = false;
  std::string prev_;
};

class ScopedTempFile {
 public:
  ScopedTempFile(const std::string& suffix, const std::string& content) {
    path_ = "/tmp/cyber_v11_sec_test_" + std::to_string(::getpid()) + "_" +
            suffix;
    std::ofstream ofs(path_, std::ios::binary | std::ios::trunc);
    ofs << content;
  }
  ~ScopedTempFile() {
    if (!path_.empty()) std::remove(path_.c_str());
  }
  const std::string& path() const { return path_; }

 private:
  std::string path_;
};

TEST(CyberV11SecurityTest, MatchGlobEdgeCasesZeroSegmentAndReDoSSafety) {
  EXPECT_TRUE(MatchGlob("/apollo/control", "/apollo/control"));
  EXPECT_FALSE(MatchGlob("/apollo/control", "/apollo/planning"));

  // Single '*' does NOT cross '/'
  EXPECT_TRUE(MatchGlob("/apollo/*/cmd", "/apollo/control/cmd"));
  EXPECT_FALSE(MatchGlob("/apollo/*/cmd", "/apollo/a/b/cmd"));

  // Double '**' crosses '/' AND '/**/' matches 0 or more segments
  EXPECT_TRUE(MatchGlobPath("/apollo/**", "/apollo/a/b/c"));
  EXPECT_TRUE(MatchGlobPath("/apollo/**/cmd", "/apollo/a/b/cmd"));
  EXPECT_TRUE(MatchGlobPath("/apollo/**/cmd", "/apollo/cmd"));
  EXPECT_FALSE(MatchGlobPath("/apollo/**/cmd", "/apollo/xcmd"));
  EXPECT_TRUE(MatchGlobPath("**", "/any/nested/path"));

  // '?' matches single non-'/' char
  EXPECT_TRUE(MatchGlob("/cam_?/img", "/cam_0/img"));
  EXPECT_FALSE(MatchGlob("/cam_?/img", "/cam_//img"));
  EXPECT_FALSE(MatchGlob("/cam_?/img", "/cam_10/img"));

  // Adversarial repeated stars must finish in polynomial time (no ReDoS)
  std::string evil_pat = "/**/*/**/*/**/*/**/*/**/*/**/*/**/*/**/*/*z";
  std::string evil_txt(200, 'a');
  EXPECT_FALSE(MatchGlobPath(evil_pat, evil_txt));

  // Length caps fail closed
  std::string huge_pat(300, 'a');
  EXPECT_FALSE(MatchGlob(huge_pat, "a"));
}

TEST(CyberV11SecurityTest, TlsConfigParsingValidationAndZenohJson5) {
  std::string err;
  TlsConfig off;
  ASSERT_TRUE(ParseTlsConfigFromKv("mode=peer;multicast=0", &off, &err));
  EXPECT_FALSE(off.IsEnabled());
  EXPECT_TRUE(ValidateTlsConfig(off));
  EXPECT_TRUE(BuildZenohTlsJson5Entries(off).empty());

  // Invalid boolean or contradictory config must fail closed!
  TlsConfig invalid;
  EXPECT_FALSE(ParseTlsConfigFromKv("tls=tru", &invalid, &err));
  EXPECT_FALSE(ParseTlsConfigFromKv("mtls=1;tls=0", &invalid, &err));

  // Missing cert files must fail closed
  TlsConfig bad;
  ASSERT_TRUE(ParseTlsConfigFromKv("tls=1;ca=/nonexistent/ca.pem", &bad, &err));
  EXPECT_TRUE(bad.IsEnabled());
  EXPECT_FALSE(ValidateTlsConfig(bad, &err));
  EXPECT_FALSE(err.empty());

  // 0-byte empty cert file must fail closed!
  ScopedTempFile empty_ca("empty_ca.pem", "");
  TlsConfig empty_cfg;
  ASSERT_TRUE(
      ParseTlsConfigFromKv("tls=1;ca=" + empty_ca.path(), &empty_cfg, &err));
  EXPECT_FALSE(ValidateTlsConfig(empty_cfg, &err));

  // mTLS missing cert/key must fail closed even if CA exists
  ScopedTempFile ca_file("ca.pem", "-----BEGIN CERTIFICATE-----\nFAKE\n");
  ScopedTempFile cert_file("cert.pem", "-----BEGIN CERTIFICATE-----\nFAKE\n");
  ScopedTempFile key_file("key.pem", "-----BEGIN PRIVATE KEY-----\nFAKE\n");

  TlsConfig bad_mtls;
  ASSERT_TRUE(
      ParseTlsConfigFromKv("mtls=1;ca=" + ca_file.path(), &bad_mtls, &err));
  EXPECT_FALSE(ValidateTlsConfig(bad_mtls, &err));

  // Directory path instead of regular file must fail closed
  TlsConfig dir_ca;
  ASSERT_TRUE(ParseTlsConfigFromKv("tls=1;ca=/tmp", &dir_ca, &err));
  EXPECT_FALSE(ValidateTlsConfig(dir_ca, &err));

  // Valid mTLS config passes and builds exact Zenoh JSON5 keys
  const std::string kv = "mtls=1;ca=" + ca_file.path() +
                         ";cert=" + cert_file.path() +
                         ";key=" + key_file.path() + ";verify_name=false";
  TlsConfig ok;
  ASSERT_TRUE(ParseTlsConfigFromKv(kv, &ok, &err)) << err;
  EXPECT_TRUE(ok.enable_tls);
  EXPECT_TRUE(ok.enable_mtls);
  EXPECT_FALSE(ok.verify_name_on_connect);
  EXPECT_TRUE(ValidateTlsConfig(ok, &err)) << err;

  const auto entries = BuildZenohTlsJson5Entries(ok);
  bool saw_ca = false, saw_mtls = false, saw_verify = false,
       saw_listen_key = false, saw_connect_key = false, saw_expire = false;
  for (const auto& kv_entry : entries) {
    if (kv_entry.first == "transport/link/tls/root_ca_certificate")
      saw_ca = true;
    if (kv_entry.first == "transport/link/tls/enable_mtls" &&
        kv_entry.second == "true")
      saw_mtls = true;
    if (kv_entry.first == "transport/link/tls/verify_name_on_connect" &&
        kv_entry.second == "false")
      saw_verify = true;
    if (kv_entry.first == "transport/link/tls/listen_private_key")
      saw_listen_key = true;
    if (kv_entry.first == "transport/link/tls/connect_private_key")
      saw_connect_key = true;
    if (kv_entry.first == "transport/link/tls/close_link_on_expiration" &&
        kv_entry.second == "true")
      saw_expire = true;
  }
  EXPECT_TRUE(saw_ca);
  EXPECT_TRUE(saw_mtls);
  EXPECT_TRUE(saw_verify);
  EXPECT_TRUE(saw_listen_key);
  EXPECT_TRUE(saw_connect_key);
  EXPECT_TRUE(saw_expire);
}

TEST(CyberV11SecurityTest,
     AclAllowExplicitDenyPathCanonicalizationAndFailClosedEnv) {
  SecurityPolicy pol;
  std::string err;
  const std::string spec = R"(
    # CyberRT V11 ACL Policy
    enforce = true
    default_role = viewer
    allow planner topic pub /apollo/planning/**
    allow planner topic sub /apollo/**
    deny  planner topic pub /apollo/planning/secret
    allow admin   rpc   *   /v11/**
    allow viewer  param read  sensor_*
    deny  viewer  param write *
  )";
  ASSERT_TRUE(pol.LoadFromString(spec, &err)) << err;
  EXPECT_TRUE(pol.IsEnforced());
  EXPECT_EQ(pol.DefaultRole(), "viewer");
  EXPECT_EQ(pol.RuleCount(), 6u);

  // Explicit Allow
  EXPECT_TRUE(pol.Authorize("planner", ResourceType::kTopic,
                            AccessAction::kPublish, "/apollo/planning/traj"));
  EXPECT_TRUE(pol.Authorize("planner", ResourceType::kTopic,
                            AccessAction::kSubscribe, "/apollo/perception/obj"));

  // Explicit Deny overrides Allow — including path normalization bypass attempts!
  EXPECT_FALSE(pol.Authorize("planner", ResourceType::kTopic,
                             AccessAction::kPublish, "/apollo/planning/secret"));
  EXPECT_FALSE(pol.Authorize("planner", ResourceType::kTopic,
                             AccessAction::kPublish,
                             "//apollo//planning/secret/"));
  EXPECT_FALSE(pol.Authorize("planner", ResourceType::kTopic,
                             AccessAction::kPublish, "apollo/planning/secret"));

  // Empty or control-char target fails closed
  EXPECT_FALSE(pol.Authorize("planner", ResourceType::kTopic,
                             AccessAction::kPublish, ""));

  // Default Deny when enforced
  EXPECT_FALSE(pol.Authorize("planner", ResourceType::kTopic,
                             AccessAction::kPublish, "/apollo/control/cmd"));
  EXPECT_FALSE(pol.Authorize("planner", ResourceType::kRpc,
                             AccessAction::kCall, "/v11/reset"));
  EXPECT_TRUE(pol.Authorize("admin", ResourceType::kRpc, AccessAction::kCall,
                            "/v11/reset"));

  // Default role fallback (empty role -> "viewer")
  EXPECT_TRUE(pol.Authorize("", ResourceType::kParam, AccessAction::kRead,
                            "sensor_rate"));
  EXPECT_FALSE(pol.Authorize("", ResourceType::kParam, AccessAction::kWrite,
                             "sensor_rate"));

  // Audit counters & Prometheus export
  EXPECT_EQ(pol.Counters().allowed_total.load(), 4u);
  EXPECT_EQ(pol.Counters().denied_total.load(), 7u);
  EXPECT_EQ(pol.Counters().topic_denied.load(), 5u);
  EXPECT_EQ(pol.Counters().rpc_denied.load(), 1u);
  EXPECT_EQ(pol.Counters().param_denied.load(), 1u);

  const std::string prom = pol.ExportPrometheus();
  EXPECT_NE(prom.find("cyber_security_acl_allowed_total 4"), std::string::npos);
  EXPECT_NE(prom.find("cyber_security_acl_denied_total 7"), std::string::npos);

  // Malformed policy line fails closed without clobbering existing rules
  EXPECT_FALSE(pol.LoadFromString("allow broken_line_too_few_tokens", &err));
  EXPECT_EQ(pol.RuleCount(), 6u);

  // Fail-closed env loading: invalid policy path or invalid enforce enters
  // default-deny state.
  {
    ScopedEnvVar e1("CYBER_SECURITY_POLICY", "/nonexistent/policy.acl");
    ScopedEnvVar e2("CYBER_SECURITY_ENFORCE", nullptr);
    SecurityPolicy env_pol;
    EXPECT_FALSE(env_pol.LoadFromEnv(&err));
    EXPECT_TRUE(env_pol.IsEnforced());
    EXPECT_FALSE(env_pol.Authorize("admin", ResourceType::kTopic,
                                   AccessAction::kPublish, "/anything"));
  }
  {
    ScopedEnvVar e1("CYBER_SECURITY_POLICY", nullptr);
    ScopedEnvVar e2("CYBER_SECURITY_ENFORCE", "strict_typo");
    SecurityPolicy env_pol;
    EXPECT_FALSE(env_pol.LoadFromEnv(&err));
    EXPECT_TRUE(env_pol.IsEnforced());
    EXPECT_FALSE(env_pol.Authorize("admin", ResourceType::kTopic,
                                   AccessAction::kPublish, "/anything"));
  }
}

TEST(CyberV11SecurityTest, ZenohPluginTlsFailClosedAndNoDowngrade) {
#ifdef CYBER_ZENOH_PLUGIN_PATH
  ScopedPluginUnload unload_guard;
  ScopedSecurityReset sec_reset;
  auto* reg = TransportRegistry::Instance();
  std::string loaded;
  ASSERT_TRUE(reg->LoadPlugin(CYBER_ZENOH_PLUGIN_PATH, &loaded, true));
  auto zbackend = reg->GetBackend("zenoh");
  ASSERT_NE(zbackend, nullptr);

  // TLS with nonexistent CA file must fail closed!
  EXPECT_FALSE(
      zbackend->Init("mode=peer;multicast=0;tls=1;ca=/nonexistent/ca.pem"));

  // Invalid boolean in TLS config must fail closed!
  EXPECT_FALSE(zbackend->Init("mode=peer;multicast=0;tls=tru"));

  // mTLS missing cert/key must fail closed!
  ScopedTempFile ca_file("plugin_ca.pem", "-----BEGIN CERTIFICATE-----\nFAKE\n");
  EXPECT_FALSE(
      zbackend->Init("mode=peer;multicast=0;mtls=1;ca=" + ca_file.path()));

  // Failed TLS inits must NOT increment tls_sessions_total!
  EXPECT_EQ(SecurityPolicy::Global()->Counters().tls_sessions_total.load(), 0u);

  // Plain non-TLS init still succeeds cleanly afterwards.
  EXPECT_TRUE(zbackend->Init("mode=peer;multicast=0;shm=0"));
  zbackend->Shutdown();
#else
  GTEST_SKIP() << "CYBER_ZENOH_PLUGIN_PATH not defined";
#endif
}

TEST(CyberV11SecurityTest, HybridRouterTopicRpcAndParamAclEnforcement) {
#ifdef CYBER_ZENOH_PLUGIN_PATH
  ScopedPluginUnload unload_guard;
  ScopedSecurityReset sec_reset;

  auto* reg = TransportRegistry::Instance();
  std::string loaded;
  ASSERT_TRUE(reg->LoadPlugin(CYBER_ZENOH_PLUGIN_PATH, &loaded, true));
  auto zbackend = reg->GetBackend("zenoh");
  ASSERT_NE(zbackend, nullptr);
  ASSERT_TRUE(zbackend->Init("mode=peer;multicast=0;shm=0"));

  auto* router = HybridTransportRouter::Global();
  const std::string allowed_ch = "/v11/sec/allowed_topic";
  const std::string denied_ch = "/v11/sec/denied_topic";
  const std::string rpc_srv = "/v11/sec/test_rpc";
  ScopedRoute r1(router, "/v11/sec/", "zenoh");
  ScopedRoute r2(router, "sec_param_node/", "zenoh");
  ScopedRoute r3(router, "/sec_param_node/", "zenoh");

  auto pol = std::make_shared<SecurityPolicy>();
  ASSERT_TRUE(pol->LoadFromString(R"(
    enforce = true
    default_role = operator
    allow operator topic pub /v11/sec/**
    allow operator topic sub /v11/sec/**
    deny  operator topic pub /v11/sec/denied_topic
    deny  operator topic sub /v11/sec/denied_topic
    allow operator rpc   serve /v11/sec/test_rpc
    allow operator rpc   call  /v11/sec/test_rpc
    allow operator topic pub   /sec_param_node/**
    allow operator topic sub   /sec_param_node/**
    allow operator rpc   serve sec_param_node/**
    allow operator rpc   call  sec_param_node/**
    allow operator param read  public_*
    allow operator param write public_*
    deny  operator param read  secret_*
    deny  operator param write secret_*
  )"));
  router->SetSecurityPolicy(pol);
  router->SetSecurityRole("operator");

  // Topic enforcement + path normalization bypass attempts
  EXPECT_FALSE(router->Publish(denied_ch, "x", 1, MessageInfo{}));
  EXPECT_FALSE(router->Publish("//v11/sec/denied_topic/", "x", 1, MessageInfo{}));
  EXPECT_FALSE(router->Loan(denied_ch, 16).valid());
  EXPECT_EQ(router->SubscribeScoped(
                denied_ch,
                [](const void*, size_t, const MessageInfo&) {}, zbackend),
            0u);

  uint64_t sid = router->SubscribeScoped(
      allowed_ch, [](const void*, size_t, const MessageInfo&) {}, zbackend);
  EXPECT_GT(sid, 0u);
  EXPECT_TRUE(router->Publish(allowed_ch, "ok", 2, MessageInfo{}));
  router->UnsubscribeScoped(sid);

  // RPC enforcement (Service::Init, Client::SendRequestMs, Client::AsyncSendRequest)
  auto node = CreateNode("sec_rpc_node");
  ASSERT_NE(node, nullptr);

  // Unauthorized role cannot register a service!
  router->SetSecurityRole("guest");
  auto denied_srv =
      node->CreateService<message::RawMessage, message::RawMessage>(
          rpc_srv,
          [](const std::shared_ptr<message::RawMessage>&,
             std::shared_ptr<message::RawMessage>&) {});
  EXPECT_EQ(denied_srv, nullptr);

  // Authorized role registers service and calls both sync & async RPC
  router->SetSecurityRole("operator");
  auto srv = node->CreateService<message::RawMessage, message::RawMessage>(
      rpc_srv, [](const std::shared_ptr<message::RawMessage>& req,
                  std::shared_ptr<message::RawMessage>& resp) {
        resp->message = "echo:" + req->message;
      });
  ASSERT_NE(srv, nullptr);
  auto cli = node->CreateClient<message::RawMessage, message::RawMessage>(
      rpc_srv);
  ASSERT_NE(cli, nullptr);
  auto req = std::make_shared<message::RawMessage>("hi");
  auto resp = cli->SendRequestMs(req, 1000);
  ASSERT_NE(resp, nullptr);
  EXPECT_EQ(resp->message, "echo:hi");

  auto fut_ok = cli->AsyncSendRequest(req);
  ASSERT_TRUE(fut_ok.valid());
  auto resp_async = fut_ok.get();
  ASSERT_NE(resp_async, nullptr);
  EXPECT_EQ(resp_async->message, "echo:hi");

  // Unauthorized role blocked on BOTH sync and async RPC!
  router->SetSecurityRole("guest");
  EXPECT_EQ(cli->SendRequestMs(req, 1000), nullptr);
  EXPECT_FALSE(cli->AsyncSendRequest(req).valid());

  // ParameterServer enforcement + parameter_events leak prevention
  router->SetSecurityRole("operator");
  std::atomic<int> leaked_secret_events{0};
  uint64_t pe_sid = router->SubscribeScoped(
      "/sec_param_node/parameter_events",
      [&](const void* d, size_t n, const MessageInfo&) {
        std::string payload(static_cast<const char*>(d), n);
        if (payload.find("topsecret") != std::string::npos) {
          ++leaked_secret_events;
        }
      },
      zbackend);
  ASSERT_GT(pe_sid, 0u);

  std::shared_ptr<Node> pnode(CreateNode("sec_param_node").release());
  ASSERT_NE(pnode, nullptr);
  ParameterServer pserver(pnode);
  ASSERT_TRUE(pserver.IsReady());
  pserver.SetParameter(Parameter("public_gain", 1.5));
  pserver.SetParameter(Parameter("secret_token", std::string("topsecret")));
  std::this_thread::sleep_for(std::chrono::milliseconds(30));
  EXPECT_EQ(leaked_secret_events.load(), 0);
  router->UnsubscribeScoped(pe_sid);

  ParameterClient pclient(pnode, "sec_param_node");
  Parameter out_pub;
  EXPECT_TRUE(pclient.GetParameter("public_gain", &out_pub));
  EXPECT_DOUBLE_EQ(out_pub.AsDouble(), 1.5);

  // Reading or writing secret_* must be denied by ACL
  Parameter out_sec;
  EXPECT_FALSE(pclient.GetParameter("secret_token", &out_sec));
  EXPECT_FALSE(
      pclient.SetParameter(Parameter("secret_token", std::string("hacked"))));

  // ListParameters must filter out unauthorized secret_* parameters!
  std::vector<Parameter> listed;
  ASSERT_TRUE(pclient.ListParameters(&listed));
  bool found_pub = false, found_sec = false;
  for (const auto& p : listed) {
    if (p.Name() == "public_gain") found_pub = true;
    if (p.Name() == "secret_token") found_sec = true;
  }
  EXPECT_TRUE(found_pub);
  EXPECT_FALSE(found_sec);

  zbackend.reset();
#else
  GTEST_SKIP() << "CYBER_ZENOH_PLUGIN_PATH not defined";
#endif
}

TEST(SecurityPolicyTest, ConfusedDeputyPublisherHandleChannelMismatchDenied) {
  auto policy = std::make_shared<transport::security::SecurityPolicy>();
  std::string err;
  ASSERT_TRUE(policy->LoadFromString(R"(
    enforce = true
    default_role = sensor
    allow sensor topic pub /telemetry
    allow sensor topic sub /telemetry
    allow sensor topic sub /ctrl/cmd
  )", &err)) << err;

  auto* router = transport::HybridTransportRouter::Global();
  auto prev_policy = router->GetSecurityPolicy();
  struct PolicyGuard {
    transport::HybridTransportRouter* r;
    std::shared_ptr<transport::security::SecurityPolicy> prev;
    ~PolicyGuard() {
      r->SetSecurityRole("");
      r->SetSecurityPolicy(std::move(prev));
    }
  } guard{router, prev_policy};

  router->SetSecurityPolicy(policy);
  router->SetSecurityRole("sensor");
  auto local = TransportRegistry::Instance()->GetBackend("local");
  ASSERT_NE(local, nullptr);

  class FakePublisherHandle final : public transport::IPublisherHandle {
   public:
    FakePublisherHandle(uint64_t bid, std::string ch)
        : backend_id_(bid), channel_(std::move(ch)) {}
    uint64_t backend_id() const noexcept override { return backend_id_; }
    const std::string& channel() const noexcept override { return channel_; }
    bool SupportsZeroCopyLoan() const noexcept override { return false; }
    bool Publish(const void*, size_t, const transport::MessageInfo&) override {
      ++publish_calls;
      return true;
    }
    transport::LoanedBuffer Loan(size_t) override { return {}; }
    bool PublishLoaned(transport::LoanedBuffer&&,
                       const transport::MessageInfo&) override {
      ++publish_loaned_calls;
      return true;
    }
    int publish_calls = 0;
    int publish_loaned_calls = 0;

   private:
    uint64_t backend_id_;
    std::string channel_;
  };

  // CreatePublisherHandle must fail closed for unauthorized channel.
  EXPECT_EQ(router->CreatePublisherHandle(local, "/ctrl/cmd"), nullptr);

  // Confused-deputy attack: handle bound to /ctrl/cmd passed with "/telemetry".
  auto restricted_handle =
      std::make_shared<FakePublisherHandle>(local->backend_id(), "/ctrl/cmd");
  transport::MessageInfo info;
  const std::string payload = "spoofed";
  EXPECT_FALSE(router->PublishWithHandle(local, restricted_handle, "/telemetry",
                                         payload.data(), payload.size(), info));
  EXPECT_EQ(restricted_handle->publish_calls, 0);

  auto buf = local->Loan("/ctrl/cmd", payload.size());
  EXPECT_FALSE(router->PublishLoanedWithHandle(
      local, restricted_handle, "/telemetry", std::move(buf), info));
  EXPECT_EQ(restricted_handle->publish_loaned_calls, 0);

  // Authorized handle on matching channel succeeds.
  auto ok_handle =
      std::make_shared<FakePublisherHandle>(local->backend_id(), "/telemetry");
  EXPECT_TRUE(router->PublishWithHandle(local, ok_handle, "/telemetry",
                                        payload.data(), payload.size(), info));
  EXPECT_EQ(ok_handle->publish_calls, 1);
}

TEST(SecurityPolicyTest, GovernanceHeartbeatAndLifecycleAclEnforced) {
  auto policy = std::make_shared<transport::security::SecurityPolicy>();
  std::string err;
  ASSERT_TRUE(policy->LoadFromString(R"(
    enforce = true
    default_role = restricted
    allow restricted topic pub /only/allowed
  )", &err)) << err;

  auto* router = transport::HybridTransportRouter::Global();
  auto prev_policy = router->GetSecurityPolicy();
  struct PolicyGuard {
    transport::HybridTransportRouter* r;
    std::shared_ptr<transport::security::SecurityPolicy> prev;
    ~PolicyGuard() {
      r->SetSecurityRole("");
      r->SetSecurityPolicy(std::move(prev));
    }
  } guard{router, prev_policy};

  router->SetSecurityPolicy(policy);
  router->SetSecurityRole("restricted");
  auto local = TransportRegistry::Instance()->GetBackend("local");
  ASSERT_NE(local, nullptr);
  auto rpc_backend = TransportRegistry::Instance()->GetBackend("zenoh");
#ifdef CYBER_ZENOH_PLUGIN_PATH
  if (!rpc_backend) {
    std::string lerr;
    (void)TransportRegistry::Instance()->LoadPlugin(CYBER_ZENOH_PLUGIN_PATH, &lerr);
    rpc_backend = TransportRegistry::Instance()->GetBackend("zenoh");
    if (rpc_backend) {
      (void)rpc_backend->Init("mode=peer;multicast=0;shm=0");
    }
  }
#endif

  // 1. HeartbeatEmitter::EmitOnce() must be blocked by ACL.
  std::atomic<int> hb_received{0};
  ASSERT_TRUE(local->Subscribe(sysmo::watchdog_detail::kHeartbeatChannel,
                               [&](const void*, size_t,
                                   const transport::MessageInfo&) {
                                 hb_received.fetch_add(1);
                               }));
  sysmo::HeartbeatEmitter emitter("acl_hb_node", 100, local);
  const uint64_t denials_before_hb = policy->Counters().denied_total.load();
  emitter.EmitOnce();
  EXPECT_EQ(hb_received.load(), 0);
  EXPECT_GT(policy->Counters().denied_total.load(), denials_before_hb);

  // 2. LifecycleNode::StartControlPlane() and LifecycleClient must obey ACL.
  if (rpc_backend && rpc_backend->SupportsRpc()) {
    LifecycleNode lc_node("acl_lc_node", rpc_backend, false);
    const uint64_t denials_before_lc = policy->Counters().denied_total.load();
    lc_node.StartControlPlane();
    EXPECT_GE(policy->Counters().denied_total.load(), denials_before_lc + 2);
    LifecycleClient client(rpc_backend);
    LifecycleState st = LifecycleState::kUnconfigured;
    EXPECT_FALSE(client.GetState("acl_lc_node", &st, 200));
    EXPECT_FALSE(client.ChangeState("acl_lc_node",
                                    LifecycleTransition::kConfigure, &st, 200));
    lc_node.StopControlPlane();

    // 3. Explicit allow policy restores both HeartbeatEmitter and Lifecycle RPC.
    auto allow_policy = std::make_shared<transport::security::SecurityPolicy>();
    ASSERT_TRUE(allow_policy->LoadFromString(R"(
      enforce = true
      default_role = gov
      allow gov topic pub /cyber/health/heartbeat
      allow gov topic sub /cyber/health/heartbeat
      allow gov rpc serve /cyber/lifecycle/**
      allow gov rpc call /cyber/lifecycle/**
    )", &err)) << err;
    router->SetSecurityPolicy(allow_policy);
    router->SetSecurityRole("gov");

    emitter.EmitOnce();
    EXPECT_EQ(hb_received.load(), 1);

    lc_node.StartControlPlane();
    EXPECT_TRUE(client.GetState("acl_lc_node", &st, 500));
    EXPECT_EQ(st, LifecycleState::kUnconfigured);
    EXPECT_TRUE(client.ChangeState("acl_lc_node",
                                   LifecycleTransition::kConfigure, &st, 500));
    EXPECT_EQ(st, LifecycleState::kInactive);
    lc_node.StopControlPlane();
  } else {
    auto allow_policy = std::make_shared<transport::security::SecurityPolicy>();
    ASSERT_TRUE(allow_policy->LoadFromString(R"(
      enforce = true
      default_role = gov
      allow gov topic pub /cyber/health/heartbeat
    )", &err)) << err;
    router->SetSecurityPolicy(allow_policy);
    router->SetSecurityRole("gov");
    emitter.EmitOnce();
    EXPECT_EQ(hb_received.load(), 1);
  }
  local->Unsubscribe(sysmo::watchdog_detail::kHeartbeatChannel);
}

}  // namespace
}  // namespace cyber
}  // namespace apollo

int main(int argc, char** argv) {
  testing::InitGoogleTest(&argc, argv);
  apollo::cyber::Init(argv[0]);
  return RUN_ALL_TESTS();
}
