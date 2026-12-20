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

#include <arpa/inet.h>
#include <errno.h>
#include <gtest/gtest.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <chrono>
#include <cstring>
#include <limits>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#include "cyber/service_discovery/zenoh_topology_beacon.h"
#include "cyber/statistics/metrics.h"
#include "cyber/statistics/metrics_exporter.h"
#include "cyber/sysmo/watchdog.h"
#include "cyber/time/clock_sync.h"
#include "cyber/transport/backend/transport_backend.h"
#include "cyber/transport/security/security_policy.h"

namespace apollo {
namespace cyber {
namespace statistics {
namespace {

struct HttpResponse {
  int status_code = 0;
  std::string headers;
  std::string body;
};

HttpResponse SendRawHttp(uint16_t port, const std::string& raw_request,
                         bool half_close_after_send = false) {
  HttpResponse resp;
  const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) return resp;

  struct timeval tv {};
  tv.tv_sec = 2;
  tv.tv_usec = 0;
  (void)::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  (void)::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

  struct sockaddr_in addr {};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(port);
  ::inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);

  if (::connect(fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) !=
      0) {
    ::close(fd);
    return resp;
  }

  std::size_t sent = 0;
  while (sent < raw_request.size()) {
    const ssize_t n = ::send(fd, raw_request.data() + sent,
                             raw_request.size() - sent, MSG_NOSIGNAL);
    if (n < 0) {
      if (errno == EINTR) continue;
      break;
    }
    if (n == 0) break;
    sent += static_cast<std::size_t>(n);
  }
  if (half_close_after_send) {
    (void)::shutdown(fd, SHUT_WR);
  }

  std::string raw;
  char buf[2048];
  while (true) {
    const ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
    if (n < 0) {
      if (errno == EINTR) continue;
      break;
    }
    if (n == 0) break;
    raw.append(buf, static_cast<std::size_t>(n));
  }
  ::close(fd);

  const std::size_t sep = raw.find("\r\n\r\n");
  if (sep == std::string::npos) return resp;
  resp.headers = raw.substr(0, sep);
  resp.body = raw.substr(sep + 4);

  const std::size_t sp1 = resp.headers.find(' ');
  if (sp1 != std::string::npos) {
    resp.status_code = std::atoi(resp.headers.c_str() + sp1 + 1);
  }
  return resp;
}

TEST(V11MetricsExporterTest, HttpMetricsAggregatesAllSubsystems) {
  AtomicAdder<int64_t> rx_counter("perception_frames_total");
  rx_counter << 42;
  AtomicStatus<int64_t> queue_depth("planner_queue_depth", 7);

  BuiltinLatencyRecorder lat("control", "loop");
  lat << 100 << 200 << 300 << 400 << 500;

  auto policy = std::make_shared<transport::security::SecurityPolicy>();
  ASSERT_TRUE(policy->LoadFromString(
      "enforce = true\nallow planner topic pub /plan/**\n"));
  EXPECT_TRUE(policy->Authorize("planner",
                                transport::security::ResourceType::kTopic,
                                transport::security::AccessAction::kPublish,
                                "/plan/traj"));
  EXPECT_FALSE(policy->Authorize("planner",
                                 transport::security::ResourceType::kTopic,
                                 transport::security::AccessAction::kPublish,
                                 "/secret/cmd"));

  auto local_backend =
      transport::TransportRegistry::Instance()->GetBackend("local");
  ASSERT_NE(local_backend, nullptr);

  ClockSubscriber clock_sub;
  ClockSubscriberConfig cscfg;
  cscfg.channel = "/test/exporter_clock_" + std::to_string(getpid());
  cscfg.drive_global_clock = false;
  cscfg.backend = local_backend;
  ASSERT_TRUE(clock_sub.Start(cscfg));

  sysmo::V11Watchdog wd(local_backend, 20, /*auto_register=*/false);
  wd.RegisterNode("nav_node", sysmo::WatchdogPolicy{});
  ASSERT_TRUE(wd.Start());

  V11MetricsExporter exporter;
  exporter.RegisterAdder(&rx_counter, "Total perception frames");
  exporter.RegisterStatus(&queue_depth, "Current planner queue depth");
  exporter.RegisterLatencyRecorder("control_loop_latency", &lat);
  exporter.RegisterGauge("test_nan_gauge", "Line1\nLine2", []() {
    return std::numeric_limits<double>::quiet_NaN();
  });
  exporter.RegisterGauge("test_inf_gauge", "Inf gauge", []() {
    return std::numeric_limits<double>::infinity();
  });
  // Empty names & reserved built-in names are safely ignored.
  exporter.RegisterCounter("", "ignored", []() { return 1.0; });
  exporter.RegisterCounter("cyber_v11_exporter_requests_total", "collision",
                           []() { return 999.0; });
  exporter.AttachWatchdog(&wd);
  exporter.AttachSecurityPolicy(policy);
  exporter.AttachClockSubscriber(&clock_sub);
  exporter.RegisterPrometheusProvider("custom", []() {
    return "# TYPE custom_ready gauge\ncustom_ready 1\n";
  });

  MetricsExporterConfig cfg;
  cfg.bind_address = "127.0.0.1";
  cfg.port = 0;  // ephemeral
  std::string err;
  ASSERT_TRUE(exporter.Start(cfg, &err)) << err;
  ASSERT_GT(exporter.bound_port(), 0);

  const HttpResponse resp = SendRawHttp(
      exporter.bound_port(),
      "GET /metrics?format=prom HTTP/1.1\r\nHost: localhost\r\n\r\n");
  EXPECT_EQ(resp.status_code, 200);
  EXPECT_NE(resp.headers.find("text/plain; version=0.0.4"), std::string::npos);

  EXPECT_NE(resp.body.find("cyber_v11_exporter_requests_total 1"),
            std::string::npos);
  EXPECT_EQ(resp.body.find("cyber_v11_exporter_requests_total 999"),
            std::string::npos);
  EXPECT_NE(resp.body.find("perception_frames_total 42"), std::string::npos);
  EXPECT_NE(resp.body.find("planner_queue_depth 7"), std::string::npos);
  EXPECT_NE(resp.body.find("control_loop_latency_count 5"), std::string::npos);
  EXPECT_NE(resp.body.find("control_loop_latency_p99_us "), std::string::npos);
  EXPECT_NE(resp.body.find("# HELP test_nan_gauge Line1\\nLine2"),
            std::string::npos);
  EXPECT_NE(resp.body.find("test_nan_gauge NaN"), std::string::npos);
  EXPECT_NE(resp.body.find("test_inf_gauge +Inf"), std::string::npos);
  EXPECT_NE(resp.body.find("cyber_watchdog_node_health"), std::string::npos);
  EXPECT_NE(resp.body.find("cyber_security_"), std::string::npos);
  EXPECT_NE(resp.body.find("cyber_v11_clock_sync_received_frames 0"),
            std::string::npos);
  EXPECT_NE(resp.body.find("custom_ready 1"), std::string::npos);

  exporter.UnregisterLatencyRecorder(&lat);
  const std::string after_unreg = exporter.RenderMetrics();
  EXPECT_EQ(after_unreg.find("control_loop_latency_count"), std::string::npos);

  exporter.Stop();
  wd.Stop();
  clock_sub.Stop();
}

TEST(V11MetricsExporterTest, HttpHealthzReturns200WhenHealthyAnd503WhenDead) {
  auto local_backend =
      transport::TransportRegistry::Instance()->GetBackend("local");
  ASSERT_NE(local_backend, nullptr);

  sysmo::V11Watchdog wd(local_backend, 15, /*auto_register=*/false);
  sysmo::WatchdogPolicy pol;
  pol.suspect_ms = 120;
  pol.degrade_ms = 180;
  pol.dead_ms = 240;
  pol.max_restarts_in_window = 0;
  wd.RegisterNode("lidar_driver", pol);
  ASSERT_TRUE(wd.Start());

  V11MetricsExporter exporter;
  exporter.AttachWatchdog(&wd);

  MetricsExporterConfig cfg;
  cfg.bind_address = "127.0.0.1";
  cfg.port = 0;
  ASSERT_TRUE(exporter.Start(cfg));

  // Initially healthy (200 OK).
  const HttpResponse ok_resp = SendRawHttp(
      exporter.bound_port(), "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n");
  EXPECT_EQ(ok_resp.status_code, 200);
  EXPECT_NE(ok_resp.body.find("\"healthy\":true"), std::string::npos);
  EXPECT_NE(ok_resp.body.find("\"lidar_driver\""), std::string::npos);

  // Poll until node transitions to DEAD -> 503 Service Unavailable.
  HttpResponse bad_resp;
  const auto deadline =
      std::chrono::steady_clock::now() + std::chrono::milliseconds(1200);
  while (std::chrono::steady_clock::now() < deadline) {
    bad_resp = SendRawHttp(
        exporter.bound_port(),
        "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n");
    if (bad_resp.status_code == 503 &&
        bad_resp.body.find("\"state\":\"DEAD\"") != std::string::npos) {
      break;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(25));
  }
  EXPECT_EQ(bad_resp.status_code, 503);
  EXPECT_NE(bad_resp.body.find("\"healthy\":false"), std::string::npos);
  EXPECT_NE(bad_resp.body.find("\"dead_count\":1"), std::string::npos);
  EXPECT_NE(bad_resp.body.find("\"state\":\"DEAD\""), std::string::npos);

  exporter.Stop();
  wd.Stop();
}

TEST(V11MetricsExporterTest, HttpTopologyReturnsSortedEscapedJson) {
  V11MetricsExporter exporter;
  exporter.SetTopologyProvider([]() {
    service_discovery::TopologyNodeSnapshot n1;
    n1.node_name = "node_\"b\"";
    n1.host_name = "orin\\01";
    n1.pid = 202;
    n1.timestamp_ns = 123456;
    n1.writers = {"/z_topic", "/a_topic"};
    n1.channel_backends["/lidar/points"] = "iceoryx2";

    service_discovery::TopologyNodeSnapshot n2;
    n2.node_name = "node_a";
    n2.host_name = "orin01";
    n2.pid = 101;
    n2.timestamp_ns = 123450;
    n2.readers = {"/lidar/points"};
    n2.services = {"/nav/plan"};
    n2.channel_backends["/lidar/points"] = "zenoh";
    return std::vector<service_discovery::TopologyNodeSnapshot>{n1, n2};
  });

  MetricsExporterConfig cfg;
  cfg.bind_address = "127.0.0.1";
  cfg.port = 0;
  ASSERT_TRUE(exporter.Start(cfg));

  const HttpResponse resp = SendRawHttp(
      exporter.bound_port(),
      "GET /topology HTTP/1.1\r\nHost: localhost\r\n\r\n");
  EXPECT_EQ(resp.status_code, 200);
  EXPECT_NE(resp.headers.find("application/json"), std::string::npos);
  EXPECT_NE(resp.body.find("\"node_count\":2"), std::string::npos);
  const std::size_t pos_a = resp.body.find("\"node_name\":\"node_a\"");
  const std::size_t pos_b = resp.body.find("\"node_name\":\"node_\\\"b\\\"\"");
  ASSERT_NE(pos_a, std::string::npos);
  ASSERT_NE(pos_b, std::string::npos);
  EXPECT_LT(pos_b, pos_a);  // ASCII '"' (34) < 'a' (97)
  EXPECT_NE(resp.body.find("\"writers\":[\"/a_topic\",\"/z_topic\"]"),
            std::string::npos);
  EXPECT_NE(resp.body.find("\"host_name\":\"orin\\\\01\""), std::string::npos);
  EXPECT_NE(resp.body.find("\"/lidar/points\":\"iceoryx2\""),
            std::string::npos);

  exporter.Stop();
}

TEST(V11MetricsExporterTest, PhysicalClockStatusHasDedicatedMetric) {
  V11MetricsExporter exporter;
  const auto metrics = exporter.RenderMetrics();
  const auto sync = metrics.find("cyber_v11_time_sync_locked{mode=\"");
  ASSERT_NE(sync, std::string::npos);
  EXPECT_LT(metrics.find(",source=\"", sync), metrics.find('\n', sync));
  EXPECT_NE(metrics.find("\",state=\""), std::string::npos);
}

TEST(V11MetricsExporterTest, HttpStrictValidationReentrancyAndErrorCodes) {
  V11MetricsExporter exporter;
  // Re-entrant callback registering another gauge must not deadlock.
  exporter.RegisterGauge("reentrant_probe", "probe", [&exporter]() {
    exporter.RegisterGauge("dynamic_added", "dyn", []() { return 7.0; });
    return 1.0;
  });

  MetricsExporterConfig bad_cfg;
  bad_cfg.read_timeout_ms = 0;
  std::string err;
  EXPECT_FALSE(exporter.Start(bad_cfg, &err));

  MetricsExporterConfig cfg;
  cfg.bind_address = "127.0.0.1";
  cfg.port = 0;
  cfg.max_request_bytes = 256;
  cfg.read_timeout_ms = 120;
  ASSERT_TRUE(exporter.Start(cfg));
  const uint16_t port = exporter.bound_port();

  // HEAD /metrics -> 200, empty body, non-zero Content-Length, no deadlock.
  const HttpResponse head_resp =
      SendRawHttp(port, "HEAD /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n");
  EXPECT_EQ(head_resp.status_code, 200);
  EXPECT_TRUE(head_resp.body.empty());
  EXPECT_NE(head_resp.headers.find("Content-Length: "), std::string::npos);

  // 404 Not Found.
  EXPECT_EQ(
      SendRawHttp(port, "GET /nope HTTP/1.1\r\nHost: localhost\r\n\r\n")
          .status_code,
      404);

  // 405 Method Not Allowed.
  const HttpResponse method_err =
      SendRawHttp(port, "POST /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n");
  EXPECT_EQ(method_err.status_code, 405);
  EXPECT_NE(method_err.headers.find("Allow: GET, HEAD"), std::string::npos);

  // 400 Bad Request: malformed line, trailing garbage, missing Host on HTTP/1.1,
  // and truncated EOF without "\r\n\r\n".
  EXPECT_EQ(SendRawHttp(port, "GARBAGE\r\n\r\n").status_code, 400);
  EXPECT_EQ(SendRawHttp(port,
                        "GET /metrics HTTP/1.1 JUNK\r\nHost: localhost\r\n\r\n")
                .status_code,
            400);
  EXPECT_EQ(SendRawHttp(port, "GET /metrics HTTP/1.1\r\n\r\n").status_code,
            400);
  EXPECT_EQ(
      SendRawHttp(port, "GET /metrics HTTP/1.1\r\nHost: localhost\r\n", true)
          .status_code,
      400);

  // 505 HTTP Version Not Supported.
  EXPECT_EQ(
      SendRawHttp(port, "GET /metrics HTTP/2.0\r\nHost: localhost\r\n\r\n")
          .status_code,
      505);

  // 413 Payload Too Large (> 1024 bytes to verify no TCP RST drops 413).
  const std::string huge =
      "GET /metrics HTTP/1.1\r\nHost: localhost\r\nX-Pad: " +
      std::string(2048, 'A') + "\r\n\r\n";
  EXPECT_EQ(SendRawHttp(port, huge).status_code, 413);

  // 408 Request Timeout (send partial request without closing).
  EXPECT_EQ(SendRawHttp(port, "GET /metrics HTTP/1.1\r\n").status_code, 408);

  EXPECT_GE(exporter.errors_total(), 8ULL);
  exporter.Stop();
  EXPECT_FALSE(exporter.IsRunning());
  EXPECT_EQ(exporter.bound_port(), 0);
}

TEST(V11MetricsExporterTest, SlowClientDoesNotBlockConcurrentHealthz) {
  V11MetricsExporter exporter;
  MetricsExporterConfig cfg;
  cfg.bind_address = "127.0.0.1";
  cfg.port = 0;
  cfg.read_timeout_ms = 2000;
  std::string err;
  ASSERT_TRUE(exporter.Start(cfg, &err)) << err;
  const uint16_t port = exporter.bound_port();
  ASSERT_GT(port, 0);

  // Open a slow client that sends only a partial HTTP request and stalls.
  struct FdGuard {
    int fd = -1;
    ~FdGuard() {
      if (fd >= 0) ::close(fd);
    }
  } slow{::socket(AF_INET, SOCK_STREAM, 0)};
  ASSERT_GE(slow.fd, 0);
  struct sockaddr_in addr {};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(port);
  ASSERT_EQ(::inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr), 1);
  ASSERT_EQ(::connect(slow.fd, reinterpret_cast<struct sockaddr*>(&addr),
                      sizeof(addr)),
            0);
  const char partial[] = "GET /metrics HTTP/1.1\r\n";
  ASSERT_GT(::send(slow.fd, partial, sizeof(partial) - 1, MSG_NOSIGNAL), 0);

  // While slow.fd is stalling, /healthz on a second connection must return fast.
  const auto t0 = std::chrono::steady_clock::now();
  const auto health =
      SendRawHttp(port, "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n");
  const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                              std::chrono::steady_clock::now() - t0)
                              .count();
  EXPECT_EQ(health.status_code, 200);
  EXPECT_LT(elapsed_ms, static_cast<int64_t>(cfg.read_timeout_ms / 2));

  exporter.Stop();
}

}  // namespace
}  // namespace statistics
}  // namespace cyber
}  // namespace apollo
