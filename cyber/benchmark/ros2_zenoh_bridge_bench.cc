/******************************************************************************
 * Copyright 2026 The CyberRT V11 Authors. All Rights Reserved.
 *
 * Cross-process latency benchmark for CyberRT <-> ROS 2 Jazzy (rmw_zenoh)
 * zero-DDS bridge:
 *   Process A (ros2_pub): publishes ROS 2 Odometry (100 Hz) & LaserScan
 *                         (360 beams @ 20 Hz) as XCDR1 over Zenoh TCP
 *   Process B (bridge_sub): runs ZenohRos2Bridge (Zenoh -> CyberRT iceoryx2)
 *                           and measures end-to-end arrival latency at CyberRT
 *                           Reader<LocalizationEstimate> and Reader<PointCloud>
 *****************************************************************************/

#include <algorithm>
#include <atomic>
#include <charconv>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <ctime>
#include <functional>
#include <iostream>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "cyber/ros_bridge/cdr_codec.h"
#include "cyber/ros_bridge/zenoh_ros2_bridge.h"

namespace {

constexpr int64_t kDayNs = 86400LL * 1000000000LL;

// Modulo-24h monotonic nanoseconds: always in [0, 8.64e13), exact in IEEE-754
// double (2^53 ~ 9.0e15) and safe in int32_t seconds even on >104-day uptime hosts.
int64_t NowModDayNs() {
  struct timespec ts {};
  clock_gettime(CLOCK_MONOTONIC, &ts);
  const int64_t sec_mod = static_cast<int64_t>(ts.tv_sec) % 86400LL;
  return sec_mod * 1000000000LL + ts.tv_nsec;
}

int64_t DeltaModDayNs(int64_t now_ns, int64_t t0_ns) {
  int64_t d = now_ns - t0_ns;
  if (d < -kDayNs / 2) {
    d += kDayNs;
  }
  return d;
}

struct ScopeGuard {
  std::function<void()> fn;
  ~ScopeGuard() {
    if (fn) fn();
  }
};

bool ParseIntInRange(const std::string& s, int min_v, int max_v, int* out) {
  int val = 0;
  auto res = std::from_chars(s.data(), s.data() + s.size(), val);
  if (res.ec != std::errc() || res.ptr != s.data() + s.size()) return false;
  if (val < min_v || val > max_v) return false;
  *out = val;
  return true;
}

double PercentileSorted(const std::vector<double>& sorted, double p) {
  if (sorted.empty()) return 0.0;
  const size_t n = sorted.size();
  const size_t rank = static_cast<size_t>(std::ceil(p * static_cast<double>(n)));
  const size_t idx = (rank == 0) ? 0 : std::min(n - 1, rank - 1);
  return sorted[idx];
}

apollo::cyber::proto::RoleAttributes MakeAttr(const std::string& node,
                                              const std::string& ch) {
  apollo::cyber::proto::RoleAttributes attr;
  attr.set_node_name(node);
  attr.set_channel_name(ch);
  attr.set_channel_id(apollo::cyber::common::GlobalData::RegisterChannel(ch));
  attr.mutable_qos_profile()->set_depth(64);
  return attr;
}

}  // namespace

int main(int argc, char** argv) {
  std::string role = "bridge_sub";
  std::string iox_plugin;
  std::string zenoh_plugin;
  int duration_sec = 3;
  int zenoh_port = 7455;

  for (int i = 1; i < argc; ++i) {
    std::string arg(argv[i]);
    auto eq = arg.find('=');
    if (eq == std::string::npos) {
      std::cerr << "Invalid argument (expected --key=value): " << arg << "\n";
      return 2;
    }
    std::string k = arg.substr(0, eq);
    std::string v = arg.substr(eq + 1);
    if (k == "--role") {
      role = v;
    } else if (k == "--iox-plugin") {
      iox_plugin = v;
    } else if (k == "--zenoh-plugin") {
      zenoh_plugin = v;
    } else if (k == "--duration-sec") {
      if (!ParseIntInRange(v, 1, 600, &duration_sec)) {
        std::cerr << "Invalid --duration-sec (1..600): " << v << "\n";
        return 2;
      }
    } else if (k == "--zenoh-port") {
      if (!ParseIntInRange(v, 1024, 65535, &zenoh_port)) {
        std::cerr << "Invalid --zenoh-port (1024..65535): " << v << "\n";
        return 2;
      }
    } else {
      std::cerr << "Unknown argument: " << k << "\n";
      return 2;
    }
  }

  if (role != "bridge_sub" && role != "ros2_pub") {
    std::cerr << "Invalid --role (expected bridge_sub|ros2_pub): " << role
              << "\n";
    return 2;
  }

  auto* reg = apollo::cyber::transport::TransportRegistry::Instance();
  std::string zname;
  if (zenoh_plugin.empty() || !reg->LoadPlugin(zenoh_plugin, &zname)) {
    std::cerr << "Failed to load zenoh plugin\n";
    return 1;
  }
  ScopeGuard unload_guard{[reg]() { reg->UnloadAllPlugins(); }};

  auto zen = reg->GetBackend("zenoh");
  const std::string endpoint = "tcp/127.0.0.1:" + std::to_string(zenoh_port);
  const std::string zen_cfg =
      (role == "bridge_sub")
          ? ("mode=peer;multicast=0;shm=0;listen=" + endpoint)
          : ("mode=peer;multicast=0;shm=0;connect=" + endpoint);
  if (!zen || !zen->Init(zen_cfg)) {
    std::cerr << "Failed to init zenoh\n";
    return 1;
  }

  const int total_odom = duration_sec * 100;
  const int total_scan = duration_sec * 20;

  if (role == "bridge_sub") {
    std::string iname;
    if (iox_plugin.empty() || !reg->LoadPlugin(iox_plugin, &iname)) {
      std::cerr << "Failed to load iceoryx2 plugin\n";
      return 1;
    }
    auto iox = reg->GetBackend("iceoryx2");
    if (!iox || !iox->Init("shm_hint=65536;buffer_size=64;wait_ms=1;spin_us=50")) {
      std::cerr << "Failed to init iceoryx2\n";
      return 1;
    }

    auto* router = apollo::cyber::transport::HybridTransportRouter::Global();
    router->ClearRoutes();
    router->SetDefaultBackend("");
    router->AddRoute("/apollo/", "iceoryx2");

    struct BenchState {
      std::mutex odom_mtx;
      std::mutex scan_mtx;
      std::vector<double> odom_us;
      std::vector<double> scan_us;
      std::atomic<int> odom_rx{0};
      std::atomic<int> scan_rx{0};
    };
    auto st = std::make_shared<BenchState>();
    st->odom_us.reserve(total_odom + 16);
    st->scan_us.reserve(total_scan + 16);

    apollo::cyber::ros_bridge::ZenohRos2Bridge bridge(zen, /*domain_id=*/0);
    std::shared_ptr<
        apollo::cyber::Reader<apollo::localization::LocalizationEstimate>>
        odom_reader;
    std::shared_ptr<apollo::cyber::Reader<apollo::drivers::PointCloud>>
        scan_reader;

    ScopeGuard sub_cleanup{[&]() {
      bridge.Stop();
      if (odom_reader) odom_reader->Shutdown();
      if (scan_reader) scan_reader->Shutdown();
      router->ClearRoutes();
      router->SetDefaultBackend("");
    }};

    if (!bridge.AddOdometryRosToCyber("/odom", "/apollo/localization/pose") ||
        !bridge.AddLaserScanRosToCyber("/scan", "/apollo/sensor/scan_pc")) {
      std::cerr << "Failed to add bridge routes\n";
      return 1;
    }

    odom_reader = std::make_shared<
        apollo::cyber::Reader<apollo::localization::LocalizationEstimate>>(
        MakeAttr("bench_bridge_odom_sub", "/apollo/localization/pose"),
        [st](const std::shared_ptr<apollo::localization::LocalizationEstimate>&
                 msg) {
          const int64_t t0_ns = static_cast<int64_t>(msg->pose().position().z());
          const int64_t dt = DeltaModDayNs(NowModDayNs(), t0_ns);
          if (t0_ns >= 0 && dt >= 0) {
            std::lock_guard<std::mutex> lk(st->odom_mtx);
            st->odom_us.push_back(static_cast<double>(dt) / 1000.0);
          }
          st->odom_rx.fetch_add(1, std::memory_order_release);
        });
    scan_reader = std::make_shared<
        apollo::cyber::Reader<apollo::drivers::PointCloud>>(
        MakeAttr("bench_bridge_scan_sub", "/apollo/sensor/scan_pc"),
        [st](const std::shared_ptr<apollo::drivers::PointCloud>& msg) {
          const double t0_sec = msg->header().timestamp_sec();
          if (t0_sec >= 0.0) {
            const int64_t t0_ns =
                static_cast<int64_t>(std::llround(t0_sec * 1e9));
            const int64_t dt = DeltaModDayNs(NowModDayNs(), t0_ns);
            if (dt >= 0) {
              std::lock_guard<std::mutex> lk(st->scan_mtx);
              st->scan_us.push_back(static_cast<double>(dt) / 1000.0);
            }
          }
          st->scan_rx.fetch_add(1, std::memory_order_release);
        });

    if (!odom_reader->Init() || !scan_reader->Init()) {
      std::cerr << "Failed to init readers\n";
      return 1;
    }

    std::cout << "BRIDGE_READY" << std::endl;
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::seconds(duration_sec + 4);
    while (std::chrono::steady_clock::now() < deadline) {
      if (st->odom_rx.load(std::memory_order_acquire) >= total_odom &&
          st->scan_rx.load(std::memory_order_acquire) >= total_scan) {
        break;
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }

    bridge.Stop();
    odom_reader->Shutdown();
    scan_reader->Shutdown();

    std::sort(st->odom_us.begin(), st->odom_us.end());
    std::sort(st->scan_us.begin(), st->scan_us.end());
    const auto stats = bridge.GetStats();
    const int odom_rx_v = st->odom_rx.load();
    const int scan_rx_v = st->scan_rx.load();
    std::cout << "{\"odom_rx\":" << odom_rx_v
              << ",\"odom_expected\":" << total_odom
              << ",\"odom_p50_us\":" << PercentileSorted(st->odom_us, 0.50)
              << ",\"odom_p99_us\":" << PercentileSorted(st->odom_us, 0.99)
              << ",\"scan_rx\":" << scan_rx_v
              << ",\"scan_expected\":" << total_scan
              << ",\"scan_p50_us\":" << PercentileSorted(st->scan_us, 0.50)
              << ",\"scan_p99_us\":" << PercentileSorted(st->scan_us, 0.99)
              << ",\"bridge_decode_errors\":" << stats.decode_errors
              << "}" << std::endl;
    return (odom_rx_v > 0 && scan_rx_v > 0 && stats.decode_errors == 0) ? 0 : 1;
  } else {
    std::this_thread::sleep_for(std::chrono::milliseconds(400));

    const std::string odom_key = apollo::cyber::ros_bridge::MakeRmwZenohKeyExpr(
        0, "/odom", apollo::cyber::ros_bridge::kDdsTypeOdometry);
    const std::string scan_key = apollo::cyber::ros_bridge::MakeRmwZenohKeyExpr(
        0, "/scan", apollo::cyber::ros_bridge::kDdsTypeLaserScan);
    std::atomic<int> pub_failures{0};

    std::thread t_odom([&]() {
      apollo::cyber::ros_bridge::Ros2OdometryView odom;
      odom.frame_id = "odom";
      odom.child_frame_id = "base_link";
      odom.qw = 1.0;
      apollo::cyber::transport::MessageInfo info;
      auto next_tick = std::chrono::steady_clock::now();
      for (int i = 0; i < total_odom; ++i) {
        next_tick += std::chrono::milliseconds(10);
        odom.pos_x = static_cast<double>(i) * 0.01;
        odom.pos_z = static_cast<double>(NowModDayNs());
        auto cdr = apollo::cyber::ros_bridge::EncodeOdometryCdr(odom);
        if (!zen->Publish(odom_key, cdr.data(), cdr.size(), info)) {
          pub_failures.fetch_add(1, std::memory_order_relaxed);
        }
        std::this_thread::sleep_until(next_tick);
      }
    });

    std::thread t_scan([&]() {
      apollo::cyber::ros_bridge::Ros2LaserScanView scan;
      scan.frame_id = "laser";
      scan.angle_min = -3.14159f;
      scan.angle_max = 3.14159f;
      scan.angle_increment = 6.28318f / 360.0f;
      scan.range_min = 0.1f;
      scan.range_max = 30.0f;
      scan.ranges.assign(360, 5.0f);
      scan.intensities.assign(360, 100.0f);
      apollo::cyber::transport::MessageInfo info;
      auto next_tick = std::chrono::steady_clock::now();
      for (int i = 0; i < total_scan; ++i) {
        next_tick += std::chrono::milliseconds(50);
        const int64_t now_ns = NowModDayNs();
        scan.stamp.sec = static_cast<int32_t>(now_ns / 1000000000LL);
        scan.stamp.nanosec = static_cast<uint32_t>(now_ns % 1000000000LL);
        auto cdr = apollo::cyber::ros_bridge::EncodeLaserScanCdr(scan);
        if (!zen->Publish(scan_key, cdr.data(), cdr.size(), info)) {
          pub_failures.fetch_add(1, std::memory_order_relaxed);
        }
        std::this_thread::sleep_until(next_tick);
      }
    });

    t_odom.join();
    t_scan.join();
    return pub_failures.load() == 0 ? 0 : 1;
  }
}
