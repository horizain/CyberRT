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
#include <gtest/gtest.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include <array>
#include <cctype>
#include <chrono>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <memory>
#include <stdexcept>
#include <string>
#include <thread>
#include <type_traits>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "cyber/common/global_data.h"
#include "cyber/cyber.h"
#include "cyber/message/external_memory_handle.h"
#include "cyber/message/pod_decoder.h"
#include "cyber/message/pod_schema.h"
#include "cyber/message/pod_traits.h"
#include "cyber/node/writer.h"
#include "cyber/proto/role_attributes.pb.h"
#include "cyber/tools/cyber_monitor/monitor_engine.h"
#include "cyber/transport/backend/transport_backend.h"

namespace pod_test_types {

struct ImuPod {
  uint64_t timestamp_ns;
  uint32_t seq;
  uint32_t flags;
  float ax;
  float ay;
  float az;
  float gx;
  float gy;
  float gz;
};

// Swapped ax/ay with identical size & alignment to test layout conflict!
struct ImuPodSwapped {
  uint64_t timestamp_ns;
  uint32_t seq;
  uint32_t flags;
  float ay;
  float ax;
  float az;
  float gx;
  float gy;
  float gz;
};

struct Vec3Pod {
  float x;
  float y;
  float z;
};

enum class NavMode : uint16_t {
  kIdle = 0,
  kManual = 1,
  kAuto = 2,
};

struct alignas(64) NestedPosePod {
  uint64_t seq;
  char frame_id[32];
  Vec3Pod position;
  Vec3Pod velocity;
  float cov[2][3];
  std::array<uint16_t, 4> wheel_rpm;
  NavMode mode;
  uint32_t status_flags;
};

struct LaserScanPod {
  uint32_t seq;
  uint32_t point_count;
  float angle_min;
  float angle_max;
  float ranges[64];
  uint16_t intensities[64];
};

// Non-aggregate standard-layout trivially-copyable POD (custom ctor).
struct NonAggregatePod {
  uint32_t a;
  float b;
  NonAggregatePod() = default;
  explicit NonAggregatePod(uint32_t v) : a(v), b(0.0f) {}
};

// Bitfield POD: valid standard-layout POD, must NOT break compilation!
struct BitfieldPod {
  uint32_t a : 4;
  uint32_t b : 4;
  uint32_t c : 24;
};

// Union-containing POD: union member becomes opaque bytes, round-trips JSON!
struct UnionFieldPod {
  uint32_t tag;
  union {
    float f;
    uint32_t u;
  } value;
};

// Inherited PODs (empty base and non-empty base): standard-layout aggregates
// that must NOT fail structured-binding compilation.
struct EmptyBaseTag {};
struct BaseHeaderPod {
  uint64_t ts;
  uint32_t seq;
};
struct TaggedInheritedPod : EmptyBaseTag {
  uint64_t ts;
  float ax;
};
struct DerivedInheritedPod : BaseHeaderPod {};

// Zero-length std::array POD: must compile cleanly and round-trip JSON.
struct ZeroArrayPod {
  uint32_t seq;
  std::array<float, 0> empty1d;
  std::array<std::array<float, 3>, 0> empty2d;
};

// Unnamed anonymous union POD: must compile and degrade safely with the
// unmodified CYBER_DEFINE_POD_MESSAGE macro (no opt-out macro required).
struct AnonUnionPod {
  uint32_t tag;
  union {
    float f;
    uint32_t u;
  };
};

// Same size/alignment/shape PODs whose alignment holes shift member offsets.
struct alignas(8) AlignedSameShapePod {
  uint8_t a;
  uint8_t b;
  uint8_t c;
};

struct alignas(8) AlignedOffsetGapPod {
  uint8_t a;
  alignas(4) uint8_t b;
  uint8_t c;
};

// Identical outer shapes but nested member offsets differ.
struct alignas(8) NestedTightInnerPod {
  uint8_t a;
  uint8_t b;
  uint8_t c;
  uint8_t d;
};

struct alignas(8) NestedSpreadInnerPod {
  uint8_t a;
  uint8_t b;
  alignas(4) uint8_t c;
  uint8_t d;
};

struct NestedTightOuterPod {
  uint32_t tag;
  NestedTightInnerPod inner;
};

struct NestedSpreadOuterPod {
  uint32_t tag;
  NestedSpreadInnerPod inner;
};

// Long char buffer (>128 B) to test NUL termination vs truncation ellipsis.
struct LongCharBufPod {
  char short_str[256];
  char long_str[256];
};

// Struct with negative signed hex field, huge double array, and struct array.
struct EdgeDecodePod {
  int8_t signed_hex;
  double huge_vals[8];
  Vec3Pod points[2];
};

}  // namespace pod_test_types

#ifdef CYBER_ENABLE_POD_AUTO_REFLECT
CYBER_ENABLE_POD_AUTO_REFLECT(pod_test_types::UnionFieldPod)
#endif

CYBER_DEFINE_POD_MESSAGE(pod_test_types::ImuPod, 1)
CYBER_DEFINE_POD_MESSAGE(pod_test_types::ImuPodSwapped, 1)
CYBER_DEFINE_POD_MESSAGE(pod_test_types::NestedPosePod, 1)
CYBER_DEFINE_POD_MESSAGE(pod_test_types::LaserScanPod, 1)
CYBER_DEFINE_POD_MESSAGE(pod_test_types::NonAggregatePod, 1)
CYBER_DEFINE_POD_MESSAGE(pod_test_types::BitfieldPod, 1)
CYBER_DEFINE_POD_MESSAGE(pod_test_types::UnionFieldPod, 1)
CYBER_DEFINE_POD_MESSAGE(pod_test_types::TaggedInheritedPod, 1)
CYBER_DEFINE_POD_MESSAGE(pod_test_types::DerivedInheritedPod, 1)
CYBER_DEFINE_POD_MESSAGE(pod_test_types::ZeroArrayPod, 1)
CYBER_DEFINE_POD_MESSAGE(pod_test_types::AnonUnionPod, 1)
CYBER_DEFINE_POD_MESSAGE(pod_test_types::LongCharBufPod, 1)
CYBER_DEFINE_POD_MESSAGE(pod_test_types::EdgeDecodePod, 1)
CYBER_DEFINE_POD_MESSAGE(pod_test_types::AlignedSameShapePod, 1)
CYBER_DEFINE_POD_MESSAGE(pod_test_types::AlignedOffsetGapPod, 1)
CYBER_DEFINE_POD_MESSAGE(pod_test_types::NestedTightOuterPod, 1)
CYBER_DEFINE_POD_MESSAGE(pod_test_types::NestedSpreadOuterPod, 1)

CYBER_POD_SCHEMA_CUSTOMIZE(pod_test_types::EdgeDecodePod) {
  schema->SetFieldHint("signed_hex", message::PodDisplayHint::kHex);
}

CYBER_POD_SCHEMA_CUSTOMIZE(pod_test_types::NestedPosePod) {
  schema->SetFieldEnum("mode", {
                                   {0, "IDLE"},
                                   {1, "MANUAL"},
                                   {2, "AUTO"},
                               });
  schema->SetFieldBitflags("status_flags", {
                                               {1, "GPS_LOCK"},
                                               {2, "IMU_OK"},
                                               {4, "CALIBRATED"},
                                           });
}

namespace apollo {
namespace cyber {
namespace {

using message::DecodedPodMessage;
using message::ExternalMemoryDescriptor;
using message::ExternalMemoryKind;
using message::PixelOrTensorFormat;
using message::PodDecodeOptions;
using message::PodDecodeStatus;
using message::PodFieldType;
using message::PodMessageTraits;
using message::PodRowKind;
using message::PodSchemaDesc;
using message::PodSchemaLookupStatus;
using message::PodSchemaRegistry;
using message::PodWireHeader;
using tools::ChannelSnapshot;
using tools::PayloadKind;
using tools::V11MonitorEngine;

class ScopedEnvVar {
 public:
  ScopedEnvVar(std::string name, const std::string& value)
      : name_(std::move(name)) {
    const char* old = std::getenv(name_.c_str());
    if (old != nullptr) {
      had_old_ = true;
      old_value_ = old;
    }
    ::setenv(name_.c_str(), value.c_str(), 1);
  }
  ~ScopedEnvVar() {
    if (had_old_) {
      ::setenv(name_.c_str(), old_value_.c_str(), 1);
    } else {
      ::unsetenv(name_.c_str());
    }
  }

 private:
  std::string name_;
  bool had_old_ = false;
  std::string old_value_;
};

class ScopedTempDir {
 public:
  explicit ScopedTempDir(const std::string& tag) {
    path_ = std::filesystem::temp_directory_path() /
            ("cyber_pod_schema_test_" + tag + "_" + std::to_string(getpid()) +
             "_" +
             std::to_string(
                 std::chrono::steady_clock::now().time_since_epoch().count()));
    std::error_code ec;
    std::filesystem::create_directories(path_, ec);
  }
  ~ScopedTempDir() {
    std::error_code ec;
    std::filesystem::remove_all(path_, ec);
  }
  std::string str() const { return path_.string(); }

 private:
  std::filesystem::path path_;
};

#ifdef CYBER_TEST_NATIVE_ZENOH
uint16_t PickEphemeralPort() {
  int fd = ::socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) return 0;
  int opt = 1;
  (void)::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
  struct sockaddr_in addr {};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = 0;
  uint16_t port = 0;
  if (::bind(fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) ==
      0) {
    socklen_t len = sizeof(addr);
    if (::getsockname(fd, reinterpret_cast<struct sockaddr*>(&addr), &len) ==
        0) {
      port = ntohs(addr.sin_port);
    }
  }
  ::close(fd);
  return port;
}
#endif

proto::RoleAttributes MakeAttr(const std::string& node_name,
                               const std::string& ch_name) {
  proto::RoleAttributes attr;
  attr.set_node_name(node_name);
  attr.set_channel_name(ch_name);
  attr.set_channel_id(common::GlobalData::RegisterChannel(ch_name));
  attr.mutable_qos_profile()->set_depth(16);
  return attr;
}

template <typename T>
std::string MakeFramedPod(const T& val) {
  std::string buf(message::PodWireAllocSize<T>(), '\0');
  EXPECT_TRUE(message::WritePodInBuffer<T>(
      reinterpret_cast<uint8_t*>(buf.data()), buf.size(), val));
  return buf;
}

// Hex dump spelling of the POD1 header magic in host byte order.
std::string PodWireMagicHexBytes() {
  PodWireHeader hdr{};
  hdr.magic = message::kPodWireMagic;
  const auto* bytes = reinterpret_cast<const uint8_t*>(&hdr);
  std::string out;
  char hex[4];
  for (size_t i = 0; i < sizeof(hdr.magic); ++i) {
    if (i != 0) out += ' ';
    std::snprintf(hex, sizeof(hex), "%02x",
                  static_cast<unsigned>(bytes[i]));
    out += hex;
  }
  return out;
}

// =============================================================================
// 1. Cross-Process Native Zenoh RPC Schema Auto-Discovery (Tier 3 ONLY)
//    Runs FIRST while process is single-threaded before fork().
// =============================================================================
TEST(PodSchemaTest, CrossProcessZenohRpcAutoDiscovery) {
#ifndef CYBER_TEST_NATIVE_ZENOH
  GTEST_SKIP() << "Native zenoh-c not linked; skipping Zenoh RPC schema test.";
#else
  const uint16_t port = PickEphemeralPort();
  ASSERT_NE(port, 0u);
  const std::string listen_cfg =
      "mode=peer;multicast=0;shm=0;listen=tcp/127.0.0.1:" +
      std::to_string(port);
  const std::string connect_cfg =
      "mode=peer;multicast=0;shm=0;connect=tcp/127.0.0.1:" +
      std::to_string(port);
  const std::string channel = "/test/zenoh/imu_pod_schema";

  int ready_pipe[2] = {-1, -1};
  int stop_pipe[2] = {-1, -1};
  ASSERT_EQ(::pipe(ready_pipe), 0);
  ASSERT_EQ(::pipe(stop_pipe), 0);

  pid_t pid = ::fork();
  ASSERT_GE(pid, 0);
  if (pid == 0) {
    ::close(ready_pipe[0]);
    ::close(stop_pipe[1]);
    // Disable Tier 2 local file cache so parent MUST discover over Zenoh RPC!
    ::setenv("CYBER_POD_SCHEMA_DIR", "", 1);

    auto* reg = transport::TransportRegistry::Instance();
    std::string be_name;
    if (!reg->LoadPlugin(CYBER_ZENOH_PLUGIN_PATH, &be_name)) _exit(10);
    auto be = reg->GetBackend(be_name);
    if (!be || !be->Init(listen_cfg)) _exit(11);
    transport::HybridTransportRouter::Global()->SetDefaultBackend(be_name);

    Writer<pod_test_types::ImuPod> writer(MakeAttr("imu_pub_proc", channel));
    if (!writer.Init()) _exit(12);

    const char ok = 'R';
    (void)::write(ready_pipe[1], &ok, 1);

    // Keep publishing until parent signals stop.
    pod_test_types::ImuPod sample{};
    sample.timestamp_ns = 1797580800123456789ULL;
    sample.seq = 100;
    sample.flags = 0x00000001u;
    sample.ax = 0.0123f;
    sample.ay = -0.0032f;
    sample.az = 9.8100f;
    sample.gx = 0.0001f;
    sample.gy = 0.0003f;
    sample.gz = -0.0012f;

    struct pollfd pfd {};
    pfd.fd = stop_pipe[0];
    pfd.events = POLLIN | POLLHUP;
    for (int iter = 0; iter < 300; ++iter) {
      sample.seq = static_cast<uint32_t>(100 + iter);
      (void)writer.Write(sample);
      if (::poll(&pfd, 1, 20) > 0) break;
    }

    writer.Shutdown();
    PodSchemaRegistry::Instance()->ClearForTest();
    be.reset();
    reg->UnloadAllPlugins();
    _exit(0);
  }

  ::close(ready_pipe[1]);
  ::close(stop_pipe[0]);

  // Wait for child publisher ready.
  char ready_ch = 0;
  struct pollfd rpfd {};
  rpfd.fd = ready_pipe[0];
  rpfd.events = POLLIN;
  ASSERT_GT(::poll(&rpfd, 1, 5000), 0);
  ASSERT_EQ(::read(ready_pipe[0], &ready_ch, 1), 1);
  ::close(ready_pipe[0]);

  // Parent: disable Tier 2 local file cache & ensure Tier 1 is empty!
  ScopedEnvVar disable_local("CYBER_POD_SCHEMA_DIR", "");
  PodSchemaRegistry::Instance()->ClearForTest();

  auto* tr = transport::TransportRegistry::Instance();
  std::string loaded_name;
  ASSERT_TRUE(tr->LoadPlugin(CYBER_ZENOH_PLUGIN_PATH, &loaded_name, true));
  auto be = tr->GetBackend(loaded_name);
  ASSERT_NE(be, nullptr);
  ASSERT_TRUE(be->Init(connect_cfg));
  transport::HybridTransportRouter::Global()->SetDefaultBackend(loaded_name);

  V11MonitorEngine engine;
  engine.SetSchemaRpcBackend(be);

  // Inject a wire-framed ImuPod (as if received from Zenoh) while Tier 1 & Tier 2
  // have NO schema for ImuPod -> Monitor must fetch it from child over Zenoh RPC!
  pod_test_types::ImuPod sample{};
  sample.timestamp_ns = 1797580800123456789ULL;
  sample.seq = 128536;
  sample.flags = 0x00000001u;
  sample.ax = 0.0123f;
  sample.ay = -0.0032f;
  sample.az = 9.8100f;
  engine.InjectMessageForTest(channel, MakeFramedPod(sample));

  ChannelSnapshot snap;
  ASSERT_TRUE(engine.BuildChannelDetail(channel, &snap));
  EXPECT_EQ(snap.payload_kind, PayloadKind::kPod);
  EXPECT_EQ(snap.pod_type_hash, PodMessageTraits<pod_test_types::ImuPod>::kTypeHash);

  DecodedPodMessage decoded;
  PodDecodeOptions opts;
  const auto deadline =
      std::chrono::steady_clock::now() + std::chrono::seconds(5);
  while (std::chrono::steady_clock::now() < deadline) {
    engine.DecodePodDetail(snap, opts, &decoded);
    if (decoded.status == PodDecodeStatus::kOk) break;
    std::this_thread::sleep_for(std::chrono::milliseconds(30));
  }

  ASSERT_EQ(decoded.status, PodDecodeStatus::kOk) << decoded.status_detail;
  EXPECT_EQ(decoded.type_name, "pod_test_types::ImuPod");
  EXPECT_TRUE(decoded.layout_verified);
  EXPECT_EQ(decoded.current_values["timestamp_ns"], "1797580800123456789");
  EXPECT_EQ(decoded.current_values["seq"], "128536");
  EXPECT_EQ(decoded.current_values["flags"], "0x00000001");
  EXPECT_EQ(decoded.current_values["ax"], "+0.0123");
  EXPECT_EQ(decoded.current_values["ay"], "-0.0032");
  EXPECT_EQ(decoded.current_values["az"], "+9.8100");

  // Overview snapshot should now also auto-populate message_type!
  const auto ov = engine.BuildOverviewSnapshot("", tools::ChannelSortMode::kName);
  ASSERT_EQ(ov.channels.size(), 1u);
  EXPECT_EQ(ov.channels[0].message_type, "pod_test_types::ImuPod");

  engine.Shutdown();
  const char stop = 'S';
  (void)::write(stop_pipe[1], &stop, 1);
  ::close(stop_pipe[1]);

  int status = 0;
  ASSERT_EQ(::waitpid(pid, &status, 0), pid);
  EXPECT_TRUE(WIFEXITED(status));
  EXPECT_EQ(WEXITSTATUS(status), 0);

  PodSchemaRegistry::Instance()->ClearForTest();
  be.reset();
  transport::HybridTransportRouter::Global()->SetDefaultBackend("local");
  tr->UnloadAllPlugins();
#endif
}

// =============================================================================
// 2. Cross-Process Tier 2 Local Shared Cache Discovery (Zero-Zenoh / iceoryx2)
// =============================================================================
TEST(PodSchemaTest, CrossProcessLocalCacheAutoDiscoveryWithoutZenoh) {
  ScopedTempDir tmp("tier2");
  ScopedEnvVar env_dir("CYBER_POD_SCHEMA_DIR", tmp.str());

  pid_t pid = ::fork();
  ASSERT_GE(pid, 0);
  if (pid == 0) {
    // Child process registers LaserScanPod via Writer::Init() on local backend
    // (NO Zenoh, NO RPC!) and exits.
    transport::HybridTransportRouter::Global()->SetDefaultBackend("local");
    Writer<pod_test_types::LaserScanPod> writer(
        MakeAttr("lidar_pub_proc", "/lidar/scan"));
    if (!writer.Init()) _exit(20);
    writer.Shutdown();
    _exit(0);
  }
  int status = 0;
  ASSERT_EQ(::waitpid(pid, &status, 0), pid);
  ASSERT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == 0);

  // Parent process clears Tier 1 memory completely and has NO Zenoh backend.
  PodSchemaRegistry::Instance()->ClearForTest();
  V11MonitorEngine engine;

  pod_test_types::LaserScanPod scan{};
  scan.seq = 3281;
  scan.point_count = 64;
  scan.angle_min = -3.14159f;
  scan.angle_max = 3.14159f;
  for (int i = 0; i < 64; ++i) {
    scan.ranges[i] = 1.0f + static_cast<float>(i);
    scan.intensities[i] = static_cast<uint16_t>(100 + i);
  }
  engine.InjectMessageForTest("/lidar/scan", MakeFramedPod(scan));

  ChannelSnapshot snap;
  ASSERT_TRUE(engine.BuildChannelDetail("/lidar/scan", &snap));
  EXPECT_EQ(snap.payload_kind, PayloadKind::kPod);

  DecodedPodMessage decoded;
  PodDecodeOptions opts;
  const auto deadline =
      std::chrono::steady_clock::now() + std::chrono::seconds(3);
  while (std::chrono::steady_clock::now() < deadline) {
    engine.DecodePodDetail(snap, opts, &decoded);
    if (decoded.status == PodDecodeStatus::kOk) break;
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
  }

  ASSERT_EQ(decoded.status, PodDecodeStatus::kOk) << decoded.status_detail;
  EXPECT_EQ(decoded.type_name, "pod_test_types::LaserScanPod");
  EXPECT_TRUE(decoded.layout_verified);
  EXPECT_EQ(decoded.current_values["seq"], "3281");
  EXPECT_EQ(decoded.current_values["ranges.min"], "1.000");
  EXPECT_EQ(decoded.current_values["ranges.max"], "64.000");
  EXPECT_EQ(decoded.current_values["ranges.mean"], "32.500");

  engine.Shutdown();
  PodSchemaRegistry::Instance()->ClearForTest();
}

// =============================================================================
// 3. Pure C++20 Reflection: Offsets, Nested Structs, Arrays, Enums, Non-Agg
// =============================================================================
TEST(PodSchemaTest, CompileTimeReflectionAndExactOffsets) {
  // MessageType<T>() returns human-readable PodMessageTraits::kName!
  EXPECT_EQ(message::MessageType<pod_test_types::ImuPod>(),
            "pod_test_types::ImuPod");

  // NestedPosePod: alignas(64), char[32], nested Vec3Pod, 2D float[2][3],
  // std::array<uint16_t, 4>, enum class, customized bitflags.
  const auto schema = message::BuildPodSchemaDesc<pod_test_types::NestedPosePod>();
  EXPECT_EQ(schema.name, "pod_test_types::NestedPosePod");
  EXPECT_EQ(schema.version, 1u);
  EXPECT_EQ(schema.size, sizeof(pod_test_types::NestedPosePod));
  EXPECT_EQ(schema.align, alignof(pod_test_types::NestedPosePod));
  EXPECT_NE(schema.layout_hash, 0u);
  EXPECT_EQ(schema.layout_hash, message::ComputePodSchemaLayoutHash(schema));
  ASSERT_EQ(schema.fields.size(), 8u);

  const auto* f_seq = schema.FindField("seq");
  ASSERT_NE(f_seq, nullptr);
  EXPECT_EQ(f_seq->offset, offsetof(pod_test_types::NestedPosePod, seq));
  EXPECT_EQ(f_seq->type, PodFieldType::kUInt64);

  const auto* f_fid = schema.FindField("frame_id");
  ASSERT_NE(f_fid, nullptr);
  EXPECT_EQ(f_fid->offset, offsetof(pod_test_types::NestedPosePod, frame_id));
  EXPECT_EQ(f_fid->dims, (std::vector<uint32_t>{32}));
  EXPECT_EQ(f_fid->display_hint, message::PodDisplayHint::kString);

  const auto* f_pos_y = schema.FindField("position.y");
  ASSERT_NE(f_pos_y, nullptr);
  EXPECT_EQ(f_pos_y->offset, offsetof(pod_test_types::Vec3Pod, y));
  EXPECT_EQ(f_pos_y->type, PodFieldType::kFloat32);

  const auto* f_cov = schema.FindField("cov");
  ASSERT_NE(f_cov, nullptr);
  EXPECT_EQ(f_cov->offset, offsetof(pod_test_types::NestedPosePod, cov));
  EXPECT_EQ(f_cov->dims, (std::vector<uint32_t>{2, 3}));

  const auto* f_wheel = schema.FindField("wheel_rpm");
  ASSERT_NE(f_wheel, nullptr);
  EXPECT_EQ(f_wheel->offset, offsetof(pod_test_types::NestedPosePod, wheel_rpm));
  EXPECT_EQ(f_wheel->dims, (std::vector<uint32_t>{4}));
  EXPECT_EQ(f_wheel->type, PodFieldType::kUInt16);

  const auto* f_mode = schema.FindField("mode");
  ASSERT_NE(f_mode, nullptr);
  EXPECT_EQ(f_mode->display_hint, message::PodDisplayHint::kEnum);
  EXPECT_EQ(f_mode->enum_values.size(), 3u);

  const auto* f_flags = schema.FindField("status_flags");
  ASSERT_NE(f_flags, nullptr);
  EXPECT_EQ(f_flags->display_hint, message::PodDisplayHint::kBitflags);

  // ExternalMemoryDescriptor: 16 fields, exact offsets + enum/bitflag hints.
  const auto ext_schema =
      message::BuildPodSchemaDesc<ExternalMemoryDescriptor>();
  ASSERT_EQ(ext_schema.fields.size(), 16u);
  EXPECT_EQ(ext_schema.size, 192u);
  EXPECT_EQ(ext_schema.align, 64u);
  EXPECT_EQ(ext_schema.FindField("plane_offsets")->offset,
            offsetof(ExternalMemoryDescriptor, plane_offsets));
  EXPECT_EQ(ext_schema.FindField("opaque_handle")->offset,
            offsetof(ExternalMemoryDescriptor, opaque_handle));
  EXPECT_EQ(ext_schema.FindField("kind")->display_hint,
            message::PodDisplayHint::kEnum);
  EXPECT_EQ(ext_schema.FindField("flags")->display_hint,
            message::PodDisplayHint::kBitflags);
  EXPECT_EQ(ext_schema.layout_hash,
            message::ComputePodSchemaLayoutHash(ext_schema));
  EXPECT_EQ(message::BuildPodSchemaDesc<pod_test_types::ImuPod>().layout_hash,
            message::ComputePodSchemaLayoutHash(
                message::BuildPodSchemaDesc<pod_test_types::ImuPod>()));
  EXPECT_EQ(
      message::BuildPodSchemaDesc<pod_test_types::LaserScanPod>().layout_hash,
      message::ComputePodSchemaLayoutHash(
          message::BuildPodSchemaDesc<pod_test_types::LaserScanPod>()));

  // Non-aggregate POD compiles cleanly with layout_hash == 0 and 0 auto fields.
  EXPECT_FALSE(message::pod_reflect::kCanAutoReflectV<
               pod_test_types::NonAggregatePod>);
  EXPECT_EQ(PodMessageTraits<pod_test_types::NonAggregatePod>::kLayoutHash, 0u);
  const auto non_agg_schema =
      message::BuildPodSchemaDesc<pod_test_types::NonAggregatePod>();
  EXPECT_TRUE(non_agg_schema.fields.empty());

  // Bitfield POD compiles cleanly without hard error and degrades gracefully.
  EXPECT_FALSE(
      message::pod_reflect::kCanAutoReflectV<pod_test_types::BitfieldPod>);
  EXPECT_EQ(PodMessageTraits<pod_test_types::BitfieldPod>::kLayoutHash, 0u);

  // Inherited PODs (empty & non-empty base) and opt-out anon-union POD degrade
  // gracefully without hard compile errors.
  EXPECT_FALSE(message::pod_reflect::kCanAutoReflectV<
               pod_test_types::TaggedInheritedPod>);
  EXPECT_FALSE(message::pod_reflect::kCanAutoReflectV<
               pod_test_types::DerivedInheritedPod>);
  EXPECT_FALSE(
      message::pod_reflect::kCanAutoReflectV<pod_test_types::AnonUnionPod>);
  EXPECT_EQ(PodMessageTraits<pod_test_types::TaggedInheritedPod>::kLayoutHash,
            0u);
  EXPECT_EQ(PodMessageTraits<pod_test_types::DerivedInheritedPod>::kLayoutHash,
            0u);
  EXPECT_EQ(PodMessageTraits<pod_test_types::AnonUnionPod>::kLayoutHash, 0u);
  const auto anon_union_schema =
      message::BuildPodSchemaDesc<pod_test_types::AnonUnionPod>();
  EXPECT_TRUE(anon_union_schema.fields.empty());
  EXPECT_EQ(anon_union_schema.layout_hash, 0u);

  // Zero-length std::array POD compiles cleanly and round-trips JSON.
  const auto zero_arr_schema =
      message::BuildPodSchemaDesc<pod_test_types::ZeroArrayPod>();
  ASSERT_EQ(zero_arr_schema.fields.size(), 3u);
  EXPECT_EQ(zero_arr_schema.layout_hash,
            message::ComputePodSchemaLayoutHash(zero_arr_schema));
  std::string zero_arr_json;
  ASSERT_TRUE(
      message::SerializePodSchemaJson(zero_arr_schema, &zero_arr_json));
  PodSchemaDesc zero_arr_parsed;
  ASSERT_TRUE(
      message::DeserializePodSchemaJson(zero_arr_json, &zero_arr_parsed));
  EXPECT_EQ(zero_arr_parsed.fields.size(), 3u);

  // Union-containing POD reflects, round-trips JSON, and renders opaque bytes.
  const auto union_schema =
      message::BuildPodSchemaDesc<pod_test_types::UnionFieldPod>();
  ASSERT_EQ(union_schema.fields.size(), 2u);
  std::string union_json;
  ASSERT_TRUE(message::SerializePodSchemaJson(union_schema, &union_json));
  PodSchemaDesc union_parsed;
  ASSERT_TRUE(message::DeserializePodSchemaJson(union_json, &union_parsed));
  pod_test_types::UnionFieldPod up{};
  up.tag = 7;
  up.value.u = 0x11223344u;
  const std::string uwire = MakeFramedPod(up);
  DecodedPodMessage udec;
  message::DecodePodPayload(uwire.data(), uwire.size(), &union_parsed,
                            PodDecodeOptions{}, &udec);
  ASSERT_EQ(udec.status, PodDecodeStatus::kOk);
  EXPECT_EQ(udec.current_values["tag"], "7");
  EXPECT_NE(udec.current_values["value"].find("<4 B:"), std::string::npos);
}

// =============================================================================
// 4. Layout Fingerprint Conflict Detection & Legacy Header Compatibility
// =============================================================================
TEST(PodSchemaTest, LayoutConflictRefusesMisparseAndLegacyStillWorks) {
  ScopedEnvVar disable_local("CYBER_POD_SCHEMA_DIR", "");
  PodSchemaRegistry::Instance()->ClearForTest();

  // Swapping ax and ay without changing size/align/version MUST change layout_hash.
  static_assert(sizeof(pod_test_types::ImuPod) ==
                sizeof(pod_test_types::ImuPodSwapped));
  static_assert(alignof(pod_test_types::ImuPod) ==
                alignof(pod_test_types::ImuPodSwapped));
  EXPECT_NE(PodMessageTraits<pod_test_types::ImuPod>::kLayoutHash,
            PodMessageTraits<pod_test_types::ImuPodSwapped>::kLayoutHash);

  // Register ImuPod schema, then craft a wire frame claiming ImuPod's type_hash
  // but carrying ImuPodSwapped's layout_hash (simulating developer swapping
  // fields without bumping version!).
  const auto orig_schema = message::BuildPodSchemaDesc<pod_test_types::ImuPod>();
  ASSERT_TRUE(PodSchemaRegistry::Instance()->Register(orig_schema, false));

  pod_test_types::ImuPod sample{};
  sample.seq = 42;
  sample.ax = 1.5f;
  std::string wire = MakeFramedPod(sample);
  PodWireHeader hdr{};
  std::memcpy(&hdr, wire.data(), sizeof(hdr));
  EXPECT_EQ(hdr.reserved, PodMessageTraits<pod_test_types::ImuPod>::kLayoutHash);

  // Mutate wire layout_hash to swapped layout_hash.
  hdr.reserved = PodMessageTraits<pod_test_types::ImuPodSwapped>::kLayoutHash;
  std::memcpy(wire.data(), &hdr, sizeof(hdr));

  const auto lookup = PodSchemaRegistry::Instance()->Lookup(
      hdr.type_hash, hdr.reserved, hdr.version, hdr.payload_size, false);
  EXPECT_EQ(lookup.status, PodSchemaLookupStatus::kConflict);
  EXPECT_NE(lookup.conflict_detail.find("layout"), std::string::npos);

  DecodedPodMessage decoded;
  message::DecodePodPayload(wire.data(), wire.size(), &orig_schema,
                            PodDecodeOptions{}, &decoded);
  EXPECT_EQ(decoded.status, PodDecodeStatus::kLayoutConflict);
  EXPECT_TRUE(decoded.rows.empty());

  // Monitor preview must show conflict banner and raw hex fallback.
  ChannelSnapshot snap;
  snap.subscribed = true;
  snap.total_msgs = 1;
  snap.preview_bytes = wire;
  snap.last_msg_size = wire.size();
  const auto lines = tools::DecodePayloadPreviewLines(snap);
  std::string joined;
  for (const auto& l : lines) joined += l + "\n";
  EXPECT_NE(joined.find("POD LAYOUT CONFLICT"), std::string::npos) << joined;

  // Legacy wire packet (hdr.reserved == 0) remains compatible!
  hdr.reserved = 0;
  std::memcpy(wire.data(), &hdr, sizeof(hdr));
  message::DecodePodPayload(wire.data(), wire.size(), &orig_schema,
                            PodDecodeOptions{}, &decoded);
  EXPECT_EQ(decoded.status, PodDecodeStatus::kOk);
  EXPECT_FALSE(decoded.layout_verified);
  EXPECT_EQ(decoded.current_values["seq"], "42");

  PodSchemaRegistry::Instance()->ClearForTest();
}

// =============================================================================
// 4b. Layout Hash Must Cover Byte Offsets (Aligned, Nested, Dynamic JSON)
// =============================================================================
TEST(PodSchemaTest, LayoutHashCoversOffsetsNestedAndJsonDynamicMatchesWire) {
  ScopedEnvVar disable_local("CYBER_POD_SCHEMA_DIR", "");
  auto* reg = PodSchemaRegistry::Instance();
  reg->ClearForTest();

  static_assert(sizeof(pod_test_types::AlignedSameShapePod) ==
                sizeof(pod_test_types::AlignedOffsetGapPod));
  static_assert(alignof(pod_test_types::AlignedSameShapePod) ==
                alignof(pod_test_types::AlignedOffsetGapPod));
  static_assert(sizeof(pod_test_types::NestedTightOuterPod) ==
                sizeof(pod_test_types::NestedSpreadOuterPod));
  static_assert(alignof(pod_test_types::NestedTightOuterPod) ==
                alignof(pod_test_types::NestedSpreadOuterPod));

  const auto same =
      message::BuildPodSchemaDesc<pod_test_types::AlignedSameShapePod>();
  const auto gap =
      message::BuildPodSchemaDesc<pod_test_types::AlignedOffsetGapPod>();
  ASSERT_EQ(same.fields.size(), 3u);
  ASSERT_EQ(gap.fields.size(), 3u);
  ASSERT_NE(same.FindField("b"), nullptr);
  ASSERT_NE(gap.FindField("b"), nullptr);
  EXPECT_EQ(same.FindField("b")->offset, 1u);
  EXPECT_EQ(gap.FindField("b")->offset, 4u);
  EXPECT_EQ(gap.FindField("c")->offset, 5u);
  EXPECT_NE(same.layout_hash, 0u);
  EXPECT_NE(gap.layout_hash, 0u);
  EXPECT_NE(same.layout_hash, gap.layout_hash);
  EXPECT_EQ(same.layout_hash,
            PodMessageTraits<pod_test_types::AlignedSameShapePod>::kLayoutHash);
  EXPECT_EQ(gap.layout_hash,
            PodMessageTraits<pod_test_types::AlignedOffsetGapPod>::kLayoutHash);

  auto verify_json_dynamic_matches_wire = [](const auto& sample) {
    using T = std::decay_t<decltype(sample)>;
    const auto schema = message::BuildPodSchemaDesc<T>();
    std::string json_str;
    ASSERT_TRUE(message::SerializePodSchemaJson(schema, &json_str));
    PodSchemaDesc parsed;
    ASSERT_TRUE(message::DeserializePodSchemaJson(json_str, &parsed));
    EXPECT_EQ(parsed.layout_hash, schema.layout_hash);
    const uint64_t dynamic_hash = message::ComputePodSchemaLayoutHash(parsed);
    EXPECT_EQ(dynamic_hash, schema.layout_hash);
    EXPECT_EQ(dynamic_hash, PodMessageTraits<T>::kLayoutHash);
    const std::string wire = MakeFramedPod(sample);
    PodWireHeader hdr{};
    ASSERT_GE(wire.size(), sizeof(hdr));
    std::memcpy(&hdr, wire.data(), sizeof(hdr));
    EXPECT_EQ(hdr.reserved, dynamic_hash);
  };
  verify_json_dynamic_matches_wire(pod_test_types::AlignedSameShapePod{});
  verify_json_dynamic_matches_wire(pod_test_types::AlignedOffsetGapPod{});
  verify_json_dynamic_matches_wire(pod_test_types::NestedTightOuterPod{});
  verify_json_dynamic_matches_wire(pod_test_types::NestedSpreadOuterPod{});

  const auto tight =
      message::BuildPodSchemaDesc<pod_test_types::NestedTightOuterPod>();
  const auto spread =
      message::BuildPodSchemaDesc<pod_test_types::NestedSpreadOuterPod>();
  ASSERT_NE(tight.FindField("inner"), nullptr);
  ASSERT_NE(spread.FindField("inner"), nullptr);
  ASSERT_NE(tight.FindField("inner.c"), nullptr);
  ASSERT_NE(spread.FindField("inner.c"), nullptr);
  EXPECT_EQ(tight.FindField("inner")->offset,
            spread.FindField("inner")->offset);
  EXPECT_EQ(tight.FindField("inner.c")->offset, 2u);
  EXPECT_EQ(spread.FindField("inner.c")->offset, 4u);
  EXPECT_NE(tight.layout_hash, spread.layout_hash);
  EXPECT_EQ(message::ComputePodSchemaLayoutHash(tight), tight.layout_hash);
  EXPECT_EQ(message::ComputePodSchemaLayoutHash(spread), spread.layout_hash);

  auto detail_mentions_mismatch = [](const std::string& detail) {
    return detail.find("layout") != std::string::npos ||
           detail.find("offset") != std::string::npos ||
           detail.find("fingerprint") != std::string::npos;
  };

  // Stale layout_hash computed from an offset-only change conflicts on lookup.
  auto stale_offset = gap;
  stale_offset.FindField("b")->offset = 1;
  const uint64_t stale_dynamic =
      message::ComputePodSchemaLayoutHash(stale_offset);
  EXPECT_NE(stale_dynamic, gap.layout_hash);
  ASSERT_TRUE(reg->Register(gap, false));
  auto lookup = reg->Lookup(gap.type_hash, stale_dynamic, gap.version,
                            gap.size, false);
  EXPECT_EQ(lookup.status, PodSchemaLookupStatus::kConflict);
  EXPECT_TRUE(detail_mentions_mismatch(lookup.conflict_detail))
      << lookup.conflict_detail;
  auto exact = reg->Lookup(gap.type_hash, gap.layout_hash, gap.version,
                           gap.size, false);
  EXPECT_EQ(exact.status, PodSchemaLookupStatus::kFound);

  // Stale cached schema that claims the current layout_hash but carries stale
  // field offsets must be rejected as a conflict through lookup.
  {
    ScopedTempDir stale_dir("stale_offset");
    ScopedEnvVar stale_env("CYBER_POD_SCHEMA_DIR", stale_dir.str());
    reg->ClearForTest();
    auto stale_layout = gap;
    stale_layout.FindField("b")->offset = 1;
    stale_layout.layout_hash =
        message::ComputePodSchemaLayoutHash(stale_layout);
    ASSERT_NE(stale_layout.layout_hash, gap.layout_hash);
    std::string stale_json;
    ASSERT_TRUE(message::SerializePodSchemaJson(stale_layout, &stale_json));
    // Claim the current layout_hash while the cached field offsets are stale.
    const std::string hash_key = "\"layout_hash\"";
    std::size_t key_pos = stale_json.find(hash_key);
    ASSERT_NE(key_pos, std::string::npos);
    std::size_t quote_pos =
        stale_json.find('"', key_pos + hash_key.size());
    ASSERT_NE(quote_pos, std::string::npos);
    std::size_t quote_end = stale_json.find('"', quote_pos + 1);
    ASSERT_NE(quote_end, std::string::npos);
    stale_json.replace(quote_pos + 1, quote_end - quote_pos - 1,
                       message::FormatPodHexU64(gap.layout_hash));
    const std::string exact_path =
        stale_dir.str() + "/" + message::FormatPodHexU64(gap.type_hash) + "_" +
        message::FormatPodHexU64(gap.layout_hash) + ".json";
    FILE* fp = std::fopen(exact_path.c_str(), "wb");
    ASSERT_NE(fp, nullptr);
    ASSERT_EQ(std::fwrite(stale_json.data(), 1, stale_json.size(), fp),
              stale_json.size());
    std::fclose(fp);
    auto stale_lookup = reg->Lookup(gap.type_hash, gap.layout_hash,
                                    gap.version, gap.size, true);
    EXPECT_EQ(stale_lookup.status, PodSchemaLookupStatus::kConflict);
    EXPECT_TRUE(detail_mentions_mismatch(stale_lookup.conflict_detail))
        << stale_lookup.conflict_detail;
  }
  reg->ClearForTest();
}

// =============================================================================
// 4c. DispatchPodView Must Honor Layout Fingerprint (incl. legacy zero)
// =============================================================================
TEST(PodSchemaTest, DispatchPodViewRejectsLayoutConflictAndAcceptsLegacy) {
  pod_test_types::ImuPod sample{};
  sample.timestamp_ns = 123456789ULL;
  sample.seq = 4242;
  sample.flags = 0x00000002u;
  sample.ax = 1.25f;
  sample.ay = -2.5f;
  const std::string wire = MakeFramedPod(sample);

  PodWireHeader hdr{};
  std::memcpy(&hdr, wire.data(), sizeof(hdr));
  const uint64_t current_layout =
      PodMessageTraits<pod_test_types::ImuPod>::kLayoutHash;
  const uint64_t other_layout =
      PodMessageTraits<pod_test_types::ImuPodSwapped>::kLayoutHash;
  EXPECT_EQ(hdr.reserved, current_layout);
  ASSERT_NE(current_layout, 0u);
  ASSERT_NE(other_layout, 0u);
  ASSERT_NE(current_layout, other_layout);
  EXPECT_TRUE(message::PodHeaderMatches<pod_test_types::ImuPod>(hdr));

  int calls = 0;
  uint32_t seen_seq = 0;
  EXPECT_TRUE(message::DispatchPodView<pod_test_types::ImuPod>(
      wire.data(), wire.size(),
      [&](const pod_test_types::ImuPod& view, bool /*zero_copy*/) {
        ++calls;
        seen_seq = view.seq;
      }));
  EXPECT_EQ(calls, 1);
  EXPECT_EQ(seen_seq, 4242u);

  // Conflicting nonzero layout must refuse dispatch without invoking callback.
  std::string conflict_wire = wire;
  PodWireHeader conflict_hdr = hdr;
  conflict_hdr.reserved = other_layout;
  std::memcpy(conflict_wire.data(), &conflict_hdr, sizeof(conflict_hdr));
  EXPECT_FALSE(message::PodHeaderMatches<pod_test_types::ImuPod>(conflict_hdr));
  calls = 0;
  EXPECT_FALSE(message::DispatchPodView<pod_test_types::ImuPod>(
      conflict_wire.data(), conflict_wire.size(),
      [&](const pod_test_types::ImuPod&, bool) { ++calls; }));
  EXPECT_EQ(calls, 0);

  // Legacy zero layout fingerprint remains accepted.
  std::string legacy_wire = wire;
  PodWireHeader legacy_hdr = hdr;
  legacy_hdr.reserved = 0;
  std::memcpy(legacy_wire.data(), &legacy_hdr, sizeof(legacy_hdr));
  EXPECT_TRUE(message::PodHeaderMatches<pod_test_types::ImuPod>(legacy_hdr));
  calls = 0;
  EXPECT_TRUE(message::DispatchPodView<pod_test_types::ImuPod>(
      legacy_wire.data(), legacy_wire.size(),
      [&](const pod_test_types::ImuPod& view, bool) {
        ++calls;
        seen_seq = view.seq;
      }));
  EXPECT_EQ(calls, 1);
  EXPECT_EQ(seen_seq, 4242u);
}

// =============================================================================
// 4d. ExternalMemoryDescriptor Conflict, Raw/Preview Classification & Legacy
// =============================================================================
TEST(PodSchemaTest, ExternalMemoryDescriptorConflictClassificationAndLegacy) {
  ScopedEnvVar disable_local("CYBER_POD_SCHEMA_DIR", "");
  auto* reg = PodSchemaRegistry::Instance();
  reg->ClearForTest();
  const auto ext_schema =
      message::BuildPodSchemaDesc<ExternalMemoryDescriptor>();
  ASSERT_TRUE(reg->Register(ext_schema, false));

  ExternalMemoryDescriptor ext{};
  ext.kind = static_cast<uint32_t>(ExternalMemoryKind::kDmaBufFd);
  ext.format = static_cast<uint32_t>(PixelOrTensorFormat::kNv12);
  ext.width = 1920;
  ext.height = 1080;
  ext.num_planes = 2;
  ext.flags = message::kExternalMemoryFlagReadOnly |
              message::kExternalMemoryFlagNeedsDmaSync;
  ext.byte_size = 3110400;
  ext.fd_token = 999;
  ext.producer_pid = 4321;
  ext.plane_offsets[0] = 0;
  ext.plane_strides[0] = 1920;
  ext.plane_offsets[1] = 1920u * 1080u;
  ext.plane_strides[1] = 1920;

  const std::string raw(reinterpret_cast<const char*>(&ext), sizeof(ext));
  const std::string framed = MakeFramedPod(ext);
  PodWireHeader hdr{};
  std::memcpy(&hdr, framed.data(), sizeof(hdr));
  EXPECT_EQ(hdr.reserved, ext_schema.layout_hash);
  ASSERT_TRUE(message::PodHeaderMatches<ExternalMemoryDescriptor>(hdr));

  std::string legacy_framed = framed;
  PodWireHeader legacy_hdr = hdr;
  legacy_hdr.reserved = 0;
  std::memcpy(legacy_framed.data(), &legacy_hdr, sizeof(legacy_hdr));

  uint64_t conflict_layout = ext_schema.layout_hash ^ 0x55AA55AAULL;
  if (conflict_layout == 0 || conflict_layout == ext_schema.layout_hash) {
    conflict_layout = ext_schema.layout_hash + 1;
  }
  std::string conflict_framed = framed;
  PodWireHeader conflict_hdr = hdr;
  conflict_hdr.reserved = conflict_layout;
  std::memcpy(conflict_framed.data(), &conflict_hdr, sizeof(conflict_hdr));
  EXPECT_FALSE(
      message::PodHeaderMatches<ExternalMemoryDescriptor>(conflict_hdr));

  ExternalMemoryDescriptor decoded{};
  EXPECT_TRUE(tools::TryDecodeExternalMemoryDescriptor(raw, &decoded));
  EXPECT_EQ(decoded.width, 1920u);
  EXPECT_EQ(decoded.fd_token, 999u);

  decoded = ExternalMemoryDescriptor{};
  EXPECT_TRUE(tools::TryDecodeExternalMemoryDescriptor(framed, &decoded));
  EXPECT_EQ(decoded.height, 1080u);

  decoded = ExternalMemoryDescriptor{};
  EXPECT_TRUE(tools::TryDecodeExternalMemoryDescriptor(legacy_framed, &decoded));
  EXPECT_EQ(decoded.width, 1920u);

  decoded = ExternalMemoryDescriptor{};
  EXPECT_FALSE(
      tools::TryDecodeExternalMemoryDescriptor(conflict_framed, &decoded));

  tools::MonitorConfig cfg;
  cfg.zenoh_preview = true;
  V11MonitorEngine engine(cfg);
  engine.InjectMessageForTest("/ext/raw", raw);
  engine.InjectMessageForTest("/ext/framed", framed);
  engine.InjectMessageForTest("/ext/legacy", legacy_framed);
  engine.InjectMessageForTest("/ext/conflict", conflict_framed);

  ChannelSnapshot snap;
  ASSERT_TRUE(engine.BuildChannelDetail("/ext/raw", &snap));
  EXPECT_EQ(snap.payload_kind, PayloadKind::kExternalMemory);
  snap.subscribed = true;
  auto lines = tools::DecodePayloadPreviewLines(snap);
  std::string joined;
  for (const auto& l : lines) joined += l + "\n";
  EXPECT_NE(joined.find("DMA_BUF_FD"), std::string::npos) << joined;
  EXPECT_NE(joined.find("1920 x 1080"), std::string::npos) << joined;

  ASSERT_TRUE(engine.BuildChannelDetail("/ext/framed", &snap));
  EXPECT_EQ(snap.payload_kind, PayloadKind::kExternalMemory);
  ASSERT_TRUE(engine.BuildChannelDetail("/ext/legacy", &snap));
  EXPECT_EQ(snap.payload_kind, PayloadKind::kExternalMemory);

  ASSERT_TRUE(engine.BuildChannelDetail("/ext/conflict", &snap));
  EXPECT_EQ(snap.payload_kind, PayloadKind::kPod);
  EXPECT_EQ(snap.pod_layout_hash, conflict_layout);
  snap.subscribed = true;
  lines = tools::DecodePayloadPreviewLines(snap);
  joined.clear();
  for (const auto& l : lines) joined += l + "\n";
  EXPECT_NE(joined.find("POD LAYOUT CONFLICT"), std::string::npos) << joined;
  EXPECT_NE(joined.find(PodWireMagicHexBytes()), std::string::npos) << joined;
  EXPECT_EQ(joined.find("ExternalMemoryDescriptor (192 B zero-copy handle):"),
            std::string::npos)
      << joined;

  namespace mp = transport::monitor_preview;
  engine.InjectPreviewEnvelopeForTest(
      "/ext/preview_raw", mp::Encode(raw.size(), 1ULL, raw.size(), raw));
  ASSERT_TRUE(engine.BuildChannelDetail("/ext/preview_raw", &snap));
  EXPECT_TRUE(snap.preview_sampled);
  EXPECT_EQ(snap.payload_kind, PayloadKind::kExternalMemory);
  snap.subscribed = true;
  lines = tools::DecodePayloadPreviewLines(snap);
  joined.clear();
  for (const auto& l : lines) joined += l + "\n";
  EXPECT_NE(joined.find("DMA_BUF_FD"), std::string::npos) << joined;

  engine.InjectPreviewEnvelopeForTest(
      "/ext/preview_conflict",
      mp::Encode(conflict_framed.size(), 1ULL, conflict_framed.size(),
                 conflict_framed));
  ASSERT_TRUE(engine.BuildChannelDetail("/ext/preview_conflict", &snap));
  EXPECT_TRUE(snap.preview_sampled);
  EXPECT_EQ(snap.payload_kind, PayloadKind::kPod);
  EXPECT_EQ(snap.pod_layout_hash, conflict_layout);
  snap.subscribed = true;
  lines = tools::DecodePayloadPreviewLines(snap);
  joined.clear();
  for (const auto& l : lines) joined += l + "\n";
  EXPECT_NE(joined.find("POD LAYOUT CONFLICT"), std::string::npos) << joined;
  EXPECT_NE(joined.find(PodWireMagicHexBytes()), std::string::npos) << joined;

  engine.Shutdown();
  reg->ClearForTest();
}

// =============================================================================
// 4e. Anonymous Union Uses Safe Opaque Fallback + True Hex Preview Fallback
// =============================================================================
TEST(PodSchemaTest, AnonymousUnionCompilesOpaqueAndMonitorHexFallback) {
  ScopedEnvVar disable_local("CYBER_POD_SCHEMA_DIR", "");
  auto* reg = PodSchemaRegistry::Instance();
  reg->ClearForTest();

  EXPECT_FALSE(message::pod_reflect::kCanAutoReflectV<
               pod_test_types::AnonUnionPod>);
  const auto anon_schema =
      message::BuildPodSchemaDesc<pod_test_types::AnonUnionPod>();
  EXPECT_TRUE(anon_schema.fields.empty());
  EXPECT_EQ(anon_schema.layout_hash, 0u);
  EXPECT_EQ(PodMessageTraits<pod_test_types::AnonUnionPod>::kLayoutHash, 0u);
  ASSERT_TRUE(reg->Register(anon_schema, false));

  pod_test_types::AnonUnionPod anon{};
  anon.tag = 0x1234u;
  anon.u = 0xAABBCCDDu;
  const std::string anon_wire = MakeFramedPod(anon);
  ASSERT_GE(anon_wire.size(), sizeof(PodWireHeader));
  PodWireHeader anon_hdr{};
  std::memcpy(&anon_hdr, anon_wire.data(), sizeof(anon_hdr));
  EXPECT_EQ(anon_hdr.magic, message::kPodWireMagic);

  V11MonitorEngine engine;
  engine.InjectMessageForTest("/pod/anon_union", anon_wire);
  ChannelSnapshot snap;
  ASSERT_TRUE(engine.BuildChannelDetail("/pod/anon_union", &snap));
  EXPECT_EQ(snap.payload_kind, PayloadKind::kPod);
  snap.subscribed = true;
  const auto lines = tools::DecodePayloadPreviewLines(snap);
  std::string joined;
  for (const auto& l : lines) joined += l + "\n";
  std::string lower = joined;
  for (char& c : lower) {
    c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  }
  EXPECT_NE(joined.find(PodWireMagicHexBytes()), std::string::npos) << joined;
  EXPECT_NE(lower.find("hex"), std::string::npos) << joined;
  EXPECT_EQ(joined.find("(no fields)"), std::string::npos) << joined;

  engine.Shutdown();
  reg->ClearForTest();
}

// =============================================================================
// 5. JSON Serialization Round-Trip & Malformed/Hostile Schema Rejection
// =============================================================================
TEST(PodSchemaTest, JsonRoundTripAndBoundsValidation) {
  const auto orig = message::BuildPodSchemaDesc<pod_test_types::NestedPosePod>();
  std::string json_str;
  ASSERT_TRUE(message::SerializePodSchemaJson(orig, &json_str));

  PodSchemaDesc parsed;
  ASSERT_TRUE(message::DeserializePodSchemaJson(json_str, &parsed));
  EXPECT_EQ(parsed.name, orig.name);
  EXPECT_EQ(parsed.version, orig.version);
  EXPECT_EQ(parsed.type_hash, orig.type_hash);
  EXPECT_EQ(parsed.layout_hash, orig.layout_hash);
  EXPECT_EQ(parsed.size, orig.size);
  ASSERT_EQ(parsed.fields.size(), orig.fields.size());
  EXPECT_EQ(parsed.FindField("position.z")->offset,
            orig.FindField("position.z")->offset);
  EXPECT_EQ(parsed.FindField("mode")->enum_values.size(), 3u);
  EXPECT_EQ(parsed.FindField("status_flags")->display_hint,
            message::PodDisplayHint::kBitflags);

  // Malformed JSON / out-of-bounds offset / zero size / integer overflow dims.
  PodSchemaDesc bad;
  EXPECT_FALSE(message::DeserializePodSchemaJson("{not json", &bad));
  EXPECT_FALSE(message::DeserializePodSchemaJson(
      R"({"name":"X","version":1,"type_hash":"1","size":8,"fields":[
          {"name":"oob","type":"uint64","offset":4,"size":8,"elem_size":8}]})",
      &bad));
  EXPECT_FALSE(message::DeserializePodSchemaJson(
      R"({"name":"X","version":1,"type_hash":"1","size":8,"fields":[
          {"name":"ovf","type":"uint32","offset":0,"size":8,"elem_size":4,"dims":[1000000,1000000]}]})",
      &bad));
  // Hostile primitive elem_size mismatch (float64 claiming 2 bytes -> OOB guard!).
  EXPECT_FALSE(message::DeserializePodSchemaJson(
      R"({"name":"X","version":1,"type_hash":"1","size":8,"fields":[
          {"name":"bad_f64","type":"float64","offset":0,"size":2,"elem_size":2}]})",
      &bad));
  // Unknown/unrecognized type string (not literally "unknown") is rejected.
  EXPECT_FALSE(message::DeserializePodSchemaJson(
      R"({"name":"X","version":1,"type_hash":"1","size":8,"fields":[
          {"name":"bogus","type":"not_a_type","offset":0,"size":4,"elem_size":4}]})",
      &bad));
  // String values for numeric U32 fields ("size": "8") must be rejected.
  EXPECT_FALSE(message::DeserializePodSchemaJson(
      R"({"name":"X","version":1,"type_hash":"1","size":"8","fields":[]})",
      &bad));
  // Non-string type_name / endian must be rejected.
  EXPECT_FALSE(message::DeserializePodSchemaJson(
      R"({"name":"X","version":1,"type_hash":"1","size":8,"endian":123,"fields":[]})",
      &bad));
  EXPECT_FALSE(message::DeserializePodSchemaJson(
      R"({"name":"X","version":1,"type_hash":"1","size":8,"fields":[
          {"name":"a","type":"uint32","type_name":42,"offset":0,"size":4,"elem_size":4}]})",
      &bad));
}

// =============================================================================
// 6. Truncated Zenoh Preview & Array Statistics Gating + Expansion
// =============================================================================
TEST(PodSchemaTest, TruncatedPreviewWithholdsPartialArrayStatsAndExpandsComplete) {
  const auto schema = message::BuildPodSchemaDesc<pod_test_types::LaserScanPod>();

  pod_test_types::LaserScanPod scan{};
  scan.seq = 99;
  scan.point_count = 64;
  scan.angle_min = -1.5f;
  scan.angle_max = 1.5f;
  for (int i = 0; i < 64; ++i) {
    scan.ranges[i] = static_cast<float>(i + 1) * 0.5f;  // 0.5 .. 32.0
    scan.intensities[i] = static_cast<uint16_t>(i * 10);
  }
  const std::string full_wire = MakeFramedPod(scan);
  PodWireHeader hdr{};
  std::memcpy(&hdr, full_wire.data(), sizeof(hdr));

  // Cut wire buffer after 10 elements of `ranges` (before ranges completes).
  const size_t cut_len = hdr.payload_offset +
                         offsetof(pod_test_types::LaserScanPod, ranges) +
                         10 * sizeof(float);
  const std::string trunc_wire = full_wire.substr(0, cut_len);

  DecodedPodMessage trunc_dec;
  message::DecodePodPayload(trunc_wire.data(), trunc_wire.size(), &schema,
                            PodDecodeOptions{}, &trunc_dec);
  ASSERT_EQ(trunc_dec.status, PodDecodeStatus::kOk);
  EXPECT_TRUE(trunc_dec.payload_truncated);
  EXPECT_EQ(trunc_dec.current_values["seq"], "99");
  EXPECT_EQ(trunc_dec.current_values["point_count"], "64");
  EXPECT_EQ(trunc_dec.current_values["angle_min"], "-1.5000");
  EXPECT_EQ(trunc_dec.current_values["angle_max"], "+1.5000");
  // Array stats MUST NOT be computed on a truncated array!
  EXPECT_EQ(trunc_dec.current_values.count("ranges.min"), 0u);
  EXPECT_EQ(trunc_dec.current_values.count("ranges.max"), 0u);
  EXPECT_EQ(trunc_dec.current_values.count("ranges.mean"), 0u);

  bool saw_ranges_trunc = false;
  bool saw_intensities_trunc = false;
  for (const auto& r : trunc_dec.rows) {
    if (r.path == "ranges") {
      saw_ranges_trunc = r.truncated &&
                         (r.value.find("10/64") != std::string::npos);
    }
    if (r.path == "intensities") {
      saw_intensities_trunc = r.truncated &&
                              (r.value.find("0/64") != std::string::npos);
    }
  }
  EXPECT_TRUE(saw_ranges_trunc);
  EXPECT_TRUE(saw_intensities_trunc);

  // Complete buffer: stats ARE computed, and expanding `ranges` yields `[0]..`.
  std::unordered_set<std::string> expanded{"ranges"};
  PodDecodeOptions exp_opts;
  exp_opts.expanded_paths = &expanded;
  exp_opts.max_array_elements = 8;

  DecodedPodMessage full_dec;
  message::DecodePodPayload(full_wire.data(), full_wire.size(), &schema,
                            exp_opts, &full_dec);
  ASSERT_EQ(full_dec.status, PodDecodeStatus::kOk);
  EXPECT_FALSE(full_dec.payload_truncated);
  EXPECT_EQ(full_dec.current_values["ranges.min"], "0.500");
  EXPECT_EQ(full_dec.current_values["ranges.max"], "32.000");
  EXPECT_EQ(full_dec.current_values["ranges.mean"], "16.250");
  EXPECT_EQ(full_dec.current_values["ranges[0]"], "+0.5000");
  EXPECT_EQ(full_dec.current_values["ranges[7]"], "+4.0000");
  EXPECT_EQ(full_dec.current_values.count("ranges[8]"), 0u);  // Capped at 8.
}

// =============================================================================
// 7. P1 Features: Endian Swap, Changed-Field Highlight, Field Filter, ExtMem POD
// =============================================================================
TEST(PodSchemaTest, P1InteractiveFeaturesAndExternalMemoryPodCompat) {
  const auto pose_schema =
      message::BuildPodSchemaDesc<pod_test_types::NestedPosePod>();

  pod_test_types::NestedPosePod p1{};
  p1.seq = 1;
  std::snprintf(p1.frame_id, sizeof(p1.frame_id), "base_link");
  p1.position = {1.0f, 2.0f, 3.0f};
  p1.velocity = {0.1f, 0.2f, 0.3f};
  p1.wheel_rpm = {100, 101, 102, 103};
  p1.mode = pod_test_types::NavMode::kAuto;
  p1.status_flags = 1u | 4u;  // GPS_LOCK | CALIBRATED

  const std::string w1 = MakeFramedPod(p1);
  DecodedPodMessage d1;
  message::DecodePodPayload(w1.data(), w1.size(), &pose_schema,
                            PodDecodeOptions{}, &d1);
  ASSERT_EQ(d1.status, PodDecodeStatus::kOk);
  EXPECT_EQ(d1.current_values["frame_id"], "\"base_link\"");
  EXPECT_EQ(d1.current_values["mode"], "AUTO (2)");
  EXPECT_EQ(d1.current_values["status_flags"],
            "0x00000005 (GPS_LOCK | CALIBRATED)");

  // Frame 2: only `seq` and `position.x` change -> verify changed flags!
  pod_test_types::NestedPosePod p2 = p1;
  p2.seq = 2;
  p2.position.x = 1.5f;
  const std::string w2 = MakeFramedPod(p2);

  PodDecodeOptions diff_opts;
  diff_opts.prev_values = &d1.current_values;
  DecodedPodMessage d2;
  message::DecodePodPayload(w2.data(), w2.size(), &pose_schema, diff_opts, &d2);
  ASSERT_EQ(d2.status, PodDecodeStatus::kOk);

  std::unordered_map<std::string, bool> changed_map;
  for (const auto& r : d2.rows) {
    changed_map[r.path] = r.changed;
  }
  EXPECT_TRUE(changed_map["seq"]);
  EXPECT_TRUE(changed_map["position.x"]);
  EXPECT_FALSE(changed_map["position.y"]);
  EXPECT_FALSE(changed_map["frame_id"]);
  EXPECT_FALSE(changed_map["mode"]);

  // Field search filter: "velocity" keeps velocity struct + its x/y/z children.
  PodDecodeOptions filter_opts;
  filter_opts.field_filter = "velocity";
  DecodedPodMessage df;
  message::DecodePodPayload(w2.data(), w2.size(), &pose_schema, filter_opts,
                            &df);
  ASSERT_EQ(df.status, PodDecodeStatus::kOk);
  ASSERT_EQ(df.rows.size(), 4u);  // velocity header + x + y + z
  EXPECT_EQ(df.rows[0].path, "velocity");
  EXPECT_EQ(df.rows[1].path, "velocity.x");

  // Big-endian wire payload decoded on little-endian host.
  const auto imu_schema = message::BuildPodSchemaDesc<pod_test_types::ImuPod>();
  pod_test_types::ImuPod imu{};
  imu.seq = 0x12345678u;
  std::string be_wire = MakeFramedPod(imu);
  PodWireHeader hdr{};
  std::memcpy(&hdr, be_wire.data(), sizeof(hdr));
  hdr.flags = message::kPodFlagBigEndian;
  std::memcpy(be_wire.data(), &hdr, sizeof(hdr));
  // Byte-swap `seq` in the payload so BE wire represents 0x12345678.
  uint8_t* seq_ptr = reinterpret_cast<uint8_t*>(be_wire.data()) +
                     hdr.payload_offset + offsetof(pod_test_types::ImuPod, seq);
  seq_ptr[0] = 0x12;
  seq_ptr[1] = 0x34;
  seq_ptr[2] = 0x56;
  seq_ptr[3] = 0x78;
  DecodedPodMessage be_dec;
  message::DecodePodPayload(be_wire.data(), be_wire.size(), &imu_schema,
                            PodDecodeOptions{}, &be_dec);
  ASSERT_EQ(be_dec.status, PodDecodeStatus::kOk);
  EXPECT_FALSE(be_dec.wire_little_endian);
  EXPECT_EQ(be_dec.current_values["seq"], std::to_string(0x12345678u));

  // True big-endian wire header (all header fields AND payload in big-endian).
  std::string true_be_wire = be_wire;
  PodWireHeader swapped_hdr{};
  std::memcpy(&swapped_hdr, true_be_wire.data(), sizeof(swapped_hdr));
  auto bswap16 = [](uint16_t v) -> uint16_t {
    return static_cast<uint16_t>((v >> 8) | (v << 8));
  };
  auto bswap32 = [](uint32_t v) -> uint32_t {
    return ((v & 0x000000FFu) << 24) | ((v & 0x0000FF00u) << 8) |
           ((v & 0x00FF0000u) >> 8) | ((v & 0xFF000000u) >> 24);
  };
  auto bswap64 = [](uint64_t v) -> uint64_t {
    return ((v & 0x00000000000000FFull) << 56) |
           ((v & 0x000000000000FF00ull) << 40) |
           ((v & 0x0000000000FF0000ull) << 24) |
           ((v & 0x00000000FF000000ull) << 8) |
           ((v & 0x000000FF00000000ull) >> 8) |
           ((v & 0x0000FF0000000000ull) >> 24) |
           ((v & 0x00FF000000000000ull) >> 40) |
           ((v & 0xFF00000000000000ull) >> 56);
  };
  swapped_hdr.magic = bswap32(swapped_hdr.magic);
  swapped_hdr.version = bswap32(swapped_hdr.version);
  swapped_hdr.type_hash = bswap64(swapped_hdr.type_hash);
  swapped_hdr.payload_size = bswap32(swapped_hdr.payload_size);
  swapped_hdr.payload_offset = bswap16(swapped_hdr.payload_offset);
  swapped_hdr.flags = bswap16(swapped_hdr.flags);
  swapped_hdr.reserved = bswap64(swapped_hdr.reserved);
  std::memcpy(true_be_wire.data(), &swapped_hdr, sizeof(swapped_hdr));
  DecodedPodMessage true_be_dec;
  message::DecodePodPayload(true_be_wire.data(), true_be_wire.size(),
                            &imu_schema, PodDecodeOptions{}, &true_be_dec);
  ASSERT_EQ(true_be_dec.status, PodDecodeStatus::kOk);
  EXPECT_FALSE(true_be_dec.wire_little_endian);
  EXPECT_TRUE(true_be_dec.layout_verified);
  EXPECT_EQ(true_be_dec.current_values["seq"], std::to_string(0x12345678u));

  // Long char[256] buffer: short NUL-terminated string must NOT get "...";
  // >128-char non-NUL string MUST get "...".
  const auto char_schema =
      message::BuildPodSchemaDesc<pod_test_types::LongCharBufPod>();
  pod_test_types::LongCharBufPod cbuf{};
  std::snprintf(cbuf.short_str, sizeof(cbuf.short_str), "base_link");
  std::memset(cbuf.long_str, 'A', sizeof(cbuf.long_str));
  const std::string cwire = MakeFramedPod(cbuf);
  DecodedPodMessage cdec;
  message::DecodePodPayload(cwire.data(), cwire.size(), &char_schema,
                            PodDecodeOptions{}, &cdec);
  ASSERT_EQ(cdec.status, PodDecodeStatus::kOk);
  EXPECT_EQ(cdec.current_values["short_str"], "\"base_link\"");
  EXPECT_EQ(cdec.current_values["long_str"],
            "\"" + std::string(128, 'A') + "...\"");

  // Signed negative hex masking (`int8_t(-1)` -> "0xff"), overflow-safe double
  // array mean (`1e308`), expanded struct-array field search, and header-only
  // truncation (`size < payload_offset`).
  const auto edge_schema =
      message::BuildPodSchemaDesc<pod_test_types::EdgeDecodePod>();
  pod_test_types::EdgeDecodePod ep{};
  ep.signed_hex = -1;
  for (int i = 0; i < 8; ++i) ep.huge_vals[i] = 1e308;
  ep.points[0] = {1.0f, 2.0f, 3.0f};
  ep.points[1] = {4.0f, 5.0f, 6.0f};
  const std::string ewire = MakeFramedPod(ep);
  std::unordered_set<std::string> exp_pts{"points"};
  PodDecodeOptions eopts;
  eopts.expanded_paths = &exp_pts;
  DecodedPodMessage edec;
  message::DecodePodPayload(ewire.data(), ewire.size(), &edge_schema, eopts,
                            &edec);
  ASSERT_EQ(edec.status, PodDecodeStatus::kOk);
  EXPECT_EQ(edec.current_values["signed_hex"], "0xff");
  EXPECT_NE(edec.current_values["huge_vals.mean"], "+Inf");
  EXPECT_NE(edec.current_values["huge_vals.mean"], "NaN");

  // Field search inside expanded struct array keeps only matching child (`z`).
  eopts.field_filter = "z";
  message::DecodePodPayload(ewire.data(), ewire.size(), &edge_schema, eopts,
                            &edec);
  ASSERT_EQ(edec.status, PodDecodeStatus::kOk);
  EXPECT_EQ(edec.current_values.count("points[0].z"), 1u);
  EXPECT_EQ(edec.current_values.count("points[0].x"), 0u);

  // Truncated before payload_offset (size == 32, payload_offset == 64) -> safe!
  PodWireHeader hdr64{};
  std::memcpy(&hdr64, ewire.data(), sizeof(hdr64));
  hdr64.payload_offset = 64;
  std::string hdr_only(sizeof(PodWireHeader), '\0');
  std::memcpy(hdr_only.data(), &hdr64, sizeof(hdr64));
  message::DecodePodPayload(hdr_only.data(), hdr_only.size(), &edge_schema,
                            PodDecodeOptions{}, &edec);
  ASSERT_EQ(edec.status, PodDecodeStatus::kOk);
  EXPECT_TRUE(edec.payload_truncated);
  EXPECT_EQ(edec.available_payload_bytes, 0u);

  // Symlink in Tier 2 cache dir must be refused via O_NOFOLLOW.
  {
    ScopedTempDir sym_dir("symlink");
    ScopedEnvVar sym_env("CYBER_POD_SCHEMA_DIR", sym_dir.str());
    const std::string target_file = sym_dir.str() + "/real.json";
    std::string js;
    ASSERT_TRUE(message::SerializePodSchemaJson(edge_schema, &js));
    {
      FILE* fp = std::fopen(target_file.c_str(), "wb");
      ASSERT_NE(fp, nullptr);
      ASSERT_EQ(std::fwrite(js.data(), 1, js.size(), fp), js.size());
      std::fclose(fp);
    }
    const std::string link_path =
        sym_dir.str() + "/" + message::FormatPodHexU64(edge_schema.type_hash) +
        "_" + message::FormatPodHexU64(edge_schema.layout_hash) + ".json";
    ASSERT_EQ(::symlink(target_file.c_str(), link_path.c_str()), 0);
    PodSchemaRegistry::Instance()->ClearForTest();
    const auto sym_res = PodSchemaRegistry::Instance()->LookupLocalFile(
        edge_schema.type_hash, edge_schema.layout_hash, edge_schema.version,
        edge_schema.size);
    EXPECT_EQ(sym_res.status, PodSchemaLookupStatus::kNotFound);
  }

  // POD1-framed ExternalMemoryDescriptor (256 B with alignas(64)) must be
  // recognized by TryDecodeExternalMemoryDescriptor AND by Monitor engine.
  ExternalMemoryDescriptor ext{};
  ext.kind = static_cast<uint32_t>(ExternalMemoryKind::kDmaBufFd);
  ext.format = static_cast<uint32_t>(PixelOrTensorFormat::kNv12);
  ext.width = 1920;
  ext.height = 1080;
  ext.num_planes = 2;
  ext.flags = message::kExternalMemoryFlagReadOnly |
              message::kExternalMemoryFlagNeedsDmaSync;
  ext.byte_size = 3110400;
  ext.fd_token = 999;
  ext.producer_pid = 4321;
  const std::string ext_wire = MakeFramedPod(ext);
  EXPECT_GT(ext_wire.size(), sizeof(ExternalMemoryDescriptor));

  ExternalMemoryDescriptor decoded_ext{};
  ASSERT_TRUE(tools::TryDecodeExternalMemoryDescriptor(ext_wire, &decoded_ext));
  EXPECT_EQ(decoded_ext.width, 1920u);
  EXPECT_EQ(decoded_ext.fd_token, 999u);

  const auto ext_schema =
      message::BuildPodSchemaDesc<ExternalMemoryDescriptor>();
  DecodedPodMessage ext_pod_dec;
  message::DecodePodPayload(ext_wire.data(), ext_wire.size(), &ext_schema,
                            PodDecodeOptions{}, &ext_pod_dec);
  ASSERT_EQ(ext_pod_dec.status, PodDecodeStatus::kOk);
  EXPECT_EQ(ext_pod_dec.current_values["kind"], "DMA_BUF_FD (1)");
  EXPECT_EQ(ext_pod_dec.current_values["format"], "NV12 (1)");
  EXPECT_EQ(ext_pod_dec.current_values["flags"],
            "0x00000003 (READ_ONLY | NEEDS_DMA_SYNC)");
}

// =============================================================================
// 8. Unconditional Tier 3 Sharded RPC Auto-Discovery (Publisher -> Monitor)
//    Verifies `/cyber/pod_schema/v1/<type_hash_hex>` end-to-end even without
//    native zenoh-c, including async fetch, caching, and negative cooldown.
// =============================================================================
class MockRpcSchemaBackend : public transport::ITransportBackend {
 public:
  std::string Name() const override { return "mock_rpc_schema"; }
  bool Init(const std::string& = "") override { return true; }
  void Shutdown() override {
    std::lock_guard<std::mutex> lk(mtx_);
    services_.clear();
  }
  bool Publish(const std::string&, const void*, size_t,
               const transport::MessageInfo&) override {
    return true;
  }
  bool Subscribe(const std::string&, transport::RawMessageCallback) override {
    return true;
  }
  void Unsubscribe(const std::string&) override {}

  bool SupportsRpc() const override { return true; }
  bool RegisterService(const std::string& service_name,
                       transport::RpcRequestHandler handler) override {
    std::lock_guard<std::mutex> lk(mtx_);
    if (!fail_next_register_substr_.empty() &&
        service_name.find(fail_next_register_substr_) != std::string::npos) {
      fail_next_register_substr_.clear();
      return false;
    }
    if (!throw_next_register_substr_.empty() &&
        service_name.find(throw_next_register_substr_) != std::string::npos) {
      throw_next_register_substr_.clear();
      throw std::runtime_error("injected RegisterService failure");
    }
    if (services_.count(service_name) != 0) return false;
    services_[service_name] = std::move(handler);
    return true;
  }
  void UnregisterService(const std::string& service_name) override {
    std::lock_guard<std::mutex> lk(mtx_);
    services_.erase(service_name);
  }
  bool CallService(const std::string& service_name, const void* req_data,
                   size_t req_size, uint64_t /*timeout_ms*/,
                   std::string* out_resp) override {
    transport::RpcRequestHandler h;
    std::chrono::milliseconds delay{0};
    bool found = false;
    {
      std::lock_guard<std::mutex> lk(mtx_);
      call_count_++;
      delay = call_delay_;
      auto it = services_.find(service_name);
      if (it != services_.end()) {
        h = it->second;
        found = true;
      }
    }
    if (delay.count() > 0) std::this_thread::sleep_for(delay);
    if (!found) return false;
    return h(req_data, req_size, out_resp);
  }
  size_t CallCount() const {
    std::lock_guard<std::mutex> lk(mtx_);
    return call_count_;
  }
  size_t ServiceCount() const {
    std::lock_guard<std::mutex> lk(mtx_);
    return services_.size();
  }
  void FailNextRegister(const std::string& name_substr) {
    std::lock_guard<std::mutex> lk(mtx_);
    fail_next_register_substr_ = name_substr;
  }
  void ThrowNextRegister(const std::string& name_substr) {
    std::lock_guard<std::mutex> lk(mtx_);
    throw_next_register_substr_ = name_substr;
  }
  void SetCallDelay(std::chrono::milliseconds delay) {
    std::lock_guard<std::mutex> lk(mtx_);
    call_delay_ = delay;
  }
  bool HasService(const std::string& service_name) const {
    std::lock_guard<std::mutex> lk(mtx_);
    return services_.count(service_name) != 0;
  }

 private:
  mutable std::mutex mtx_;
  std::unordered_map<std::string, transport::RpcRequestHandler> services_;
  size_t call_count_ = 0;
  std::string fail_next_register_substr_;
  std::string throw_next_register_substr_;
  std::chrono::milliseconds call_delay_{0};
};

TEST(PodSchemaTest, Tier3ShardedRpcAutoDiscoveryAndMonitorAsyncFetch) {
  ScopedEnvVar disable_local("CYBER_POD_SCHEMA_DIR", "");
  PodSchemaRegistry::Instance()->ClearForTest();

  auto rpc_be = std::make_shared<MockRpcSchemaBackend>();
  const auto imu_schema = message::BuildPodSchemaDesc<pod_test_types::ImuPod>();
  std::string imu_json;
  ASSERT_TRUE(message::SerializePodSchemaJson(imu_schema, &imu_json));

  // Simulate remote publisher serving `/cyber/pod_schema/v1/<type_hash_hex>`
  // while Monitor's local Tier 1 & Tier 2 registries are completely empty!
  const std::string svc_key =
      PodSchemaRegistry::ServiceNameForTypeHash(imu_schema.type_hash);
  ASSERT_TRUE(rpc_be->RegisterService(
      svc_key, [imu_json](const void*, size_t, std::string* out) -> bool {
        *out = imu_json;
        return true;
      }));

  // Also verify publisher-side deduplication on ServeOnBackend for another type.
  const auto pose_schema =
      message::BuildPodSchemaDesc<pod_test_types::NestedPosePod>();
  ASSERT_TRUE(PodSchemaRegistry::Instance()->Register(pose_schema, false));
  EXPECT_TRUE(
      PodSchemaRegistry::Instance()->ServeOnBackend(rpc_be, pose_schema.type_hash));
  EXPECT_TRUE(
      PodSchemaRegistry::Instance()->ServeOnBackend(rpc_be, pose_schema.type_hash));
  // imu type-level + pose legacy type-level + pose exact layout service.
  EXPECT_EQ(rpc_be->ServiceCount(), 3u);

  V11MonitorEngine engine;
  engine.SetSchemaRpcBackend(rpc_be);

  pod_test_types::ImuPod sample{};
  sample.timestamp_ns = 9876543210ULL;
  sample.seq = 77;
  sample.flags = 0x00000003u;
  sample.ax = 0.25f;
  sample.ay = -0.5f;
  sample.az = 9.8f;
  engine.InjectMessageForTest("/imu/rpc_test", MakeFramedPod(sample));

  ChannelSnapshot snap;
  ASSERT_TRUE(engine.BuildChannelDetail("/imu/rpc_test", &snap));
  EXPECT_EQ(snap.payload_kind, PayloadKind::kPod);

  DecodedPodMessage decoded;
  PodDecodeOptions opts;
  const auto deadline =
      std::chrono::steady_clock::now() + std::chrono::seconds(3);
  while (std::chrono::steady_clock::now() < deadline) {
    engine.DecodePodDetail(snap, opts, &decoded);
    if (decoded.status == PodDecodeStatus::kOk) break;
    std::this_thread::sleep_for(std::chrono::milliseconds(15));
  }

  ASSERT_EQ(decoded.status, PodDecodeStatus::kOk) << decoded.status_detail;
  EXPECT_EQ(decoded.type_name, "pod_test_types::ImuPod");
  EXPECT_TRUE(decoded.layout_verified);
  EXPECT_EQ(decoded.current_values["timestamp_ns"], "9876543210");
  EXPECT_EQ(decoded.current_values["seq"], "77");
  EXPECT_EQ(decoded.current_values["flags"], "0x00000003");
  EXPECT_EQ(decoded.current_values["ax"], "+0.2500");
  // One exact-layout probe (absent in legacy mock) + one legacy type query.
  EXPECT_EQ(rpc_be->CallCount(), 2u);

  // Subsequent decodes hit Tier 1 cache with ZERO additional RPC calls!
  engine.DecodePodDetail(snap, opts, &decoded);
  EXPECT_EQ(decoded.status, PodDecodeStatus::kOk);
  EXPECT_EQ(rpc_be->CallCount(), 2u);

  // Unresolved conflict must trigger at most 1 remote lookup and then stay in
  // 2s negative-cache cooldown (never spamming RPC on subsequent TUI frames).
  std::string bad_wire = MakeFramedPod(sample);
  PodWireHeader bad_hdr{};
  std::memcpy(&bad_hdr, bad_wire.data(), sizeof(bad_hdr));
  bad_hdr.reserved = PodMessageTraits<pod_test_types::ImuPodSwapped>::kLayoutHash;
  std::memcpy(bad_wire.data(), &bad_hdr, sizeof(bad_hdr));
  engine.InjectMessageForTest("/imu/rpc_conflict", bad_wire);
  ChannelSnapshot bad_snap;
  ASSERT_TRUE(engine.BuildChannelDetail("/imu/rpc_conflict", &bad_snap));
  for (int i = 0; i < 10; ++i) {
    engine.DecodePodDetail(bad_snap, opts, &decoded);
    EXPECT_EQ(decoded.status, PodDecodeStatus::kLayoutConflict);
    std::this_thread::sleep_for(std::chrono::milliseconds(15));
  }
  // Initial exact+legacy (2) + conflict exact+legacy (2), then cooldown.
  EXPECT_EQ(rpc_be->CallCount(), 4u);

  // Tampered remote schema (layout_hash does not match its own fields) must
  // surface a layout conflict from QueryRemote without poisoning Tier 1 cache.
  auto tampered_schema =
      message::BuildPodSchemaDesc<pod_test_types::LaserScanPod>();
  const uint64_t tampered_computed_layout =
      message::ComputePodSchemaLayoutHash(tampered_schema);
  tampered_schema.layout_hash ^= 0x12345678ULL;  // Lie about layout_hash!
  ASSERT_NE(tampered_schema.layout_hash, tampered_computed_layout);
  std::string tampered_json;
  ASSERT_TRUE(message::SerializePodSchemaJson(tampered_schema, &tampered_json));
  ASSERT_TRUE(rpc_be->RegisterService(
      PodSchemaRegistry::ServiceNameForTypeHash(tampered_schema.type_hash),
      [tampered_json](const void*, size_t, std::string* out) -> bool {
        *out = tampered_json;
        return true;
      }));
  const auto tampered_res = PodSchemaRegistry::Instance()->QueryRemote(
      rpc_be, tampered_schema.type_hash, tampered_schema.layout_hash,
      tampered_schema.version, tampered_schema.size, 200);
  EXPECT_EQ(tampered_res.status, PodSchemaLookupStatus::kConflict);
  EXPECT_NE(tampered_res.conflict_detail.find("layout"), std::string::npos)
      << tampered_res.conflict_detail;
  EXPECT_FALSE(tampered_res.conflict_detail.empty());
  EXPECT_EQ(PodSchemaRegistry::Instance()
                ->LookupInMemory(tampered_schema.type_hash,
                                 tampered_schema.layout_hash,
                                 tampered_schema.version,
                                 tampered_schema.size)
                .status,
            PodSchemaLookupStatus::kNotFound);
  EXPECT_EQ(PodSchemaRegistry::Instance()
                ->LookupInMemory(tampered_schema.type_hash,
                                 tampered_computed_layout,
                                 tampered_schema.version,
                                 tampered_schema.size)
                .status,
            PodSchemaLookupStatus::kNotFound);

  // CacheRemote must NEVER overwrite an already-registered local schema.
  auto poison = imu_schema;
  poison.name = "POISONED_NAME";
  EXPECT_TRUE(PodSchemaRegistry::Instance()->CacheRemote(poison));
  const auto check_mem = PodSchemaRegistry::Instance()->LookupInMemory(
      imu_schema.type_hash, imu_schema.layout_hash, imu_schema.version,
      imu_schema.size);
  ASSERT_EQ(check_mem.status, PodSchemaLookupStatus::kFound);
  EXPECT_EQ(check_mem.schema.name, "pod_test_types::ImuPod");

  engine.Shutdown();
  PodSchemaRegistry::Instance()->ClearForTest();
  rpc_be->Shutdown();
}

// =============================================================================
// 9. Async Tier 2 Local Cache Conflict Must Surface kLayoutConflict (not NotFound)
// =============================================================================
TEST(PodSchemaTest, AsyncLocalCacheConflictReportedAndRecoversOnExactSchema) {
  ScopedTempDir tmp("async_conflict");
  ScopedEnvVar env_dir("CYBER_POD_SCHEMA_DIR", tmp.str());
  auto* reg = PodSchemaRegistry::Instance();
  reg->ClearForTest();

  const auto imu_schema = message::BuildPodSchemaDesc<pod_test_types::ImuPod>();
  auto stale_schema = imu_schema;
  ASSERT_NE(stale_schema.FindField("ax"), nullptr);
  ASSERT_NE(stale_schema.FindField("ay"), nullptr);
  std::swap(stale_schema.FindField("ax")->offset,
            stale_schema.FindField("ay")->offset);
  stale_schema.layout_hash = message::ComputePodSchemaLayoutHash(stale_schema);
  ASSERT_NE(stale_schema.layout_hash, imu_schema.layout_hash);

  ASSERT_TRUE(reg->Register(stale_schema, /*persist_local=*/true));
  reg->ClearForTest();
  const std::string stale_exact =
      tmp.str() + "/" + message::FormatPodHexU64(imu_schema.type_hash) + "_" +
      message::FormatPodHexU64(stale_schema.layout_hash) + ".json";
  std::error_code ec;
  std::filesystem::remove(stale_exact, ec);
  EXPECT_FALSE(ec);
  const std::string latest_file =
      tmp.str() + "/" + message::FormatPodHexU64(imu_schema.type_hash) +
      "_latest.json";
  EXPECT_TRUE(std::filesystem::exists(latest_file));
  const std::string exact_current =
      tmp.str() + "/" + message::FormatPodHexU64(imu_schema.type_hash) + "_" +
      message::FormatPodHexU64(imu_schema.layout_hash) + ".json";
  EXPECT_FALSE(std::filesystem::exists(exact_current));

  const auto pre = reg->LookupLocalFile(
      imu_schema.type_hash, imu_schema.layout_hash, imu_schema.version,
      imu_schema.size);
  EXPECT_EQ(pre.status, PodSchemaLookupStatus::kConflict);
  EXPECT_EQ(reg->LookupInMemory(imu_schema.type_hash, imu_schema.layout_hash,
                                imu_schema.version, imu_schema.size)
                .status,
            PodSchemaLookupStatus::kNotFound);

  V11MonitorEngine engine;
  pod_test_types::ImuPod sample{};
  sample.seq = 77;
  sample.ax = 1.5f;
  engine.InjectMessageForTest("/imu/local_conflict", MakeFramedPod(sample));
  ChannelSnapshot snap;
  ASSERT_TRUE(engine.BuildChannelDetail("/imu/local_conflict", &snap));
  EXPECT_EQ(snap.payload_kind, PayloadKind::kPod);

  DecodedPodMessage decoded;
  PodDecodeOptions opts;
  const auto deadline =
      std::chrono::steady_clock::now() + std::chrono::seconds(3);
  while (std::chrono::steady_clock::now() < deadline) {
    engine.DecodePodDetail(snap, opts, &decoded);
    if (decoded.status == PodDecodeStatus::kLayoutConflict) break;
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
  ASSERT_EQ(decoded.status, PodDecodeStatus::kLayoutConflict)
      << decoded.status_detail;
  EXPECT_NE(decoded.status_detail.find("layout"), std::string::npos)
      << decoded.status_detail;
  EXPECT_EQ(decoded.status_detail.find("not found"), std::string::npos)
      << decoded.status_detail;

  ASSERT_TRUE(reg->Register(imu_schema, /*persist_local=*/false));
  engine.DecodePodDetail(snap, opts, &decoded);
  EXPECT_EQ(decoded.status, PodDecodeStatus::kOk) << decoded.status_detail;
  EXPECT_TRUE(decoded.layout_verified);
  EXPECT_EQ(decoded.current_values["seq"], "77");

  engine.Shutdown();
  reg->ClearForTest();
}

// =============================================================================
// 10. Async Tier 3 Mock RPC Conflict Must Surface kLayoutConflict (not NotFound)
// =============================================================================
TEST(PodSchemaTest, AsyncRpcConflictReportedAndRecoversOnExactSchema) {
  ScopedEnvVar disable_local("CYBER_POD_SCHEMA_DIR", "");
  auto* reg = PodSchemaRegistry::Instance();
  reg->ClearForTest();

  auto rpc_be = std::make_shared<MockRpcSchemaBackend>();
  const auto imu_schema = message::BuildPodSchemaDesc<pod_test_types::ImuPod>();
  auto stale_schema = imu_schema;
  ASSERT_NE(stale_schema.FindField("ax"), nullptr);
  ASSERT_NE(stale_schema.FindField("ay"), nullptr);
  std::swap(stale_schema.FindField("ax")->offset,
            stale_schema.FindField("ay")->offset);
  stale_schema.layout_hash = message::ComputePodSchemaLayoutHash(stale_schema);
  ASSERT_NE(stale_schema.layout_hash, imu_schema.layout_hash);
  std::string stale_json;
  ASSERT_TRUE(message::SerializePodSchemaJson(stale_schema, &stale_json));
  ASSERT_TRUE(rpc_be->RegisterService(
      PodSchemaRegistry::ServiceNameForTypeHash(imu_schema.type_hash),
      [stale_json](const void*, size_t, std::string* out) -> bool {
        *out = stale_json;
        return true;
      }));
  EXPECT_EQ(reg->LookupInMemory(imu_schema.type_hash, imu_schema.layout_hash,
                                imu_schema.version, imu_schema.size)
                .status,
            PodSchemaLookupStatus::kNotFound);

  V11MonitorEngine engine;
  engine.SetSchemaRpcBackend(rpc_be);
  pod_test_types::ImuPod sample{};
  sample.seq = 88;
  sample.ay = -0.5f;
  engine.InjectMessageForTest("/imu/rpc_conflict_async", MakeFramedPod(sample));
  ChannelSnapshot snap;
  ASSERT_TRUE(engine.BuildChannelDetail("/imu/rpc_conflict_async", &snap));
  EXPECT_EQ(snap.payload_kind, PayloadKind::kPod);

  DecodedPodMessage decoded;
  PodDecodeOptions opts;
  const auto deadline =
      std::chrono::steady_clock::now() + std::chrono::seconds(3);
  while (std::chrono::steady_clock::now() < deadline) {
    engine.DecodePodDetail(snap, opts, &decoded);
    if (decoded.status == PodDecodeStatus::kLayoutConflict) break;
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
  ASSERT_EQ(decoded.status, PodDecodeStatus::kLayoutConflict)
      << decoded.status_detail;
  EXPECT_NE(decoded.status_detail.find("layout"), std::string::npos)
      << decoded.status_detail;
  EXPECT_EQ(decoded.status_detail.find("not found"), std::string::npos)
      << decoded.status_detail;
  EXPECT_GE(rpc_be->CallCount(), 1u);

  ASSERT_TRUE(reg->Register(imu_schema, /*persist_local=*/false));
  engine.DecodePodDetail(snap, opts, &decoded);
  EXPECT_EQ(decoded.status, PodDecodeStatus::kOk) << decoded.status_detail;
  EXPECT_TRUE(decoded.layout_verified);
  EXPECT_EQ(decoded.current_values["seq"], "88");

  engine.Shutdown();
  reg->ClearForTest();
  rpc_be->Shutdown();
}

// =============================================================================
// 11. Exact Layout Routing, Legacy Fallback, Opaque Guard and Restart Rebuild
// =============================================================================
TEST(PodSchemaTest, Tier3ExactLayoutRoutingAndLegacyFallback) {
  ScopedEnvVar disable_local("CYBER_POD_SCHEMA_DIR", "");
  auto* reg = PodSchemaRegistry::Instance();
  reg->ClearForTest();

  auto rpc_be = std::make_shared<MockRpcSchemaBackend>();
  ASSERT_TRUE(rpc_be->Init());

  // Unregistered types and remote-cached-only types must never be served.
  const auto unreg = message::BuildPodSchemaDesc<pod_test_types::LaserScanPod>();
  EXPECT_FALSE(reg->ServeOnBackend(rpc_be, unreg.type_hash));
  EXPECT_TRUE(reg->CacheRemote(unreg));
  EXPECT_FALSE(reg->ServeOnBackend(rpc_be, unreg.type_hash));
  EXPECT_EQ(rpc_be->ServiceCount(), 0u);

  // Two distinct layouts sharing one type_hash (same POD name/version/shape).
  const auto layout_a = message::BuildPodSchemaDesc<pod_test_types::ImuPod>();
  auto layout_b = layout_a;
  std::swap(layout_b.FindField("ax")->offset, layout_b.FindField("ay")->offset);
  layout_b.layout_hash = message::ComputePodSchemaLayoutHash(layout_b);
  ASSERT_NE(layout_a.layout_hash, layout_b.layout_hash);
  ASSERT_EQ(layout_a.type_hash, layout_b.type_hash);
  ASSERT_TRUE(reg->Register(layout_a, false));
  ASSERT_TRUE(reg->Register(layout_b, false));
  EXPECT_TRUE(reg->ServeOnBackend(rpc_be, layout_a.type_hash));
  // Legacy type-level + one exact service per distinct layout.
  EXPECT_EQ(rpc_be->ServiceCount(), 3u);
  EXPECT_NE(PodSchemaRegistry::ServiceNameForTypeAndLayoutHash(
                layout_a.type_hash, layout_a.layout_hash),
            PodSchemaRegistry::ServiceNameForTypeAndLayoutHash(
                layout_b.type_hash, layout_b.layout_hash));

  auto res_a = reg->QueryRemote(rpc_be, layout_a.type_hash,
                                layout_a.layout_hash, layout_a.version,
                                layout_a.size, 200);
  EXPECT_EQ(res_a.status, PodSchemaLookupStatus::kFound);
  EXPECT_EQ(res_a.schema.layout_hash, layout_a.layout_hash);
  EXPECT_EQ(res_a.schema.FindField("ax")->offset,
            layout_a.FindField("ax")->offset);
  auto res_b = reg->QueryRemote(rpc_be, layout_b.type_hash,
                                layout_b.layout_hash, layout_b.version,
                                layout_b.size, 200);
  EXPECT_EQ(res_b.status, PodSchemaLookupStatus::kFound);
  EXPECT_EQ(res_b.schema.layout_hash, layout_b.layout_hash);
  EXPECT_EQ(res_b.schema.FindField("ax")->offset,
            layout_b.FindField("ax")->offset);

  // Service handlers never substitute another local layout for a mismatched
  // layout-specific request.
  auto wrong_layout = layout_a.layout_hash ^ 0x1234ULL;
  auto wrong = reg->QueryRemote(rpc_be, layout_a.type_hash, wrong_layout,
                                layout_a.version, layout_a.size, 200);
  EXPECT_EQ(wrong.status, PodSchemaLookupStatus::kNotFound);

  // Opaque sentinel is never queried remotely.
  const size_t calls_before = rpc_be->CallCount();
  auto opaque = reg->QueryRemote(rpc_be, layout_a.type_hash,
                                 message::kPodOpaqueLayoutHash,
                                 layout_a.version, layout_a.size, 200);
  EXPECT_EQ(opaque.status, PodSchemaLookupStatus::kNotFound);
  EXPECT_EQ(rpc_be->CallCount(), calls_before);

  // Legacy-only publisher (type-level service, no exact layout key).
  reg->ClearForTest();
  ASSERT_EQ(rpc_be->ServiceCount(), 0u);
  std::string layout_a_json;
  ASSERT_TRUE(message::SerializePodSchemaJson(layout_a, &layout_a_json));
  ASSERT_TRUE(rpc_be->RegisterService(
      PodSchemaRegistry::ServiceNameForTypeHash(layout_a.type_hash),
      [layout_a_json](const void*, size_t, std::string* out) {
        *out = layout_a_json;
        return true;
      }));
  auto legacy_res = reg->QueryRemote(rpc_be, layout_a.type_hash,
                                     layout_a.layout_hash, layout_a.version,
                                     layout_a.size, 200);
  EXPECT_EQ(legacy_res.status, PodSchemaLookupStatus::kFound);
  EXPECT_EQ(legacy_res.schema.layout_hash, layout_a.layout_hash);
  EXPECT_GE(rpc_be->CallCount(), 2u);

  reg->ClearForTest();
  rpc_be->Shutdown();
}

TEST(PodSchemaTest, Tier3RestartRebuildsServicesOnSameBackend) {
  ScopedEnvVar disable_local("CYBER_POD_SCHEMA_DIR", "");
  auto* reg = PodSchemaRegistry::Instance();
  reg->ClearForTest();

  auto rpc_be = std::make_shared<MockRpcSchemaBackend>();
  ASSERT_TRUE(rpc_be->Init());
  const auto schema = message::BuildPodSchemaDesc<pod_test_types::ImuPod>();
  ASSERT_TRUE(reg->Register(schema, false));
  EXPECT_TRUE(reg->ServeOnBackend(rpc_be, schema.type_hash));
  auto first = reg->QueryRemote(rpc_be, schema.type_hash, schema.layout_hash,
                                schema.version, schema.size, 200);
  EXPECT_EQ(first.status, PodSchemaLookupStatus::kFound);
  const size_t services_before = rpc_be->ServiceCount();
  ASSERT_EQ(services_before, 2u);

  // Same backend object lifecycle restart clears backend queryables.
  rpc_be->Shutdown();
  EXPECT_EQ(rpc_be->ServiceCount(), 0u);
  ASSERT_TRUE(rpc_be->Init());
  EXPECT_TRUE(reg->ServeOnBackend(rpc_be, schema.type_hash));
  EXPECT_EQ(rpc_be->ServiceCount(), services_before);
  auto after_restart = reg->QueryRemote(
      rpc_be, schema.type_hash, schema.layout_hash, schema.version,
      schema.size, 200);
  EXPECT_EQ(after_restart.status, PodSchemaLookupStatus::kFound);

  // Failure rollback must leave registration retryable.
  reg->ClearForTest();
  ASSERT_TRUE(reg->Register(schema, false));
  rpc_be->FailNextRegister(
      PodSchemaRegistry::ServiceNameForTypeAndLayoutHash(schema.type_hash,
                                                         schema.layout_hash));
  EXPECT_FALSE(reg->ServeOnBackend(rpc_be, schema.type_hash));
  EXPECT_LT(rpc_be->ServiceCount(), services_before);
  EXPECT_TRUE(reg->ServeOnBackend(rpc_be, schema.type_hash));
  EXPECT_EQ(rpc_be->ServiceCount(), services_before);

  // Explicit unregister + re-serve also works and ClearForTest syncs backend.
  reg->UnregisterBackendServices(rpc_be->backend_id());
  EXPECT_EQ(rpc_be->ServiceCount(), 0u);
  EXPECT_TRUE(reg->ServeOnBackend(rpc_be, schema.type_hash));
  EXPECT_EQ(rpc_be->ServiceCount(), services_before);
  reg->ClearForTest();
  EXPECT_EQ(rpc_be->ServiceCount(), 0u);
  rpc_be->Shutdown();
}

TEST(PodSchemaTest, Tier3RegisterThrowRollsBackAndRetries) {
  ScopedEnvVar disable_local("CYBER_POD_SCHEMA_DIR", "");
  auto* reg = PodSchemaRegistry::Instance();
  reg->ClearForTest();

  auto rpc_be = std::make_shared<MockRpcSchemaBackend>();
  ASSERT_TRUE(rpc_be->Init());
  const auto schema = message::BuildPodSchemaDesc<pod_test_types::ImuPod>();
  const std::string exact_name =
      PodSchemaRegistry::ServiceNameForTypeAndLayoutHash(schema.type_hash,
                                                         schema.layout_hash);
  ASSERT_TRUE(reg->Register(schema, false));
  rpc_be->ThrowNextRegister(exact_name);
  EXPECT_FALSE(reg->ServeOnBackend(rpc_be, schema.type_hash));
  EXPECT_FALSE(rpc_be->HasService(exact_name));

  // Failed registration must release the in-progress slot so same-key retry,
  // query, and unregister all complete.
  EXPECT_TRUE(reg->ServeOnBackend(rpc_be, schema.type_hash));
  EXPECT_TRUE(rpc_be->HasService(exact_name));
  EXPECT_EQ(rpc_be->ServiceCount(), 2u);
  auto found = reg->QueryRemote(rpc_be, schema.type_hash, schema.layout_hash,
                                schema.version, schema.size, 200);
  EXPECT_EQ(found.status, PodSchemaLookupStatus::kFound);
  reg->UnregisterBackendServices(rpc_be->backend_id());
  EXPECT_EQ(rpc_be->ServiceCount(), 0u);

  rpc_be->ThrowNextRegister(exact_name);
  EXPECT_FALSE(reg->ServeOnBackend(rpc_be, schema.type_hash));
  reg->ClearForTest();
  EXPECT_EQ(rpc_be->ServiceCount(), 0u);
  rpc_be->Shutdown();
}

TEST(PodSchemaTest, Tier3ExpiredTokenPreservesForeignService) {
  ScopedEnvVar disable_local("CYBER_POD_SCHEMA_DIR", "");
  auto* reg = PodSchemaRegistry::Instance();
  reg->ClearForTest();

  auto rpc_be = std::make_shared<MockRpcSchemaBackend>();
  ASSERT_TRUE(rpc_be->Init());
  const auto schema = message::BuildPodSchemaDesc<pod_test_types::ImuPod>();
  const std::string legacy_name =
      PodSchemaRegistry::ServiceNameForTypeHash(schema.type_hash);
  const std::string exact_name =
      PodSchemaRegistry::ServiceNameForTypeAndLayoutHash(schema.type_hash,
                                                         schema.layout_hash);
  auto foreign = [](const void*, size_t, std::string* out) -> bool {
    if (out != nullptr) *out = "foreign";
    return true;
  };
  ASSERT_TRUE(reg->Register(schema, false));
  ASSERT_TRUE(reg->ServeOnBackend(rpc_be, schema.type_hash));

  // Expire the exact handler (equivalent to backend dropping it) and let
  // another owner claim the same service key.
  rpc_be->UnregisterService(exact_name);
  ASSERT_TRUE(rpc_be->RegisterService(exact_name, foreign));
  reg->UnregisterBackendServices(rpc_be->backend_id());
  EXPECT_TRUE(rpc_be->HasService(exact_name));
  EXPECT_FALSE(rpc_be->HasService(legacy_name));
  std::string resp;
  EXPECT_TRUE(rpc_be->CallService(exact_name, nullptr, 0, 10, &resp));
  EXPECT_EQ(resp, "foreign");

  // ClearForTest must likewise skip expired entries.
  rpc_be->UnregisterService(exact_name);
  ASSERT_TRUE(reg->ServeOnBackend(rpc_be, schema.type_hash));
  rpc_be->UnregisterService(exact_name);
  ASSERT_TRUE(rpc_be->RegisterService(exact_name, foreign));
  reg->ClearForTest();
  EXPECT_TRUE(rpc_be->HasService(exact_name));
  EXPECT_FALSE(rpc_be->HasService(legacy_name));
  EXPECT_EQ(reg->LookupInMemory(schema.type_hash, schema.layout_hash,
                                schema.version, schema.size)
                .status,
            PodSchemaLookupStatus::kNotFound);
  rpc_be->Shutdown();
}

TEST(PodSchemaTest, Tier3RejectsOpaqueSentinelAndHonorsQueryBudget) {
  ScopedEnvVar disable_local("CYBER_POD_SCHEMA_DIR", "");
  auto* reg = PodSchemaRegistry::Instance();
  reg->ClearForTest();

  auto schema = message::BuildPodSchemaDesc<pod_test_types::ImuPod>();
  std::string schema_json;
  ASSERT_TRUE(message::SerializePodSchemaJson(schema, &schema_json));
  auto forged = schema;
  forged.layout_hash = message::kPodOpaqueLayoutHash;
  std::string forged_json;
  EXPECT_FALSE(message::SerializePodSchemaJson(forged, &forged_json));
  message::PodSchemaDesc parsed;

  std::string opaque_json = schema_json;
  const std::string hash_key = "\"layout_hash\"";
  std::size_t key_pos = opaque_json.find(hash_key);
  ASSERT_NE(key_pos, std::string::npos);
  std::size_t quote_pos = opaque_json.find('"', key_pos + hash_key.size());
  ASSERT_NE(quote_pos, std::string::npos);
  std::size_t quote_end = opaque_json.find('"', quote_pos + 1);
  ASSERT_NE(quote_end, std::string::npos);
  opaque_json.replace(quote_pos + 1, quote_end - quote_pos - 1,
                      message::FormatPodHexU64(message::kPodOpaqueLayoutHash));
  EXPECT_FALSE(message::DeserializePodSchemaJson(opaque_json, &parsed));

  std::string empty_json = schema_json;
  const std::string fields_key = "\"fields\"";
  std::size_t fields_pos = empty_json.find(fields_key);
  ASSERT_NE(fields_pos, std::string::npos);
  std::size_t arr_begin = empty_json.find('[', fields_pos + fields_key.size());
  ASSERT_NE(arr_begin, std::string::npos);
  std::size_t arr_end = arr_begin;
  int depth = 0;
  bool in_string = false;
  for (; arr_end < empty_json.size(); ++arr_end) {
    char c = empty_json[arr_end];
    if (in_string) {
      if (c == '\\') {
        ++arr_end;
      } else if (c == '"') {
        in_string = false;
      }
      continue;
    }
    if (c == '"') {
      in_string = true;
    } else if (c == '[') {
      ++depth;
    } else if (c == ']' && --depth == 0) {
      break;
    }
  }
  ASSERT_LT(arr_end, empty_json.size());
  empty_json.replace(arr_begin, arr_end - arr_begin + 1, "[]");
  EXPECT_FALSE(message::DeserializePodSchemaJson(empty_json, &parsed));

  forged.fields.clear();
  EXPECT_FALSE(message::SerializePodSchemaJson(forged, &forged_json));
  EXPECT_FALSE(reg->Register(forged, false));
  EXPECT_FALSE(reg->CacheRemote(forged));

  auto rpc_be = std::make_shared<MockRpcSchemaBackend>();
  ASSERT_TRUE(rpc_be->Init());
  ASSERT_TRUE(reg->Register(schema, false));
  ASSERT_TRUE(reg->ServeOnBackend(rpc_be, schema.type_hash));
  rpc_be->UnregisterService(
      PodSchemaRegistry::ServiceNameForTypeAndLayoutHash(schema.type_hash,
                                                         schema.layout_hash));
  rpc_be->SetCallDelay(std::chrono::milliseconds(30));
  const size_t before = rpc_be->CallCount();
  auto slow = reg->QueryRemote(rpc_be, schema.type_hash, schema.layout_hash,
                               schema.version, schema.size, 20);
  EXPECT_EQ(slow.status, PodSchemaLookupStatus::kNotFound);
  EXPECT_EQ(rpc_be->CallCount(), before + 1u);

  rpc_be->SetCallDelay(std::chrono::milliseconds(0));
  rpc_be->Shutdown();
  reg->ClearForTest();
}

}  // namespace
}  // namespace cyber
}  // namespace apollo
