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

#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <functional>
#include <limits>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "cyber/ros_bridge/cdr_codec.h"
#include "cyber/ros_bridge/zenoh_ros2_bridge.h"

namespace apollo {
namespace cyber {
namespace ros_bridge {
namespace {

struct ScopeGuard {
  std::function<void()> fn;
  ~ScopeGuard() {
    if (fn) fn();
  }
};

TEST(CdrCodecTest, RmwZenohKeyExprFormatting) {
  EXPECT_EQ(MakeRmwZenohKeyExpr(0, "/odom", kDdsTypeOdometry, "RIHS01_abc"),
            "0/odom/nav_msgs::msg::dds_::Odometry_/RIHS01_abc");
  EXPECT_EQ(MakeRmwZenohKeyExpr(42, "///robot/scan/", kDdsTypeLaserScan),
            "42/robot/scan/sensor_msgs::msg::dds_::LaserScan_/"
            "TypeHashNotSupported");
  EXPECT_EQ(MakeRmwZenohKeyExpr(0, "/bad/*/topic", kDdsTypeTwist), "");
  EXPECT_EQ(MakeRmwZenohKeyExpr(0, "/", kDdsTypeTwist), "");
  EXPECT_EQ(MakeRmwZenohKeyExpr(0, "/odom", kDdsTypeOdometry, "bad/hash"), "");
  EXPECT_EQ(MakeRmwZenohKeyExpr(0, "/odom", kDdsTypeOdometry, "bad*hash"), "");
}

TEST(CdrCodecTest, LaserScanAndPointCloud2RoundTrip) {
  Ros2LaserScanView scan;
  scan.stamp = {1700000100, 123456789u};
  scan.frame_id = "laser_link";
  scan.angle_min = -1.57f;
  scan.angle_max = 1.57f;
  scan.angle_increment = 0.01f;
  scan.range_min = 0.1f;
  scan.range_max = 30.0f;
  scan.ranges = {1.0f, 2.5f, 4.0f};
  scan.intensities = {10.0f, 20.0f, 30.0f};

  auto bytes = EncodeLaserScanCdr(scan);
  ASSERT_GE(bytes.size(), 4u);
  EXPECT_EQ(bytes[0], 0x00);
  EXPECT_EQ(bytes[1], 0x01);

  Ros2LaserScanView decoded;
  ASSERT_TRUE(DecodeLaserScanCdr(bytes.data(), bytes.size(), &decoded));
  EXPECT_EQ(decoded.stamp.sec, scan.stamp.sec);
  EXPECT_EQ(decoded.stamp.nanosec, scan.stamp.nanosec);
  EXPECT_EQ(decoded.frame_id, scan.frame_id);
  EXPECT_EQ(decoded.ranges, scan.ranges);
  EXPECT_EQ(decoded.intensities, scan.intensities);

  // Truncated and bad encapsulation headers must fail cleanly.
  EXPECT_FALSE(DecodeLaserScanCdr(bytes.data(), 3, &decoded));
  auto bad = bytes;
  bad[1] = 0x00;  // CDR_BE unsupported
  EXPECT_FALSE(DecodeLaserScanCdr(bad.data(), bad.size(), &decoded));
  EXPECT_FALSE(DecodeLaserScanCdr(bytes.data(), bytes.size() - 5, &decoded));

  // Corrupt string trailing NUL must fail.
  auto bad_nul = bytes;
  // Header: 4B encap + 8B stamp + 4B str_len + "laser_link" (10B) + NUL at index 26
  ASSERT_GT(bad_nul.size(), 27u);
  bad_nul[26] = 'X';
  EXPECT_FALSE(DecodeLaserScanCdr(bad_nul.data(), bad_nul.size(), &decoded));

  // PointCloud2 XYZI CDR round-trip.
  Ros2PointCloud2View pc;
  pc.stamp = {1700000150, 99u};
  pc.frame_id = "lidar";
  pc.height = 1;
  pc.width = 2;
  pc.point_step = 16;
  pc.row_step = 32;
  pc.is_dense = true;
  pc.data.resize(32);
  const float pts[8] = {1.0f, 2.0f, 3.0f, 42.0f, -1.0f, 0.5f, 0.0f, 10.0f};
  std::memcpy(pc.data.data(), pts, sizeof(pts));

  auto pc_bytes = EncodePointCloud2Cdr(pc);
  Ros2PointCloud2View pc_dec;
  ASSERT_TRUE(DecodePointCloud2Cdr(pc_bytes.data(), pc_bytes.size(), &pc_dec));
  EXPECT_EQ(pc_dec.frame_id, "lidar");
  EXPECT_EQ(pc_dec.width, 2u);
  EXPECT_EQ(pc_dec.point_step, 16u);
  EXPECT_EQ(pc_dec.data, pc.data);
  EXPECT_TRUE(pc_dec.is_dense);
  EXPECT_FALSE(
      DecodePointCloud2Cdr(pc_bytes.data(), pc_bytes.size() - 2, &pc_dec));
}

TEST(CdrCodecTest, OdometryTwistAndTFRoundTrip) {
  Ros2OdometryView odom;
  odom.stamp = {1700000200, 500000000u};
  odom.frame_id = "odom";
  odom.child_frame_id = "base_link";
  odom.pos_x = 1.25;
  odom.pos_y = -2.5;
  odom.pos_z = 0.1;
  odom.qx = 0.0;
  odom.qy = 0.0;
  odom.qz = 0.70710678;
  odom.qw = 0.70710678;
  odom.vx = 0.8;
  odom.wz = -0.3;

  auto obytes = EncodeOdometryCdr(odom);
  Ros2OdometryView odec;
  ASSERT_TRUE(DecodeOdometryCdr(obytes.data(), obytes.size(), &odec));
  EXPECT_EQ(odec.frame_id, "odom");
  EXPECT_EQ(odec.child_frame_id, "base_link");
  EXPECT_DOUBLE_EQ(odec.pos_x, 1.25);
  EXPECT_DOUBLE_EQ(odec.pos_y, -2.5);
  EXPECT_DOUBLE_EQ(odec.vx, 0.8);
  EXPECT_DOUBLE_EQ(odec.wz, -0.3);

  Ros2TwistView tw{0.5, 0.0, 0.0, 0.0, 0.0, -0.25};
  auto tbytes = EncodeTwistCdr(tw);
  Ros2TwistView tdec;
  ASSERT_TRUE(DecodeTwistCdr(tbytes.data(), tbytes.size(), &tdec));
  EXPECT_DOUBLE_EQ(tdec.linear_x, 0.5);
  EXPECT_DOUBLE_EQ(tdec.angular_z, -0.25);

  Ros2TFMessageView tf;
  Ros2TransformView item;
  item.stamp = {1700000300, 42u};
  item.frame_id = "map";
  item.child_frame_id = "odom";
  item.tx = 3.0;
  item.ty = 4.0;
  item.qw = 1.0;
  tf.transforms.push_back(item);
  auto tfbytes = EncodeTFMessageCdr(tf);
  Ros2TFMessageView tfdec;
  ASSERT_TRUE(DecodeTFMessageCdr(tfbytes.data(), tfbytes.size(), &tfdec));
  ASSERT_EQ(tfdec.transforms.size(), 1u);
  EXPECT_EQ(tfdec.transforms[0].frame_id, "map");
  EXPECT_EQ(tfdec.transforms[0].child_frame_id, "odom");
  EXPECT_DOUBLE_EQ(tfdec.transforms[0].tx, 3.0);

  // Crafted huge TF count with small buffer must be rejected without huge alloc.
  const uint8_t bogus_tf[8] = {0x00, 0x01, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00};
  EXPECT_FALSE(DecodeTFMessageCdr(bogus_tf, sizeof(bogus_tf), &tfdec));
}

TEST(CdrCodecTest, InvalidBridgeInputsAndIdempotentStop) {
  ZenohRos2Bridge null_bridge(nullptr, 0);
  EXPECT_FALSE(null_bridge.AddLaserScanRosToCyber("/scan", "/apollo/scan"));
  EXPECT_FALSE(null_bridge.AddPointCloudCyberToRos("/apollo/pc", "/points"));
  EXPECT_FALSE(null_bridge.AddOdometryCyberToRos("/apollo/odom", "/odom"));
  EXPECT_FALSE(null_bridge.AddOdometryRosToCyber("/odom", "/apollo/odom"));
  EXPECT_FALSE(null_bridge.AddTFCyberToRos("/apollo/tf", "/tf"));
  EXPECT_FALSE(null_bridge.AddTwistRosToCyber("/cmd_vel", "/apollo/twist"));
  null_bridge.Stop();
  null_bridge.Stop();
}

#if defined(CYBER_ZENOH_PLUGIN_PATH) && defined(CYBER_ICEORYX2_PLUGIN_PATH)

class ZenohRos2BridgeLiveTest : public ::testing::Test {
 protected:
  void SetUp() override {
    auto* router = transport::HybridTransportRouter::Global();
    router->ClearRoutes();
    router->SetDefaultBackend("");
    transport::TransportRegistry::Instance()->UnloadAllPlugins();
  }

  void TearDown() override {
    auto* router = transport::HybridTransportRouter::Global();
    router->ClearRoutes();
    router->SetDefaultBackend("");
    transport::TransportRegistry::Instance()->UnloadAllPlugins();
  }
};

TEST_F(ZenohRos2BridgeLiveTest, EndToEndBidirectionalZeroDdsBridge) {
  auto* reg = transport::TransportRegistry::Instance();
  std::string iname, zname;
  ASSERT_TRUE(reg->LoadPlugin(CYBER_ICEORYX2_PLUGIN_PATH, &iname));
  ASSERT_TRUE(reg->LoadPlugin(CYBER_ZENOH_PLUGIN_PATH, &zname));
  auto iox = reg->GetBackend("iceoryx2");
  auto zen = reg->GetBackend("zenoh");
  ASSERT_NE(iox, nullptr);
  ASSERT_NE(zen, nullptr);
  ASSERT_TRUE(iox->Init("shm_hint=65536;buffer_size=32;wait_ms=2;spin_us=50"));
  ASSERT_TRUE(zen->Init("mode=peer;multicast=0;shm=0"));

  auto* router = transport::HybridTransportRouter::Global();
  router->AddRoute("/apollo/", "iceoryx2");

  // Heap-allocated callback state prevents stack UAF on ASSERT_* early exit.
  struct RxState {
    std::mutex mtx;
    std::atomic<int> pc_rx{0};
    std::atomic<int> pc_points{0};
    std::atomic<int> pc_ros_rx{0};
    std::atomic<int> twist_rx{0};
    std::atomic<int> odom_ros_rx{0};
    std::atomic<int> odom_cyber_rx{0};
    std::atomic<int> tf_rx{0};
    double rx_lin_x = 0.0;
    double rx_ang_z = 0.0;
    double odom_ros_x = 0.0;
    double odom_cyber_x = 0.0;
  };
  auto rx = std::make_shared<RxState>();

  ZenohRos2Bridge bridge(zen, /*ros_domain_id=*/0);
  ASSERT_TRUE(bridge.AddLaserScanRosToCyber("/scan", "/apollo/sensor/scan_pc"));
  // Duplicate RosToCyber key registration must be rejected.
  EXPECT_FALSE(bridge.AddLaserScanRosToCyber("/scan", "/apollo/sensor/scan_pc"));
  ASSERT_TRUE(
      bridge.AddPointCloudCyberToRos("/apollo/sensor/pc_out", "/points_out"));
  ASSERT_TRUE(
      bridge.AddOdometryCyberToRos("/apollo/localization/pose", "/odom_out"));
  ASSERT_TRUE(
      bridge.AddOdometryRosToCyber("/odom_in", "/apollo/localization/from_ros"));
  ASSERT_TRUE(bridge.AddTFCyberToRos("/apollo/tf", "/tf"));
  ASSERT_TRUE(bridge.AddTwistRosToCyber("/cmd_vel", "/apollo/control/twist"));

  const std::string odom_out_key =
      MakeRmwZenohKeyExpr(0, "/odom_out", kDdsTypeOdometry);
  const std::string pc_out_key =
      MakeRmwZenohKeyExpr(0, "/points_out", kDdsTypePointCloud2);
  const std::string tf_key = MakeRmwZenohKeyExpr(0, "/tf", kDdsTypeTFMessage);

  std::shared_ptr<Reader<apollo::drivers::PointCloud>> pc_reader;
  std::shared_ptr<Reader<message::RawMessage>> twist_reader;
  std::shared_ptr<Reader<apollo::localization::LocalizationEstimate>>
      odom_cyber_reader;
  std::shared_ptr<Writer<apollo::localization::LocalizationEstimate>> loc_writer;
  std::shared_ptr<Writer<apollo::drivers::PointCloud>> pc_writer;
  std::shared_ptr<Writer<apollo::transform::TransformStampeds>> tf_writer;

  ScopeGuard cleanup{[&]() {
    bridge.Stop();
    if (loc_writer) loc_writer->Shutdown();
    if (pc_writer) pc_writer->Shutdown();
    if (tf_writer) tf_writer->Shutdown();
    if (pc_reader) pc_reader->Shutdown();
    if (twist_reader) twist_reader->Shutdown();
    if (odom_cyber_reader) odom_cyber_reader->Shutdown();
    zen->Unsubscribe(odom_out_key);
    zen->Unsubscribe(pc_out_key);
    zen->Unsubscribe(tf_key);
  }};

  auto make_attr = [](const std::string& node, const std::string& ch) {
    proto::RoleAttributes a;
    a.set_node_name(node);
    a.set_channel_name(ch);
    a.set_channel_id(common::GlobalData::RegisterChannel(ch));
    a.mutable_qos_profile()->set_depth(32);
    return a;
  };

  // 1) CyberRT Readers receiving bridged ROS 2 -> CyberRT messages.
  pc_reader = std::make_shared<Reader<apollo::drivers::PointCloud>>(
      make_attr("test_pc_reader", "/apollo/sensor/scan_pc"),
      [rx](const std::shared_ptr<apollo::drivers::PointCloud>& msg) {
        rx->pc_points.store(msg->point_size(), std::memory_order_release);
        rx->pc_rx.fetch_add(1, std::memory_order_release);
      });
  ASSERT_TRUE(pc_reader->Init());

  twist_reader = std::make_shared<Reader<message::RawMessage>>(
      make_attr("test_twist_reader", "/apollo/control/twist"),
      [rx](const std::shared_ptr<message::RawMessage>& msg) {
        if (msg->message.size() == 6 * sizeof(double)) {
          double vals[6];
          std::memcpy(vals, msg->message.data(), sizeof(vals));
          std::lock_guard<std::mutex> lk(rx->mtx);
          rx->rx_lin_x = vals[0];
          rx->rx_ang_z = vals[5];
          rx->twist_rx.fetch_add(1, std::memory_order_release);
        }
      });
  ASSERT_TRUE(twist_reader->Init());

  odom_cyber_reader =
      std::make_shared<Reader<apollo::localization::LocalizationEstimate>>(
          make_attr("test_odom_cyber_reader", "/apollo/localization/from_ros"),
          [rx](const std::shared_ptr<apollo::localization::LocalizationEstimate>&
                   msg) {
            std::lock_guard<std::mutex> lk(rx->mtx);
            rx->odom_cyber_x = msg->pose().position().x();
            rx->odom_cyber_rx.fetch_add(1, std::memory_order_release);
          });
  ASSERT_TRUE(odom_cyber_reader->Init());

  // 2) Simulated ROS 2 rmw_zenoh subscribers for CyberRT -> ROS 2 topics.
  ASSERT_TRUE(zen->Subscribe(
      odom_out_key,
      [rx](const void* data, size_t size, const transport::MessageInfo&) {
        Ros2OdometryView view;
        if (DecodeOdometryCdr(static_cast<const uint8_t*>(data), size, &view)) {
          std::lock_guard<std::mutex> lk(rx->mtx);
          rx->odom_ros_x = view.pos_x;
          rx->odom_ros_rx.fetch_add(1, std::memory_order_release);
        }
      }));

  ASSERT_TRUE(zen->Subscribe(
      pc_out_key,
      [rx](const void* data, size_t size, const transport::MessageInfo&) {
        Ros2PointCloud2View view;
        if (DecodePointCloud2Cdr(static_cast<const uint8_t*>(data), size,
                                 &view) &&
            view.width == 2u) {
          rx->pc_ros_rx.fetch_add(1, std::memory_order_release);
        }
      }));

  ASSERT_TRUE(zen->Subscribe(
      tf_key, [rx](const void* data, size_t size, const transport::MessageInfo&) {
        Ros2TFMessageView view;
        if (DecodeTFMessageCdr(static_cast<const uint8_t*>(data), size, &view) &&
            view.transforms.size() == 1u &&
            view.transforms[0].child_frame_id == "base_link") {
          rx->tf_rx.fetch_add(1, std::memory_order_release);
        }
      }));

  // 3) Publish ROS 2 LaserScan, Twist, Odometry CDR + malformed packet over Zenoh.
  transport::MessageInfo info;
  Ros2LaserScanView scan;
  scan.stamp = {1700001000, 0};
  scan.frame_id = "laser";
  scan.angle_min = 0.0f;
  scan.angle_max = 1.0f;
  scan.angle_increment = 0.25f;
  scan.range_min = 0.1f;
  scan.range_max = 20.0f;
  scan.ranges = {1.0f, 2.0f, std::numeric_limits<float>::infinity(), 3.0f};
  auto scan_cdr = EncodeLaserScanCdr(scan);
  const std::string scan_key =
      MakeRmwZenohKeyExpr(0, "/scan", kDdsTypeLaserScan);
  ASSERT_TRUE(zen->Publish(scan_key, scan_cdr.data(), scan_cdr.size(), info));

  const uint8_t garbage[3] = {0xFF, 0xFE, 0xFD};
  ASSERT_TRUE(zen->Publish(scan_key, garbage, sizeof(garbage), info));

  Ros2TwistView tw{1.5, 0.0, 0.0, 0.0, 0.0, -0.4};
  auto tw_cdr = EncodeTwistCdr(tw);
  const std::string tw_key = MakeRmwZenohKeyExpr(0, "/cmd_vel", kDdsTypeTwist);
  ASSERT_TRUE(zen->Publish(tw_key, tw_cdr.data(), tw_cdr.size(), info));

  Ros2OdometryView ros_odom;
  ros_odom.frame_id = "odom";
  ros_odom.child_frame_id = "base_link";
  ros_odom.pos_x = 7.75;
  ros_odom.qw = 1.0;
  auto ros_odom_cdr = EncodeOdometryCdr(ros_odom);
  const std::string odom_in_key =
      MakeRmwZenohKeyExpr(0, "/odom_in", kDdsTypeOdometry);
  ASSERT_TRUE(
      zen->Publish(odom_in_key, ros_odom_cdr.data(), ros_odom_cdr.size(), info));

  // 4) Publish CyberRT LocalizationEstimate, PointCloud, and TransformStampeds.
  loc_writer =
      std::make_shared<Writer<apollo::localization::LocalizationEstimate>>(
          make_attr("test_loc_pub", "/apollo/localization/pose"));
  ASSERT_TRUE(loc_writer->Init());
  auto loc = std::make_shared<apollo::localization::LocalizationEstimate>();
  loc->mutable_header()->set_frame_id("odom");
  loc->mutable_header()->set_timestamp_sec(1700001001.25);
  loc->mutable_pose()->mutable_position()->set_x(12.5);
  loc->mutable_pose()->mutable_orientation()->set_qw(1.0);
  ASSERT_TRUE(loc_writer->Write(loc));

  pc_writer = std::make_shared<Writer<apollo::drivers::PointCloud>>(
      make_attr("test_pc_pub", "/apollo/sensor/pc_out"));
  ASSERT_TRUE(pc_writer->Init());
  auto pc_msg = std::make_shared<apollo::drivers::PointCloud>();
  pc_msg->mutable_header()->set_frame_id("lidar");
  auto* p0 = pc_msg->add_point();
  p0->set_x(1.0f);
  auto* p1 = pc_msg->add_point();
  p1->set_x(2.0f);
  ASSERT_TRUE(pc_writer->Write(pc_msg));

  tf_writer = std::make_shared<Writer<apollo::transform::TransformStampeds>>(
      make_attr("test_tf_pub", "/apollo/tf"));
  ASSERT_TRUE(tf_writer->Init());
  auto tf_msg = std::make_shared<apollo::transform::TransformStampeds>();
  auto* t0 = tf_msg->add_transforms();
  t0->mutable_header()->set_frame_id("odom");
  t0->set_child_frame_id("base_link");
  t0->mutable_transform()->mutable_translation()->set_x(1.0);
  t0->mutable_transform()->mutable_rotation()->set_qw(1.0);
  ASSERT_TRUE(tf_writer->Write(tf_msg));

  for (int i = 0;
       i < 500 &&
       (rx->pc_rx.load() < 1 || rx->pc_ros_rx.load() < 1 ||
        rx->twist_rx.load() < 1 || rx->odom_ros_rx.load() < 1 ||
        rx->odom_cyber_rx.load() < 1 || rx->tf_rx.load() < 1 ||
        bridge.GetStats().decode_errors < 1u);
       ++i) {
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }

  EXPECT_EQ(rx->pc_rx.load(), 1);
  EXPECT_EQ(rx->pc_points.load(), 3);
  EXPECT_EQ(rx->pc_ros_rx.load(), 1);
  EXPECT_EQ(rx->twist_rx.load(), 1);
  EXPECT_EQ(rx->odom_ros_rx.load(), 1);
  EXPECT_EQ(rx->odom_cyber_rx.load(), 1);
  EXPECT_EQ(rx->tf_rx.load(), 1);
  {
    std::lock_guard<std::mutex> lk(rx->mtx);
    EXPECT_DOUBLE_EQ(rx->rx_lin_x, 1.5);
    EXPECT_DOUBLE_EQ(rx->rx_ang_z, -0.4);
    EXPECT_DOUBLE_EQ(rx->odom_ros_x, 12.5);
    EXPECT_DOUBLE_EQ(rx->odom_cyber_x, 7.75);
  }

  const auto stats = bridge.GetStats();
  EXPECT_GE(stats.rx_count, 7u);
  EXPECT_GE(stats.tx_count, 6u);
  EXPECT_EQ(stats.decode_errors, 1u);

  // Stop is idempotent and post-Stop registration must fail cleanly.
  bridge.Stop();
  EXPECT_FALSE(bridge.AddTwistRosToCyber("/cmd_vel2", "/apollo/control/twist2"));
}

#endif

}  // namespace
}  // namespace ros_bridge
}  // namespace cyber
}  // namespace apollo
