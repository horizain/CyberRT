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

#include "cyber/ros_bridge/jazzy_converters.h"

#include <cmath>
#include <cstring>
#include <limits>

#include "gtest/gtest.h"

namespace apollo {
namespace cyber {
namespace ros_bridge {

TEST(JazzyConvertersTest, LaserScanToPointCloudFiltering) {
  Ros2LaserScanView scan;
  scan.stamp = Ros2Stamp::FromSeconds(1700000000.25);
  scan.frame_id = "laser_link";
  scan.angle_min = 0.0f;
  scan.angle_increment = static_cast<float>(M_PI / 2.0);
  scan.range_min = 0.2f;
  scan.range_max = 10.0f;
  scan.ranges = {
      2.0f,                                     // valid (x=2, y=0)
      3.0f,                                     // valid (x=0, y=3)
      0.05f,                                    // < range_min -> skip
      std::numeric_limits<float>::infinity(),   // inf -> skip
      std::numeric_limits<float>::quiet_NaN(),  // nan -> skip
      25.0f,                                    // > range_max -> skip
  };
  scan.intensities = {100.0f, 200.0f, 1.0f, 2.0f, 3.0f, 4.0f};

  apollo::drivers::PointCloud pc;
  LaserScanToCyberPointCloud(scan, &pc);
  EXPECT_EQ(pc.frame_id(), "laser_link");
  ASSERT_EQ(pc.point_size(), 2);
  EXPECT_NEAR(pc.point(0).x(), 2.0f, 1e-4f);
  EXPECT_NEAR(pc.point(0).y(), 0.0f, 1e-4f);
  EXPECT_EQ(pc.point(0).intensity(), 100u);
  EXPECT_NEAR(pc.point(1).x(), 0.0f, 1e-4f);
  EXPECT_NEAR(pc.point(1).y(), 3.0f, 1e-4f);
  EXPECT_EQ(pc.point(1).intensity(), 200u);
}

TEST(JazzyConvertersTest, PointCloud2RoundTripAndRowStepPadding) {
  apollo::drivers::PointCloud src;
  src.mutable_header()->set_frame_id("lidar_top");
  src.mutable_header()->set_timestamp_sec(1700000001.5);
  src.set_is_dense(true);
  auto* p0 = src.add_point();
  p0->set_x(1.25f);
  p0->set_y(-2.5f);
  p0->set_z(0.75f);
  p0->set_intensity(42);

  Ros2PointCloud2View ros_pc2;
  CyberPointCloudToRos2(src, &ros_pc2);
  EXPECT_EQ(ros_pc2.width, 1u);
  EXPECT_EQ(ros_pc2.point_step, 16u);
  EXPECT_EQ(ros_pc2.data.size(), 16u);

  apollo::drivers::PointCloud dst;
  ASSERT_TRUE(Ros2PointCloud2ToCyber(ros_pc2, &dst));
  EXPECT_EQ(dst.header().frame_id(), "lidar_top");
  EXPECT_DOUBLE_EQ(dst.measurement_time(), 1700000001.5);
  ASSERT_EQ(dst.point_size(), 1);
  EXPECT_FLOAT_EQ(dst.point(0).x(), 1.25f);
  EXPECT_FLOAT_EQ(dst.point(0).y(), -2.5f);
  EXPECT_FLOAT_EQ(dst.point(0).z(), 0.75f);
  EXPECT_EQ(dst.point(0).intensity(), 42u);

  // 2x1 cloud with padded row_step (32 bytes per row, point_step = 16).
  Ros2PointCloud2View padded;
  padded.stamp = Ros2Stamp::FromSeconds(10.0);
  padded.frame_id = "lidar_padded";
  padded.height = 2;
  padded.width = 1;
  padded.point_step = 16;
  padded.row_step = 32;
  padded.data.assign(64, 0);
  const float r0[4] = {1.0f, 2.0f, 3.0f, 10.0f};
  const float r1[4] = {4.0f, 5.0f, 6.0f, 20.0f};
  std::memcpy(padded.data.data() + 0, r0, 16);
  std::memcpy(padded.data.data() + 32, r1, 16);
  apollo::drivers::PointCloud padded_out;
  ASSERT_TRUE(Ros2PointCloud2ToCyber(padded, &padded_out));
  ASSERT_EQ(padded_out.point_size(), 2);
  EXPECT_FLOAT_EQ(padded_out.point(1).x(), 4.0f);
  EXPECT_EQ(padded_out.point(1).intensity(), 20u);
}

TEST(JazzyConvertersTest, RejectsOverflowAndSanitizesEdgeValues) {
  // Integer overflow in width * height * point_step.
  Ros2PointCloud2View overflow_pc;
  overflow_pc.width = 0xFFFFFFFFu;
  overflow_pc.height = 0xFFFFFFFFu;
  overflow_pc.point_step = 16;
  overflow_pc.data.resize(64);
  apollo::drivers::PointCloud out_pc;
  EXPECT_FALSE(Ros2PointCloud2ToCyber(overflow_pc, &out_pc));

  // row_step smaller than width * point_step.
  Ros2PointCloud2View bad_stride;
  bad_stride.width = 4;
  bad_stride.height = 1;
  bad_stride.point_step = 16;
  bad_stride.row_step = 32;
  bad_stride.data.resize(128);
  EXPECT_FALSE(Ros2PointCloud2ToCyber(bad_stride, &out_pc));

  // Ros2Stamp overflow / negative / NaN clamping.
  const auto s_huge = Ros2Stamp::FromSeconds(1e20);
  EXPECT_EQ(s_huge.sec, std::numeric_limits<int32_t>::max());
  EXPECT_EQ(s_huge.nanosec, 999999999u);
  const auto s_nan = Ros2Stamp::FromSeconds(std::numeric_limits<double>::quiet_NaN());
  EXPECT_EQ(s_nan.sec, 0);
  EXPECT_EQ(s_nan.nanosec, 0u);

  // FloatToUint32Clamped edge cases.
  EXPECT_EQ(FloatToUint32Clamped(std::numeric_limits<float>::quiet_NaN()), 0u);
  EXPECT_EQ(FloatToUint32Clamped(-5.0f), 0u);
  EXPECT_EQ(FloatToUint32Clamped(1e20f), std::numeric_limits<uint32_t>::max());

  // Zero/NaN quaternion normalization falls back to identity (0,0,0,1).
  Ros2OdometryView bad_odom;
  bad_odom.qx = 0.0;
  bad_odom.qy = 0.0;
  bad_odom.qz = 0.0;
  bad_odom.qw = 0.0;
  apollo::localization::LocalizationEstimate loc;
  Ros2OdometryToCyberLocalization(bad_odom, &loc);
  EXPECT_DOUBLE_EQ(loc.pose().orientation().qw(), 1.0);
  EXPECT_DOUBLE_EQ(loc.pose().orientation().qx(), 0.0);
}

TEST(JazzyConvertersTest, OdometryAndTFRoundTrip) {
  Ros2OdometryView odom;
  odom.stamp = Ros2Stamp::FromSeconds(1700000002.125);
  odom.frame_id = "odom";
  odom.child_frame_id = "base_link";
  odom.pos_x = 10.5;
  odom.pos_y = -4.2;
  odom.qw = 1.0;
  odom.vx = 1.8;
  odom.wz = 0.25;

  apollo::localization::LocalizationEstimate loc;
  Ros2OdometryToCyberLocalization(odom, &loc);
  EXPECT_DOUBLE_EQ(loc.measurement_time(), 1700000002.125);
  Ros2OdometryView odom_back;
  CyberLocalizationToRos2Odometry(loc, &odom_back);
  EXPECT_DOUBLE_EQ(odom_back.pos_x, 10.5);
  EXPECT_DOUBLE_EQ(odom_back.pos_y, -4.2);
  EXPECT_DOUBLE_EQ(odom_back.vx, 1.8);
  EXPECT_DOUBLE_EQ(odom_back.wz, 0.25);
  EXPECT_EQ(odom_back.stamp.sec, 1700000002);
  EXPECT_EQ(odom_back.stamp.nanosec, 125000000u);

  Ros2TFMessageView tf_in;
  Ros2TransformView tr;
  tr.stamp = odom.stamp;
  tr.frame_id = "map";
  tr.child_frame_id = "odom";
  tr.tx = 1.0;
  tr.ty = 2.0;
  tr.tz = 0.0;
  tr.qw = 1.0;
  tf_in.transforms.push_back(tr);

  apollo::transform::TransformStampeds cyber_tf;
  Ros2TFToCyberTransform(tf_in, &cyber_tf);
  Ros2TFMessageView tf_out;
  CyberTransformToRos2TF(cyber_tf, &tf_out);
  ASSERT_EQ(tf_out.transforms.size(), 1u);
  EXPECT_EQ(tf_out.transforms[0].frame_id, "map");
  EXPECT_EQ(tf_out.transforms[0].child_frame_id, "odom");
  EXPECT_DOUBLE_EQ(tf_out.transforms[0].tx, 1.0);
  EXPECT_DOUBLE_EQ(tf_out.transforms[0].ty, 2.0);
}

}  // namespace ros_bridge
}  // namespace cyber
}  // namespace apollo
