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


TEST(JazzyConvertersTest, OdometryVelocityFrameRotation90DegAndArbitrary3D) {
  // 1) Yaw = +90 deg: moving forward along body +X at 1 m/s => map velocity (0, 1, 0).
  const double s45 = std::sqrt(0.5);
  apollo::localization::LocalizationEstimate loc;
  loc.mutable_header()->set_frame_id("map");
  loc.mutable_header()->set_timestamp_sec(1700000010.0);
  auto* pose = loc.mutable_pose();
  pose->mutable_orientation()->set_qx(0.0);
  pose->mutable_orientation()->set_qy(0.0);
  pose->mutable_orientation()->set_qz(s45);
  pose->mutable_orientation()->set_qw(s45);
  pose->mutable_linear_velocity()->set_x(0.0);
  pose->mutable_linear_velocity()->set_y(1.0);
  pose->mutable_linear_velocity()->set_z(0.0);
  pose->mutable_angular_velocity()->set_x(0.0);
  pose->mutable_angular_velocity()->set_y(0.5);
  pose->mutable_angular_velocity()->set_z(0.2);

  Ros2OdometryView odom;
  CyberLocalizationToRos2Odometry(loc, &odom, "base_link");
  EXPECT_NEAR(odom.vx, 1.0, 1e-12);
  EXPECT_NEAR(odom.vy, 0.0, 1e-12);
  EXPECT_NEAR(odom.vz, 0.0, 1e-12);
  EXPECT_NEAR(odom.wx, 0.5, 1e-12);
  EXPECT_NEAR(odom.wy, 0.0, 1e-12);
  EXPECT_NEAR(odom.wz, 0.2, 1e-12);

  // Reverse: ROS 2 body twist -> Apollo map frame.
  apollo::localization::LocalizationEstimate loc_back;
  Ros2OdometryToCyberLocalization(odom, &loc_back);
  EXPECT_NEAR(loc_back.pose().linear_velocity().x(), 0.0, 1e-12);
  EXPECT_NEAR(loc_back.pose().linear_velocity().y(), 1.0, 1e-12);
  EXPECT_NEAR(loc_back.pose().linear_velocity().z(), 0.0, 1e-12);
  EXPECT_NEAR(loc_back.pose().angular_velocity().x(), 0.0, 1e-12);
  EXPECT_NEAR(loc_back.pose().angular_velocity().y(), 0.5, 1e-12);
  EXPECT_NEAR(loc_back.pose().angular_velocity().z(), 0.2, 1e-12);

  // 2) Arbitrary non-unit 3D quaternion: norms preserved & round-trip exact.
  Ros2OdometryView odom3d;
  odom3d.stamp = Ros2Stamp::FromSeconds(1700000011.5);
  odom3d.frame_id = "odom";
  odom3d.child_frame_id = "base_link";
  odom3d.qx = 1.0;
  odom3d.qy = -2.0;
  odom3d.qz = 3.0;
  odom3d.qw = 4.0;
  odom3d.vx = 2.5;
  odom3d.vy = -1.25;
  odom3d.vz = 0.75;
  odom3d.wx = -0.3;
  odom3d.wy = 0.4;
  odom3d.wz = -0.5;

  apollo::localization::LocalizationEstimate loc3d;
  Ros2OdometryToCyberLocalization(odom3d, &loc3d);
  const double v_in_norm = std::hypot(odom3d.vx, odom3d.vy, odom3d.vz);
  const double v_map_norm = std::hypot(loc3d.pose().linear_velocity().x(),
                                       loc3d.pose().linear_velocity().y(),
                                       loc3d.pose().linear_velocity().z());
  EXPECT_NEAR(v_map_norm, v_in_norm, 1e-12);
  // Must actually differ from unrotated body vector under non-identity rotation.
  EXPECT_GT(std::abs(loc3d.pose().linear_velocity().x() - odom3d.vx) +
                std::abs(loc3d.pose().linear_velocity().y() - odom3d.vy),
            0.1);

  Ros2OdometryView odom3d_back;
  CyberLocalizationToRos2Odometry(loc3d, &odom3d_back, "base_link");
  EXPECT_NEAR(odom3d_back.vx, odom3d.vx, 1e-12);
  EXPECT_NEAR(odom3d_back.vy, odom3d.vy, 1e-12);
  EXPECT_NEAR(odom3d_back.vz, odom3d.vz, 1e-12);
  EXPECT_NEAR(odom3d_back.wx, odom3d.wx, 1e-12);
  EXPECT_NEAR(odom3d_back.wy, odom3d.wy, 1e-12);
  EXPECT_NEAR(odom3d_back.wz, odom3d.wz, 1e-12);

  // Exact analytical R(q) * v_body for q = (1, -2, 3, 4) / sqrt(30):
  EXPECT_NEAR(loc3d.pose().linear_velocity().x(), 1.25, 1e-12);
  EXPECT_NEAR(loc3d.pose().linear_velocity().y(), 0.75, 1e-12);
  EXPECT_NEAR(loc3d.pose().linear_velocity().z(), 2.5, 1e-12);
  EXPECT_NEAR(loc3d.pose().angular_velocity().x(), -0.246666666666667, 1e-12);
  EXPECT_NEAR(loc3d.pose().angular_velocity().y(), 0.266666666666667, 1e-12);
  EXPECT_NEAR(loc3d.pose().angular_velocity().z(), -0.606666666666667, 1e-12);
}

TEST(JazzyConvertersTest, OdometrySanitizesUnsetPoint3DAndDegenerateQuaternions) {
  // 1. Pose-only LocalizationEstimate (unset velocities have proto2 [default=nan]).
  apollo::localization::LocalizationEstimate pose_only;
  pose_only.mutable_header()->set_timestamp_sec(10.0);
  pose_only.mutable_pose()->mutable_position()->set_x(1.0);
  pose_only.mutable_pose()->mutable_position()->set_y(2.0);
  Ros2OdometryView odom;
  CyberLocalizationToRos2Odometry(pose_only, &odom);
  EXPECT_DOUBLE_EQ(odom.pos_x, 1.0);
  EXPECT_DOUBLE_EQ(odom.pos_y, 2.0);
  EXPECT_DOUBLE_EQ(odom.pos_z, 0.0);
  EXPECT_DOUBLE_EQ(odom.qx, 0.0);
  EXPECT_DOUBLE_EQ(odom.qy, 0.0);
  EXPECT_DOUBLE_EQ(odom.qz, 0.0);
  EXPECT_DOUBLE_EQ(odom.qw, 1.0);
  EXPECT_DOUBLE_EQ(odom.vx, 0.0);
  EXPECT_DOUBLE_EQ(odom.vy, 0.0);
  EXPECT_DOUBLE_EQ(odom.vz, 0.0);
  EXPECT_DOUBLE_EQ(odom.wx, 0.0);
  EXPECT_DOUBLE_EQ(odom.wy, 0.0);
  EXPECT_DOUBLE_EQ(odom.wz, 0.0);

  // 2. Planar velocity with unset z (NaN default) must NOT poison vx/vy.
  apollo::localization::LocalizationEstimate planar;
  planar.mutable_pose()->mutable_orientation()->set_qx(0.0);
  planar.mutable_pose()->mutable_orientation()->set_qy(0.0);
  planar.mutable_pose()->mutable_orientation()->set_qz(std::sin(M_PI / 4.0));
  planar.mutable_pose()->mutable_orientation()->set_qw(std::cos(M_PI / 4.0));
  planar.mutable_pose()->mutable_linear_velocity()->set_x(0.0);
  planar.mutable_pose()->mutable_linear_velocity()->set_y(2.0);
  planar.mutable_pose()->mutable_angular_velocity()->set_z(0.5);
  CyberLocalizationToRos2Odometry(planar, &odom);
  EXPECT_TRUE(std::isfinite(odom.vx));
  EXPECT_TRUE(std::isfinite(odom.vy));
  EXPECT_TRUE(std::isfinite(odom.vz));
  EXPECT_NEAR(odom.vx, 2.0, 1e-12);
  EXPECT_NEAR(odom.vy, 0.0, 1e-12);
  EXPECT_NEAR(odom.vz, 0.0, 1e-12);
  EXPECT_NEAR(odom.wx, 0.0, 1e-12);
  EXPECT_NEAR(odom.wy, 0.0, 1e-12);
  EXPECT_NEAR(odom.wz, 0.5, 1e-12);

  // 3. Zero quaternion & NaN velocity in ROS 2 Odometry fall back cleanly.
  Ros2OdometryView deg{};
  deg.qx = 0.0;
  deg.qy = 0.0;
  deg.qz = 0.0;
  deg.qw = 0.0;
  deg.vx = 1.5;
  deg.vy = std::numeric_limits<double>::quiet_NaN();
  deg.vz = -0.5;
  apollo::localization::LocalizationEstimate out_loc;
  Ros2OdometryToCyberLocalization(deg, &out_loc);
  EXPECT_DOUBLE_EQ(out_loc.pose().orientation().qw(), 1.0);
  EXPECT_NEAR(out_loc.pose().linear_velocity().x(), 1.5, 1e-12);
  EXPECT_NEAR(out_loc.pose().linear_velocity().y(), 0.0, 1e-12);
  EXPECT_NEAR(out_loc.pose().linear_velocity().z(), -0.5, 1e-12);
}

}  // namespace ros_bridge
}  // namespace cyber
}  // namespace apollo
