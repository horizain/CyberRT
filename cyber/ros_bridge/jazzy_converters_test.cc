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
      2.0f,                                        // valid (x=2, y=0)
      3.0f,                                        // valid (x=0, y=3)
      0.05f,                                       // < range_min -> skip
      std::numeric_limits<float>::infinity(),      // inf -> skip
      std::numeric_limits<float>::quiet_NaN(),     // nan -> skip
      25.0f,                                       // > range_max -> skip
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

TEST(JazzyConvertersTest, PointCloud2RoundTrip) {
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
  ASSERT_EQ(dst.point_size(), 1);
  EXPECT_FLOAT_EQ(dst.point(0).x(), 1.25f);
  EXPECT_FLOAT_EQ(dst.point(0).y(), -2.5f);
  EXPECT_FLOAT_EQ(dst.point(0).z(), 0.75f);
  EXPECT_EQ(dst.point(0).intensity(), 42u);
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
