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

#ifndef CYBER_ROS_BRIDGE_JAZZY_CONVERTERS_H_
#define CYBER_ROS_BRIDGE_JAZZY_CONVERTERS_H_

#include <cmath>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#include "modules/common_msgs/localization_msgs/localization.pb.h"
#include "modules/common_msgs/sensor_msgs/pointcloud.pb.h"
#include "modules/common_msgs/transform_msgs/transform.pb.h"

#ifdef CYBER_HAS_ROS2_JAZZY
#include "nav_msgs/msg/odometry.hpp"
#include "sensor_msgs/msg/laser_scan.hpp"
#include "sensor_msgs/msg/point_cloud2.hpp"
#include "tf2_msgs/msg/tf_message.hpp"
#endif

namespace apollo {
namespace cyber {
namespace ros_bridge {

struct Ros2Stamp {
  int32_t sec = 0;
  uint32_t nanosec = 0;

  static Ros2Stamp FromSeconds(double seconds) {
    Ros2Stamp s;
    if (!std::isfinite(seconds) || seconds < 0.0) {
      return s;
    }
    const double whole = std::floor(seconds);
    s.sec = static_cast<int32_t>(whole);
    const double frac = seconds - whole;
    uint32_t ns = static_cast<uint32_t>(std::llround(frac * 1e9));
    if (ns >= 1000000000u) {
      s.sec += 1;
      ns -= 1000000000u;
    }
    s.nanosec = ns;
    return s;
  }

  double ToSeconds() const {
    return static_cast<double>(sec) + static_cast<double>(nanosec) * 1e-9;
  }
};

struct Ros2LaserScanView {
  Ros2Stamp stamp;
  std::string frame_id;
  float angle_min = 0.0f;
  float angle_max = 0.0f;
  float angle_increment = 0.0f;
  float range_min = 0.0f;
  float range_max = 0.0f;
  std::vector<float> ranges;
  std::vector<float> intensities;
};

struct Ros2PointCloud2View {
  Ros2Stamp stamp;
  std::string frame_id;
  uint32_t height = 1;
  uint32_t width = 0;
  uint32_t point_step = 16;  // float x, y, z, intensity
  uint32_t row_step = 0;
  bool is_dense = true;
  std::vector<uint8_t> data;
};

struct Ros2OdometryView {
  Ros2Stamp stamp;
  std::string frame_id;
  std::string child_frame_id;
  double pos_x = 0.0, pos_y = 0.0, pos_z = 0.0;
  double qx = 0.0, qy = 0.0, qz = 0.0, qw = 1.0;
  double vx = 0.0, vy = 0.0, vz = 0.0;
  double wx = 0.0, wy = 0.0, wz = 0.0;
};

struct Ros2TransformView {
  Ros2Stamp stamp;
  std::string frame_id;
  std::string child_frame_id;
  double tx = 0.0, ty = 0.0, tz = 0.0;
  double qx = 0.0, qy = 0.0, qz = 0.0, qw = 1.0;
};

struct Ros2TFMessageView {
  std::vector<Ros2TransformView> transforms;
};

/**
 * @brief Convert a 2D ROS 2 LaserScan into an Apollo/CyberRT PointCloud
 *        (filtering out NaN/Inf and out-of-range measurements).
 */
inline void LaserScanToCyberPointCloud(const Ros2LaserScanView& scan,
                                       apollo::drivers::PointCloud* out) {
  if (!out) return;
  out->Clear();
  out->mutable_header()->set_frame_id(scan.frame_id);
  out->mutable_header()->set_timestamp_sec(scan.stamp.ToSeconds());
  out->set_frame_id(scan.frame_id);
  out->set_measurement_time(scan.stamp.ToSeconds());
  out->set_is_dense(true);

  const std::size_t n = scan.ranges.size();
  const bool has_intensity = (scan.intensities.size() == n);
  for (std::size_t i = 0; i < n; ++i) {
    const float r = scan.ranges[i];
    if (!std::isfinite(r) || r < scan.range_min || r > scan.range_max) {
      continue;
    }
    const float angle = scan.angle_min + static_cast<float>(i) * scan.angle_increment;
    auto* pt = out->add_point();
    pt->set_x(r * std::cos(angle));
    pt->set_y(r * std::sin(angle));
    pt->set_z(0.0f);
    if (has_intensity && std::isfinite(scan.intensities[i])) {
      pt->set_intensity(static_cast<uint32_t>(
          scan.intensities[i] < 0.0f ? 0.0f : scan.intensities[i]));
    }
  }
  out->set_height(1);
  out->set_width(static_cast<uint32_t>(out->point_size()));
}

/**
 * @brief Convert CyberRT PointCloud to packed XYZI ROS 2 PointCloud2 layout.
 */
inline void CyberPointCloudToRos2(const apollo::drivers::PointCloud& in,
                                  Ros2PointCloud2View* out) {
  if (!out) return;
  out->stamp = Ros2Stamp::FromSeconds(in.header().timestamp_sec());
  out->frame_id = in.header().frame_id().empty() ? in.frame_id()
                                                 : in.header().frame_id();
  out->height = 1;
  out->width = static_cast<uint32_t>(in.point_size());
  out->point_step = 16;
  out->row_step = out->width * out->point_step;
  out->is_dense = in.is_dense();
  out->data.resize(out->row_step);

  for (int i = 0; i < in.point_size(); ++i) {
    const auto& pt = in.point(i);
    const float xyzi[4] = {pt.x(), pt.y(), pt.z(),
                           static_cast<float>(pt.intensity())};
    std::memcpy(out->data.data() + static_cast<std::size_t>(i) * 16, xyzi, 16);
  }
}

/**
 * @brief Convert packed XYZI ROS 2 PointCloud2 back to CyberRT PointCloud.
 */
inline bool Ros2PointCloud2ToCyber(const Ros2PointCloud2View& in,
                                  apollo::drivers::PointCloud* out) {
  if (!out || in.point_step < 12) return false;
  const std::size_t expected =
      static_cast<std::size_t>(in.width) * static_cast<std::size_t>(in.height) *
      static_cast<std::size_t>(in.point_step);
  if (in.data.size() < expected) return false;

  out->Clear();
  out->mutable_header()->set_frame_id(in.frame_id);
  out->mutable_header()->set_timestamp_sec(in.stamp.ToSeconds());
  out->set_frame_id(in.frame_id);
  out->set_height(in.height);
  out->set_width(in.width);
  out->set_is_dense(in.is_dense);

  const std::size_t count =
      static_cast<std::size_t>(in.width) * static_cast<std::size_t>(in.height);
  for (std::size_t i = 0; i < count; ++i) {
    const uint8_t* base = in.data.data() + i * in.point_step;
    float x = 0.0f, y = 0.0f, z = 0.0f, intensity = 0.0f;
    std::memcpy(&x, base, 4);
    std::memcpy(&y, base + 4, 4);
    std::memcpy(&z, base + 8, 4);
    if (in.point_step >= 16) {
      std::memcpy(&intensity, base + 12, 4);
    }
    auto* pt = out->add_point();
    pt->set_x(x);
    pt->set_y(y);
    pt->set_z(z);
    pt->set_intensity(
        static_cast<uint32_t>(intensity < 0.0f ? 0.0f : intensity));
  }
  return true;
}

/**
 * @brief Convert CyberRT LocalizationEstimate to ROS 2 Odometry view.
 */
inline void CyberLocalizationToRos2Odometry(
    const apollo::localization::LocalizationEstimate& in,
    Ros2OdometryView* out, const std::string& child_frame = "base_link") {
  if (!out) return;
  out->stamp = Ros2Stamp::FromSeconds(in.header().timestamp_sec());
  out->frame_id = in.header().frame_id().empty() ? "odom" : in.header().frame_id();
  out->child_frame_id = child_frame;

  const auto& pose = in.pose();
  out->pos_x = pose.position().x();
  out->pos_y = pose.position().y();
  out->pos_z = pose.position().z();
  out->qx = pose.orientation().qx();
  out->qy = pose.orientation().qy();
  out->qz = pose.orientation().qz();
  out->qw = pose.orientation().qw();
  out->vx = pose.linear_velocity().x();
  out->vy = pose.linear_velocity().y();
  out->vz = pose.linear_velocity().z();
  out->wx = pose.angular_velocity().x();
  out->wy = pose.angular_velocity().y();
  out->wz = pose.angular_velocity().z();
}

/**
 * @brief Convert ROS 2 Odometry view to CyberRT LocalizationEstimate.
 */
inline void Ros2OdometryToCyberLocalization(
    const Ros2OdometryView& in,
    apollo::localization::LocalizationEstimate* out) {
  if (!out) return;
  out->Clear();
  out->mutable_header()->set_frame_id(in.frame_id);
  out->mutable_header()->set_timestamp_sec(in.stamp.ToSeconds());
  auto* pose = out->mutable_pose();
  pose->mutable_position()->set_x(in.pos_x);
  pose->mutable_position()->set_y(in.pos_y);
  pose->mutable_position()->set_z(in.pos_z);
  pose->mutable_orientation()->set_qx(in.qx);
  pose->mutable_orientation()->set_qy(in.qy);
  pose->mutable_orientation()->set_qz(in.qz);
  pose->mutable_orientation()->set_qw(in.qw);
  pose->mutable_linear_velocity()->set_x(in.vx);
  pose->mutable_linear_velocity()->set_y(in.vy);
  pose->mutable_linear_velocity()->set_z(in.vz);
  pose->mutable_angular_velocity()->set_x(in.wx);
  pose->mutable_angular_velocity()->set_y(in.wy);
  pose->mutable_angular_velocity()->set_z(in.wz);
}

/**
 * @brief Convert CyberRT TransformStampeds to ROS 2 TFMessage view.
 */
inline void CyberTransformToRos2TF(
    const apollo::transform::TransformStampeds& in, Ros2TFMessageView* out) {
  if (!out) return;
  out->transforms.clear();
  out->transforms.reserve(static_cast<std::size_t>(in.transforms_size()));
  for (int i = 0; i < in.transforms_size(); ++i) {
    const auto& src = in.transforms(i);
    Ros2TransformView dst;
    dst.stamp = Ros2Stamp::FromSeconds(src.header().timestamp_sec());
    dst.frame_id = src.header().frame_id();
    dst.child_frame_id = src.child_frame_id();
    dst.tx = src.transform().translation().x();
    dst.ty = src.transform().translation().y();
    dst.tz = src.transform().translation().z();
    dst.qx = src.transform().rotation().qx();
    dst.qy = src.transform().rotation().qy();
    dst.qz = src.transform().rotation().qz();
    dst.qw = src.transform().rotation().qw();
    out->transforms.push_back(std::move(dst));
  }
}

/**
 * @brief Convert ROS 2 TFMessage view to CyberRT TransformStampeds.
 */
inline void Ros2TFToCyberTransform(
    const Ros2TFMessageView& in, apollo::transform::TransformStampeds* out) {
  if (!out) return;
  out->Clear();
  for (const auto& src : in.transforms) {
    auto* dst = out->add_transforms();
    dst->mutable_header()->set_frame_id(src.frame_id);
    dst->mutable_header()->set_timestamp_sec(src.stamp.ToSeconds());
    dst->set_child_frame_id(src.child_frame_id);
    auto* tf = dst->mutable_transform();
    tf->mutable_translation()->set_x(src.tx);
    tf->mutable_translation()->set_y(src.ty);
    tf->mutable_translation()->set_z(src.tz);
    tf->mutable_rotation()->set_qx(src.qx);
    tf->mutable_rotation()->set_qy(src.qy);
    tf->mutable_rotation()->set_qz(src.qz);
    tf->mutable_rotation()->set_qw(src.qw);
  }
}

}  // namespace ros_bridge
}  // namespace cyber
}  // namespace apollo

#endif  // CYBER_ROS_BRIDGE_JAZZY_CONVERTERS_H_
