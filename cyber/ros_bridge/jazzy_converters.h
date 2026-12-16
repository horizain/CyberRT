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

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <limits>
#include <string>
#include <vector>

#include "modules/common_msgs/localization_msgs/localization.pb.h"
#include "modules/common_msgs/sensor_msgs/pointcloud.pb.h"
#include "modules/common_msgs/transform_msgs/transform.pb.h"

#ifdef CYBER_HAS_ROS2_JAZZY
#include "nav_msgs/msg/odometry.hpp"
#include "sensor_msgs/msg/laser_scan.hpp"
#include "sensor_msgs/msg/point_cloud2.hpp"
#include "sensor_msgs/msg/point_field.hpp"
#include "tf2_msgs/msg/tf_message.hpp"
#endif

namespace apollo {
namespace cyber {
namespace ros_bridge {

inline uint32_t FloatToUint32Clamped(float v) {
  if (!std::isfinite(v) || v <= 0.0f) {
    return 0u;
  }
  const double d = static_cast<double>(v);
  constexpr double kMaxU32 =
      static_cast<double>(std::numeric_limits<uint32_t>::max());
  if (d >= kMaxU32) {
    return std::numeric_limits<uint32_t>::max();
  }
  return static_cast<uint32_t>(d);
}

inline void NormalizeQuaternion(double qx, double qy, double qz, bool has_qw,
                                double qw, double* ox, double* oy, double* oz,
                                double* ow) {
  if (!has_qw) {
    const double sq = qx * qx + qy * qy + qz * qz;
    qw = (std::isfinite(sq) && sq < 1.0) ? std::sqrt(1.0 - sq) : 0.0;
  }
  if (!std::isfinite(qx) || !std::isfinite(qy) || !std::isfinite(qz) ||
      !std::isfinite(qw)) {
    *ox = 0.0;
    *oy = 0.0;
    *oz = 0.0;
    *ow = 1.0;
    return;
  }
  const double norm = std::sqrt(qx * qx + qy * qy + qz * qz + qw * qw);
  if (!std::isfinite(norm) || norm < 1e-9) {
    *ox = 0.0;
    *oy = 0.0;
    *oz = 0.0;
    *ow = 1.0;
    return;
  }
  *ox = qx / norm;
  *oy = qy / norm;
  *oz = qz / norm;
  *ow = qw / norm;
}

struct Ros2Stamp {
  int32_t sec = 0;
  uint32_t nanosec = 0;

  static Ros2Stamp FromSeconds(double seconds) {
    Ros2Stamp s;
    if (!std::isfinite(seconds) || seconds <= 0.0) {
      return s;
    }
    constexpr double kMaxSec =
        static_cast<double>(std::numeric_limits<int32_t>::max());
    if (seconds >= kMaxSec) {
      s.sec = std::numeric_limits<int32_t>::max();
      s.nanosec = 999999999u;
      return s;
    }
    const double whole = std::floor(seconds);
    s.sec = static_cast<int32_t>(whole);
    const double frac = seconds - whole;
    long long ns_ll = std::llround(frac * 1e9);
    if (ns_ll < 0) {
      ns_ll = 0;
    }
    uint32_t ns = static_cast<uint32_t>(ns_ll);
    if (ns >= 1000000000u) {
      if (s.sec < std::numeric_limits<int32_t>::max()) {
        s.sec += 1;
        ns -= 1000000000u;
      } else {
        ns = 999999999u;
      }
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
    const float angle =
        scan.angle_min + static_cast<float>(i) * scan.angle_increment;
    auto* pt = out->add_point();
    pt->set_x(r * std::cos(angle));
    pt->set_y(r * std::sin(angle));
    pt->set_z(0.0f);
    if (has_intensity) {
      pt->set_intensity(FloatToUint32Clamped(scan.intensities[i]));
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
  out->point_step = 16;
  const std::size_t num_points =
      in.point_size() > 0 ? static_cast<std::size_t>(in.point_size()) : 0u;
  constexpr std::size_t kMaxPoints =
      static_cast<std::size_t>(std::numeric_limits<uint32_t>::max()) / 16u;
  const std::size_t clamped_points = std::min(num_points, kMaxPoints);
  out->width = static_cast<uint32_t>(clamped_points);
  out->row_step = out->width * out->point_step;
  out->is_dense = in.is_dense();
  out->data.resize(static_cast<std::size_t>(out->row_step));

  for (std::size_t i = 0; i < clamped_points; ++i) {
    const auto& pt = in.point(static_cast<int>(i));
    const float xyzi[4] = {pt.x(), pt.y(), pt.z(),
                           static_cast<float>(pt.intensity())};
    std::memcpy(out->data.data() + i * 16u, xyzi, 16u);
  }
}

/**
 * @brief Convert packed XYZI ROS 2 PointCloud2 back to CyberRT PointCloud.
 */
inline bool Ros2PointCloud2ToCyber(const Ros2PointCloud2View& in,
                                  apollo::drivers::PointCloud* out) {
  if (!out || in.point_step < 12) return false;

  std::size_t total_points = 0;
  if (__builtin_mul_overflow(static_cast<std::size_t>(in.width),
                             static_cast<std::size_t>(in.height),
                             &total_points)) {
    return false;
  }
  std::size_t min_row_step = 0;
  if (__builtin_mul_overflow(static_cast<std::size_t>(in.width),
                             static_cast<std::size_t>(in.point_step),
                             &min_row_step)) {
    return false;
  }
  const std::size_t eff_row_step =
      (in.row_step == 0) ? min_row_step : static_cast<std::size_t>(in.row_step);
  if (eff_row_step < min_row_step) {
    return false;
  }
  std::size_t required_bytes = 0;
  if (__builtin_mul_overflow(eff_row_step, static_cast<std::size_t>(in.height),
                             &required_bytes)) {
    return false;
  }
  if (in.data.size() < required_bytes) {
    return false;
  }

  out->Clear();
  out->mutable_header()->set_frame_id(in.frame_id);
  out->mutable_header()->set_timestamp_sec(in.stamp.ToSeconds());
  out->set_frame_id(in.frame_id);
  out->set_measurement_time(in.stamp.ToSeconds());
  out->set_height(in.height);
  out->set_width(in.width);
  out->set_is_dense(in.is_dense);

  for (uint32_t row = 0; row < in.height; ++row) {
    const std::size_t row_off = static_cast<std::size_t>(row) * eff_row_step;
    for (uint32_t col = 0; col < in.width; ++col) {
      const uint8_t* base =
          in.data.data() + row_off +
          static_cast<std::size_t>(col) * static_cast<std::size_t>(in.point_step);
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
      pt->set_intensity(FloatToUint32Clamped(intensity));
    }
  }
  return true;
}

namespace detail {

inline double FiniteOrZero(double v) noexcept {
  return std::isfinite(v) ? v : 0.0;
}

// Rotate 3D vector v by unit Hamilton quaternion q = (qx, qy, qz, qw):
// v' = R(q) * v. Callers must pass a unit quaternion (from NormalizeQuaternion).
inline void RotateVectorByUnitQuaternion(double qx, double qy, double qz,
                                         double qw, double vx, double vy,
                                         double vz, double* ox, double* oy,
                                         double* oz) {
  if (!ox || !oy || !oz) return;
  const double tx = 2.0 * (qy * vz - qz * vy);
  const double ty = 2.0 * (qz * vx - qx * vz);
  const double tz = 2.0 * (qx * vy - qy * vx);
  *ox = vx + qw * tx + (qy * tz - qz * ty);
  *oy = vy + qw * ty + (qz * tx - qx * tz);
  *oz = vz + qw * tz + (qx * ty - qy * tx);
}

// Rotate 3D vector v by inverse unit quaternion q^-1 = (-qx, -qy, -qz, qw).
inline void RotateVectorByInverseUnitQuaternion(double qx, double qy,
                                                double qz, double qw,
                                                double vx, double vy,
                                                double vz, double* ox,
                                                double* oy, double* oz) {
  RotateVectorByUnitQuaternion(-qx, -qy, -qz, qw, vx, vy, vz, ox, oy, oz);
}

}  // namespace detail

/**
 * @brief Convert CyberRT LocalizationEstimate to ROS 2 Odometry view.
 *
 * Assumes a shared child_frame_id body convention (e.g. FLU->ENU) for
 * Pose::orientation, rotating map-frame linear/angular velocities into
 * child_frame_id via v_body = R(q)^-1 * v_map. Unset or non-finite Point3D
 * components (proto2 [default = nan]) are sanitized to 0.0 before rotation.
 */
inline void CyberLocalizationToRos2Odometry(
    const apollo::localization::LocalizationEstimate& in,
    Ros2OdometryView* out, const std::string& child_frame = "base_link") {
  if (!out) return;
  out->stamp = Ros2Stamp::FromSeconds(in.header().timestamp_sec());
  out->frame_id =
      in.header().frame_id().empty() ? "odom" : in.header().frame_id();
  out->child_frame_id = child_frame;

  const auto& pose = in.pose();
  out->pos_x =
      pose.has_position() ? detail::FiniteOrZero(pose.position().x()) : 0.0;
  out->pos_y =
      pose.has_position() ? detail::FiniteOrZero(pose.position().y()) : 0.0;
  out->pos_z =
      pose.has_position() ? detail::FiniteOrZero(pose.position().z()) : 0.0;
  if (pose.has_orientation()) {
    NormalizeQuaternion(pose.orientation().qx(), pose.orientation().qy(),
                        pose.orientation().qz(), pose.orientation().has_qw(),
                        pose.orientation().qw(), &out->qx, &out->qy, &out->qz,
                        &out->qw);
  } else {
    out->qx = 0.0;
    out->qy = 0.0;
    out->qz = 0.0;
    out->qw = 1.0;
  }

  if (pose.has_linear_velocity()) {
    detail::RotateVectorByInverseUnitQuaternion(
        out->qx, out->qy, out->qz, out->qw,
        detail::FiniteOrZero(pose.linear_velocity().x()),
        detail::FiniteOrZero(pose.linear_velocity().y()),
        detail::FiniteOrZero(pose.linear_velocity().z()), &out->vx, &out->vy,
        &out->vz);
  } else {
    out->vx = 0.0;
    out->vy = 0.0;
    out->vz = 0.0;
  }

  if (pose.has_angular_velocity()) {
    detail::RotateVectorByInverseUnitQuaternion(
        out->qx, out->qy, out->qz, out->qw,
        detail::FiniteOrZero(pose.angular_velocity().x()),
        detail::FiniteOrZero(pose.angular_velocity().y()),
        detail::FiniteOrZero(pose.angular_velocity().z()), &out->wx, &out->wy,
        &out->wz);
  } else {
    out->wx = 0.0;
    out->wy = 0.0;
    out->wz = 0.0;
  }
}

/**
 * @brief Convert ROS 2 Odometry view to CyberRT LocalizationEstimate.
 *
 * Rotates ROS 2 child_frame_id linear/angular twist into Apollo map/world
 * frame via v_map = R(q) * v_body, sanitizing non-finite inputs to 0.0.
 */
inline void Ros2OdometryToCyberLocalization(
    const Ros2OdometryView& in,
    apollo::localization::LocalizationEstimate* out) {
  if (!out) return;
  out->Clear();
  const double ts = in.stamp.ToSeconds();
  out->mutable_header()->set_frame_id(in.frame_id);
  out->mutable_header()->set_timestamp_sec(ts);
  out->set_measurement_time(ts);
  auto* pose = out->mutable_pose();
  pose->mutable_position()->set_x(detail::FiniteOrZero(in.pos_x));
  pose->mutable_position()->set_y(detail::FiniteOrZero(in.pos_y));
  pose->mutable_position()->set_z(detail::FiniteOrZero(in.pos_z));
  double qx = 0.0, qy = 0.0, qz = 0.0, qw = 1.0;
  NormalizeQuaternion(in.qx, in.qy, in.qz, true, in.qw, &qx, &qy, &qz, &qw);
  pose->mutable_orientation()->set_qx(qx);
  pose->mutable_orientation()->set_qy(qy);
  pose->mutable_orientation()->set_qz(qz);
  pose->mutable_orientation()->set_qw(qw);
  double vx_map = 0.0, vy_map = 0.0, vz_map = 0.0;
  double wx_map = 0.0, wy_map = 0.0, wz_map = 0.0;
  detail::RotateVectorByUnitQuaternion(
      qx, qy, qz, qw, detail::FiniteOrZero(in.vx), detail::FiniteOrZero(in.vy),
      detail::FiniteOrZero(in.vz), &vx_map, &vy_map, &vz_map);
  detail::RotateVectorByUnitQuaternion(
      qx, qy, qz, qw, detail::FiniteOrZero(in.wx), detail::FiniteOrZero(in.wy),
      detail::FiniteOrZero(in.wz), &wx_map, &wy_map, &wz_map);
  pose->mutable_linear_velocity()->set_x(vx_map);
  pose->mutable_linear_velocity()->set_y(vy_map);
  pose->mutable_linear_velocity()->set_z(vz_map);
  pose->mutable_angular_velocity()->set_x(wx_map);
  pose->mutable_angular_velocity()->set_y(wy_map);
  pose->mutable_angular_velocity()->set_z(wz_map);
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
    NormalizeQuaternion(src.transform().rotation().qx(),
                        src.transform().rotation().qy(),
                        src.transform().rotation().qz(),
                        src.transform().rotation().has_qw(),
                        src.transform().rotation().qw(), &dst.qx, &dst.qy,
                        &dst.qz, &dst.qw);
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
    double qx = 0.0, qy = 0.0, qz = 0.0, qw = 1.0;
    NormalizeQuaternion(src.qx, src.qy, src.qz, true, src.qw, &qx, &qy, &qz,
                        &qw);
    tf->mutable_rotation()->set_qx(qx);
    tf->mutable_rotation()->set_qy(qy);
    tf->mutable_rotation()->set_qz(qz);
    tf->mutable_rotation()->set_qw(qw);
  }
}

#ifdef CYBER_HAS_ROS2_JAZZY
/**
 * @brief Direct ROS 2 Jazzy/Humble native message adapters.
 */
inline void LaserScanToCyberPointCloud(const sensor_msgs::msg::LaserScan& scan,
                                       apollo::drivers::PointCloud* out) {
  Ros2LaserScanView view;
  view.stamp.sec = scan.header.stamp.sec;
  view.stamp.nanosec = scan.header.stamp.nanosec;
  view.frame_id = scan.header.frame_id;
  view.angle_min = scan.angle_min;
  view.angle_max = scan.angle_max;
  view.angle_increment = scan.angle_increment;
  view.range_min = scan.range_min;
  view.range_max = scan.range_max;
  view.ranges = scan.ranges;
  view.intensities = scan.intensities;
  LaserScanToCyberPointCloud(view, out);
}

inline void CyberPointCloudToRos2(const apollo::drivers::PointCloud& in,
                                  sensor_msgs::msg::PointCloud2* out) {
  if (!out) return;
  Ros2PointCloud2View view;
  CyberPointCloudToRos2(in, &view);
  out->header.stamp.sec = view.stamp.sec;
  out->header.stamp.nanosec = view.stamp.nanosec;
  out->header.frame_id = view.frame_id;
  out->height = view.height;
  out->width = view.width;
  out->point_step = view.point_step;
  out->row_step = view.row_step;
  out->is_bigendian = false;
  out->is_dense = view.is_dense;
  out->fields.resize(4);
  const char* names[4] = {"x", "y", "z", "intensity"};
  for (uint32_t i = 0; i < 4; ++i) {
    out->fields[i].name = names[i];
    out->fields[i].offset = i * 4u;
    out->fields[i].datatype = sensor_msgs::msg::PointField::FLOAT32;
    out->fields[i].count = 1;
  }
  out->data = std::move(view.data);
}

inline bool Ros2PointCloud2ToCyber(const sensor_msgs::msg::PointCloud2& in,
                                  apollo::drivers::PointCloud* out) {
  Ros2PointCloud2View view;
  view.stamp.sec = in.header.stamp.sec;
  view.stamp.nanosec = in.header.stamp.nanosec;
  view.frame_id = in.header.frame_id;
  view.height = in.height;
  view.width = in.width;
  view.point_step = in.point_step;
  view.row_step = in.row_step;
  view.is_dense = in.is_dense;
  view.data = in.data;
  return Ros2PointCloud2ToCyber(view, out);
}

inline void CyberLocalizationToRos2Odometry(
    const apollo::localization::LocalizationEstimate& in,
    nav_msgs::msg::Odometry* out,
    const std::string& child_frame = "base_link") {
  if (!out) return;
  Ros2OdometryView view;
  CyberLocalizationToRos2Odometry(in, &view, child_frame);
  out->header.stamp.sec = view.stamp.sec;
  out->header.stamp.nanosec = view.stamp.nanosec;
  out->header.frame_id = view.frame_id;
  out->child_frame_id = view.child_frame_id;
  out->pose.pose.position.x = view.pos_x;
  out->pose.pose.position.y = view.pos_y;
  out->pose.pose.position.z = view.pos_z;
  out->pose.pose.orientation.x = view.qx;
  out->pose.pose.orientation.y = view.qy;
  out->pose.pose.orientation.z = view.qz;
  out->pose.pose.orientation.w = view.qw;
  out->twist.twist.linear.x = view.vx;
  out->twist.twist.linear.y = view.vy;
  out->twist.twist.linear.z = view.vz;
  out->twist.twist.angular.x = view.wx;
  out->twist.twist.angular.y = view.wy;
  out->twist.twist.angular.z = view.wz;
}

inline void Ros2OdometryToCyberLocalization(
    const nav_msgs::msg::Odometry& in,
    apollo::localization::LocalizationEstimate* out) {
  Ros2OdometryView view;
  view.stamp.sec = in.header.stamp.sec;
  view.stamp.nanosec = in.header.stamp.nanosec;
  view.frame_id = in.header.frame_id;
  view.child_frame_id = in.child_frame_id;
  view.pos_x = in.pose.pose.position.x;
  view.pos_y = in.pose.pose.position.y;
  view.pos_z = in.pose.pose.position.z;
  view.qx = in.pose.pose.orientation.x;
  view.qy = in.pose.pose.orientation.y;
  view.qz = in.pose.pose.orientation.z;
  view.qw = in.pose.pose.orientation.w;
  view.vx = in.twist.twist.linear.x;
  view.vy = in.twist.twist.linear.y;
  view.vz = in.twist.twist.linear.z;
  view.wx = in.twist.twist.angular.x;
  view.wy = in.twist.twist.angular.y;
  view.wz = in.twist.twist.angular.z;
  Ros2OdometryToCyberLocalization(view, out);
}

inline void CyberTransformToRos2TF(
    const apollo::transform::TransformStampeds& in,
    tf2_msgs::msg::TFMessage* out) {
  if (!out) return;
  Ros2TFMessageView view;
  CyberTransformToRos2TF(in, &view);
  out->transforms.clear();
  out->transforms.reserve(view.transforms.size());
  for (const auto& src : view.transforms) {
    geometry_msgs::msg::TransformStamped dst;
    dst.header.stamp.sec = src.stamp.sec;
    dst.header.stamp.nanosec = src.stamp.nanosec;
    dst.header.frame_id = src.frame_id;
    dst.child_frame_id = src.child_frame_id;
    dst.transform.translation.x = src.tx;
    dst.transform.translation.y = src.ty;
    dst.transform.translation.z = src.tz;
    dst.transform.rotation.x = src.qx;
    dst.transform.rotation.y = src.qy;
    dst.transform.rotation.z = src.qz;
    dst.transform.rotation.w = src.qw;
    out->transforms.push_back(std::move(dst));
  }
}

inline void Ros2TFToCyberTransform(const tf2_msgs::msg::TFMessage& in,
                                   apollo::transform::TransformStampeds* out) {
  Ros2TFMessageView view;
  view.transforms.reserve(in.transforms.size());
  for (const auto& src : in.transforms) {
    Ros2TransformView dst;
    dst.stamp.sec = src.header.stamp.sec;
    dst.stamp.nanosec = src.header.stamp.nanosec;
    dst.frame_id = src.header.frame_id;
    dst.child_frame_id = src.child_frame_id;
    dst.tx = src.transform.translation.x;
    dst.ty = src.transform.translation.y;
    dst.tz = src.transform.translation.z;
    dst.qx = src.transform.rotation.x;
    dst.qy = src.transform.rotation.y;
    dst.qz = src.transform.rotation.z;
    dst.qw = src.transform.rotation.w;
    view.transforms.push_back(std::move(dst));
  }
  Ros2TFToCyberTransform(view, out);
}
#endif  // CYBER_HAS_ROS2_JAZZY

}  // namespace ros_bridge
}  // namespace cyber
}  // namespace apollo

#endif  // CYBER_ROS_BRIDGE_JAZZY_CONVERTERS_H_
