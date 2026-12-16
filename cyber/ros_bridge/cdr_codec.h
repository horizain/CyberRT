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

#ifndef CYBER_ROS_BRIDGE_CDR_CODEC_H_
#define CYBER_ROS_BRIDGE_CDR_CODEC_H_

#include <algorithm>
#include <array>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <string>
#include <vector>

#include "cyber/ros_bridge/jazzy_converters.h"

namespace apollo {
namespace cyber {
namespace ros_bridge {

inline bool IsValidZenohSegment(const std::string& seg) {
  if (seg.empty()) return false;
  for (char c : seg) {
    const unsigned char uc = static_cast<unsigned char>(c);
    if (uc < 0x20 || uc == 0x7f || c == '/' || c == '*' || c == '$' ||
        c == '?' || c == '#' || std::isspace(uc)) {
      return false;
    }
  }
  return true;
}

// ROS 2 Jazzy rmw_zenoh_cpp standard key expression format:
//   <domain_id>/<topic_without_leading_slash>/<dds_type_name>/<type_hash>
// Example:
//   0/odom/nav_msgs::msg::dds_::Odometry_/RIHS01_...
inline std::string MakeRmwZenohKeyExpr(uint32_t domain_id,
                                       const std::string& ros2_topic,
                                       const std::string& dds_type_name,
                                       const std::string& type_hash =
                                           "TypeHashNotSupported") {
  std::string clean_topic;
  clean_topic.reserve(ros2_topic.size());
  bool prev_slash = true;
  for (char c : ros2_topic) {
    const unsigned char uc = static_cast<unsigned char>(c);
    if (uc < 0x20 || uc == 0x7f || c == '*' || c == '$' || c == '?' ||
        c == '#' || std::isspace(uc)) {
      return "";
    }
    if (c == '/') {
      if (!prev_slash) {
        clean_topic.push_back('/');
        prev_slash = true;
      }
    } else {
      clean_topic.push_back(c);
      prev_slash = false;
    }
  }
  while (!clean_topic.empty() && clean_topic.back() == '/') {
    clean_topic.pop_back();
  }
  if (clean_topic.empty() || !IsValidZenohSegment(dds_type_name) ||
      !IsValidZenohSegment(type_hash)) {
    return "";
  }
  return std::to_string(domain_id) + "/" + clean_topic + "/" + dds_type_name +
         "/" + type_hash;
}

// Standard ROS 2 Jazzy DDS type names used by rmw_zenoh_cpp.
constexpr const char* kDdsTypeLaserScan = "sensor_msgs::msg::dds_::LaserScan_";
constexpr const char* kDdsTypePointCloud2 =
    "sensor_msgs::msg::dds_::PointCloud2_";
constexpr const char* kDdsTypeOdometry = "nav_msgs::msg::dds_::Odometry_";
constexpr const char* kDdsTypeTwist = "geometry_msgs::msg::dds_::Twist_";
constexpr const char* kDdsTypeTFMessage = "tf2_msgs::msg::dds_::TFMessage_";

struct Ros2TwistView {
  double linear_x = 0.0;
  double linear_y = 0.0;
  double linear_z = 0.0;
  double angular_x = 0.0;
  double angular_y = 0.0;
  double angular_z = 0.0;
};

// Minimal, bounds-checked XCDR1 Little-Endian (CDR_LE) writer.
// Wire format: 4-byte RTPS encapsulation header {0x00, 0x01, 0x00, 0x00}
// followed by payload aligned relative to byte offset 4.
class CdrWriter {
 public:
  static constexpr size_t kHeaderSize = 4;

  explicit CdrWriter(size_t reserve_bytes = 256) {
    buf_.reserve(std::max(reserve_bytes, kHeaderSize));
    ResetHeader();
  }

  void Align(size_t alignment) {
    if (alignment <= 1 || buf_.size() < kHeaderSize) return;
    const size_t payload_off = buf_.size() - kHeaderSize;
    const size_t rem = payload_off % alignment;
    if (rem != 0) {
      buf_.insert(buf_.end(), alignment - rem, 0x00);
    }
  }

  void WriteU8(uint8_t v) { buf_.push_back(v); }
  void WriteBool(bool v) { buf_.push_back(v ? 1u : 0u); }

  void WriteU32(uint32_t v) {
    Align(4);
    const uint8_t bytes[4] = {
        static_cast<uint8_t>(v & 0xFFu),
        static_cast<uint8_t>((v >> 8) & 0xFFu),
        static_cast<uint8_t>((v >> 16) & 0xFFu),
        static_cast<uint8_t>((v >> 24) & 0xFFu),
    };
    buf_.insert(buf_.end(), bytes, bytes + 4);
  }

  void WriteI32(int32_t v) { WriteU32(static_cast<uint32_t>(v)); }

  void WriteF32(float v) {
    uint32_t bits = 0;
    std::memcpy(&bits, &v, sizeof(bits));
    WriteU32(bits);
  }

  void WriteU64(uint64_t v) {
    Align(8);
    uint8_t bytes[8];
    for (int i = 0; i < 8; ++i) {
      bytes[i] = static_cast<uint8_t>((v >> (i * 8)) & 0xFFu);
    }
    buf_.insert(buf_.end(), bytes, bytes + 8);
  }

  void WriteF64(double v) {
    uint64_t bits = 0;
    std::memcpy(&bits, &v, sizeof(bits));
    WriteU64(bits);
  }

  void WriteString(const std::string& s) {
    constexpr size_t kMaxStr =
        static_cast<size_t>(std::numeric_limits<uint32_t>::max()) - 1u;
    const size_t clamped = std::min(s.size(), kMaxStr);
    WriteU32(static_cast<uint32_t>(clamped + 1u));
    buf_.insert(buf_.end(), s.begin(), s.begin() + static_cast<ptrdiff_t>(clamped));
    buf_.push_back(0x00);
  }

  void WriteBytes(const uint8_t* data, size_t len) {
    if (len > 0 && data != nullptr) {
      buf_.insert(buf_.end(), data, data + len);
    }
  }

  const std::vector<uint8_t>& Data() const { return buf_; }
  std::vector<uint8_t> Take() {
    auto out = std::move(buf_);
    buf_.clear();
    ResetHeader();
    return out;
  }

 private:
  void ResetHeader() {
    buf_.push_back(0x00);
    buf_.push_back(0x01);  // CDR_LE
    buf_.push_back(0x00);
    buf_.push_back(0x00);
  }

  std::vector<uint8_t> buf_;
};

// Minimal, bounds-checked XCDR1 Little-Endian (CDR_LE) reader.
class CdrReader {
 public:
  static constexpr size_t kHeaderSize = 4;
  static constexpr uint32_t kMaxStringBytes = 1u * 1024u * 1024u;
  static constexpr uint32_t kMaxSeqElements = 16u * 1024u * 1024u;

  CdrReader(const uint8_t* data, size_t size) : data_(data), size_(size) {
    if (data_ == nullptr || size_ < kHeaderSize) {
      ok_ = false;
      return;
    }
    // Accept standard XCDR1 Little-Endian encapsulation: {0x00, 0x01, _, _}
    if (data_[0] != 0x00 || data_[1] != 0x01) {
      ok_ = false;
      return;
    }
    pos_ = kHeaderSize;
  }

  bool ok() const { return ok_; }
  size_t remaining() const { return ok_ && pos_ <= size_ ? (size_ - pos_) : 0; }

  bool Align(size_t alignment) {
    if (!ok_) return false;
    if (alignment <= 1) return true;
    const size_t payload_off = pos_ - kHeaderSize;
    const size_t rem = payload_off % alignment;
    if (rem != 0) {
      const size_t pad = alignment - rem;
      if (pad > size_ - pos_) {
        ok_ = false;
        return false;
      }
      pos_ += pad;
    }
    return true;
  }

  bool ReadU8(uint8_t* out) {
    if (!ok_ || size_ - pos_ < 1) {
      ok_ = false;
      return false;
    }
    *out = data_[pos_++];
    return true;
  }

  bool ReadBool(bool* out) {
    uint8_t v = 0;
    if (!ReadU8(&v)) return false;
    if (v > 1u) {
      ok_ = false;
      return false;
    }
    *out = (v == 1u);
    return true;
  }

  bool ReadU32(uint32_t* out) {
    if (!Align(4) || size_ - pos_ < 4) {
      ok_ = false;
      return false;
    }
    *out = static_cast<uint32_t>(data_[pos_]) |
           (static_cast<uint32_t>(data_[pos_ + 1]) << 8) |
           (static_cast<uint32_t>(data_[pos_ + 2]) << 16) |
           (static_cast<uint32_t>(data_[pos_ + 3]) << 24);
    pos_ += 4;
    return true;
  }

  bool ReadI32(int32_t* out) {
    uint32_t v = 0;
    if (!ReadU32(&v)) return false;
    *out = static_cast<int32_t>(v);
    return true;
  }

  bool ReadF32(float* out) {
    uint32_t bits = 0;
    if (!ReadU32(&bits)) return false;
    std::memcpy(out, &bits, sizeof(float));
    return true;
  }

  bool ReadU64(uint64_t* out) {
    if (!Align(8) || size_ - pos_ < 8) {
      ok_ = false;
      return false;
    }
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) {
      v |= static_cast<uint64_t>(data_[pos_ + i]) << (i * 8);
    }
    pos_ += 8;
    *out = v;
    return true;
  }

  bool ReadF64(double* out) {
    uint64_t bits = 0;
    if (!ReadU64(&bits)) return false;
    std::memcpy(out, &bits, sizeof(double));
    return true;
  }

  bool ReadString(std::string* out) {
    uint32_t len_with_nul = 0;
    if (!ReadU32(&len_with_nul)) return false;
    if (len_with_nul == 0 || len_with_nul > kMaxStringBytes ||
        len_with_nul > size_ - pos_) {
      ok_ = false;
      return false;
    }
    const size_t str_len = static_cast<size_t>(len_with_nul) - 1;
    // XCDR1 requires the trailing NUL terminator byte to be 0x00.
    if (data_[pos_ + str_len] != 0x00) {
      ok_ = false;
      return false;
    }
    out->assign(reinterpret_cast<const char*>(data_ + pos_), str_len);
    pos_ += len_with_nul;
    return true;
  }

  bool ReadBytes(std::vector<uint8_t>* out, size_t len) {
    if (!ok_ || len > size_ - pos_) {
      ok_ = false;
      return false;
    }
    out->assign(data_ + pos_, data_ + pos_ + len);
    pos_ += len;
    return true;
  }

  bool SkipBytes(size_t len) {
    if (!ok_ || len > size_ - pos_) {
      ok_ = false;
      return false;
    }
    pos_ += len;
    return true;
  }

 private:
  const uint8_t* data_ = nullptr;
  size_t size_ = 0;
  size_t pos_ = 0;
  bool ok_ = true;
};

// --- std_msgs/msg/Header ---
inline void EncodeHeaderCdr(const Ros2Stamp& stamp, const std::string& frame_id,
                            CdrWriter* w) {
  w->WriteI32(stamp.sec);
  w->WriteU32(stamp.nanosec);
  w->WriteString(frame_id);
}

inline bool DecodeHeaderCdr(CdrReader* r, Ros2Stamp* stamp,
                            std::string* frame_id) {
  return r->ReadI32(&stamp->sec) && r->ReadU32(&stamp->nanosec) &&
         r->ReadString(frame_id);
}

// --- sensor_msgs/msg/LaserScan ---
inline std::vector<uint8_t> EncodeLaserScanCdr(const Ros2LaserScanView& scan) {
  constexpr size_t kMaxU32 = std::numeric_limits<uint32_t>::max();
  const size_t n_ranges = std::min(scan.ranges.size(), kMaxU32);
  const size_t n_int = std::min(scan.intensities.size(), kMaxU32);
  CdrWriter w(128 + (n_ranges + n_int) * 4);
  EncodeHeaderCdr(scan.stamp, scan.frame_id, &w);
  w.WriteF32(scan.angle_min);
  w.WriteF32(scan.angle_max);
  w.WriteF32(scan.angle_increment);
  w.WriteF32(0.0f);  // time_increment
  w.WriteF32(0.0f);  // scan_time
  w.WriteF32(scan.range_min);
  w.WriteF32(scan.range_max);
  w.WriteU32(static_cast<uint32_t>(n_ranges));
  for (size_t i = 0; i < n_ranges; ++i) w.WriteF32(scan.ranges[i]);
  w.WriteU32(static_cast<uint32_t>(n_int));
  for (size_t i = 0; i < n_int; ++i) w.WriteF32(scan.intensities[i]);
  return w.Take();
}

inline bool DecodeLaserScanCdr(const uint8_t* data, size_t size,
                               Ros2LaserScanView* out) {
  if (!out) return false;
  CdrReader r(data, size);
  float time_inc = 0.0f, scan_time = 0.0f;
  if (!DecodeHeaderCdr(&r, &out->stamp, &out->frame_id)) return false;
  if (!r.ReadF32(&out->angle_min) || !r.ReadF32(&out->angle_max) ||
      !r.ReadF32(&out->angle_increment) || !r.ReadF32(&time_inc) ||
      !r.ReadF32(&scan_time) || !r.ReadF32(&out->range_min) ||
      !r.ReadF32(&out->range_max)) {
    return false;
  }
  uint32_t n_ranges = 0;
  if (!r.ReadU32(&n_ranges) || n_ranges > CdrReader::kMaxSeqElements ||
      static_cast<size_t>(n_ranges) * 4u > r.remaining()) {
    return false;
  }
  out->ranges.resize(n_ranges);
  for (uint32_t i = 0; i < n_ranges; ++i) {
    if (!r.ReadF32(&out->ranges[i])) return false;
  }
  uint32_t n_int = 0;
  if (!r.ReadU32(&n_int) || n_int > CdrReader::kMaxSeqElements ||
      static_cast<size_t>(n_int) * 4u > r.remaining()) {
    return false;
  }
  out->intensities.resize(n_int);
  for (uint32_t i = 0; i < n_int; ++i) {
    if (!r.ReadF32(&out->intensities[i])) return false;
  }
  return r.ok();
}

// --- sensor_msgs/msg/PointCloud2 (packed FLOAT32 XYZ or XYZI layout) ---
inline std::vector<uint8_t> EncodePointCloud2Cdr(
    const Ros2PointCloud2View& pc) {
  constexpr size_t kMaxU32 = std::numeric_limits<uint32_t>::max();
  const size_t data_len = std::min(pc.data.size(), kMaxU32);
  const uint32_t num_fields = (pc.point_step >= 16u) ? 4u : 3u;
  CdrWriter w(256 + data_len);
  EncodeHeaderCdr(pc.stamp, pc.frame_id, &w);
  w.WriteU32(pc.height);
  w.WriteU32(pc.width);
  const char* names[4] = {"x", "y", "z", "intensity"};
  w.WriteU32(num_fields);
  for (uint32_t i = 0; i < num_fields; ++i) {
    w.WriteString(names[i]);
    w.WriteU32(i * 4u);  // offset
    w.WriteU8(7u);       // FLOAT32
    w.WriteU32(1u);      // count
  }
  w.WriteBool(false);  // is_bigendian
  w.WriteU32(pc.point_step);
  w.WriteU32(pc.row_step);
  w.WriteU32(static_cast<uint32_t>(data_len));
  w.WriteBytes(pc.data.data(), data_len);
  w.WriteBool(pc.is_dense);
  return w.Take();
}

inline bool DecodePointCloud2Cdr(const uint8_t* data, size_t size,
                                 Ros2PointCloud2View* out) {
  if (!out) return false;
  CdrReader r(data, size);
  if (!DecodeHeaderCdr(&r, &out->stamp, &out->frame_id)) return false;
  if (!r.ReadU32(&out->height) || !r.ReadU32(&out->width)) return false;
  uint32_t n_fields = 0;
  if (!r.ReadU32(&n_fields) || n_fields < 3u || n_fields > 64u) return false;
  bool has_x = false, has_y = false, has_z = false, has_i = false;
  for (uint32_t i = 0; i < n_fields; ++i) {
    std::string fname;
    uint32_t offset = 0, count = 0;
    uint8_t datatype = 0;
    if (!r.ReadString(&fname) || !r.ReadU32(&offset) || !r.ReadU8(&datatype) ||
        !r.ReadU32(&count)) {
      return false;
    }
    if (fname == "x") {
      if (datatype != 7u || count != 1u || offset != 0u) return false;
      has_x = true;
    } else if (fname == "y") {
      if (datatype != 7u || count != 1u || offset != 4u) return false;
      has_y = true;
    } else if (fname == "z") {
      if (datatype != 7u || count != 1u || offset != 8u) return false;
      has_z = true;
    } else if (fname == "intensity") {
      if (datatype != 7u || count != 1u || offset != 12u) return false;
      has_i = true;
    }
  }
  if (!has_x || !has_y || !has_z) return false;

  bool is_bigendian = false;
  if (!r.ReadBool(&is_bigendian) || is_bigendian) return false;
  if (!r.ReadU32(&out->point_step) || !r.ReadU32(&out->row_step)) return false;
  if (out->point_step < (has_i ? 16u : 12u)) return false;
  uint32_t data_len = 0;
  if (!r.ReadU32(&data_len) || data_len > CdrReader::kMaxSeqElements ||
      data_len > r.remaining()) {
    return false;
  }
  if (!r.ReadBytes(&out->data, data_len)) return false;
  if (!r.ReadBool(&out->is_dense)) return false;
  return r.ok();
}

// --- nav_msgs/msg/Odometry ---
inline std::vector<uint8_t> EncodeOdometryCdr(const Ros2OdometryView& odom) {
  CdrWriter w(768);
  EncodeHeaderCdr(odom.stamp, odom.frame_id, &w);
  w.WriteString(odom.child_frame_id);
  // PoseWithCovariance
  w.WriteF64(odom.pos_x);
  w.WriteF64(odom.pos_y);
  w.WriteF64(odom.pos_z);
  w.WriteF64(odom.qx);
  w.WriteF64(odom.qy);
  w.WriteF64(odom.qz);
  w.WriteF64(odom.qw);
  for (int i = 0; i < 36; ++i) w.WriteF64(0.0);
  // TwistWithCovariance
  w.WriteF64(odom.vx);
  w.WriteF64(odom.vy);
  w.WriteF64(odom.vz);
  w.WriteF64(odom.wx);
  w.WriteF64(odom.wy);
  w.WriteF64(odom.wz);
  for (int i = 0; i < 36; ++i) w.WriteF64(0.0);
  return w.Take();
}

inline bool DecodeOdometryCdr(const uint8_t* data, size_t size,
                              Ros2OdometryView* out) {
  if (!out) return false;
  CdrReader r(data, size);
  if (!DecodeHeaderCdr(&r, &out->stamp, &out->frame_id)) return false;
  if (!r.ReadString(&out->child_frame_id)) return false;
  if (!r.ReadF64(&out->pos_x) || !r.ReadF64(&out->pos_y) ||
      !r.ReadF64(&out->pos_z) || !r.ReadF64(&out->qx) || !r.ReadF64(&out->qy) ||
      !r.ReadF64(&out->qz) || !r.ReadF64(&out->qw)) {
    return false;
  }
  if (!r.SkipBytes(36u * 8u)) return false;
  if (!r.ReadF64(&out->vx) || !r.ReadF64(&out->vy) || !r.ReadF64(&out->vz) ||
      !r.ReadF64(&out->wx) || !r.ReadF64(&out->wy) || !r.ReadF64(&out->wz)) {
    return false;
  }
  if (!r.SkipBytes(36u * 8u)) return false;
  return r.ok();
}

// --- geometry_msgs/msg/Twist ---
inline std::vector<uint8_t> EncodeTwistCdr(const Ros2TwistView& tw) {
  CdrWriter w(64);
  w.WriteF64(tw.linear_x);
  w.WriteF64(tw.linear_y);
  w.WriteF64(tw.linear_z);
  w.WriteF64(tw.angular_x);
  w.WriteF64(tw.angular_y);
  w.WriteF64(tw.angular_z);
  return w.Take();
}

inline bool DecodeTwistCdr(const uint8_t* data, size_t size,
                           Ros2TwistView* out) {
  if (!out) return false;
  CdrReader r(data, size);
  if (!r.ReadF64(&out->linear_x) || !r.ReadF64(&out->linear_y) ||
      !r.ReadF64(&out->linear_z) || !r.ReadF64(&out->angular_x) ||
      !r.ReadF64(&out->angular_y) || !r.ReadF64(&out->angular_z)) {
    return false;
  }
  return r.ok();
}

// --- tf2_msgs/msg/TFMessage ---
inline std::vector<uint8_t> EncodeTFMessageCdr(const Ros2TFMessageView& tf) {
  constexpr size_t kMaxU32 = std::numeric_limits<uint32_t>::max();
  const size_t n = std::min(tf.transforms.size(), kMaxU32);
  CdrWriter w(128 + n * 96);
  w.WriteU32(static_cast<uint32_t>(n));
  for (size_t i = 0; i < n; ++i) {
    const auto& t = tf.transforms[i];
    EncodeHeaderCdr(t.stamp, t.frame_id, &w);
    w.WriteString(t.child_frame_id);
    w.WriteF64(t.tx);
    w.WriteF64(t.ty);
    w.WriteF64(t.tz);
    w.WriteF64(t.qx);
    w.WriteF64(t.qy);
    w.WriteF64(t.qz);
    w.WriteF64(t.qw);
  }
  return w.Take();
}

inline bool DecodeTFMessageCdr(const uint8_t* data, size_t size,
                               Ros2TFMessageView* out) {
  if (!out) return false;
  CdrReader r(data, size);
  uint32_t n = 0;
  // Minimum encoded TransformStamped is >= 72 bytes (8B stamp + 2x5B strings + 56B 7xf64).
  if (!r.ReadU32(&n) || n > 4096u ||
      static_cast<size_t>(n) * 72u > r.remaining()) {
    return false;
  }
  out->transforms.clear();
  out->transforms.reserve(n);
  for (uint32_t i = 0; i < n; ++i) {
    Ros2TransformView t;
    if (!DecodeHeaderCdr(&r, &t.stamp, &t.frame_id) ||
        !r.ReadString(&t.child_frame_id) || !r.ReadF64(&t.tx) ||
        !r.ReadF64(&t.ty) || !r.ReadF64(&t.tz) || !r.ReadF64(&t.qx) ||
        !r.ReadF64(&t.qy) || !r.ReadF64(&t.qz) || !r.ReadF64(&t.qw)) {
      return false;
    }
    out->transforms.push_back(std::move(t));
  }
  return r.ok();
}

}  // namespace ros_bridge
}  // namespace cyber
}  // namespace apollo

#endif  // CYBER_ROS_BRIDGE_CDR_CODEC_H_
