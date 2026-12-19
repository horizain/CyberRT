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

#include "cyber/message/pod_numeric.h"

#include <gtest/gtest.h>

#include <bit>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <limits>
#include <string>
#include <vector>

#include "cyber/message/pod_decoder.h"
#include "cyber/message/pod_schema.h"
#include "cyber/message/pod_traits.h"

namespace pod_numeric_test_types {

enum class Mode : int16_t { kIdle = 0, kAuto = 1, kReverse = -2 };

struct Vec3 {
  float x;
  float y;
  float z;
};

struct Gear {
  int32_t ratio;
  uint16_t grid[2][2];
};

struct NumericPod {
  uint64_t timestamp_ns;
  int64_t signed_ts;
  uint32_t seq;
  float ax;
  double dy;
  bool flag;
  uint8_t u8;
  int16_t s16;
  uint32_t u32;
  int32_t i32;
  int64_t i64;
  uint64_t u64;
  Mode mode;
  float cov[2][3];
  uint16_t wheels[4];
  Vec3 poses[2];
  Gear gears[2];
  char label[8];
  Vec3 whole;
};

struct BigEndianPod {
  uint16_t a;
  uint32_t b;
  float f;
  uint64_t c;
  int32_t neg;
};

struct LargeFramePod {
  uint64_t timestamp_ns;
  int32_t head;
  float samples[128];
  float tail;
};

struct NineDimPod {
  uint8_t samples[1][1][1][1][1][1][1][1][2];
};

struct Dims32Pod {
  uint8_t samples[1][1][1][1][1][1][1][1][1][1][1][1][1][1][1][1][1][1][1][1][1][1][1][1][1][1][1][1][1][1][1][2];
};

struct Dims33Pod {
  uint8_t samples[1][1][1][1][1][1][1][1][1][1][1][1][1][1][1][1][1][1][1][1][1][1][1][1][1][1][1][1][1][1][1][1][2];
};

}  // namespace pod_numeric_test_types

CYBER_DEFINE_POD_MESSAGE(pod_numeric_test_types::NumericPod, 3)
CYBER_DEFINE_POD_MESSAGE(pod_numeric_test_types::BigEndianPod, 7)
CYBER_DEFINE_POD_MESSAGE(pod_numeric_test_types::LargeFramePod, 11)
CYBER_DEFINE_POD_MESSAGE(pod_numeric_test_types::NineDimPod, 1)
CYBER_DEFINE_POD_MESSAGE(pod_numeric_test_types::Dims32Pod, 1)
CYBER_DEFINE_POD_MESSAGE(pod_numeric_test_types::Dims33Pod, 1)

namespace apollo {
namespace cyber {
namespace message {
namespace {

using pod_numeric_test_types::BigEndianPod;
using pod_numeric_test_types::Dims32Pod;
using pod_numeric_test_types::Dims33Pod;
using pod_numeric_test_types::LargeFramePod;
using pod_numeric_test_types::NineDimPod;
using pod_numeric_test_types::NumericPod;

template <typename T>
std::vector<uint8_t> MakeWire(const T& msg) {
  std::vector<uint8_t> wire(PodWireAllocSize<T>(), 0);
  EXPECT_TRUE(WritePodInBuffer<T>(wire.data(), wire.size(), msg));
  return wire;
}

NumericPod SamplePod() {
  NumericPod msg{};
  msg.timestamp_ns = std::numeric_limits<uint64_t>::max();
  msg.signed_ts = std::numeric_limits<int64_t>::min();
  msg.seq = 42;
  msg.ax = 1.5f;
  msg.dy = -2.25;
  msg.flag = true;
  msg.u8 = 200;
  msg.s16 = -1234;
  msg.u32 = 4000000000u;
  msg.i32 = -2000000000;
  msg.i64 = std::numeric_limits<int64_t>::max();
  msg.u64 = std::numeric_limits<uint64_t>::max();
  msg.mode = pod_numeric_test_types::Mode::kReverse;
  for (int i = 0; i < 2; ++i) {
    for (int j = 0; j < 3; ++j) {
      msg.cov[i][j] = static_cast<float>(i * 3 + j) + 0.5f;
    }
  }
  for (int i = 0; i < 4; ++i) msg.wheels[i] = static_cast<uint16_t>(100 + i);
  msg.poses[0] = {1.0f, 2.0f, 3.0f};
  msg.poses[1] = {4.0f, -7.75f, 6.0f};
  msg.gears[0].ratio = 10;
  msg.gears[0].grid[0][0] = 1;
  msg.gears[1].ratio = -20;
  msg.gears[1].grid[1][0] = 4321;
  std::memcpy(msg.label, "abc", 4);
  msg.whole = {9.0f, 8.0f, 7.0f};
  return msg;
}

const std::vector<uint8_t>& SampleWire() {
  static const std::vector<uint8_t> wire = MakeWire(SamplePod());
  return wire;
}

const PodSchemaDesc& SampleSchema() {
  static const PodSchemaDesc schema =
      BuildPodSchemaDesc<NumericPod>();
  return schema;
}

void ExpectRead(const PodSchemaDesc& schema, const std::vector<uint8_t>& wire,
                std::string_view path, long double expected,
                const void* start = nullptr, size_t start_size = 0) {
  PodNumericField field;
  std::string err;
  ASSERT_TRUE(ResolvePodNumericField(schema, path, &field, &err) != 0)
      << path << " err=" << err;
  long double value = 0;
  const void* ptr = start != nullptr ? start : wire.data();
  const size_t size = start != nullptr ? start_size : wire.size();
  ASSERT_TRUE(ReadPodNumericField(field, ptr, size, &value)) << path;
  EXPECT_EQ(value, expected) << path;
}

void ExpectResolveFail(const PodSchemaDesc& schema, std::string_view path) {
  PodNumericField field;
  std::string err;
  EXPECT_FALSE(ResolvePodNumericField(schema, path, &field, &err)) << path;
  EXPECT_FALSE(err.empty()) << path;
  EXPECT_FALSE(field.valid) << path;
}

void ExpectReadFail(const PodSchemaDesc& schema, const std::vector<uint8_t>& wire,
                    std::string_view path) {
  PodNumericField field;
  std::string err;
  ASSERT_TRUE(ResolvePodNumericField(schema, path, &field, &err) != 0)
      << path << " err=" << err;
  long double value = 0;
  EXPECT_FALSE(ReadPodNumericField(field, wire.data(), wire.size(), &value))
      << path;
}

void PutBE16(uint8_t* p, uint16_t v) {
  p[0] = static_cast<uint8_t>(v >> 8);
  p[1] = static_cast<uint8_t>(v);
}

void PutBE32(uint8_t* p, uint32_t v) {
  for (int i = 0; i < 4; ++i) p[i] = static_cast<uint8_t>(v >> (24 - 8 * i));
}

void PutBE64(uint8_t* p, uint64_t v) {
  for (int i = 0; i < 8; ++i) p[i] = static_cast<uint8_t>(v >> (56 - 8 * i));
}

TEST(PodNumericTest, FormatPreservesIntegersAndPrecision) {
  EXPECT_EQ(FormatPodNumericValue(
                static_cast<long double>(std::numeric_limits<uint64_t>::max())),
            "18446744073709551615");
  EXPECT_EQ(FormatPodNumericValue(
                static_cast<long double>(std::numeric_limits<int64_t>::min())),
            "-9223372036854775808");
  EXPECT_EQ(FormatPodNumericValue(0.0L), "0");
  EXPECT_EQ(FormatPodNumericValue(3.0L), "3");
  EXPECT_EQ(FormatPodNumericValue(static_cast<long double>(0.1f)), "0.1");
  EXPECT_EQ(FormatPodNumericValue(static_cast<long double>(0.1)), "0.1");
  EXPECT_EQ(FormatPodNumericValue(3.141592653589793L),
            "3.141592653589793");
  EXPECT_EQ(FormatPodNumericValue(
                static_cast<long double>(std::numeric_limits<float>::max())),
            "3.4028235e+38");
  EXPECT_EQ(FormatPodNumericValue(-std::numeric_limits<long double>::infinity()),
            "-inf");
  EXPECT_EQ(FormatPodNumericValue(std::numeric_limits<long double>::quiet_NaN()),
            "nan");
  EXPECT_EQ(FormatPodNumericValue(-1234567890123456789.0L),
            "-1234567890123456789");
}

TEST(PodNumericTest, ResolveAndReadScalarsArraysAndStructs) {
  const auto& schema = SampleSchema();
  const auto& wire = SampleWire();
  ExpectRead(schema, wire, "timestamp_ns",
             static_cast<long double>(UINT64_MAX));
  ExpectRead(schema, wire, "signed_ts",
             static_cast<long double>(INT64_MIN));
  ExpectRead(schema, wire, "seq", 42);
  ExpectRead(schema, wire, "ax", 1.5L);
  ExpectRead(schema, wire, "dy", -2.25L);
  ExpectRead(schema, wire, "flag", 1);
  ExpectRead(schema, wire, "u8", 200);
  ExpectRead(schema, wire, "s16", -1234);
  ExpectRead(schema, wire, "u32", 4000000000.0L);
  ExpectRead(schema, wire, "i32", -2000000000.0L);
  ExpectRead(schema, wire, "i64",
             static_cast<long double>(INT64_MAX));
  ExpectRead(schema, wire, "u64",
             static_cast<long double>(UINT64_MAX));
  ExpectRead(schema, wire, "mode", -2);
  ExpectRead(schema, wire, "cov[0][0]", 0.5L);
  ExpectRead(schema, wire, "cov[1][2]", 5.5L);
  ExpectRead(schema, wire, "wheels[3]", 103);
  ExpectRead(schema, wire, "poses[1].y", -7.75L);
  ExpectRead(schema, wire, "gears[0].ratio", 10);
  ExpectRead(schema, wire, "gears[1].grid[1][0]", 4321);
  ExpectRead(schema, wire, "whole.x", 9.0L);

  PodNumericField ts;
  std::string err;
  ASSERT_TRUE(ResolvePodNumericField(schema, "timestamp_ns", &ts, &err));
  long double value = 0;
  ASSERT_TRUE(ReadPodNumericField(ts, wire.data(), wire.size(), &value));
  EXPECT_EQ(FormatPodNumericValue(value), "18446744073709551615");
}

TEST(PodNumericTest, MisalignedWireBuffer) {
  const auto& schema = SampleSchema();
  const auto wire = SampleWire();
  std::vector<uint8_t> shifted(wire.size() + 3, 0);
  std::memcpy(shifted.data() + 3, wire.data(), wire.size());
  ExpectRead(schema, wire, "timestamp_ns",
             static_cast<long double>(UINT64_MAX), shifted.data() + 3,
             wire.size());
  ExpectRead(schema, wire, "ax", 1.5L, shifted.data() + 3, wire.size());
  ExpectRead(schema, wire, "cov[1][2]", 5.5L, shifted.data() + 3, wire.size());
}

TEST(PodNumericTest, BigEndianWireAndHeader) {
  const PodSchemaDesc schema = BuildPodSchemaDesc<BigEndianPod>();
  const auto* fa = schema.FindField("a");
  const auto* fb = schema.FindField("b");
  const auto* ff = schema.FindField("f");
  const auto* fc = schema.FindField("c");
  const auto* fn = schema.FindField("neg");
  ASSERT_NE(fa, nullptr);
  ASSERT_NE(fb, nullptr);
  ASSERT_NE(ff, nullptr);
  ASSERT_NE(fc, nullptr);
  ASSERT_NE(fn, nullptr);

  const size_t off = sizeof(PodWireHeader);
  std::vector<uint8_t> wire(off + schema.size, 0);
  PutBE32(wire.data() + 0, kPodWireMagic);
  PutBE32(wire.data() + 4, schema.version);
  PutBE64(wire.data() + 8, schema.type_hash);
  PutBE32(wire.data() + 16, schema.size);
  PutBE16(wire.data() + 20, static_cast<uint16_t>(off));
  PutBE16(wire.data() + 22, kPodFlagBigEndian);
  PutBE64(wire.data() + 24, schema.layout_hash);

  uint8_t* payload = wire.data() + off;
  PutBE16(payload + fa->offset, 0xBEEF);
  PutBE32(payload + fb->offset, 0x12345678u);
  PutBE32(payload + ff->offset, std::bit_cast<uint32_t>(-3.25f));
  PutBE64(payload + fc->offset, 0x0102030405060708ull);
  PutBE32(payload + fn->offset, static_cast<uint32_t>(-77));

  ExpectRead(schema, wire, "a", 0xBEEF);
  ExpectRead(schema, wire, "b", static_cast<long double>(0x12345678u));
  ExpectRead(schema, wire, "f", -3.25L);
  ExpectRead(schema, wire, "c",
             static_cast<long double>(0x0102030405060708ull));
  ExpectRead(schema, wire, "neg", -77);

  // Invalid endian flag rejected.
  PutBE16(wire.data() + 22, 0x0003);
  PodNumericField field;
  ASSERT_TRUE(ResolvePodNumericField(schema, "a", &field));
  long double value = 0;
  EXPECT_FALSE(ReadPodNumericField(field, wire.data(), wire.size(), &value));
}

TEST(PodNumericTest, LegacyOpaqueAndLayoutMismatch) {
  const auto& schema = SampleSchema();
  std::vector<uint8_t> wire = SampleWire();
  PodNumericField field;
  ASSERT_TRUE(ResolvePodNumericField(schema, "seq", &field));
  long double value = 0;

  // Legacy frames reserved == 0 are accepted when schema is known.
  std::memset(wire.data() + 24, 0, 8);
  ASSERT_TRUE(ReadPodNumericField(field, wire.data(), wire.size(), &value));
  EXPECT_EQ(value, 42);

  // Opaque marker is rejected.
  uint64_t opaque = kPodOpaqueLayoutHash;
  std::memcpy(wire.data() + 24, &opaque, 8);
  EXPECT_FALSE(ReadPodNumericField(field, wire.data(), wire.size(), &value));

  // Wrong layout fingerprint rejected.
  uint64_t wrong = field.layout_hash ^ 1u;
  std::memcpy(wire.data() + 24, &wrong, 8);
  EXPECT_FALSE(ReadPodNumericField(field, wire.data(), wire.size(), &value));

  // Wrong header identity fields rejected.
  wire = SampleWire();
  uint64_t hash = field.type_hash ^ 1u;
  std::memcpy(wire.data() + 8, &hash, 8);
  EXPECT_FALSE(ReadPodNumericField(field, wire.data(), wire.size(), &value));

  wire = SampleWire();
  uint32_t version = field.version + 1;
  std::memcpy(wire.data() + 4, &version, 4);
  EXPECT_FALSE(ReadPodNumericField(field, wire.data(), wire.size(), &value));

  wire = SampleWire();
  uint32_t psize = field.payload_size - 1;
  std::memcpy(wire.data() + 16, &psize, 4);
  EXPECT_FALSE(ReadPodNumericField(field, wire.data(), wire.size(), &value));
}

TEST(PodNumericTest, NonFiniteTruncatedAndInvalidWire) {
  const auto& schema = SampleSchema();
  PodNumericField ax;
  PodNumericField dy;
  PodNumericField flag;
  PodNumericField ts;
  ASSERT_TRUE(ResolvePodNumericField(schema, "ax", &ax));
  ASSERT_TRUE(ResolvePodNumericField(schema, "dy", &dy));
  ASSERT_TRUE(ResolvePodNumericField(schema, "flag", &flag));
  ASSERT_TRUE(ResolvePodNumericField(schema, "timestamp_ns", &ts));
  long double value = 0;

  for (float bad : {std::numeric_limits<float>::infinity(),
                    -std::numeric_limits<float>::infinity(),
                    std::numeric_limits<float>::quiet_NaN()}) {
    NumericPod msg = SamplePod();
    msg.ax = bad;
    auto wire = MakeWire(msg);
    EXPECT_FALSE(ReadPodNumericField(ax, wire.data(), wire.size(), &value));
  }
  for (double bad : {std::numeric_limits<double>::infinity(),
                     -std::numeric_limits<double>::infinity(),
                     std::numeric_limits<double>::quiet_NaN()}) {
    NumericPod msg = SamplePod();
    msg.dy = bad;
    auto wire = MakeWire(msg);
    EXPECT_FALSE(ReadPodNumericField(dy, wire.data(), wire.size(), &value));
  }

  // Truncated tail payload rejects even early fields.
  auto wire = SampleWire();
  PodWireHeader sample_hdr{};
  ASSERT_TRUE(TryParsePodWireHeader(wire.data(), wire.size(), &sample_hdr));
  wire.resize(sample_hdr.payload_offset + sample_hdr.payload_size - 1);
  EXPECT_FALSE(ReadPodNumericField(ts, wire.data(), wire.size(), &value));
  EXPECT_FALSE(ReadPodNumericField(ax, wire.data(), wire.size(), &value));
  EXPECT_FALSE(ReadPodNumericField(ts, wire.data(), sizeof(PodWireHeader) - 1,
                                   &value));
  EXPECT_FALSE(ReadPodNumericField(ts, nullptr, wire.size(), &value));
  EXPECT_FALSE(ReadPodNumericField(ts, wire.data(), wire.size(), nullptr));

  // Non-canonical bool byte.
  wire = SampleWire();
  PodWireHeader hdr{};
  ASSERT_TRUE(TryParsePodWireHeader(wire.data(), wire.size(), &hdr));
  wire[hdr.payload_offset + flag.offset] = 2;
  EXPECT_FALSE(ReadPodNumericField(flag, wire.data(), wire.size(), &value));

  // Default/unresolved descriptor fails.
  PodNumericField invalid;
  EXPECT_FALSE(ReadPodNumericField(invalid, wire.data(), wire.size(), &value));
}

TEST(PodNumericTest, PartialPayloadPrefix) {
  const PodSchemaDesc schema = BuildPodSchemaDesc<LargeFramePod>();
  LargeFramePod msg{};
  msg.timestamp_ns = 1234567890123456789ULL;
  msg.head = -7;
  for (int i = 0; i < 128; ++i) msg.samples[i] = static_cast<float>(i) + 0.5f;
  msg.tail = 9.5f;
  const std::vector<uint8_t> wire = MakeWire(msg);

  PodNumericField ts, head, arr60, arr61, tail;
  ASSERT_TRUE(ResolvePodNumericField(schema, "timestamp_ns", &ts));
  ASSERT_TRUE(ResolvePodNumericField(schema, "head", &head));
  ASSERT_TRUE(ResolvePodNumericField(schema, "samples[60]", &arr60));
  ASSERT_TRUE(ResolvePodNumericField(schema, "samples[61]", &arr61));
  ASSERT_TRUE(ResolvePodNumericField(schema, "tail", &tail));

  PodWireHeader hdr{};
  size_t avail = 0;
  bool truncated = false;
  ASSERT_TRUE(
      TryParsePodWireHeader(wire.data(), wire.size(), &hdr, &avail, &truncated));
  ASSERT_FALSE(truncated);
  ASSERT_GT(hdr.payload_size, 256u);

  long double value = 0;
  EXPECT_TRUE(ReadPodNumericField(ts, wire.data(), wire.size(), &value));
  EXPECT_EQ(value, static_cast<long double>(msg.timestamp_ns));
  EXPECT_TRUE(ReadPodNumericField(tail, wire.data(), wire.size(), &value));
  EXPECT_EQ(value, 9.5L);

  // 256-byte captured payload prefix of a real array frame.
  std::vector<uint8_t> prefix = wire;
  prefix.resize(hdr.payload_offset + 256);
  EXPECT_FALSE(
      ReadPodNumericField(ts, prefix.data(), prefix.size(), &value));
  EXPECT_FALSE(
      ReadPodNumericField(head, prefix.data(), prefix.size(), &value));
  EXPECT_TRUE(
      ReadPodNumericField(ts, prefix.data(), prefix.size(), &value, true));
  EXPECT_EQ(value, static_cast<long double>(msg.timestamp_ns));
  EXPECT_TRUE(
      ReadPodNumericField(head, prefix.data(), prefix.size(), &value, true));
  EXPECT_EQ(value, -7);
  EXPECT_TRUE(
      ReadPodNumericField(arr60, prefix.data(), prefix.size(), &value, true));
  EXPECT_EQ(value, 60.5L);
  // Field starts at the captured boundary but has zero captured bytes.
  EXPECT_FALSE(
      ReadPodNumericField(arr61, prefix.data(), prefix.size(), &value, true));
  EXPECT_FALSE(
      ReadPodNumericField(tail, prefix.data(), prefix.size(), &value, true));

  // Exact one-byte boundary for the last fully captured field.
  const size_t arr_end = hdr.payload_offset + arr60.offset + arr60.elem_size;
  ASSERT_EQ(arr_end, prefix.size());
  std::vector<uint8_t> exact = wire;
  exact.resize(arr_end);
  EXPECT_TRUE(ReadPodNumericField(arr60, exact.data(), exact.size(), &value, true));
  EXPECT_EQ(value, 60.5L);
  EXPECT_FALSE(ReadPodNumericField(arr60, exact.data(), exact.size(), &value));
  std::vector<uint8_t> short_one = wire;
  short_one.resize(arr_end - 1);
  EXPECT_FALSE(
      ReadPodNumericField(arr60, short_one.data(), short_one.size(), &value, true));

  // Default strict mode still rejects any payload prefix, even for early fields.
  EXPECT_FALSE(
      ReadPodNumericField(head, prefix.data(), prefix.size(), &value));
  std::vector<uint8_t> almost_full = wire;
  almost_full.resize(hdr.payload_offset + hdr.payload_size - 1);
  EXPECT_FALSE(
      ReadPodNumericField(head, almost_full.data(), almost_full.size(), &value));
  EXPECT_TRUE(
      ReadPodNumericField(head, almost_full.data(), almost_full.size(), &value, true));
  EXPECT_EQ(value, -7);
  EXPECT_FALSE(
      ReadPodNumericField(tail, almost_full.data(), almost_full.size(), &value, true));

  // Descriptor offset beyond declared payload is rejected even when partial
  // reads are allowed and the wire prefix is complete.
  PodNumericField out_of_declared = head;
  out_of_declared.offset = out_of_declared.payload_size - out_of_declared.elem_size + 1;
  EXPECT_FALSE(ReadPodNumericField(out_of_declared, wire.data(), wire.size(),
                                   &value, true));
  EXPECT_FALSE(ReadPodNumericField(ts, prefix.data(), sizeof(PodWireHeader) - 1,
                                   &value, true));
  EXPECT_FALSE(ReadPodNumericField(ts, nullptr, prefix.size(), &value, true));
}

TEST(PodNumericTest, InvalidPathsRejected) {
  const auto& schema = SampleSchema();
  for (const char* path :
       {"", ".", "timestamp_ns.", "timestamp_ns..seq", "nope", "label",
        "whole", "cov", "cov[0]", "cov[2][0]", "cov[0][3]",
        "cov[-1][0]", "cov[0][0][0]", "wheels[4]", "timestamp_ns[0]",
        "seq[x]", "cov[]", "cov[0][", "cov[0]]", "poses", "poses[0]",
        "poses[0].", "poses[0].nope", "gears[1].grid[0]",
        "gears[1].grid[1][2]", "wheels[4294967296]",
        "wheels[99999999999999999999]", " seq", "seq ", "cov[0] [1]"}) {
    ExpectResolveFail(schema, path);
  }
}

TEST(PodNumericTest, SchemaValidationRejectsCorruption) {
  PodNumericField field;
  std::string err;

  {
    PodSchemaDesc bad = SampleSchema();
    bad.layout_hash ^= 1u;
    EXPECT_FALSE(ResolvePodNumericField(bad, "seq", &field, &err));
  }
  {
    PodSchemaDesc bad = SampleSchema();
    bad.layout_hash = 0;  // Recomputed from fields.
    EXPECT_TRUE(ResolvePodNumericField(bad, "seq", &field, &err)) << err;
  }
  {
    PodSchemaDesc bad = SampleSchema();
    bad.layout_hash = kPodOpaqueLayoutHash;
    EXPECT_FALSE(ResolvePodNumericField(bad, "seq", &field, &err));
  }
  {
    PodSchemaDesc bad = SampleSchema();
    bad.schema_format_version = 99;
    EXPECT_FALSE(ResolvePodNumericField(bad, "seq", &field, &err));
  }
  {
    PodSchemaDesc bad = SampleSchema();
    bad.type_hash = 0;
    EXPECT_FALSE(ResolvePodNumericField(bad, "seq", &field, &err));
  }
  {
    PodSchemaDesc bad = SampleSchema();
    bad.fields.at(2).offset = bad.size;  // seq out of parent bounds
    EXPECT_FALSE(ResolvePodNumericField(bad, "seq", &field, &err));
  }
  {
    PodSchemaDesc bad = SampleSchema();
    bad.fields.at(2).elem_size = 2;  // uint32 width mismatch
    EXPECT_FALSE(ResolvePodNumericField(bad, "seq", &field, &err));
  }
  {
    PodSchemaDesc bad = SampleSchema();
    auto* cov = bad.FindField("cov");
    ASSERT_NE(cov, nullptr);
    cov->dims = {0xFFFFFFFFu, 0xFFFFFFFFu};
    EXPECT_FALSE(ResolvePodNumericField(bad, "cov[0][0]", &field, &err));
  }
  {
    PodSchemaDesc bad = SampleSchema();
    auto* poses = bad.FindField("poses");
    ASSERT_NE(poses, nullptr);
    ASSERT_GE(poses->nested_fields.size(), 2u);
    poses->nested_fields[1].offset = poses->elem_size;
    EXPECT_FALSE(ResolvePodNumericField(bad, "poses[0].y", &field, &err));
  }
  {
    PodSchemaDesc bad = SampleSchema();
    bad.fields.at(1).name = bad.fields.at(0).name;
    EXPECT_FALSE(ResolvePodNumericField(bad, "seq", &field, &err));
  }
  {
    PodSchemaDesc bad = SampleSchema();
    bad.fields.clear();
    bad.layout_hash = 0x123456789abcdef0ULL;
    EXPECT_FALSE(ValidatePodFieldSchema(bad, nullptr, &err));
    EXPECT_FALSE(ResolvePodNumericField(bad, "seq", &field, &err));
  }
  {
    PodSchemaDesc bad = SampleSchema();
    bad.align = 3;
    EXPECT_FALSE(ValidatePodFieldSchema(bad, nullptr, &err));
  }
  {
    PodSchemaDesc bad = SampleSchema();
    bad.fields.at(0).align = 3;
    EXPECT_FALSE(ValidatePodFieldSchema(bad, nullptr, &err));
  }
  {
    PodSchemaDesc packed = SampleSchema();
    packed.layout_hash = 0;
    packed.fields.at(0).align = 1;
    uint64_t computed = 0;
    EXPECT_TRUE(ValidatePodFieldSchema(packed, &computed, &err)) << err;
    EXPECT_NE(computed, 0u);
  }
}

TEST(PodNumericTest, NineDimCArrayReflectionJsonWireAndNumeric) {
  static_assert(pod_reflect::kCanAutoReflectV<NineDimPod>);
  static_assert(!pod_reflect::kHasIncompletePodLayoutV<NineDimPod>);
  const PodSchemaDesc schema = BuildPodSchemaDesc<NineDimPod>();
  ASSERT_EQ(schema.fields.size(), 1u);
  const PodFieldDesc& field = schema.fields.at(0);
  EXPECT_EQ(field.name, "samples");
  EXPECT_EQ(field.dims,
            (std::vector<uint32_t>{1, 1, 1, 1, 1, 1, 1, 1, 2}));
  EXPECT_NE(schema.layout_hash, 0u);
  EXPECT_EQ(static_cast<uint64_t>(PodMessageTraits<NineDimPod>::kLayoutHash),
            schema.layout_hash);
  EXPECT_EQ(ComputePodSchemaLayoutHash(schema), schema.layout_hash);

  std::string json;
  ASSERT_TRUE(SerializePodSchemaJson(schema, &json));
  PodSchemaDesc parsed;
  ASSERT_TRUE(DeserializePodSchemaJson(json, &parsed));
  ASSERT_EQ(parsed.fields.size(), 1u);
  EXPECT_EQ(parsed.fields.at(0).dims, field.dims);
  EXPECT_EQ(parsed.layout_hash, schema.layout_hash);
  uint64_t computed = 0;
  std::string err;
  ASSERT_TRUE(ValidatePodFieldSchema(parsed, &computed, &err)) << err;
  EXPECT_EQ(computed, schema.layout_hash);

  NineDimPod msg{};
  msg.samples[0][0][0][0][0][0][0][0][1] = 0xAB;
  const auto wire = MakeWire(msg);
  PodWireHeader hdr{};
  ASSERT_TRUE(TryParsePodWireHeader(wire.data(), wire.size(), &hdr));
  EXPECT_EQ(hdr.reserved, schema.layout_hash);
  EXPECT_TRUE(PodHeaderMatches<NineDimPod>(hdr));
  DecodedPodMessage decoded;
  DecodePodPayload(wire.data(), wire.size(), &schema, {}, &decoded);
  ASSERT_EQ(decoded.status, PodDecodeStatus::kOk) << decoded.status_detail;
  EXPECT_TRUE(decoded.layout_verified);

  PodNumericField numeric;
  ASSERT_TRUE(ResolvePodNumericField(
      schema, "samples[0][0][0][0][0][0][0][0][1]", &numeric, &err)) << err;
  long double value = 0;
  ASSERT_TRUE(ReadPodNumericField(numeric, wire.data(), wire.size(), &value));
  EXPECT_EQ(value, 0xAB);
}

TEST(PodNumericTest, ArrayDimensionBoundary32Accepted33Rejected) {
  static_assert(pod_reflect::kCanAutoReflectV<Dims32Pod>);
  static_assert(!pod_reflect::kHasIncompletePodLayoutV<Dims32Pod>);
  static_assert(pod_reflect::kCanAutoReflectV<Dims33Pod>);
  static_assert(pod_reflect::kHasIncompletePodLayoutV<Dims33Pod>);

  const PodSchemaDesc schema32 = BuildPodSchemaDesc<Dims32Pod>();
  ASSERT_EQ(schema32.fields.size(), 1u);
  EXPECT_EQ(schema32.fields.at(0).dims.size(), 32u);
  EXPECT_NE(schema32.layout_hash, 0u);
  EXPECT_EQ(static_cast<uint64_t>(PodMessageTraits<Dims32Pod>::kLayoutHash),
            schema32.layout_hash);
  EXPECT_EQ(ComputePodSchemaLayoutHash(schema32), schema32.layout_hash);
  std::string json;
  ASSERT_TRUE(SerializePodSchemaJson(schema32, &json));
  PodSchemaDesc parsed;
  ASSERT_TRUE(DeserializePodSchemaJson(json, &parsed));
  EXPECT_EQ(parsed.fields.at(0).dims, schema32.fields.at(0).dims);
  EXPECT_EQ(parsed.layout_hash, schema32.layout_hash);

  const PodSchemaDesc schema33 = BuildPodSchemaDesc<Dims33Pod>();
  EXPECT_EQ(schema33.layout_hash, 0u);
  EXPECT_EQ(static_cast<uint64_t>(PodMessageTraits<Dims33Pod>::kLayoutHash),
            0u);
  EXPECT_EQ(pod_reflect::ComputePodLayoutHash<Dims33Pod>(1), 0u);
  EXPECT_EQ(ComputePodSchemaLayoutHash(schema33), 0u);
  std::string err;
  EXPECT_FALSE(ValidatePodFieldSchema(schema33, nullptr, &err));
  EXPECT_FALSE(err.empty());
  std::string rejected_json;
  EXPECT_FALSE(SerializePodSchemaJson(schema33, &rejected_json));
  EXPECT_FALSE(PodSchemaRegistry::Instance()->Register(schema33, false));
  PodNumericField numeric;
  EXPECT_FALSE(ResolvePodNumericField(schema33, "samples", &numeric, &err));

  Dims33Pod msg{};
  std::vector<uint8_t> wire(PodWireAllocSize<Dims33Pod>(), 0);
  EXPECT_FALSE(
      WritePodInBuffer<Dims33Pod>(wire.data(), wire.size(), msg));
  EXPECT_EQ(InitPodInBuffer<Dims33Pod>(wire.data(), wire.size()), nullptr);
}

}  // namespace
}  // namespace message
}  // namespace cyber
}  // namespace apollo
