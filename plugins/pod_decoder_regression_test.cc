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

#include <cstdint>
#include <cstring>
#include <limits>
#include <string>
#include <unordered_set>

#include "cyber/message/pod_decoder.h"
#include "cyber/message/pod_schema.h"

namespace pod_decoder_regression {

struct TimestampPod {
  uint64_t stamp[6];
};

struct SignedPod {
  int64_t extremes[6];
  int64_t neg[6];
};

struct UnsignedMaxPod {
  uint64_t vals[6];
};

struct ReorderPod {
  uint32_t vals[6];
};

struct Vec3XYZ {
  float x;
  float y;
  float z;
};

struct PosePod {
  uint32_t seq;
  Vec3XYZ position;
};

struct ProbePod {
  uint32_t a;
  uint32_t b;
};

struct OpaquePod {
  uint32_t tag;
  union {
    uint32_t raw;
    float f;
  };
};

struct OddWidthPod {
  uint8_t vals[6];
  uint8_t small[3];
};

}  // namespace pod_decoder_regression

CYBER_DISABLE_POD_AUTO_REFLECT(pod_decoder_regression::OpaquePod)
CYBER_DEFINE_POD_MESSAGE(pod_decoder_regression::TimestampPod, 1)
CYBER_DEFINE_POD_MESSAGE(pod_decoder_regression::SignedPod, 1)
CYBER_DEFINE_POD_MESSAGE(pod_decoder_regression::UnsignedMaxPod, 1)
CYBER_DEFINE_POD_MESSAGE(pod_decoder_regression::ReorderPod, 1)
CYBER_DEFINE_POD_MESSAGE(pod_decoder_regression::PosePod, 1)
CYBER_DEFINE_POD_MESSAGE(pod_decoder_regression::ProbePod, 1)
CYBER_DEFINE_POD_MESSAGE(pod_decoder_regression::OpaquePod, 1)
CYBER_DEFINE_POD_MESSAGE(pod_decoder_regression::OddWidthPod, 1)

namespace {

using namespace apollo::cyber::message;
using pod_decoder_regression::OddWidthPod;
using pod_decoder_regression::OpaquePod;
using pod_decoder_regression::PosePod;
using pod_decoder_regression::ProbePod;
using pod_decoder_regression::ReorderPod;
using pod_decoder_regression::SignedPod;
using pod_decoder_regression::TimestampPod;
using pod_decoder_regression::UnsignedMaxPod;

template <typename T>
std::string MakeFrame(const T& msg) {
  std::string wire(PodWireAllocSize<T>(), '\0');
  EXPECT_TRUE(WritePodInBuffer<T>(reinterpret_cast<uint8_t*>(wire.data()),
                                  wire.size(), msg));
  return wire;
}

const DecodedPodRow* FindRow(const DecodedPodMessage& msg,
                             const std::string& path) {
  for (const auto& row : msg.rows) {
    if (row.path == path) return &row;
  }
  return nullptr;
}

bool ArrayChanged(const DecodedPodMessage& msg, const std::string& path) {
  const DecodedPodRow* row = FindRow(msg, path);
  return row != nullptr && row->changed;
}

void StoreBE64(uint8_t* dst, uint64_t v) {
  for (int i = 0; i < 8; ++i) {
    dst[i] = static_cast<uint8_t>((v >> (56 - i * 8)) & 0xFFu);
  }
}

}  // namespace

TEST(PodDecoderRegressionTest, UInt64ArrayStatsExactAndChangesDetected) {
  const auto schema = BuildPodSchemaDesc<TimestampPod>();
  TimestampPod t{};
  const uint64_t base = 1797580800123456789ULL;
  for (int i = 0; i < 6; ++i) t.stamp[i] = base + i;

  const std::string wire1 = MakeFrame(t);
  DecodedPodMessage d1;
  DecodePodPayload(wire1.data(), wire1.size(), &schema, PodDecodeOptions{},
                   &d1);
  ASSERT_EQ(d1.status, PodDecodeStatus::kOk) << d1.status_detail;
  EXPECT_EQ(d1.current_values.at("stamp.min"), std::to_string(base));
  EXPECT_EQ(d1.current_values.at("stamp.max"), std::to_string(base + 5));
  EXPECT_EQ(d1.current_values.at("stamp.mean"),
            std::to_string(base + 2) + ".500");
  const DecodedPodRow* min_row = FindRow(d1, "stamp.min");
  ASSERT_NE(min_row, nullptr);
  EXPECT_EQ(min_row->value, std::to_string(base));

  TimestampPod t2 = t;
  t2.stamp[0] += 1000;
  t2.stamp[5] += 1000;
  const std::string wire2 = MakeFrame(t2);
  PodDecodeOptions opts;
  opts.prev_values = &d1.current_values;
  DecodedPodMessage d2;
  DecodePodPayload(wire2.data(), wire2.size(), &schema, opts, &d2);
  ASSERT_EQ(d2.status, PodDecodeStatus::kOk) << d2.status_detail;
  EXPECT_EQ(d2.current_values.at("stamp.min"), std::to_string(base + 1));
  EXPECT_EQ(d2.current_values.at("stamp.max"), std::to_string(base + 1005));
  EXPECT_EQ(d2.current_values.at("stamp.mean"),
            std::to_string(base + 335) + ".833333333");
  EXPECT_TRUE(ArrayChanged(d2, "stamp"));
}

TEST(PodDecoderRegressionTest, ReorderWithIdenticalStatsIsChanged) {
  const auto schema = BuildPodSchemaDesc<ReorderPod>();
  ReorderPod p1{};
  ReorderPod p2{};
  for (int i = 0; i < 6; ++i) {
    p1.vals[i] = static_cast<uint32_t>(i + 1);
    p2.vals[i] = static_cast<uint32_t>(6 - i);
  }
  const std::string w1 = MakeFrame(p1);
  const std::string w2 = MakeFrame(p2);

  DecodedPodMessage d1;
  DecodePodPayload(w1.data(), w1.size(), &schema, PodDecodeOptions{}, &d1);
  ASSERT_EQ(d1.status, PodDecodeStatus::kOk) << d1.status_detail;

  PodDecodeOptions opts;
  opts.prev_values = &d1.current_values;
  DecodedPodMessage d2;
  DecodePodPayload(w2.data(), w2.size(), &schema, opts, &d2);
  ASSERT_EQ(d2.status, PodDecodeStatus::kOk) << d2.status_detail;
  EXPECT_EQ(d1.current_values.at("vals.min"), "1");
  EXPECT_EQ(d1.current_values.at("vals.max"), "6");
  EXPECT_EQ(d1.current_values.at("vals.mean"), "3.500");
  EXPECT_EQ(d2.current_values.at("vals.min"), "1");
  EXPECT_EQ(d2.current_values.at("vals.max"), "6");
  EXPECT_EQ(d2.current_values.at("vals.mean"), "3.500");
  EXPECT_TRUE(ArrayChanged(d2, "vals"));
}

TEST(PodDecoderRegressionTest, SignedAndUnsignedExtremeIntegerStats) {
  SignedPod sp{};
  const int64_t kMin = std::numeric_limits<int64_t>::min();
  const int64_t kMax = std::numeric_limits<int64_t>::max();
  sp.extremes[0] = kMin;
  sp.extremes[1] = kMin;
  sp.extremes[2] = -1;
  sp.extremes[3] = 0;
  sp.extremes[4] = kMax;
  sp.extremes[5] = kMax;
  for (int i = 0; i < 6; ++i) {
    sp.neg[i] = -1000000000000000005LL + i;
  }
  const auto signed_schema = BuildPodSchemaDesc<SignedPod>();
  const std::string swire = MakeFrame(sp);
  DecodedPodMessage sd;
  DecodePodPayload(swire.data(), swire.size(), &signed_schema,
                   PodDecodeOptions{}, &sd);
  ASSERT_EQ(sd.status, PodDecodeStatus::kOk) << sd.status_detail;
  EXPECT_EQ(sd.current_values.at("extremes.min"), std::to_string(kMin));
  EXPECT_EQ(sd.current_values.at("extremes.max"), std::to_string(kMax));
  EXPECT_EQ(sd.current_values.at("extremes.mean"), "-0.500");
  EXPECT_EQ(sd.current_values.at("neg.min"), "-1000000000000000005");
  EXPECT_EQ(sd.current_values.at("neg.max"), "-1000000000000000000");
  EXPECT_EQ(sd.current_values.at("neg.mean"), "-1000000000000000002.500");

  UnsignedMaxPod up{};
  const uint64_t kUMax = std::numeric_limits<uint64_t>::max();
  for (int i = 0; i < 6; ++i) up.vals[i] = kUMax - 5 + i;
  const auto unsigned_schema = BuildPodSchemaDesc<UnsignedMaxPod>();
  const std::string uwire = MakeFrame(up);
  DecodedPodMessage ud;
  DecodePodPayload(uwire.data(), uwire.size(), &unsigned_schema,
                   PodDecodeOptions{}, &ud);
  ASSERT_EQ(ud.status, PodDecodeStatus::kOk) << ud.status_detail;
  EXPECT_EQ(ud.current_values.at("vals.min"), std::to_string(kUMax - 5));
  EXPECT_EQ(ud.current_values.at("vals.max"), std::to_string(kUMax));
  EXPECT_EQ(ud.current_values.at("vals.mean"), "18446744073709551612.500");
}

TEST(PodDecoderRegressionTest, BigEndianUInt64StatsMatchHostValues) {
  const auto schema = BuildPodSchemaDesc<TimestampPod>();
  TimestampPod t{};
  const uint64_t base = 1797580800123456789ULL;
  for (int i = 0; i < 6; ++i) t.stamp[i] = base + i;
  std::string wire = MakeFrame(t);
  PodWireHeader hdr{};
  size_t avail = 0;
  ASSERT_TRUE(TryParsePodWireHeader(wire.data(), wire.size(), &hdr, &avail));
  hdr.flags = kPodFlagBigEndian;
  std::memcpy(wire.data(), &hdr, sizeof(hdr));
  for (int i = 0; i < 6; ++i) {
    StoreBE64(reinterpret_cast<uint8_t*>(wire.data()) + hdr.payload_offset +
                  i * sizeof(uint64_t),
              t.stamp[i]);
  }

  DecodedPodMessage d;
  DecodePodPayload(wire.data(), wire.size(), &schema, PodDecodeOptions{}, &d);
  ASSERT_EQ(d.status, PodDecodeStatus::kOk) << d.status_detail;
  EXPECT_FALSE(d.wire_little_endian);
  EXPECT_EQ(d.current_values.at("stamp.min"), std::to_string(base));
  EXPECT_EQ(d.current_values.at("stamp.max"), std::to_string(base + 5));
  EXPECT_EQ(d.current_values.at("stamp.mean"),
            std::to_string(base + 2) + ".500");
}

TEST(PodDecoderRegressionTest, PartialArrayWithholdsStatsAndTracksBoundary) {
  const auto schema = BuildPodSchemaDesc<TimestampPod>();
  TimestampPod t{};
  for (int i = 0; i < 6; ++i) t.stamp[i] = 100 + i;
  const std::string full = MakeFrame(t);
  PodWireHeader hdr{};
  size_t avail = 0;
  ASSERT_TRUE(TryParsePodWireHeader(full.data(), full.size(), &hdr, &avail));
  const size_t payload_off = hdr.payload_offset;
  const std::string cut4 = full.substr(0, payload_off + 4 * sizeof(uint64_t));

  DecodedPodMessage d4;
  DecodePodPayload(cut4.data(), cut4.size(), &schema, PodDecodeOptions{}, &d4);
  ASSERT_EQ(d4.status, PodDecodeStatus::kOk) << d4.status_detail;
  EXPECT_TRUE(d4.payload_truncated);
  EXPECT_EQ(d4.current_values.count("stamp.min"), 0u);
  EXPECT_EQ(d4.current_values.count("stamp.max"), 0u);
  EXPECT_EQ(d4.current_values.count("stamp.mean"), 0u);

  TimestampPod changed = t;
  changed.stamp[0] = 999;
  const std::string changed_full = MakeFrame(changed);
  const std::string changed_cut4 =
      changed_full.substr(0, payload_off + 4 * sizeof(uint64_t));
  PodDecodeOptions opts;
  opts.prev_values = &d4.current_values;
  DecodedPodMessage d4c;
  DecodePodPayload(changed_cut4.data(), changed_cut4.size(), &schema, opts,
                   &d4c);
  ASSERT_EQ(d4c.status, PodDecodeStatus::kOk) << d4c.status_detail;
  EXPECT_TRUE(ArrayChanged(d4c, "stamp"));
  EXPECT_EQ(d4c.current_values.count("stamp.min"), 0u);

  const std::string cut5 = full.substr(0, payload_off + 5 * sizeof(uint64_t));
  DecodedPodMessage d5;
  DecodePodPayload(cut5.data(), cut5.size(), &schema, opts, &d5);
  ASSERT_EQ(d5.status, PodDecodeStatus::kOk) << d5.status_detail;
  EXPECT_TRUE(ArrayChanged(d5, "stamp"));
  EXPECT_EQ(d5.current_values.count("stamp.min"), 0u);
}

TEST(PodDecoderRegressionTest, StructTypeFilterExpandsChildren) {
  const auto schema = BuildPodSchemaDesc<PosePod>();
  PosePod p{};
  p.seq = 1;
  p.position = {1.0f, 2.0f, 3.0f};
  const std::string wire = MakeFrame(p);

  PodDecodeOptions opts;
  opts.field_filter = "Vec3XYZ";
  DecodedPodMessage d;
  DecodePodPayload(wire.data(), wire.size(), &schema, opts, &d);
  ASSERT_EQ(d.status, PodDecodeStatus::kOk) << d.status_detail;
  std::unordered_set<std::string> paths;
  for (const auto& r : d.rows) paths.insert(r.path);
  EXPECT_EQ(paths.count("position"), 1u);
  EXPECT_EQ(paths.count("position.x"), 1u);
  EXPECT_EQ(paths.count("position.y"), 1u);
  EXPECT_EQ(paths.count("position.z"), 1u);
  EXPECT_EQ(d.current_values.count("position.x"), 1u);
}

TEST(PodDecoderRegressionTest, OpaqueLayoutMarkerRejectedAndLegacyKept) {
  ASSERT_EQ(kPodOpaqueLayoutHash, std::numeric_limits<uint64_t>::max());
  const auto schema = BuildPodSchemaDesc<ProbePod>();
  ProbePod p{};
  p.a = 7;
  p.b = 9;
  std::string wire = MakeFrame(p);

  PodWireHeader hdr{};
  size_t avail = 0;
  ASSERT_TRUE(TryParsePodWireHeader(wire.data(), wire.size(), &hdr, &avail));
  EXPECT_EQ(hdr.reserved, schema.layout_hash);

  hdr.reserved = kPodOpaqueLayoutHash;
  std::memcpy(wire.data(), &hdr, sizeof(hdr));
  DecodedPodMessage opaque_dec;
  DecodePodPayload(wire.data(), wire.size(), &schema, PodDecodeOptions{},
                   &opaque_dec);
  EXPECT_NE(opaque_dec.status, PodDecodeStatus::kOk);
  EXPECT_FALSE(opaque_dec.layout_verified);
  EXPECT_TRUE(opaque_dec.rows.empty());
  EXPECT_TRUE(opaque_dec.current_values.empty());
  EXPECT_NE(opaque_dec.status_detail.find("opaque"), std::string::npos);
  EXPECT_NE(opaque_dec.status_detail.find("refus"), std::string::npos);

  // Legacy frames with reserved == 0 preserve schema acceptance semantics.
  hdr.reserved = 0;
  std::memcpy(wire.data(), &hdr, sizeof(hdr));
  DecodedPodMessage legacy_dec;
  DecodePodPayload(wire.data(), wire.size(), &schema, PodDecodeOptions{},
                   &legacy_dec);
  ASSERT_EQ(legacy_dec.status, PodDecodeStatus::kOk)
      << legacy_dec.status_detail;
  EXPECT_FALSE(legacy_dec.layout_verified);
  EXPECT_EQ(legacy_dec.current_values.at("a"), "7");
  EXPECT_EQ(legacy_dec.current_values.at("b"), "9");

  // A genuinely non-reflectable producer writes kPodOpaqueLayoutHash.
  OpaquePod op{};
  op.tag = 3;
  op.raw = 0x12345678u;
  const std::string owire = MakeFrame(op);
  PodWireHeader ohdr{};
  ASSERT_TRUE(TryParsePodWireHeader(owire.data(), owire.size(), &ohdr));
  EXPECT_EQ(ohdr.reserved, kPodOpaqueLayoutHash);
  const auto opaque_schema = BuildPodSchemaDesc<OpaquePod>();
  DecodedPodMessage od;
  DecodePodPayload(owire.data(), owire.size(), &opaque_schema,
                   PodDecodeOptions{}, &od);
  EXPECT_NE(od.status, PodDecodeStatus::kOk);
  EXPECT_FALSE(od.layout_verified);
  EXPECT_TRUE(od.rows.empty());
  EXPECT_TRUE(od.current_values.empty());
}

TEST(PodDecoderRegressionTest, InvalidIntegerElemWidthNeverReadsWrongWidth) {
  const auto wide_schema = BuildPodSchemaDesc<OddWidthPod>();
  OddWidthPod p{};
  for (int i = 0; i < 6; ++i) p.vals[i] = static_cast<uint8_t>(i + 1);
  for (int i = 0; i < 3; ++i) p.small[i] = static_cast<uint8_t>(i + 1);
  std::string wire = MakeFrame(p);
  PodWireHeader hdr{};
  size_t avail = 0;
  ASSERT_TRUE(TryParsePodWireHeader(wire.data(), wire.size(), &hdr, &avail));

  PodSchemaDesc schema = wide_schema;
  for (const char* name : {"vals", "small"}) {
    PodFieldDesc* field = schema.FindField(name);
    ASSERT_NE(field, nullptr);
    field->type = PodFieldType::kUInt64;
    field->type_name = "uint64";
    field->elem_size = 1;
  }
  schema.layout_hash = ComputePodSchemaLayoutHash(schema);
  hdr.reserved = schema.layout_hash;
  std::memcpy(wire.data(), &hdr, sizeof(hdr));

  std::unordered_set<std::string> expanded{"vals", "small"};
  PodDecodeOptions opts;
  opts.expanded_paths = &expanded;
  opts.max_array_elements = 8;
  DecodedPodMessage dec;
  DecodePodPayload(wire.data(), wire.size(), &schema, opts, &dec);
  ASSERT_EQ(dec.status, PodDecodeStatus::kOk) << dec.status_detail;
  EXPECT_EQ(dec.current_values.count("vals.min"), 0u);
  EXPECT_EQ(dec.current_values.count("vals.max"), 0u);
  EXPECT_EQ(dec.current_values.count("vals.mean"), 0u);
  const DecodedPodRow* v0 = FindRow(dec, "vals[0]");
  ASSERT_NE(v0, nullptr);
  EXPECT_EQ(v0->value, "<invalid elem_size>");
  const DecodedPodRow* s0 = FindRow(dec, "small[0]");
  ASSERT_NE(s0, nullptr);
  EXPECT_EQ(s0->value, "<invalid elem_size>");

  const std::string partial =
      wire.substr(0, hdr.payload_offset + 4 * sizeof(uint8_t));
  DecodedPodMessage pdec;
  DecodePodPayload(partial.data(), partial.size(), &schema, opts, &pdec);
  ASSERT_EQ(pdec.status, PodDecodeStatus::kOk) << pdec.status_detail;
  EXPECT_TRUE(pdec.payload_truncated);
  EXPECT_EQ(pdec.current_values.count("vals.min"), 0u);
  EXPECT_EQ(pdec.current_values.count("vals.max"), 0u);
  EXPECT_EQ(pdec.current_values.count("vals.mean"), 0u);
  const DecodedPodRow* pv0 = FindRow(pdec, "vals[0]");
  ASSERT_NE(pv0, nullptr);
  EXPECT_EQ(pv0->value, "<invalid elem_size>");
}
