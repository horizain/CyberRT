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

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <string>
#include <type_traits>
#include <vector>

#include "cyber/message/pod_decoder.h"
#include "cyber/message/pod_numeric.h"
#include "cyber/message/pod_reflection.h"
#include "cyber/message/pod_schema.h"
#include "cyber/message/pod_traits.h"

namespace pod_large_test_types {

constexpr std::size_t kLargeBytes = 16u * 1024u * 1024u;

struct LargeByteArrayPod {
  uint64_t seq;
  uint8_t payload[kLargeBytes];
  int32_t tail;
};

struct AnonUnionPod {
  uint8_t status;
  union {
    uint8_t speed;
    uint16_t raw;
  };
  uint8_t mode;
};

struct LargeAnonUnionPod {
  uint64_t seq;
  uint8_t payload[kLargeBytes - 1];
  union {
    uint8_t speed;
    uint16_t raw;
  };
};

struct NamedUnionPod {
  uint8_t status;
  union Payload {
    uint32_t value;
    float scaled;
  } payload;
  uint8_t mode;
};

struct NestedAnonUnionInner {
  uint8_t a;
  union {
    uint8_t x;
    uint16_t y;
  };
  uint8_t b;
};

struct NestedAnonUnionOuter {
  uint32_t tag;
  NestedAnonUnionInner inner;
};

struct NestedAnonUnionArrayOuter {
  uint32_t tag;
  NestedAnonUnionInner entries[2];
};

struct EmptyBaseTag {};
struct InheritedPod : EmptyBaseTag {
  uint64_t ts;
  float value;
};

struct BitfieldPod {
  uint32_t a : 3;
  uint32_t b : 5;
  uint32_t rest : 24;
};

struct OptOutPod {
  uint64_t seq;
  uint8_t data[64];
};

struct ForcedNamedUnionPod {
  uint8_t status;
  union Payload {
    uint32_t value;
    float scaled;
  } payload;
  uint8_t mode;
};

struct PointerPod {
  uint64_t seq;
  const uint8_t* ptr;
};

struct PointerArrayPod {
  uint64_t seq;
  uint8_t* ptrs[2];
};

struct DisabledNestedInner {
  uint64_t seq;
  uint8_t bits[4];
};

struct DisabledNestedOuter {
  uint32_t tag;
  DisabledNestedInner inner;
  uint8_t tail;
};

struct P1NestedInner {
  uint8_t status;
  uint8_t mode;
  uint8_t speed;
};

struct P1NestedParent {
  uint64_t seq;
  P1NestedInner inner;
};

struct CustomMirrorPod {
  uint32_t value;
  uint16_t flag;
};

struct CustomNonAggregatePod {
  uint32_t value;
  uint16_t flag;
  CustomNonAggregatePod() = default;
};

struct CustomInvalidPod {
  uint32_t value;
  CustomInvalidPod() = default;
};

struct NormalCompatPod {
  uint32_t seq;
  float value;
};

}  // namespace pod_large_test_types

CYBER_DISABLE_POD_AUTO_REFLECT(pod_large_test_types::OptOutPod)
CYBER_DISABLE_POD_AUTO_REFLECT(pod_large_test_types::DisabledNestedInner)
CYBER_DISABLE_POD_AUTO_REFLECT(pod_large_test_types::P1NestedInner)
CYBER_ENABLE_POD_AUTO_REFLECT(pod_large_test_types::ForcedNamedUnionPod)

CYBER_DEFINE_POD_MESSAGE(pod_large_test_types::LargeByteArrayPod, 1)
CYBER_DEFINE_POD_MESSAGE(pod_large_test_types::AnonUnionPod, 1)
CYBER_DEFINE_POD_MESSAGE(pod_large_test_types::LargeAnonUnionPod, 1)
CYBER_DEFINE_POD_MESSAGE(pod_large_test_types::NamedUnionPod, 1)
CYBER_DEFINE_POD_MESSAGE(pod_large_test_types::NestedAnonUnionInner, 1)
CYBER_DEFINE_POD_MESSAGE(pod_large_test_types::NestedAnonUnionOuter, 1)
CYBER_DEFINE_POD_MESSAGE(pod_large_test_types::NestedAnonUnionArrayOuter, 1)
CYBER_DEFINE_POD_MESSAGE(pod_large_test_types::InheritedPod, 1)
CYBER_DEFINE_POD_MESSAGE(pod_large_test_types::BitfieldPod, 1)
CYBER_DEFINE_POD_MESSAGE(pod_large_test_types::OptOutPod, 1)
CYBER_DEFINE_POD_MESSAGE(pod_large_test_types::ForcedNamedUnionPod, 1)
CYBER_DEFINE_POD_MESSAGE(pod_large_test_types::PointerPod, 1)
CYBER_DEFINE_POD_MESSAGE(pod_large_test_types::PointerArrayPod, 1)
CYBER_DEFINE_POD_MESSAGE(pod_large_test_types::DisabledNestedInner, 1)
CYBER_DEFINE_POD_MESSAGE(pod_large_test_types::DisabledNestedOuter, 1)
CYBER_DEFINE_POD_MESSAGE(pod_large_test_types::P1NestedInner, 1)
CYBER_DEFINE_POD_MESSAGE(pod_large_test_types::P1NestedParent, 1)
CYBER_DEFINE_POD_MESSAGE(pod_large_test_types::CustomMirrorPod, 1)
CYBER_DEFINE_POD_MESSAGE(pod_large_test_types::CustomNonAggregatePod, 1)
CYBER_DEFINE_POD_MESSAGE(pod_large_test_types::CustomInvalidPod, 1)
CYBER_DEFINE_POD_MESSAGE(pod_large_test_types::NormalCompatPod, 1)

CYBER_POD_SCHEMA_CUSTOMIZE(pod_large_test_types::CustomNonAggregatePod) {
  using namespace apollo::cyber::message;
  schema->fields =
      BuildPodSchemaDesc<pod_large_test_types::CustomMirrorPod>().fields;
}

CYBER_POD_SCHEMA_CUSTOMIZE(pod_large_test_types::CustomInvalidPod) {
  using namespace apollo::cyber::message;
  PodFieldDesc field;
  field.name = "value";
  field.type = PodFieldType::kUInt32;
  field.type_name = "uint32";
  field.offset = 2;  // 2 + 4 exceeds schema.size (4).
  field.size = 4;
  field.elem_size = 4;
  field.align = 4;
  schema->fields.push_back(std::move(field));
}

namespace {

using namespace apollo::cyber::message;

TEST(PodLargeReflectionTest, SixteenMiBByteArrayAutoReflectsWithLayout) {
  using Pod = pod_large_test_types::LargeByteArrayPod;
  static_assert(sizeof(Pod) > pod_large_test_types::kLargeBytes);
  EXPECT_TRUE(pod_reflect::kCanAutoReflectV<Pod>);
  EXPECT_EQ(pod_reflect::AggregateFieldCount<Pod>(), 3u);

  const uint64_t layout_hash = PodMessageTraits<Pod>::kLayoutHash;
  EXPECT_NE(layout_hash, 0u);
  EXPECT_NE(layout_hash, std::numeric_limits<uint64_t>::max());
  EXPECT_NE(layout_hash, kPodOpaqueLayoutHash);
  EXPECT_EQ(layout_hash, pod_reflect::ComputePodLayoutHashUncached<Pod>(1));

  const PodSchemaDesc schema = BuildPodSchemaDesc<Pod>();
  ASSERT_EQ(schema.fields.size(), 3u);
  EXPECT_EQ(schema.size, sizeof(Pod));
  EXPECT_EQ(schema.align, alignof(Pod));
  EXPECT_EQ(schema.layout_hash, layout_hash);
  EXPECT_EQ(schema.fields[0].name, "seq");
  EXPECT_EQ(schema.fields[1].name, "payload");
  EXPECT_EQ(schema.fields[2].name, "tail");

  const PodFieldDesc* seq = schema.FindField("seq");
  ASSERT_NE(seq, nullptr);
  EXPECT_EQ(seq->offset, offsetof(Pod, seq));
  EXPECT_EQ(seq->type, PodFieldType::kUInt64);
  EXPECT_EQ(seq->size, 8u);
  EXPECT_TRUE(seq->dims.empty());

  const PodFieldDesc* payload = schema.FindField("payload");
  ASSERT_NE(payload, nullptr);
  EXPECT_EQ(payload->offset, offsetof(Pod, payload));
  EXPECT_EQ(payload->type, PodFieldType::kUInt8);
  EXPECT_EQ(payload->size, pod_large_test_types::kLargeBytes);
  EXPECT_EQ(payload->elem_size, 1u);
  EXPECT_EQ(payload->align, 1u);
  EXPECT_EQ(payload->dims,
            (std::vector<uint32_t>{
                static_cast<uint32_t>(pod_large_test_types::kLargeBytes)}));

  const PodFieldDesc* tail = schema.FindField("tail");
  ASSERT_NE(tail, nullptr);
  EXPECT_EQ(tail->offset, offsetof(Pod, tail));
  EXPECT_EQ(tail->type, PodFieldType::kInt32);
  EXPECT_EQ(tail->size, 4u);
  EXPECT_TRUE(tail->dims.empty());
}

TEST(PodLargeReflectionTest, AnonymousUnionRejectedSafely) {
  EXPECT_FALSE(pod_reflect::kCanAutoReflectV<
               pod_large_test_types::AnonUnionPod>);
  EXPECT_FALSE(pod_reflect::kCanAutoReflectV<
               pod_large_test_types::LargeAnonUnionPod>);
  EXPECT_FALSE(pod_reflect::kCanAutoReflectV<
               pod_large_test_types::NamedUnionPod>);
  EXPECT_FALSE(pod_reflect::kCanAutoReflectV<
               pod_large_test_types::NestedAnonUnionInner>);
  EXPECT_FALSE(pod_reflect::kCanAutoReflectV<
               pod_large_test_types::NestedAnonUnionOuter>);
  EXPECT_FALSE(pod_reflect::kCanAutoReflectV<
               pod_large_test_types::NestedAnonUnionArrayOuter>);

  EXPECT_EQ(PodMessageTraits<pod_large_test_types::AnonUnionPod>::kLayoutHash,
            0u);
  EXPECT_EQ(
      PodMessageTraits<pod_large_test_types::LargeAnonUnionPod>::kLayoutHash,
      0u);
  EXPECT_EQ(
      PodMessageTraits<pod_large_test_types::NamedUnionPod>::kLayoutHash, 0u);
  EXPECT_EQ(PodMessageTraits<
                pod_large_test_types::NestedAnonUnionInner>::kLayoutHash,
            0u);
  EXPECT_EQ(PodMessageTraits<
                pod_large_test_types::NestedAnonUnionOuter>::kLayoutHash,
            0u);
  EXPECT_EQ(PodMessageTraits<
                pod_large_test_types::NestedAnonUnionArrayOuter>::kLayoutHash,
            0u);

  const PodSchemaDesc anon = BuildPodSchemaDesc<
      pod_large_test_types::AnonUnionPod>();
  EXPECT_TRUE(anon.fields.empty());
  EXPECT_EQ(anon.layout_hash, 0u);
  const PodSchemaDesc large_anon = BuildPodSchemaDesc<
      pod_large_test_types::LargeAnonUnionPod>();
  EXPECT_TRUE(large_anon.fields.empty());
  EXPECT_EQ(large_anon.layout_hash, 0u);
}

TEST(PodLargeReflectionTest, InheritanceBitfieldAndOptOutCompatibility) {
  EXPECT_FALSE(pod_reflect::kCanAutoReflectV<
               pod_large_test_types::InheritedPod>);
  EXPECT_FALSE(
      pod_reflect::kCanAutoReflectV<pod_large_test_types::BitfieldPod>);
  EXPECT_FALSE(pod_reflect::kCanAutoReflectV<pod_large_test_types::OptOutPod>);
  EXPECT_EQ(PodMessageTraits<
                pod_large_test_types::InheritedPod>::kLayoutHash,
            0u);
  EXPECT_EQ(PodMessageTraits<pod_large_test_types::BitfieldPod>::kLayoutHash,
            0u);
  EXPECT_EQ(PodMessageTraits<pod_large_test_types::OptOutPod>::kLayoutHash,
            0u);

  EXPECT_TRUE(pod_reflect::kCanAutoReflectV<
              pod_large_test_types::ForcedNamedUnionPod>);
  const uint64_t forced_hash =
      PodMessageTraits<pod_large_test_types::ForcedNamedUnionPod>::kLayoutHash;
  EXPECT_NE(forced_hash, 0u);
  EXPECT_NE(forced_hash, kPodOpaqueLayoutHash);
  const PodSchemaDesc forced =
      BuildPodSchemaDesc<pod_large_test_types::ForcedNamedUnionPod>();
  ASSERT_EQ(forced.fields.size(), 3u);
  EXPECT_EQ(forced.fields[1].name, "payload");
  EXPECT_EQ(forced.fields[1].offset,
            offsetof(pod_large_test_types::ForcedNamedUnionPod, payload));
}

TEST(PodLargeReflectionTest, PointerMembersStayNonReflectable) {
  using Pointer = pod_large_test_types::PointerPod;
  using PointerArray = pod_large_test_types::PointerArrayPod;
  EXPECT_FALSE(pod_reflect::kCanAutoReflectV<Pointer>);
  EXPECT_FALSE(pod_reflect::kCanAutoReflectV<PointerArray>);
  EXPECT_EQ(PodMessageTraits<Pointer>::kLayoutHash, 0u);
  EXPECT_EQ(PodMessageTraits<PointerArray>::kLayoutHash, 0u);
  EXPECT_TRUE(BuildPodSchemaDesc<Pointer>().fields.empty());
  EXPECT_TRUE(BuildPodSchemaDesc<PointerArray>().fields.empty());
}

TEST(PodLargeReflectionTest, NestedOptOutMemberSkipsStructuredBindings) {
  using Inner = pod_large_test_types::DisabledNestedInner;
  using Outer = pod_large_test_types::DisabledNestedOuter;
  EXPECT_FALSE(pod_reflect::kCanAutoReflectV<Inner>);
  EXPECT_TRUE(pod_reflect::kCanAutoReflectV<Outer>);
  const PodSchemaDesc schema = BuildPodSchemaDesc<Outer>();
  ASSERT_EQ(schema.fields.size(), 3u);
  EXPECT_EQ(schema.fields[1].name, "inner");
  EXPECT_EQ(schema.fields[1].type, PodFieldType::kStruct);
  EXPECT_TRUE(schema.fields[1].nested_fields.empty());
}

namespace {

// Replicates the old pre-fix layout fingerprint for P1NestedParent: because
// P1NestedInner was not auto-reflectable, the old algorithm hashed only the
// nested struct's size/align with zero fields, ignoring its field order.
uint64_t OldP1NestedParentLayoutHash(uint32_t version) {
  using namespace pod_large_test_types;
  uint64_t h = 14695981039346656037ull;
  pod_reflect::MixU64(h, version);
  pod_reflect::MixU64(h, sizeof(P1NestedParent));
  pod_reflect::MixU64(h, alignof(P1NestedParent));
  pod_reflect::MixU64(h, 2u);
  pod_reflect::MixStr(h, "seq");
  pod_reflect::MixByte(h, static_cast<uint8_t>(PodFieldType::kUInt64));
  pod_reflect::MixU64(h, sizeof(uint64_t));
  pod_reflect::MixU64(h, sizeof(uint64_t));
  pod_reflect::MixU64(h, alignof(uint64_t));
  pod_reflect::MixU64(h, static_cast<uint64_t>(offsetof(P1NestedParent, seq)));
  pod_reflect::MixU64(h, 0u);
  pod_reflect::MixStr(h, "inner");
  pod_reflect::MixByte(h, static_cast<uint8_t>(PodFieldType::kStruct));
  pod_reflect::MixU64(h, sizeof(P1NestedInner));
  pod_reflect::MixU64(h, sizeof(P1NestedInner));
  pod_reflect::MixU64(h, alignof(P1NestedInner));
  pod_reflect::MixU64(h,
                      static_cast<uint64_t>(offsetof(P1NestedParent, inner)));
  pod_reflect::MixU64(h, 0u);
  pod_reflect::MixU64(h, sizeof(P1NestedInner));
  pod_reflect::MixU64(h, alignof(P1NestedInner));
  pod_reflect::MixU64(h, 0u);
  if (h == 0 || h == std::numeric_limits<uint64_t>::max()) return 1;
  return h;
}

std::string MakeP1OldWire(uint64_t reserved) {
  using namespace pod_large_test_types;
  const size_t offset = sizeof(PodWireHeader);
  const size_t payload_size = sizeof(P1NestedParent);
  std::string wire(offset + payload_size, '\0');
  PodWireHeader hdr{};
  hdr.magic = kPodWireMagic;
  hdr.version = 1;
  hdr.type_hash = PodMessageTraits<P1NestedParent>::kTypeHash;
  hdr.payload_size = static_cast<uint32_t>(payload_size);
  hdr.payload_offset = static_cast<uint16_t>(offset);
  hdr.flags = NativePodEndianFlag();
  hdr.reserved = reserved;
  std::memcpy(wire.data(), &hdr, sizeof(hdr));

  std::vector<uint8_t> payload(payload_size, 0);
  const uint64_t seq = 9;
  std::memcpy(payload.data() + offsetof(P1NestedParent, seq), &seq,
              sizeof(seq));
  const size_t inner = offsetof(P1NestedParent, inner);
  // Old nested layout was {status, speed, mode}: byte1=42, byte2=7.
  payload[inner + 0] = 5;
  payload[inner + 1] = 42;
  payload[inner + 2] = 7;
  std::memcpy(wire.data() + offset, payload.data(), payload.size());
  return wire;
}

TEST(PodLargeReflectionTest, IncompleteNestedFrameRejectedEvenLegacyAndOpaque) {
  using namespace pod_large_test_types;
  const uint64_t old_hash = OldP1NestedParentLayoutHash(1);
  const std::string old_wire = MakeP1OldWire(old_hash);

  // Old code accepted this same type/version/size frame via old_hash and read
  // the swapped nested fields as mode=42, speed=7. New code must refuse sending
  // and receiving incomplete nested layouts.
  bool called = false;
  uint8_t seen_mode = 0;
  uint8_t seen_speed = 0;
  EXPECT_FALSE(DispatchPodView<P1NestedParent>(
      old_wire.data(), old_wire.size(),
      [&](const P1NestedParent& p, bool) {
        called = true;
        seen_mode = p.inner.mode;
        seen_speed = p.inner.speed;
      }));
  EXPECT_FALSE(called);
  EXPECT_NE(seen_mode, 42);
  EXPECT_NE(seen_speed, 7);

  P1NestedParent msg{};
  msg.seq = 1;
  msg.inner.status = 5;
  msg.inner.mode = 7;
  msg.inner.speed = 42;
  std::string send_buf(PodWireAllocSize<P1NestedParent>(), '\0');
  EXPECT_FALSE(WritePodInBuffer<P1NestedParent>(
      reinterpret_cast<uint8_t*>(send_buf.data()), send_buf.size(), msg));
  std::string init_buf(PodWireAllocSize<P1NestedParent>(), '\0');
  EXPECT_EQ(InitPodInBuffer<P1NestedParent>(
                reinterpret_cast<uint8_t*>(init_buf.data()), init_buf.size()),
            nullptr);

  PodWireHeader old_hdr{};
  ASSERT_TRUE(
      TryParsePodWireHeader(old_wire.data(), old_wire.size(), &old_hdr));
  EXPECT_FALSE(PodHeaderMatches<P1NestedParent>(old_hdr));

  const PodSchemaDesc partial_schema = BuildPodSchemaDesc<P1NestedParent>();
  ASSERT_EQ(partial_schema.fields.size(), 2u);
  EXPECT_EQ(partial_schema.layout_hash, 0u);

  auto expect_rejected = [&](uint64_t reserved) {
    const std::string wire = MakeP1OldWire(reserved);
    DecodedPodMessage dec;
    DecodePodPayload(wire.data(), wire.size(), &partial_schema,
                     PodDecodeOptions{}, &dec);
    EXPECT_EQ(dec.status, PodDecodeStatus::kLayoutConflict);
    EXPECT_FALSE(dec.layout_verified);
    EXPECT_TRUE(dec.rows.empty());
  };
  expect_rejected(old_hash);
  expect_rejected(0);  // legacy header
  expect_rejected(kPodOpaqueLayoutHash);
}

TEST(PodLargeReflectionTest, CustomNonAggregateSchemaRoundTripsAndVerifies) {
  using Pod = pod_large_test_types::CustomNonAggregatePod;
  static_assert(!std::is_aggregate_v<Pod>);
  EXPECT_FALSE(pod_reflect::kCanAutoReflectV<Pod>);

  const PodSchemaDesc schema = BuildPodSchemaDesc<Pod>();
  ASSERT_EQ(schema.fields.size(), 2u);
  EXPECT_EQ(schema.name, "pod_large_test_types::CustomNonAggregatePod");
  EXPECT_NE(schema.layout_hash, 0u);
  EXPECT_NE(schema.layout_hash, kPodOpaqueLayoutHash);
  EXPECT_EQ(PodMessageTraits<Pod>::kLayoutHash, schema.layout_hash);
  EXPECT_EQ(ComputePodSchemaLayoutHash(schema), schema.layout_hash);

  auto* registry = PodSchemaRegistry::Instance();
  registry->ClearForTest();
  ASSERT_TRUE(registry->Register(schema, /*persist_local=*/false));
  const auto lookup = registry->LookupInMemory(
      schema.type_hash, schema.layout_hash, schema.version, schema.size);
  EXPECT_EQ(lookup.status, PodSchemaLookupStatus::kFound);
  EXPECT_EQ(lookup.schema.fields.size(), 2u);

  Pod msg{};
  msg.value = 0x12345678u;
  msg.flag = 7;
  std::string wire(PodWireAllocSize<Pod>(), '\0');
  ASSERT_TRUE(WritePodInBuffer<Pod>(
      reinterpret_cast<uint8_t*>(wire.data()), wire.size(), msg));

  PodWireHeader hdr{};
  ASSERT_TRUE(TryParsePodWireHeader(wire.data(), wire.size(), &hdr));
  EXPECT_EQ(hdr.reserved, schema.layout_hash);
  EXPECT_NE(hdr.reserved, kPodOpaqueLayoutHash);
  EXPECT_NE(hdr.reserved, 0u);
  EXPECT_TRUE(PodHeaderMatches<Pod>(hdr));

  bool called = false;
  uint32_t seen_value = 0;
  uint16_t seen_flag = 0;
  ASSERT_TRUE(DispatchPodView<Pod>(
      wire.data(), wire.size(), [&](const Pod& p, bool) {
        called = true;
        seen_value = p.value;
        seen_flag = p.flag;
      }));
  EXPECT_TRUE(called);
  EXPECT_EQ(seen_value, 0x12345678u);
  EXPECT_EQ(seen_flag, 7u);

  DecodedPodMessage dec;
  DecodePodPayload(wire.data(), wire.size(), &schema, PodDecodeOptions{}, &dec);
  ASSERT_EQ(dec.status, PodDecodeStatus::kOk) << dec.status_detail;
  EXPECT_TRUE(dec.layout_verified);
  EXPECT_EQ(dec.current_values.at("value"),
            std::to_string(0x12345678u));
  // NameLooksLikeFlags renders uint16_t flag with its hex display hint.
  EXPECT_EQ(dec.current_values.at("flag"), "0x0007");

  PodNumericField field;
  std::string err;
  ASSERT_TRUE(ResolvePodNumericField(schema, "value", &field, &err)) << err;
  long double value = 0;
  ASSERT_TRUE(ReadPodNumericField(field, wire.data(), wire.size(), &value));
  EXPECT_EQ(value, static_cast<long double>(0x12345678u));
  ASSERT_TRUE(ResolvePodNumericField(schema, "flag", &field, &err)) << err;
  ASSERT_TRUE(ReadPodNumericField(field, wire.data(), wire.size(), &value));
  EXPECT_EQ(value, 7.0L);

  // A mismatched layout fingerprint must not be misread by either path.
  PodWireHeader bad_hdr = hdr;
  bad_hdr.reserved ^= 1u;
  std::memcpy(wire.data(), &bad_hdr, sizeof(bad_hdr));
  EXPECT_FALSE(PodHeaderMatches<Pod>(bad_hdr));
  called = false;
  EXPECT_FALSE(DispatchPodView<Pod>(
      wire.data(), wire.size(), [&](const Pod&, bool) { called = true; }));
  EXPECT_FALSE(called);
  DecodePodPayload(wire.data(), wire.size(), &schema, PodDecodeOptions{}, &dec);
  EXPECT_EQ(dec.status, PodDecodeStatus::kLayoutConflict);
  EXPECT_FALSE(dec.layout_verified);
  EXPECT_FALSE(ReadPodNumericField(field, wire.data(), wire.size(), &value));

  registry->ClearForTest();
}

TEST(PodLargeReflectionTest, InvalidCustomSchemaCannotSendOrDispatch) {
  using Pod = pod_large_test_types::CustomInvalidPod;
  static_assert(!std::is_aggregate_v<Pod>);

  Pod msg{};
  msg.value = 1;
  std::string wire(PodWireAllocSize<Pod>(), '\0');
  EXPECT_FALSE(WritePodInBuffer<Pod>(
      reinterpret_cast<uint8_t*>(wire.data()), wire.size(), msg));
  std::string init_buf(PodWireAllocSize<Pod>(), '\0');
  EXPECT_EQ(InitPodInBuffer<Pod>(reinterpret_cast<uint8_t*>(init_buf.data()),
                                 init_buf.size()),
            nullptr);

  PodWireHeader hdr{};
  hdr.magic = kPodWireMagic;
  hdr.version = 1;
  hdr.type_hash = PodMessageTraits<Pod>::kTypeHash;
  hdr.payload_size = static_cast<uint32_t>(sizeof(Pod));
  hdr.payload_offset = static_cast<uint16_t>(sizeof(PodWireHeader));
  hdr.flags = NativePodEndianFlag();
  hdr.reserved = 0;
  EXPECT_FALSE(PodHeaderMatches<Pod>(hdr));
  hdr.reserved = kPodOpaqueLayoutHash;
  EXPECT_FALSE(PodHeaderMatches<Pod>(hdr));

  const size_t payload_offset = sizeof(PodWireHeader);
  std::string forged(payload_offset + sizeof(Pod), '\0');
  hdr.reserved = 0;
  std::memcpy(forged.data(), &hdr, sizeof(hdr));
  std::memcpy(forged.data() + payload_offset, &msg, sizeof(msg));
  bool called = false;
  EXPECT_FALSE(DispatchPodView<Pod>(
      forged.data(), forged.size(), [&](const Pod&, bool) { called = true; }));
  EXPECT_FALSE(called);
}

TEST(PodLargeReflectionTest, NormalAggregateStillCompatible) {
  using Pod = pod_large_test_types::NormalCompatPod;
  const PodSchemaDesc schema = BuildPodSchemaDesc<Pod>();
  ASSERT_EQ(schema.fields.size(), 2u);
  EXPECT_NE(schema.layout_hash, 0u);
  EXPECT_EQ(PodMessageTraits<Pod>::kLayoutHash, schema.layout_hash);

  Pod msg{};
  msg.seq = 11;
  msg.value = 2.5f;
  std::string wire(PodWireAllocSize<Pod>(), '\0');
  ASSERT_TRUE(WritePodInBuffer<Pod>(
      reinterpret_cast<uint8_t*>(wire.data()), wire.size(), msg));
  PodWireHeader hdr{};
  ASSERT_TRUE(TryParsePodWireHeader(wire.data(), wire.size(), &hdr));
  EXPECT_EQ(hdr.reserved, schema.layout_hash);
  EXPECT_TRUE(PodHeaderMatches<Pod>(hdr));

  bool called = false;
  ASSERT_TRUE(DispatchPodView<Pod>(
      wire.data(), wire.size(), [&](const Pod& p, bool) {
        called = true;
        EXPECT_EQ(p.seq, 11u);
        EXPECT_FLOAT_EQ(p.value, 2.5f);
      }));
  EXPECT_TRUE(called);

  DecodedPodMessage dec;
  DecodePodPayload(wire.data(), wire.size(), &schema, PodDecodeOptions{}, &dec);
  ASSERT_EQ(dec.status, PodDecodeStatus::kOk) << dec.status_detail;
  EXPECT_TRUE(dec.layout_verified);
  EXPECT_EQ(dec.current_values.at("seq"), "11");

  PodNumericField field;
  std::string err;
  ASSERT_TRUE(ResolvePodNumericField(schema, "seq", &field, &err)) << err;
  long double value = 0;
  ASSERT_TRUE(ReadPodNumericField(field, wire.data(), wire.size(), &value));
  EXPECT_EQ(value, 11.0L);

  // Legacy wire (reserved == 0) remains accepted by both paths.
  hdr.reserved = 0;
  std::memcpy(wire.data(), &hdr, sizeof(hdr));
  EXPECT_TRUE(PodHeaderMatches<Pod>(hdr));
  ASSERT_TRUE(DispatchPodView<Pod>(
      wire.data(), wire.size(), [](const Pod&, bool) {}));
  DecodePodPayload(wire.data(), wire.size(), &schema, PodDecodeOptions{}, &dec);
  EXPECT_EQ(dec.status, PodDecodeStatus::kOk);
  EXPECT_FALSE(dec.layout_verified);
  ASSERT_TRUE(ReadPodNumericField(field, wire.data(), wire.size(), &value));
  EXPECT_EQ(value, 11.0L);
}

TEST(PodLargeReflectionTest, DecoderRejectsForgedEmptyAndPartialSchemas) {
  using Pod = pod_large_test_types::NormalCompatPod;
  const PodSchemaDesc normal = BuildPodSchemaDesc<Pod>();
  Pod msg{};
  msg.seq = 3;
  msg.value = 1.0f;
  std::string wire(PodWireAllocSize<Pod>(), '\0');
  ASSERT_TRUE(WritePodInBuffer<Pod>(
      reinterpret_cast<uint8_t*>(wire.data()), wire.size(), msg));
  PodWireHeader hdr{};
  ASSERT_TRUE(TryParsePodWireHeader(wire.data(), wire.size(), &hdr));

  // Forged empty-field schema claiming a non-zero layout fingerprint.
  PodSchemaDesc forged;
  forged.name = "Fake";
  forged.version = hdr.version;
  forged.type_hash = hdr.type_hash;
  forged.layout_hash = hdr.reserved;
  forged.size = hdr.payload_size;
  forged.align = static_cast<uint32_t>(alignof(Pod));
  DecodedPodMessage dec;
  DecodePodPayload(wire.data(), wire.size(), &forged, PodDecodeOptions{}, &dec);
  EXPECT_EQ(dec.status, PodDecodeStatus::kLayoutConflict);
  EXPECT_FALSE(dec.layout_verified);
  EXPECT_TRUE(dec.rows.empty());

  // Empty-field schema with layout_hash == 0 keeps legacy compatibility.
  PodSchemaDesc legacy = forged;
  legacy.layout_hash = 0;
  PodWireHeader legacy_hdr = hdr;
  legacy_hdr.reserved = 0;
  std::memcpy(wire.data(), &legacy_hdr, sizeof(legacy_hdr));
  DecodePodPayload(wire.data(), wire.size(), &legacy, PodDecodeOptions{}, &dec);
  EXPECT_EQ(dec.status, PodDecodeStatus::kOk);
  EXPECT_FALSE(dec.layout_verified);
  EXPECT_TRUE(dec.current_values.empty());

  // Partial nested struct schema must be rejected even on legacy wire.
  PodSchemaDesc partial;
  partial.name = "Fake";
  partial.version = hdr.version;
  partial.type_hash = hdr.type_hash;
  partial.layout_hash = 0;
  partial.size = hdr.payload_size;
  partial.align = static_cast<uint32_t>(alignof(Pod));
  PodFieldDesc inner;
  inner.name = "inner";
  inner.type = PodFieldType::kStruct;
  inner.type_name = "Inner";
  inner.offset = 0;
  inner.size = hdr.payload_size;
  inner.elem_size = hdr.payload_size;
  inner.align = 1;
  partial.fields.push_back(inner);
  DecodePodPayload(wire.data(), wire.size(), &partial, PodDecodeOptions{}, &dec);
  EXPECT_EQ(dec.status, PodDecodeStatus::kLayoutConflict);
  EXPECT_FALSE(dec.layout_verified);

  // Numeric entry points reject partial schemas, even for a sibling scalar.
  PodSchemaDesc partial_num = partial;
  PodFieldDesc value;
  value.name = "value";
  value.type = PodFieldType::kUInt32;
  value.type_name = "uint32";
  value.offset = 0;
  value.size = 4;
  value.elem_size = 4;
  value.align = 4;
  partial_num.fields.insert(partial_num.fields.begin(), value);
  PodNumericField field;
  std::string err;
  EXPECT_FALSE(ValidatePodFieldSchema(partial_num, nullptr, &err));
  EXPECT_FALSE(ResolvePodNumericField(partial_num, "value", &field, &err));
  EXPECT_FALSE(ResolvePodNumericField(partial_num, "inner", &field, &err));

  // More than 32 array dimensions is rejected by schema validation.
  PodSchemaDesc wide;
  wide.name = "Wide";
  wide.version = 1;
  wide.type_hash = 0x123456789abcdef0ULL;
  wide.size = 4;
  wide.align = 1;
  PodFieldDesc arr;
  arr.name = "arr";
  arr.type = PodFieldType::kUInt8;
  arr.type_name = "uint8";
  arr.offset = 0;
  arr.size = 1;
  arr.elem_size = 1;
  arr.align = 1;
  arr.dims.assign(33, 1u);
  wide.fields.push_back(arr);
  EXPECT_FALSE(ValidatePodFieldSchema(wide, nullptr, &err));
}

}  // namespace

}  // namespace
