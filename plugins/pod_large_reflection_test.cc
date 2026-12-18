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
#include <limits>
#include <string>
#include <type_traits>
#include <vector>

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

}  // namespace pod_large_test_types

CYBER_DISABLE_POD_AUTO_REFLECT(pod_large_test_types::OptOutPod)
CYBER_DISABLE_POD_AUTO_REFLECT(pod_large_test_types::DisabledNestedInner)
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

}  // namespace
