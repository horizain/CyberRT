#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

#include "examples/dynamic/scan.cyber.h"

namespace {

using Scan = dynexample::pod::Scan;
using Point = dynexample::pod::Point;
using Proto = Scan::Proto;

static_assert(sizeof(Point::Element) == 3 * sizeof(float));
static_assert(sizeof(Point::Element) == 12);

class AlignedBuffer {
 public:
  explicit AlignedBuffer(size_t bytes)
      : storage_((bytes + sizeof(std::max_align_t) - 1) /
                     sizeof(std::max_align_t) +
                 1),
        bytes_(bytes) {}

  std::byte* data() { return reinterpret_cast<std::byte*>(storage_.data()); }
  const std::byte* data() const {
    return reinterpret_cast<const std::byte*>(storage_.data());
  }
  size_t size() const { return bytes_; }

 private:
  std::vector<std::max_align_t> storage_;
  size_t bytes_;
};

Scan::Sizes MakeSizes(size_t ranges, size_t points, size_t frame_id,
                      size_t data) {
  Scan::Sizes sizes{};
  sizes.ranges = ranges;
  sizes.points = points;
  sizes.frame_id = frame_id;
  sizes.data = data;
  return sizes;
}

template <typename Span>
std::string SpanToString(Span span) {
  if (span.empty()) {
    return {};
  }
  return std::string(span.data(), span.size());
}

Proto MakeRichProto() {
  Proto proto;
  proto.set_seq(0x1122334455667788ULL);
  proto.set_send_ns(9876543210ULL);
  for (float value : {1.5f, -2.25f, 0.0f, 100.125f}) {
    proto.add_ranges(value);
  }
  for (int i = 0; i < 3; ++i) {
    auto* point = proto.add_points();
    point->set_x(static_cast<float>(i) + 0.25f);
    point->set_y(-static_cast<float>(i) - 0.5f);
    point->set_z(static_cast<float>(i) * 10.0f);
  }
  proto.set_frame_id(std::string("frame\0id!", 9));
  std::string data;
  for (int i = 0; i < 256; ++i) {
    data.push_back(static_cast<char>(i));
  }
  proto.set_data(data);
  return proto;
}

void ExpectProtoEqual(const Proto& expected, const Proto& actual) {
  EXPECT_EQ(actual.seq(), expected.seq());
  EXPECT_EQ(actual.send_ns(), expected.send_ns());
  ASSERT_EQ(actual.ranges_size(), expected.ranges_size());
  for (int i = 0; i < expected.ranges_size(); ++i) {
    EXPECT_FLOAT_EQ(actual.ranges(i), expected.ranges(i));
  }
  ASSERT_EQ(actual.points_size(), expected.points_size());
  for (int i = 0; i < expected.points_size(); ++i) {
    EXPECT_FLOAT_EQ(actual.points(i).x(), expected.points(i).x());
    EXPECT_FLOAT_EQ(actual.points(i).y(), expected.points(i).y());
    EXPECT_FLOAT_EQ(actual.points(i).z(), expected.points(i).z());
  }
  EXPECT_EQ(actual.frame_id(), expected.frame_id());
  EXPECT_EQ(actual.data(), expected.data());
}

template <typename Other>
bool TryForeignTypeFrameAgainstScan() {
  if constexpr (requires {
                  typename Other::Proto;
                  typename Other::Sizes;
                  Other::SizesOf(std::declval<const typename Other::Proto&>());
                  Other::ByteSize(std::declval<const typename Other::Sizes&>());
                  Other::Init(static_cast<void*>(nullptr), size_t{0},
                              std::declval<const typename Other::Sizes&>());
                  Other::Open(static_cast<const void*>(nullptr), size_t{0});
                }) {
    typename Other::Proto proto;
    auto sizes = Other::SizesOf(proto);
    const size_t bytes = Other::ByteSize(sizes);
    if (bytes == 0) {
      return true;
    }
    AlignedBuffer buffer(bytes);
    if (!Other::Init(buffer.data(), bytes, sizes).has_value()) {
      return true;
    }
    EXPECT_FALSE(Scan::Open(buffer.data(), bytes).has_value());
    return true;
  } else {
    return false;
  }
}

TEST(DynamicPodTest, TypeNameAndEmptyRoundtrip) {
  EXPECT_EQ(std::string_view(Scan::kTypeName), "dynexample.Scan");

  Proto empty;
  const Scan::Sizes sizes = Scan::SizesOf(empty);
  EXPECT_EQ(sizes.ranges, 0u);
  EXPECT_EQ(sizes.points, 0u);
  EXPECT_EQ(sizes.frame_id, 0u);
  EXPECT_EQ(sizes.data, 0u);

  const size_t bytes = Scan::ByteSize(sizes);
  ASSERT_GT(bytes, 0u);
  AlignedBuffer buffer(bytes);

  ASSERT_TRUE(Scan::FromProto(empty, buffer.data(), buffer.size()));
  auto view = Scan::Open(buffer.data(), buffer.size());
  ASSERT_TRUE(view.has_value());
  EXPECT_EQ((*view)->seq, 0u);
  EXPECT_EQ((*view)->send_ns, 0u);
  EXPECT_TRUE(view->ranges().empty());
  EXPECT_TRUE(view->points().empty());
  EXPECT_TRUE(view->frame_id().empty());
  EXPECT_TRUE(view->data().empty());

  Proto out;
  ASSERT_TRUE(Scan::ToProto(*view, &out));
  ExpectProtoEqual(empty, out);

  auto init = Scan::Init(buffer.data(), buffer.size(), sizes);
  ASSERT_TRUE(init.has_value());
  EXPECT_EQ(Scan::Open(buffer.data(), buffer.size()).has_value(), true);
}

TEST(DynamicPodTest, PointElementIsCompactAndRoundTrips) {
  Point::Proto point;
  point.set_x(1.25f);
  point.set_y(-2.5f);
  point.set_z(3.75f);

  const size_t bytes = Point::ByteSize(Point::Sizes{});
  ASSERT_EQ(bytes, Point::kHeaderSize);
  AlignedBuffer buffer(bytes);
  ASSERT_TRUE(Point::FromProto(point, buffer.data(), bytes));

  auto view = Point::Open(buffer.data(), bytes);
  ASSERT_TRUE(view.has_value());
  EXPECT_EQ(sizeof(Point::Element), 12u);
  EXPECT_FLOAT_EQ((*view)->x, 1.25f);
  EXPECT_FLOAT_EQ((*view)->y, -2.5f);
  EXPECT_FLOAT_EQ((*view)->z, 3.75f);

  Point::Proto out;
  ASSERT_TRUE(Point::ToProto(*view, &out));
  EXPECT_FLOAT_EQ(out.x(), 1.25f);
  EXPECT_FLOAT_EQ(out.y(), -2.5f);
  EXPECT_FLOAT_EQ(out.z(), 3.75f);
}

TEST(DynamicPodTest, ManualInitWritesAndReadsAllFields) {
  constexpr size_t kRanges = 4;
  constexpr size_t kPoints = 2;
  constexpr size_t kFrameId = 10;
  constexpr size_t kData = 5;
  const Scan::Sizes sizes = MakeSizes(kRanges, kPoints, kFrameId, kData);
  const size_t bytes = Scan::ByteSize(sizes);
  ASSERT_GT(bytes, 0u);

  AlignedBuffer buffer(bytes);
  auto mut = Scan::Init(buffer.data(), bytes, sizes);
  ASSERT_TRUE(mut.has_value());
  auto& v = *mut;
  v->seq = 777;
  v->send_ns = 123456789;

  ASSERT_EQ(v.ranges().size(), kRanges);
  for (size_t i = 0; i < kRanges; ++i) {
    v.ranges()[i] = static_cast<float>(i) * 1.5f - 2.0f;
  }

  ASSERT_EQ(v.points().size(), kPoints);
  v.points()[0].x = 1.0f;
  v.points()[0].y = 2.0f;
  v.points()[0].z = 3.0f;
  v.points()[1].x = -4.0f;
  v.points()[1].y = -5.0f;
  v.points()[1].z = -6.0f;

  const std::string frame_id = "frame_id!!";
  ASSERT_EQ(frame_id.size(), kFrameId);
  ASSERT_EQ(v.frame_id().size(), kFrameId);
  std::copy(frame_id.begin(), frame_id.end(), v.frame_id().begin());

  const std::string data("\0\x01\x02\xff\x7f", kData);
  ASSERT_EQ(v.data().size(), kData);
  std::copy(data.begin(), data.end(), v.data().begin());

  auto view = Scan::Open(buffer.data(), bytes);
  ASSERT_TRUE(view.has_value());
  EXPECT_EQ((*view)->seq, 777u);
  EXPECT_EQ((*view)->send_ns, 123456789u);
  ASSERT_EQ(view->ranges().size(), kRanges);
  for (size_t i = 0; i < kRanges; ++i) {
    EXPECT_FLOAT_EQ(view->ranges()[i], static_cast<float>(i) * 1.5f - 2.0f);
  }
  ASSERT_EQ(view->points().size(), kPoints);
  EXPECT_FLOAT_EQ(view->points()[0].x, 1.0f);
  EXPECT_FLOAT_EQ(view->points()[1].z, -6.0f);
  EXPECT_EQ(SpanToString(view->frame_id()), frame_id);
  EXPECT_EQ(SpanToString(view->data()), data);

  Proto out;
  ASSERT_TRUE(Scan::ToProto(*view, &out));
  EXPECT_EQ(out.seq(), 777u);
  EXPECT_EQ(out.send_ns(), 123456789u);
  EXPECT_EQ(out.frame_id(), frame_id);
  EXPECT_EQ(out.data(), data);
  ASSERT_EQ(out.points_size(), 2);
  EXPECT_FLOAT_EQ(out.points(1).y(), -5.0f);
}

TEST(DynamicPodTest, FromProtoOpenToProtoRoundtrip) {
  const Proto proto = MakeRichProto();
  const Scan::Sizes sizes = Scan::SizesOf(proto);
  EXPECT_EQ(sizes.ranges, static_cast<size_t>(proto.ranges_size()));
  EXPECT_EQ(sizes.points, static_cast<size_t>(proto.points_size()));
  EXPECT_EQ(sizes.frame_id, proto.frame_id().size());
  EXPECT_EQ(sizes.data, proto.data().size());

  const size_t bytes = Scan::ByteSize(sizes);
  ASSERT_GT(bytes, 0u);
  AlignedBuffer buffer(bytes);
  ASSERT_TRUE(Scan::FromProto(proto, buffer.data(), bytes));

  auto view = Scan::Open(buffer.data(), bytes);
  ASSERT_TRUE(view.has_value());
  EXPECT_EQ((*view)->seq, proto.seq());
  EXPECT_EQ((*view)->send_ns, proto.send_ns());
  ASSERT_EQ(view->ranges().size(), static_cast<size_t>(proto.ranges_size()));
  for (int i = 0; i < proto.ranges_size(); ++i) {
    EXPECT_FLOAT_EQ(view->ranges()[static_cast<size_t>(i)], proto.ranges(i));
  }
  ASSERT_EQ(view->points().size(), static_cast<size_t>(proto.points_size()));
  for (int i = 0; i < proto.points_size(); ++i) {
    EXPECT_FLOAT_EQ(view->points()[static_cast<size_t>(i)].x,
                    proto.points(i).x());
    EXPECT_FLOAT_EQ(view->points()[static_cast<size_t>(i)].y,
                    proto.points(i).y());
    EXPECT_FLOAT_EQ(view->points()[static_cast<size_t>(i)].z,
                    proto.points(i).z());
  }
  EXPECT_EQ(SpanToString(view->frame_id()), proto.frame_id());
  EXPECT_EQ(SpanToString(view->data()), proto.data());

  Proto out;
  ASSERT_TRUE(Scan::ToProto(*view, &out));
  ExpectProtoEqual(proto, out);
}

TEST(DynamicPodTest, LargeFrameRoundtrip) {
  Proto proto;
  proto.set_seq(42);
  proto.set_send_ns(1700000000123456789ULL);
  constexpr int kRanges = 200000;
  constexpr int kPoints = 10000;
  proto.mutable_ranges()->Reserve(kRanges);
  for (int i = 0; i < kRanges; ++i) {
    proto.add_ranges(static_cast<float>(i % 1000) * 0.125f);
  }
  proto.mutable_points()->Reserve(kPoints);
  for (int i = 0; i < kPoints; ++i) {
    auto* point = proto.add_points();
    point->set_x(static_cast<float>(i));
    point->set_y(static_cast<float>(-i));
    point->set_z(static_cast<float>(i) * 0.5f);
  }
  proto.set_frame_id(std::string(64, 'L'));
  std::string blob(2 * 1024 * 1024, '\0');
  for (size_t i = 0; i < blob.size(); i += 97) {
    blob[i] = static_cast<char>((i * 31) & 0xff);
  }
  proto.set_data(blob);

  const Scan::Sizes sizes = Scan::SizesOf(proto);
  const size_t bytes = Scan::ByteSize(sizes);
  ASSERT_GT(bytes, blob.size());
  ASSERT_LE(bytes, 32u * 1024u * 1024u);

  AlignedBuffer buffer(bytes);
  ASSERT_TRUE(Scan::FromProto(proto, buffer.data(), bytes));
  auto view = Scan::Open(buffer.data(), bytes);
  ASSERT_TRUE(view.has_value());
  ASSERT_EQ(view->ranges().size(), static_cast<size_t>(kRanges));
  ASSERT_EQ(view->points().size(), static_cast<size_t>(kPoints));
  EXPECT_FLOAT_EQ(view->ranges()[0], 0.0f);
  EXPECT_FLOAT_EQ(view->ranges()[kRanges - 1],
                  static_cast<float>((kRanges - 1) % 1000) * 0.125f);
  EXPECT_FLOAT_EQ(view->points()[0].x, 0.0f);
  EXPECT_FLOAT_EQ(view->points()[kPoints - 1].x,
                  static_cast<float>(kPoints - 1));
  EXPECT_EQ(SpanToString(view->frame_id()), proto.frame_id());
  EXPECT_EQ(SpanToString(view->data()), blob);

  Proto out;
  ASSERT_TRUE(Scan::ToProto(*view, &out));
  EXPECT_EQ(out.seq(), proto.seq());
  EXPECT_EQ(out.send_ns(), proto.send_ns());
  EXPECT_EQ(out.ranges_size(), proto.ranges_size());
  EXPECT_EQ(out.points_size(), proto.points_size());
  EXPECT_EQ(out.frame_id(), proto.frame_id());
  EXPECT_EQ(out.data(), proto.data());
  EXPECT_FLOAT_EQ(out.ranges(kRanges - 1), proto.ranges(kRanges - 1));
  EXPECT_FLOAT_EQ(out.points(kPoints - 1).z(), proto.points(kPoints - 1).z());
}

TEST(DynamicPodTest, ByteSizeRejectsOverflowAndOversizedFrames) {
  const size_t kMax = std::numeric_limits<size_t>::max();
  EXPECT_EQ(Scan::ByteSize(MakeSizes(kMax, 0, 0, 0)), 0u);
  EXPECT_EQ(Scan::ByteSize(MakeSizes(0, kMax, 0, 0)), 0u);
  EXPECT_EQ(Scan::ByteSize(MakeSizes(0, 0, kMax, 0)), 0u);
  EXPECT_EQ(Scan::ByteSize(MakeSizes(0, 0, 0, kMax)), 0u);
  EXPECT_EQ(Scan::ByteSize(MakeSizes(kMax / 2, kMax / 2, kMax / 2, kMax / 2)),
            0u);

  constexpr size_t kOverLimit = 32u * 1024u * 1024u + 1u;
  EXPECT_EQ(Scan::ByteSize(MakeSizes(0, 0, 0, kOverLimit)), 0u);
  EXPECT_EQ(Scan::ByteSize(MakeSizes(0, 0, kOverLimit, 0)), 0u);
  EXPECT_EQ(Scan::ByteSize(MakeSizes(kOverLimit / sizeof(float) + 1, 0, 0, 0)),
            0u);
  EXPECT_EQ(Scan::ByteSize(MakeSizes(0, kOverLimit, 0, 0)), 0u);

  AlignedBuffer tiny(32);
  EXPECT_FALSE(Scan::Init(nullptr, 32, MakeSizes(1, 0, 0, 0)).has_value());
  EXPECT_FALSE(
      Scan::Init(tiny.data(), tiny.size(), MakeSizes(0, 0, 0, kOverLimit))
          .has_value());
  EXPECT_FALSE(Scan::Init(tiny.data(), tiny.size(), MakeSizes(kMax, 0, 0, 0))
                   .has_value());
  EXPECT_FALSE(Scan::Open(nullptr, 0).has_value());

  const Proto proto = MakeRichProto();
  EXPECT_FALSE(Scan::FromProto(proto, nullptr, 0));
}

TEST(DynamicPodTest, CorruptLengthsAndHeaderRejected) {
  const Proto proto = MakeRichProto();
  const Scan::Sizes sizes = Scan::SizesOf(proto);
  const size_t bytes = Scan::ByteSize(sizes);
  ASSERT_GT(bytes, 0u);
  AlignedBuffer valid(bytes);
  ASSERT_TRUE(Scan::FromProto(proto, valid.data(), bytes));
  ASSERT_TRUE(Scan::Open(valid.data(), bytes).has_value());

  const size_t header_bytes = Scan::ByteSize(Scan::Sizes{});
  ASSERT_GT(header_bytes, 0u);

  AlignedBuffer corrupt(bytes);
  std::memcpy(corrupt.data(), valid.data(), bytes);
  std::memset(corrupt.data(), 0xff, header_bytes);
  EXPECT_FALSE(Scan::Open(corrupt.data(), bytes).has_value());

  // Corrupt the header region holding variable-field offsets/counts without
  // depending on their member names.
  std::memcpy(corrupt.data(), valid.data(), bytes);
  const size_t corrupt_from = header_bytes > 16 ? 16 : 0;
  std::memset(corrupt.data() + corrupt_from, 0xff, header_bytes - corrupt_from);
  EXPECT_FALSE(Scan::Open(corrupt.data(), bytes).has_value());

  // A valid buffer paired with lengths that exceed its capacity must fail
  // closed through both Init and FromProto.
  AlignedBuffer undersized(bytes - 1);
  EXPECT_FALSE(
      Scan::Init(undersized.data(), undersized.size(), sizes).has_value());
  EXPECT_FALSE(Scan::FromProto(proto, undersized.data(), undersized.size()));
}

TEST(DynamicPodTest, ToProtoRejectsHeaderMutatedAfterOpen) {
  const Proto proto = MakeRichProto();
  const Scan::Sizes sizes = Scan::SizesOf(proto);
  const size_t bytes = Scan::ByteSize(sizes);
  ASSERT_GT(bytes, 0u);
  AlignedBuffer buffer(bytes);
  ASSERT_TRUE(Scan::FromProto(proto, buffer.data(), bytes));

  auto view = Scan::Open(buffer.data(), bytes);
  ASSERT_TRUE(view.has_value());
  auto* header = const_cast<Scan::Header*>((*view).operator->());
  const uint64_t ranges_offset = header->cyber_ranges_offset;
  const uint64_t ranges_count = header->cyber_ranges_count;
  const uint64_t total_size = header->cyber_total_size;

  Proto out;
  header->cyber_ranges_offset = ranges_offset + 1;
  EXPECT_FALSE(Scan::ToProto(*view, &out));
  header->cyber_ranges_offset = ranges_offset;

  header->cyber_ranges_count = std::numeric_limits<uint64_t>::max();
  EXPECT_FALSE(Scan::ToProto(*view, &out));
  header->cyber_ranges_count = ranges_count;

  header->cyber_total_size = total_size + 1;
  EXPECT_FALSE(Scan::ToProto(*view, &out));
  header->cyber_total_size = total_size;

  ASSERT_TRUE(Scan::ToProto(*view, &out));
  ExpectProtoEqual(proto, out);
}

TEST(DynamicPodTest, WrongFrameAndWrongTypeRejected) {
  std::array<std::byte, 256> garbage;
  garbage.fill(std::byte{0xa5});
  EXPECT_FALSE(Scan::Open(garbage.data(), garbage.size()).has_value());

  const size_t header_bytes = Scan::ByteSize(Scan::Sizes{});
  ASSERT_GT(header_bytes, 0u);
  AlignedBuffer zeroed(header_bytes);
  std::memset(zeroed.data(), 0, zeroed.size());
  EXPECT_FALSE(Scan::Open(zeroed.data(), zeroed.size()).has_value());

  EXPECT_FALSE(Scan::Open(nullptr, header_bytes).has_value());

  const bool tested_point = TryForeignTypeFrameAgainstScan<Point>();
  EXPECT_TRUE(tested_point);
}

TEST(DynamicPodTest, AlignmentAndTruncationRejected) {
  const Proto proto = MakeRichProto();
  const Scan::Sizes sizes = Scan::SizesOf(proto);
  const size_t bytes = Scan::ByteSize(sizes);
  ASSERT_GT(bytes, 1u);
  AlignedBuffer buffer(bytes);
  ASSERT_TRUE(Scan::FromProto(proto, buffer.data(), bytes));
  ASSERT_TRUE(Scan::Open(buffer.data(), bytes).has_value());

  AlignedBuffer misaligned_storage(bytes + alignof(std::max_align_t));
  std::byte* misaligned = misaligned_storage.data() + 1;
  EXPECT_FALSE(Scan::Init(misaligned, bytes, sizes).has_value());
  EXPECT_FALSE(Scan::Open(misaligned, bytes).has_value());
  EXPECT_FALSE(Scan::FromProto(proto, misaligned, bytes));

  EXPECT_FALSE(Scan::Open(buffer.data(), bytes - 1).has_value());
  EXPECT_FALSE(Scan::Open(buffer.data(), bytes / 2).has_value());
  EXPECT_FALSE(Scan::Open(buffer.data(), 0).has_value());

  AlignedBuffer truncated(bytes - 1);
  EXPECT_FALSE(
      Scan::Init(truncated.data(), truncated.size(), sizes).has_value());
  EXPECT_FALSE(Scan::FromProto(proto, truncated.data(), truncated.size()));
}

}  // namespace
