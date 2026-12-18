#include "cyber/node/dynamic_channel.h"

#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

#include "cyber/node/dynamic_bridge.h"
#include "cyber/transport/backend/subscription_delivery.h"
#include "examples/dynamic/scan.cyber.h"
namespace {
using apollo::cyber::DynamicBridge;
using apollo::cyber::DynamicReader;
using apollo::cyber::DynamicWriter;
using apollo::cyber::transport::ITransportBackend;
using apollo::cyber::transport::IZenohMatchingBackend;
using apollo::cyber::transport::LoanedBuffer;
using apollo::cyber::transport::MessageInfo;
using apollo::cyber::transport::RawMessageCallback;
using Scan = dynexample::pod::Scan;
constexpr size_t kRanges = 2, kPoints = 1, kFrameId = 3, kData = 2;
Scan::Sizes MakeSizes(size_t ranges = 0, size_t points = 0, size_t frame_id = 0,
                      size_t data = 0) {
  Scan::Sizes s;
  s.ranges = ranges;
  s.points = points;
  s.frame_id = frame_id;
  s.data = data;
  return s;
}
template <typename Pred>
bool WaitFor(Pred pred, std::chrono::milliseconds timeout =
                            std::chrono::milliseconds(3000)) {
  const auto deadline = std::chrono::steady_clock::now() + timeout;
  for (;;) {
    if (pred()) return true;
    if (std::chrono::steady_clock::now() >= deadline) return false;
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
  }
}
class FakeLocal : public ITransportBackend {
 public:
  FakeLocal(std::string name, bool zero_copy)
      : name_(std::move(name)), zero_copy_(zero_copy) {}
  std::string Name() const override { return name_; }
  bool Init(const std::string&) override { return true; }
  void Shutdown() override {}
  bool SupportsZeroCopyLoan() const override { return zero_copy_; }
  bool Publish(const std::string& ch, const void* d, size_t n,
               const MessageInfo& i) override {
    Deliver(ch, d, n, i);
    return true;
  }
  LoanedBuffer Loan(const std::string& ch, size_t size) override {
    if (!zero_copy_ || ch.empty() || ch.front() != '/') return {};
    const size_t words =
        (size + sizeof(std::max_align_t) - 1) / sizeof(std::max_align_t);
    auto owner = std::make_shared<std::vector<std::max_align_t>>(words);
    auto* data = reinterpret_cast<uint8_t*>(owner->data());
    return MakeLoanedBuffer(data, size, size, true, std::move(owner), ch);
  }
  bool PublishLoaned(const std::string& ch, LoanedBuffer&& buf,
                     const MessageInfo& info) override {
    if (!buf.valid() || buf.backend_id() != backend_id() ||
        buf.channel_key() != ch)
      return false;
    {
      std::lock_guard<std::mutex> lk(mtx_);
      ++publish_loaned_count_;
    }
    Deliver(ch, buf.data(), buf.size(), info);
    return true;
  }
  bool Subscribe(const std::string& ch, RawMessageCallback cb) override {
    std::lock_guard<std::mutex> lk(mtx_);
    subs_[ch] = std::move(cb);
    return true;
  }
  void Unsubscribe(const std::string& ch) override {
    std::lock_guard<std::mutex> lk(mtx_);
    subs_.erase(ch);
  }
  void RawDeliver(const std::string& ch, const void* d, size_t n) {
    MessageInfo info;
    Deliver(ch, d, n, info);
  }
  size_t SubscriberCount(const std::string& ch) const {
    std::lock_guard<std::mutex> lk(mtx_);
    return subs_.count(ch);
  }
  size_t PublishLoanedCount() const {
    std::lock_guard<std::mutex> lk(mtx_);
    return publish_loaned_count_;
  }

 private:
  void Deliver(const std::string& ch, const void* d, size_t n,
               const MessageInfo& info) {
    RawMessageCallback cb;
    {
      std::lock_guard<std::mutex> lk(mtx_);
      auto it = subs_.find(ch);
      if (it != subs_.end()) cb = it->second;
    }
    if (cb) cb(d, n, info);
  }
  std::string name_;
  bool zero_copy_;
  mutable std::mutex mtx_;
  std::unordered_map<std::string, RawMessageCallback> subs_;
  size_t publish_loaned_count_ = 0;
};
class FakeZenoh : public ITransportBackend, public IZenohMatchingBackend {
 public:
  struct Published {
    std::string channel, payload;
  };
  std::string Name() const override { return "zenoh"; }
  bool Init(const std::string&) override { return true; }
  void Shutdown() override {}
  bool Publish(const std::string& ch, const void* d, size_t n,
               const MessageInfo&) override {
    std::lock_guard<std::mutex> lk(mtx_);
    published_.push_back(
        Published{ch, std::string(static_cast<const char*>(d), n)});
    return true;
  }
  bool Subscribe(const std::string&, RawMessageCallback) override {
    return false;
  }
  void Unsubscribe(const std::string&) override {}
  bool GetMatchingStatus(const std::string& ch, bool* matching) override {
    if (matching == nullptr) return false;
    std::lock_guard<std::mutex> lk(mtx_);
    if (fail_query_) {
      *matching = false;
      return false;
    }
    auto it = matching_.find(ch);
    *matching = it != matching_.end() && it->second;
    return true;
  }
  void SetMatching(const std::string& ch, bool m) {
    std::lock_guard<std::mutex> lk(mtx_);
    matching_[ch] = m;
  }
  void SetFailQuery(bool fail) {
    std::lock_guard<std::mutex> lk(mtx_);
    fail_query_ = fail;
  }
  std::vector<Published> Snapshot() const {
    std::lock_guard<std::mutex> lk(mtx_);
    return published_;
  }

 private:
  mutable std::mutex mtx_;
  std::unordered_map<std::string, bool> matching_;
  std::vector<Published> published_;
  bool fail_query_ = false;
};
class FlakyLocal : public FakeLocal {
 public:
  FlakyLocal() : FakeLocal("iceoryx2", true) {}
  bool Subscribe(const std::string& ch, RawMessageCallback cb) override {
    if (fail_.load(std::memory_order_acquire)) {
      attempts_.fetch_add(1, std::memory_order_relaxed);
      return false;
    }
    return FakeLocal::Subscribe(ch, std::move(cb));
  }
  void set_fail(bool fail) { fail_.store(fail, std::memory_order_release); }
  size_t attempts() const { return attempts_.load(std::memory_order_relaxed); }

 private:
  std::atomic<bool> fail_{true};
  std::atomic<size_t> attempts_{0};
};
class BlockingZenoh : public FakeZenoh {
 public:
  bool Publish(const std::string& ch, const void* d, size_t n,
               const MessageInfo& info) override {
    bool first = false;
    {
      std::lock_guard<std::mutex> lk(gate_mtx_);
      seqs_.push_back(info.seq_num());
      first = seqs_.size() == 1u;
    }
    gate_cv_.notify_all();
    if (first) {
      std::unique_lock<std::mutex> lk(gate_mtx_);
      gate_cv_.wait_for(lk, std::chrono::seconds(5), [this] {
        return released_.load(std::memory_order_acquire);
      });
    }
    return FakeZenoh::Publish(ch, d, n, info);
  }
  bool WaitFirstPublish() {
    std::unique_lock<std::mutex> lk(gate_mtx_);
    return gate_cv_.wait_for(lk, std::chrono::seconds(3),
                             [this] { return !seqs_.empty(); });
  }
  void Release() {
    {
      std::lock_guard<std::mutex> lk(gate_mtx_);
      released_.store(true, std::memory_order_release);
    }
    gate_cv_.notify_all();
  }
  std::vector<uint64_t> PublishedSeqs() const {
    std::lock_guard<std::mutex> lk(gate_mtx_);
    return seqs_;
  }

 private:
  mutable std::mutex gate_mtx_;
  std::condition_variable gate_cv_;
  std::vector<uint64_t> seqs_;
  std::atomic<bool> released_{false};
};
class GateReleaser {
 public:
  explicit GateReleaser(BlockingZenoh* zenoh) : zenoh_(zenoh) {}
  ~GateReleaser() { Release(); }
  void Release() {
    if (zenoh_ != nullptr) zenoh_->Release();
  }
  GateReleaser(const GateReleaser&) = delete;
  GateReleaser& operator=(const GateReleaser&) = delete;

 private:
  BlockingZenoh* zenoh_;
};
class PollOnlyMatchingZenoh : public FakeZenoh {
 public:
  bool GetMatchingStatus(const std::string&, bool* matching) override {
    if (matching == nullptr) return false;
    const auto id = std::this_thread::get_id();
    bool poll = false;
    {
      std::lock_guard<std::mutex> lk(match_mtx_);
      if (poll_thread_ == std::thread::id()) poll_thread_ = id;
      poll = id == poll_thread_;
    }
    *matching = poll;
    return true;
  }

 private:
  std::mutex match_mtx_;
  std::thread::id poll_thread_;
};
using Writer = DynamicWriter<Scan>;
using Reader = DynamicReader<Scan>;
using Loan = Writer::LoanHandle;
void FillLoan(Loan& loan, uint64_t seq) {
  auto& v = loan.view();
  v->seq = seq;
  v->send_ns = seq * 100;
  for (size_t i = 0; i < v.ranges().size(); ++i)
    v.ranges()[i] = static_cast<float>(i) + 0.5f;
  if (!v.points().empty()) {
    auto& p = v.points()[0];
    p.x = 1;
    p.y = 2;
    p.z = 3;
  }
  for (size_t i = 0; i < v.frame_id().size(); ++i) v.frame_id()[i] = "id!"[i];
  if (v.data().size() >= 2) {
    v.data()[0] = static_cast<char>(0xde);
    v.data()[1] = static_cast<char>(0xad);
  }
}
bool SendFrame(Writer& w, uint64_t seq, size_t ranges = 0, size_t points = 0,
               size_t frame_id = 0, size_t data = 0) {
  auto loan = w.Loan(MakeSizes(ranges, points, frame_id, data));
  if (!loan || !loan.is_zero_copy()) return false;
  FillLoan(loan, seq);
  auto& v = loan.view();
  for (size_t i = 0; i < v.points().size(); ++i) v.points()[i].x = 4.0f;
  return w.WriteLoaned(std::move(loan));
}
bool SendFrameWithInfo(Writer& w, uint64_t frame_seq, uint64_t info_seq) {
  auto loan = w.Loan(MakeSizes());
  if (!loan || !loan.is_zero_copy()) return false;
  FillLoan(loan, frame_seq);
  MessageInfo info;
  info.set_seq_num(info_seq);
  return w.WriteLoaned(std::move(loan), info);
}
TEST(DynamicChannelTest, WriterRejectsInvalidLoans) {
  Writer empty;
  Loan none;
  EXPECT_FALSE(empty.valid());
  EXPECT_FALSE(none.is_zero_copy());
  EXPECT_FALSE(empty.WriteLoaned(std::move(none)));
  auto local = std::make_shared<FakeLocal>("iceoryx2", true);
  Writer invalid(nullptr, "/scan"), bad_channel(local, "scan");
  EXPECT_FALSE(invalid.valid());
  EXPECT_FALSE(bad_channel.valid());
  auto bad_loan = bad_channel.Loan(MakeSizes());
  EXPECT_FALSE(bad_loan);
  EXPECT_FALSE(bad_channel.WriteLoaned(std::move(bad_loan)));
  auto copied = std::make_shared<FakeLocal>("iceoryx2", false);
  Writer no_zero_copy(copied, "/scan");
  EXPECT_TRUE(no_zero_copy.valid());
  auto copied_loan = no_zero_copy.Loan(MakeSizes());
  EXPECT_FALSE(copied_loan);
  EXPECT_FALSE(copied_loan.is_zero_copy());
  EXPECT_FALSE(no_zero_copy.WriteLoaned(std::move(copied_loan)));
  Writer donor(local, "/scan"), moved(std::move(donor));
  EXPECT_FALSE(donor.valid());
  auto loan = moved.Loan(MakeSizes());
  ASSERT_TRUE(loan);
  EXPECT_TRUE(loan.is_zero_copy());
  EXPECT_FALSE(donor.WriteLoaned(std::move(loan)));
  Writer other(local, "/scan");
  auto other_loan = other.Loan(MakeSizes());
  ASSERT_TRUE(other_loan);
  EXPECT_FALSE(moved.WriteLoaned(std::move(other_loan)));
  EXPECT_EQ(local->PublishLoanedCount(), 0u);
  auto malformed = moved.Loan(MakeSizes());
  ASSERT_TRUE(malformed);
  std::memset(malformed.view().operator->(), 0xff, malformed.size());
  EXPECT_FALSE(moved.WriteLoaned(std::move(malformed)));
  EXPECT_EQ(local->PublishLoanedCount(), 0u);
  EXPECT_TRUE(SendFrame(moved, 1));
  EXPECT_EQ(local->PublishLoanedCount(), 1u);
}
TEST(DynamicChannelTest, ReaderInlineViewAndMalformedFrames) {
  auto local = std::make_shared<FakeLocal>("iceoryx2", true);
  Writer writer(local, "/scan");
  std::vector<uint64_t> seqs;
  std::vector<const void*> pointers;
  size_t ranges = 0;
  Reader reader;
  ASSERT_TRUE(reader.Start(
      local, "/scan", [&](const Reader::View& v, const MessageInfo&) {
        seqs.push_back(v->seq);
        ranges = v.ranges().size();
        pointers.push_back(static_cast<const void*>(v.operator->()));
      }));
  auto loan = writer.Loan(MakeSizes(kRanges, kPoints, kFrameId, kData));
  ASSERT_TRUE(loan);
  EXPECT_TRUE(loan.is_zero_copy());
  const void* loan_ptr = static_cast<const void*>(loan.view().operator->());
  FillLoan(loan, 7);
  std::vector<uint8_t> valid(loan.size());
  std::memcpy(valid.data(), loan_ptr, valid.size());
  ASSERT_TRUE(writer.WriteLoaned(std::move(loan)));
  ASSERT_EQ(seqs.size(), 1u);
  EXPECT_EQ(seqs[0], 7u);
  EXPECT_EQ(pointers[0], loan_ptr);
  EXPECT_EQ(ranges, kRanges);
  std::vector<uint8_t> corrupt = valid;
  corrupt[0] ^= 0xff;
  local->RawDeliver("/scan", corrupt.data(), corrupt.size());
  local->RawDeliver("/scan", valid.data(), valid.size() - 1);
  EXPECT_EQ(seqs.size(), 1u);
  local->RawDeliver("/scan", valid.data(), valid.size());
  EXPECT_EQ(seqs.size(), 2u);
  reader.Stop();
}
TEST(DynamicChannelTest, ReaderMultipleReadersStartAndStop) {
  auto local = std::make_shared<FakeLocal>("iceoryx2", true);
  Writer writer(local, "/scan");
  Reader first, second;
  int first_calls = 0, second_calls = 0;
  Reader::Callback cb1 = [&](const Reader::View&, const MessageInfo&) {
    ++first_calls;
  };
  Reader::Callback cb2 = [&](const Reader::View&, const MessageInfo&) {
    ++second_calls;
  };
  EXPECT_FALSE(first.Start(local, "scan", cb1));
  EXPECT_FALSE(first.Start(local, "", cb1));
  EXPECT_FALSE(first.Start(local, "/scan", Reader::Callback{}));
  ASSERT_TRUE(first.Start(local, "/scan", cb1));
  EXPECT_FALSE(first.Start(local, "/scan", cb2));
  ASSERT_TRUE(second.Start(local, "/scan", cb2));
  EXPECT_EQ(local->SubscriberCount("/scan"), 1u);
  ASSERT_TRUE(SendFrame(writer, 1));
  EXPECT_EQ(first_calls, 1);
  EXPECT_EQ(second_calls, 1);
  first.Stop();
  EXPECT_FALSE(first.started());
  first.Stop();
  EXPECT_FALSE(first.started());
  EXPECT_EQ(local->SubscriberCount("/scan"), 1u);
  ASSERT_TRUE(SendFrame(writer, 2));
  EXPECT_EQ(first_calls, 1);
  EXPECT_EQ(second_calls, 2);
  second.Stop();
  second.Stop();
  EXPECT_FALSE(second.started());
  EXPECT_EQ(local->SubscriberCount("/scan"), 0u);
}
TEST(DynamicChannelTest, ReaderStopFromCallback) {
  auto local = std::make_shared<FakeLocal>("iceoryx2", true);
  Writer writer(local, "/scan");
  Reader reader;
  int calls = 0;
  bool stopped = false;
  ASSERT_TRUE(reader.Start(local, "/scan",
                           [&](const Reader::View&, const MessageInfo&) {
                             ++calls;
                             stopped = reader.Stop();
                           }));
  ASSERT_TRUE(SendFrame(writer, 1));
  EXPECT_EQ(calls, 1);
  EXPECT_TRUE(stopped);
  EXPECT_FALSE(reader.started());
  ASSERT_TRUE(WaitFor([&] { return local->SubscriberCount("/scan") == 0u; }));
  ASSERT_TRUE(SendFrame(writer, 2));
  EXPECT_EQ(calls, 1);
}

TEST(DynamicChannelTest, BoundedQueueDropsWhenConsumerBlocks) {
  using apollo::cyber::transport::DeliveryMode;
  using apollo::cyber::transport::DeliveryOptions;
  using apollo::cyber::transport::DeliveryStats;
  using apollo::cyber::transport::SubscriptionDelivery;

  DeliveryOptions opts;
  opts.mode = DeliveryMode::kIsolated;
  opts.capacity = 64;
  opts.stats = std::make_shared<DeliveryStats>();
  std::mutex mu;
  std::condition_variable cv;
  std::vector<uint64_t> received;
  std::atomic<bool> entered{false};
  std::atomic<bool> release{false};
  auto delivery = SubscriptionDelivery::Create(
      opts, [&](const void*, size_t, const MessageInfo& info) {
        {
          std::lock_guard<std::mutex> lk(mu);
          received.push_back(info.seq_num());
        }
        entered.store(true, std::memory_order_release);
        cv.notify_all();
        std::unique_lock<std::mutex> lk(mu);
        cv.wait(lk, [&] { return release.load(std::memory_order_acquire); });
      });
  ASSERT_NE(delivery, nullptr);

  constexpr uint64_t kTotal = 129;
  MessageInfo first;
  first.set_seq_num(1);
  delivery->Submit("x", 1, first);
  ASSERT_TRUE(WaitFor([&] { return entered.load(std::memory_order_acquire); }));

  std::thread sender([&] {
    for (uint64_t seq = 2; seq <= kTotal; ++seq) {
      MessageInfo info;
      info.set_seq_num(seq);
      delivery->Submit("x", 1, info);
    }
  });
  sender.join();
  ASSERT_TRUE(WaitFor([&] {
    return opts.stats->pending.load(std::memory_order_acquire) == opts.capacity;
  }));
  EXPECT_EQ(opts.stats->received.load(), kTotal);
  EXPECT_EQ(opts.stats->overflow.load(), kTotal - 1 - opts.capacity);

  release.store(true, std::memory_order_release);
  cv.notify_all();
  ASSERT_TRUE(WaitFor([&] {
    return opts.stats->delivered.load(std::memory_order_acquire) ==
           1u + opts.capacity;
  }));
  delivery->Stop();
  {
    std::lock_guard<std::mutex> lk(mu);
    EXPECT_EQ(received.size(), 1u + opts.capacity);
  }
  EXPECT_EQ(opts.stats->pending.load(), 0u);
}

TEST(DynamicChannelTest, BridgeMatchLifecycleAndPlainProto) {
  auto local = std::make_shared<FakeLocal>("iceoryx2", true);
  auto zenoh = std::make_shared<FakeZenoh>();
  const std::string channel = "/dyn/scan";
  DynamicBridge<Scan> bridge;
  EXPECT_FALSE(bridge.active());
  ASSERT_TRUE(bridge.Start(local, zenoh, channel));
  EXPECT_FALSE(bridge.Start(local, zenoh, channel));
  EXPECT_FALSE(bridge.Start(local, zenoh, "/dyn/other"));
  EXPECT_FALSE(bridge.active());
  zenoh->SetMatching(channel, true);
  ASSERT_TRUE(WaitFor([&] { return bridge.active(); }));
  ASSERT_TRUE(WaitFor([&] { return local->SubscriberCount(channel) == 1u; }));
  Writer writer(local, channel);
  ASSERT_TRUE(SendFrame(writer, 42, kRanges, kPoints, kFrameId, kData));
  ASSERT_TRUE(WaitFor([&] { return bridge.sent() >= 1u; }));
  auto published = zenoh->Snapshot();
  ASSERT_EQ(published.size(), 1u);
  EXPECT_EQ(published[0].channel, channel);
  Scan::Proto proto;
  ASSERT_TRUE(proto.ParseFromString(published[0].payload));
  EXPECT_EQ(proto.seq(), 42u);
  EXPECT_EQ(proto.send_ns(), 4200u);
  ASSERT_EQ(proto.ranges_size(), static_cast<int>(kRanges));
  EXPECT_FLOAT_EQ(proto.ranges(0), 0.5f);
  EXPECT_FLOAT_EQ(proto.ranges(1), 1.5f);
  ASSERT_EQ(proto.points_size(), static_cast<int>(kPoints));
  EXPECT_FLOAT_EQ(proto.points(0).x(), 4.0f);
  EXPECT_FLOAT_EQ(proto.points(0).y(), 2.0f);
  EXPECT_FLOAT_EQ(proto.points(0).z(), 3.0f);
  EXPECT_EQ(proto.frame_id(), "id!");
  EXPECT_EQ(proto.data(), std::string("\xde\xad", 2));
  EXPECT_EQ(bridge.converted(), 1u);
  EXPECT_EQ(bridge.errors(), 0u);
  zenoh->SetMatching(channel, false);
  ASSERT_TRUE(WaitFor([&] { return !bridge.active(); }));
  ASSERT_TRUE(WaitFor([&] { return local->SubscriberCount(channel) == 0u; }));
  ASSERT_TRUE(SendFrame(writer, 77));
  EXPECT_EQ(zenoh->Snapshot().size(), 1u);
  zenoh->SetMatching(channel, true);
  ASSERT_TRUE(WaitFor([&] { return bridge.active(); }));
  ASSERT_TRUE(SendFrame(writer, 99));
  ASSERT_TRUE(WaitFor([&] { return bridge.sent() >= 2u; }));
  published = zenoh->Snapshot();
  ASSERT_EQ(published.size(), 2u);
  Scan::Proto rejoined;
  ASSERT_TRUE(rejoined.ParseFromString(published[1].payload));
  EXPECT_EQ(rejoined.seq(), 99u);
  EXPECT_EQ(bridge.converted(), 2u);
  bridge.Stop();
  EXPECT_FALSE(bridge.active());
  bridge.Stop();
  EXPECT_FALSE(bridge.active());
}
TEST(DynamicChannelTest, BridgeRejectsInvalidConfiguration) {
  auto local = std::make_shared<FakeLocal>("iceoryx2", true);
  auto zenoh = std::make_shared<FakeZenoh>();
  DynamicBridge<Scan> bridge;
  EXPECT_FALSE(bridge.Start(nullptr, zenoh, "/dyn/scan"));
  EXPECT_FALSE(bridge.Start(local, nullptr, "/dyn/scan"));
  EXPECT_FALSE(bridge.Start(local, local, "/dyn/scan"));
  for (const char* ch :
       {"", "dyn/scan", "/dyn/scan/", "/dyn//scan", "/dyn/*", "/dyn?"})
    EXPECT_FALSE(bridge.Start(local, zenoh, ch)) << ch;
  auto no_loan = std::make_shared<FakeLocal>("iceoryx2", false);
  EXPECT_FALSE(bridge.Start(no_loan, zenoh, "/dyn/scan"));
  auto plain_outbound = std::make_shared<FakeLocal>("plain", true);
  EXPECT_FALSE(bridge.Start(local, plain_outbound, "/dyn/scan"));
  auto zenoh_named_local = std::make_shared<FakeLocal>("zenoh", true);
  EXPECT_FALSE(bridge.Start(zenoh_named_local, zenoh, "/dyn/scan"));
  EXPECT_FALSE(bridge.active());
  zenoh->SetFailQuery(true);
  ASSERT_TRUE(bridge.Start(local, zenoh, "/dyn/scan"));
  EXPECT_FALSE(bridge.active());
  bridge.Stop();
  bridge.Stop();
  EXPECT_FALSE(bridge.active());
}
TEST(DynamicChannelTest, BridgePrewarmSubscriptionLifecycle) {
  using LocalSubscription = DynamicBridge<Scan>::LocalSubscription;
  auto local = std::make_shared<FakeLocal>("iceoryx2", true);
  auto zenoh = std::make_shared<FakeZenoh>();
  const std::string channel = "/dyn/prewarm";
  Writer writer(local, channel);
  DynamicBridge<Scan> bridge;

  ASSERT_TRUE(bridge.Start(local, zenoh, channel, LocalSubscription::kPrewarm));
  EXPECT_FALSE(bridge.active());
  ASSERT_TRUE(WaitFor([&] { return local->SubscriberCount(channel) == 1u; }));
  ASSERT_TRUE(SendFrameWithInfo(writer, 100, 1));
  EXPECT_EQ(bridge.converted(), 0u);
  EXPECT_EQ(bridge.sent(), 0u);
  EXPECT_TRUE(zenoh->Snapshot().empty());

  zenoh->SetMatching(channel, true);
  ASSERT_TRUE(WaitFor([&] { return bridge.active(); }));
  ASSERT_TRUE(SendFrameWithInfo(writer, 101, 2));
  ASSERT_TRUE(WaitFor([&] { return bridge.sent() == 1u; }));
  EXPECT_EQ(bridge.last_sent_seq(), 2u);

  zenoh->SetMatching(channel, false);
  ASSERT_TRUE(WaitFor([&] { return !bridge.active(); }));
  EXPECT_EQ(local->SubscriberCount(channel), 1u);
  EXPECT_EQ(bridge.cancelled(), 0u);
  ASSERT_TRUE(SendFrameWithInfo(writer, 102, 3));
  EXPECT_EQ(bridge.converted(), 1u);
  EXPECT_EQ(bridge.sent(), 1u);

  zenoh->SetMatching(channel, true);
  ASSERT_TRUE(WaitFor([&] { return bridge.active(); }));
  ASSERT_TRUE(SendFrameWithInfo(writer, 103, 4));
  ASSERT_TRUE(WaitFor([&] { return bridge.sent() == 2u; }));
  EXPECT_EQ(bridge.converted(), 2u);
  EXPECT_EQ(bridge.last_sent_seq(), 4u);
  auto published = zenoh->Snapshot();
  ASSERT_EQ(published.size(), 2u);
  Scan::Proto proto;
  ASSERT_TRUE(proto.ParseFromString(published[0].payload));
  EXPECT_EQ(proto.seq(), 101u);
  ASSERT_TRUE(proto.ParseFromString(published[1].payload));
  EXPECT_EQ(proto.seq(), 103u);

  bridge.Stop();
  EXPECT_FALSE(bridge.active());
  EXPECT_EQ(local->SubscriberCount(channel), 0u);
  EXPECT_EQ(bridge.cancelled(), 0u);

  ASSERT_TRUE(bridge.Start(local, zenoh, channel));
  ASSERT_TRUE(WaitFor([&] {
    return bridge.active() && local->SubscriberCount(channel) == 1u;
  }));
  ASSERT_TRUE(SendFrameWithInfo(writer, 104, 5));
  ASSERT_TRUE(WaitFor([&] { return bridge.sent() == 3u; }));
  EXPECT_EQ(bridge.last_sent_seq(), 5u);
  bridge.Stop();
  EXPECT_EQ(local->SubscriberCount(channel), 0u);
}
TEST(DynamicChannelTest, BridgePrewarmStartFailureCleansUp) {
  using LocalSubscription = DynamicBridge<Scan>::LocalSubscription;
  auto local = std::make_shared<FlakyLocal>();
  auto zenoh = std::make_shared<FakeZenoh>();
  const std::string channel = "/dyn/prewarm_failure";
  DynamicBridge<Scan> bridge;

  EXPECT_FALSE(bridge.Start(local, zenoh, channel, LocalSubscription::kPrewarm));
  EXPECT_FALSE(bridge.active());
  EXPECT_EQ(local->SubscriberCount(channel), 0u);
  EXPECT_GT(local->attempts(), 0u);

  local->set_fail(false);
  ASSERT_TRUE(bridge.Start(local, zenoh, channel, LocalSubscription::kPrewarm));
  ASSERT_TRUE(WaitFor([&] { return local->SubscriberCount(channel) == 1u; }));
  EXPECT_FALSE(bridge.active());
  bridge.Stop();
  EXPECT_EQ(local->SubscriberCount(channel), 0u);
}
TEST(DynamicChannelTest, BridgeCancelsQueuedSendsOnUnmatch) {
  using LocalSubscription = DynamicBridge<Scan>::LocalSubscription;
  auto local = std::make_shared<FakeLocal>("iceoryx2", true);
  auto zenoh = std::make_shared<BlockingZenoh>();
  const std::string channel = "/dyn/stale";
  Writer writer(local, channel);
  DynamicBridge<Scan> bridge;
  GateReleaser releaser(zenoh.get());

  zenoh->SetMatching(channel, true);
  ASSERT_TRUE(bridge.Start(local, zenoh, channel, LocalSubscription::kPrewarm));
  ASSERT_TRUE(WaitFor([&] {
    return bridge.active() && local->SubscriberCount(channel) == 1u;
  }));

  ASSERT_TRUE(SendFrameWithInfo(writer, 1, 11));
  ASSERT_TRUE(zenoh->WaitFirstPublish());
  ASSERT_TRUE(SendFrameWithInfo(writer, 2, 12));
  ASSERT_TRUE(SendFrameWithInfo(writer, 3, 13));
  ASSERT_TRUE(WaitFor([&] { return bridge.converted() == 3u; }));

  zenoh->SetMatching(channel, false);
  ASSERT_TRUE(WaitFor([&] { return !bridge.active() && bridge.cancelled() == 2u; }));
  EXPECT_EQ(local->SubscriberCount(channel), 1u);

  releaser.Release();
  ASSERT_TRUE(WaitFor([&] { return bridge.sent() == 1u; }));
  EXPECT_EQ(bridge.last_sent_seq(), 11u);
  bridge.Stop();
  EXPECT_EQ(bridge.cancelled(), 2u);
  EXPECT_EQ(zenoh->PublishedSeqs(), std::vector<uint64_t>({11}));
}
TEST(DynamicChannelTest, BridgeSenderRechecksMatching) {
  using LocalSubscription = DynamicBridge<Scan>::LocalSubscription;
  auto local = std::make_shared<FakeLocal>("iceoryx2", true);
  auto zenoh = std::make_shared<PollOnlyMatchingZenoh>();
  const std::string channel = "/dyn/recheck";
  Writer writer(local, channel);
  DynamicBridge<Scan> bridge;

  ASSERT_TRUE(bridge.Start(local, zenoh, channel, LocalSubscription::kPrewarm));
  ASSERT_TRUE(WaitFor([&] { return bridge.active(); }));
  ASSERT_TRUE(SendFrame(writer, 7));
  ASSERT_TRUE(WaitFor([&] { return bridge.cancelled() == 1u; }));
  EXPECT_EQ(bridge.sent(), 0u);
  EXPECT_EQ(bridge.dropped(), 0u);
  EXPECT_EQ(bridge.errors(), 0u);
  EXPECT_EQ(bridge.converted(), 1u);
  EXPECT_TRUE(zenoh->Snapshot().empty());
  bridge.Stop();
}
}  // namespace
