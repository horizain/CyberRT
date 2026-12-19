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

#include "cyber/transport/shm/loaned_message.h"

#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

#include "cyber/message/payload_traits.h"
#include "cyber/time/time.h"
#include "cyber/transport/shm/ext_handle.h"
#include "cyber/transport/shm/fd_passer.h"
#include "gtest/gtest.h"

namespace apollo {
namespace cyber {
namespace transport {

struct SmallPodFrame {
  uint64_t seq;
  uint64_t timestamp_ns;
  float xyz[3];
};

struct FourMbFrame {
  uint64_t seq;
  uint64_t send_mono_ns;
  uint8_t data[4 * 1024 * 1024 - 16];
};
static_assert(sizeof(FourMbFrame) == 4 * 1024 * 1024);

TEST(PayloadTraitsTest, ConceptClassification) {
  EXPECT_TRUE(message::ZeroCopyPod<SmallPodFrame>);
  EXPECT_TRUE(message::ZeroCopyPod<FourMbFrame>);
  EXPECT_TRUE(message::PayloadTraits<SmallPodFrame>::kZeroCopy);
  EXPECT_EQ(message::PayloadTraits<SmallPodFrame>::kFixedSize,
            sizeof(SmallPodFrame));

  EXPECT_FALSE(message::ZeroCopyPod<std::string>);
  EXPECT_FALSE(message::PayloadTraits<std::string>::kZeroCopy);
  EXPECT_EQ(message::PayloadTraits<std::string>::kFixedSize, 0u);
}

TEST(ExtHandleTest, LayoutAndFactory) {
  auto h = ExtHandle::MakeDmaBuf(4096, 1, 64, 1920, 0x3231564E);
  EXPECT_TRUE(h.Valid());
  EXPECT_EQ(h.kind, ExtHandle::Kind::kDmaBufFd);
  EXPECT_EQ(h.size, 4096u);
  EXPECT_EQ(sizeof(ExtHandle), 40u);
}

TEST(FdPasserTest, PassMemfdWithExtHandleMeta) {
  int sv[2] = {-1, -1};
  ASSERT_EQ(::socketpair(AF_UNIX, SOCK_SEQPACKET, 0, sv), 0);
  ScopedFd sock0(sv[0]);
  ScopedFd sock1(sv[1]);

  int mem_fd = ::memfd_create("cyber_v11_test_dmabuf", MFD_CLOEXEC);
  ASSERT_GE(mem_fd, 0);
  ScopedFd src_fd(mem_fd);

  const char kPayload[] = "CYBER_V11_ZERO_COPY_FD_PAYLOAD";
  ASSERT_EQ(::write(src_fd.get(), kPayload, sizeof(kPayload)),
            static_cast<ssize_t>(sizeof(kPayload)));
  ASSERT_EQ(::lseek(src_fd.get(), 0, SEEK_SET), 0);

  ExtHandle tx_handle = ExtHandle::MakeDmaBuf(sizeof(kPayload), 0x7);
  ASSERT_TRUE(FdPasser::SendFd(sock0.get(), src_fd.get(), &tx_handle,
                               sizeof(tx_handle)));

  ScopedFd dst_fd;
  ExtHandle rx_handle{};
  std::size_t rx_meta_len = 0;
  ASSERT_TRUE(FdPasser::RecvFd(sock1.get(), &dst_fd, &rx_handle,
                               sizeof(rx_handle), &rx_meta_len));
  EXPECT_TRUE(dst_fd.valid());
  EXPECT_EQ(rx_meta_len, sizeof(ExtHandle));
  EXPECT_EQ(rx_handle.kind, ExtHandle::Kind::kDmaBufFd);
  EXPECT_EQ(rx_handle.size, sizeof(kPayload));
  EXPECT_EQ(rx_handle.flags, 0x7u);

  char read_buf[64] = {0};
  ASSERT_EQ(::read(dst_fd.get(), read_buf, sizeof(kPayload)),
            static_cast<ssize_t>(sizeof(kPayload)));
  EXPECT_STREQ(read_buf, kPayload);
}

TEST(LoanedMessageTest, PrefaultRespectsBudgetAndPreservesLiveLoans) {
  const auto id = 0x5631314C4F414E91ULL ^ static_cast<uint64_t>(::getpid());
  const std::string name = "/cyber_prefault_" + std::to_string(::getpid());
  const auto bytes = ShmConf(sizeof(SmallPodFrame)).managed_shm_size();
  ShmLoanChannel<SmallPodFrame> writer(id), reader(id);
  EXPECT_FALSE(reader.Take(1));
  EXPECT_EQ(reader.notification_timeouts(), 0u);
  EXPECT_EQ(reader.notification_overflow_events(), 0u);
  EXPECT_FALSE(writer.InitPrefaulted(bytes - 1, name));
  ASSERT_TRUE(writer.InitPrefaulted(bytes, name));
  EXPECT_FALSE(writer.InitPrefaulted(bytes, name));
  auto message = writer.TryLoan();
  ASSERT_TRUE(message);
  message->seq = 42;
  // Attaching and populating a second mapping must not clear live metadata
  // or data, even while the writer is still holding a loan.
  ASSERT_TRUE(reader.InitPrefaulted(bytes, name));
  ASSERT_TRUE(writer.Publish(std::move(message)));
  auto received = reader.TakeWithSpin(100, 15);
  ASSERT_TRUE(received);
  EXPECT_EQ(received->seq, 42u);
  EXPECT_FALSE(reader.TakeWithSpin(0, UINT32_MAX));
  EXPECT_EQ(reader.notification_timeouts(), 0u);
  EXPECT_FALSE(reader.TakeWithSpin(1, UINT32_MAX));
  EXPECT_EQ(reader.notification_timeouts(), 1u);
  EXPECT_FALSE(reader.Take(0));
  EXPECT_EQ(reader.notification_timeouts(), 1u);
  EXPECT_FALSE(reader.Take(1));
  EXPECT_EQ(reader.notification_timeouts(), 2u);
  EXPECT_EQ(reader.stale_notification_drops(), 0u);
  shm_unlink(name.c_str());
}

TEST(LoanedMessageTest, PrefaultRejectsOversizedExistingMapping) {
  const auto id = 0x5631314C4F414E92ULL ^ static_cast<uint64_t>(::getpid());
  PosixSegment owner(id);
  ASSERT_TRUE(owner.InitOnly(65536));
  const auto small_budget = ShmConf(sizeof(SmallPodFrame)).managed_shm_size();
  EXPECT_FALSE(PosixSegment::CreatePrefaulted(id, sizeof(SmallPodFrame),
                                              small_budget));
  PosixSegment peer(id);
  ASSERT_TRUE(peer.InitOnly(65536));
  WritableBlock a, b;
  ASSERT_TRUE(owner.TryAcquireBlockToWrite(65536, &a, 0));
  ASSERT_TRUE(peer.TryAcquireBlockToWrite(65536, &b, 0));
  EXPECT_NE(a.index, b.index);
  owner.ReleaseWrittenBlock(a);
  peer.ReleaseWrittenBlock(b);
}

TEST(LoanedMessageTest, FourMbZeroCopyRoundTripUnder500UsP99) {
  const uint64_t ch_id = 0x5631314C4F414E01ULL ^ static_cast<uint64_t>(::getpid());
  const std::string notif_name =
      "/cyber_loan_test_" + std::to_string(::getpid());

  ShmLoanChannel<FourMbFrame> pub(ch_id, 1);
  ShmLoanChannel<FourMbFrame> sub(ch_id, 1);
  ASSERT_TRUE(pub.Init(notif_name));
  ASSERT_TRUE(sub.Init(notif_name));

  constexpr int kWarmup = 32;
  constexpr int kFrames = 200;
  std::vector<uint64_t> latencies_us;
  latencies_us.reserve(kFrames);
  std::atomic<int> received{0};
  std::atomic<bool> ready{false};

  std::thread reader([&]() {
    ready.store(true, std::memory_order_release);
    while (received.load(std::memory_order_relaxed) < kWarmup + kFrames) {
      auto guard = sub.Take(2000);
      if (!guard.Valid()) {
        break;
      }
      const uint64_t now_ns = Time::MonoTime().ToNanosecond();
      const uint64_t seq = guard->seq;
      const uint64_t send_ns = guard->send_mono_ns;
      EXPECT_EQ(guard->data[0], static_cast<uint8_t>(seq & 0xFF));
      EXPECT_EQ(guard->data[sizeof(guard->data) - 1],
                static_cast<uint8_t>((seq * 3) & 0xFF));
      const int idx = received.fetch_add(1, std::memory_order_acq_rel);
      if (idx >= kWarmup && now_ns >= send_ns) {
        latencies_us.push_back((now_ns - send_ns) / 1000ULL);
      }
    }
  });

  while (!ready.load(std::memory_order_acquire)) {
    std::this_thread::yield();
  }
  std::this_thread::sleep_for(std::chrono::milliseconds(10));

  for (int i = 0; i < kWarmup + kFrames; ++i) {
    auto loaned = pub.Loan();
    ASSERT_TRUE(loaned.Valid());
    loaned->seq = static_cast<uint64_t>(i);
    loaned->data[0] = static_cast<uint8_t>(i & 0xFF);
    loaned->data[sizeof(loaned->data) - 1] =
        static_cast<uint8_t>((i * 3) & 0xFF);
    loaned->send_mono_ns = Time::MonoTime().ToNanosecond();
    ASSERT_TRUE(pub.Publish(std::move(loaned)));
    // Wait for consumer to finish reading before next frame to measure pure
    // zero-copy wake+acquire latency without ring saturation.
    const auto deadline = Time::MonoTime().ToNanosecond() + 500000000ULL;
    while (received.load(std::memory_order_acquire) <= i &&
           Time::MonoTime().ToNanosecond() < deadline) {
      std::this_thread::yield();
    }
  }

  reader.join();
  ASSERT_EQ(received.load(), kWarmup + kFrames);
  ASSERT_FALSE(latencies_us.empty());

  std::sort(latencies_us.begin(), latencies_us.end());
  const uint64_t p50 = latencies_us[latencies_us.size() / 2];
  const size_t p99_idx = latencies_us.size() > 1 ? ((latencies_us.size() * 99) / 100 - 1) : 0;
  const uint64_t p99 = latencies_us[p99_idx];
  std::cout << "[LoanedMessage 4MB] frames=" << latencies_us.size()
            << " p50=" << p50 << " us, p99=" << p99 << " us\n";
  // KPI: 4 MB LoanedMessage P99 < 500 us
  EXPECT_LT(p99, 500ULL);

  pub.Shutdown();
  sub.Shutdown();
  ::shm_unlink(notif_name.c_str());
}

struct ScopedLoanShmCleanup {
  std::string seg_name;
  std::string notif_name;
  ScopedLoanShmCleanup(uint64_t ch_id, const std::string& notif)
      : seg_name("/cyber_shm_" + std::to_string(ch_id)), notif_name(notif) {
    ::shm_unlink(seg_name.c_str());
    ::shm_unlink(notif_name.c_str());
  }
  ~ScopedLoanShmCleanup() {
    ::shm_unlink(seg_name.c_str());
    ::shm_unlink(notif_name.c_str());
  }
};

TEST(LoanedMessageTest, SharedNotifierRetainsControlFrameAtWraparound) {
  const auto ch = 0x5631314C4F410000ULL ^ static_cast<uint64_t>(getpid());
  const auto name = "/cyber_loan_ring_" + std::to_string(getpid());
  ShmLoanChannel<SmallPodFrame> tx(ch), rx(ch), noise(ch + 1);
  ASSERT_TRUE(tx.Init(name) && rx.Init(name) && noise.Init(name));
  shm_unlink(name.c_str());
  auto send = [](auto& channel, uint64_t seq) {
    auto b = channel.TryLoan(5000);
    if (!b.Valid()) return false;
    b->seq = seq;
    return channel.Publish(std::move(b));
  };
  constexpr uint32_t n = FutexNotifier::kBufLength;
  uint64_t overwritten = 0;
  uint64_t overflows = 0;
  for (auto count : {n - 1, n, n + 1, 2 * n}) {
    for (uint32_t i = 0; i + 2 < count; ++i) ASSERT_TRUE(send(noise, i));
    ASSERT_TRUE(send(tx, count));
    ASSERT_TRUE(send(noise, count));
    EXPECT_EQ(rx.notification_overflow_events(), overflows);
    auto b = rx.Take(50);
    ASSERT_TRUE(b.Valid());
    EXPECT_EQ(b->seq, count);
    EXPECT_FALSE(rx.Take(0));
    if (count > n) {
      overwritten += count - n;
      ++overflows;
    }
    EXPECT_EQ(rx.overwritten_notification_slots(), overwritten);
    EXPECT_EQ(rx.notification_overflow_events(), overflows);
    EXPECT_EQ(rx.notification_timeouts(), 0u);
    EXPECT_EQ(rx.incomplete_notification_slots(), 0u);
    EXPECT_EQ(rx.stale_notification_drops(), 0u);
  }
}

TEST(LoanedMessageTest, NonBlockingTakeDrainsStalePrefixWithinRetainedRing) {
  const auto ch = 0x5631314C4F418000ULL ^ static_cast<uint64_t>(getpid());
  const auto name = "/cyber_loan_stale_" + std::to_string(getpid());
  ShmLoanChannel<SmallPodFrame> tx(ch), rx(ch);
  ASSERT_TRUE(tx.Init(name) && rx.Init(name));
  shm_unlink(name.c_str());
  constexpr uint32_t n = FutexNotifier::kBufLength;
  const auto blocks = ShmConf(sizeof(SmallPodFrame)).block_num();
  ASSERT_LT(blocks, n);
  for (uint32_t i = 0; i < n + 7; ++i) {
    auto b = tx.TryLoan(5000);
    ASSERT_TRUE(b);
    b->seq = i;
    ASSERT_TRUE(tx.Publish(std::move(b)));
  }
  // Seven notifications fell off the ring. The retained prefix refers to
  // recycled blocks, but the first live frame is available in this poll.
  auto first = rx.TakeWithSpin(0, UINT32_MAX);
  ASSERT_TRUE(first);
  EXPECT_EQ(first->seq, n + 7 - blocks);
  EXPECT_EQ(rx.overwritten_notification_slots(), 7u);
  EXPECT_EQ(rx.notification_overflow_events(), 1u);
  EXPECT_EQ(rx.notification_timeouts(), 0u);
  EXPECT_EQ(rx.stale_notification_drops(), n - blocks);
}

TEST(LoanedMessageTest, RingWraparoundAbaNotificationRejectedByGeneration) {
  const uint64_t ch_id =
      0x5631314142410001ULL ^ static_cast<uint64_t>(::getpid());
  const std::string notif_name =
      "/cyber_loan_aba_test_" + std::to_string(::getpid());
  ScopedLoanShmCleanup cleanup(ch_id, notif_name);

  // FourMbFrame uses the 8 MiB tier (32 blocks). Publishing 40 frames before
  // the consumer reads wraps Block 0..7 around and overwrites their payloads
  // with newer generations. Stale notifications for frames 0..7 MUST be
  // dropped instead of silently returning overwritten frames 32..39.
  ShmLoanChannel<FourMbFrame> pub(ch_id, 1);
  ShmLoanChannel<FourMbFrame> sub(ch_id, 1);
  ASSERT_TRUE(pub.Init(notif_name));
  ASSERT_TRUE(sub.Init(notif_name));

  // Verify CommitAndRelease rejects msg_size > capacity without leaking lock.
  {
    auto oversized = pub.TryLoan(5000);
    ASSERT_TRUE(oversized.Valid());
    const uint64_t cap = oversized.capacity();
    EXPECT_FALSE(oversized.CommitAndRelease(cap + 1).has_value());
    EXPECT_FALSE(oversized.Valid());
  }

  // Prime subscriber segment so it attaches before publishing.
  {
    auto prime = pub.Loan();
    ASSERT_TRUE(prime.Valid());
    prime->seq = 999999;
    ASSERT_TRUE(pub.Publish(std::move(prime)));
    auto g = sub.Take(1000);
    ASSERT_TRUE(g.Valid());
    EXPECT_EQ(g->seq, 999999u);
  }

  constexpr int kTotalFrames = 40;
  for (int i = 0; i < kTotalFrames; ++i) {
    auto loaned = pub.TryLoan(5000);
    ASSERT_TRUE(loaned.Valid());
    loaned->seq = static_cast<uint64_t>(i);
    ASSERT_TRUE(pub.Publish(std::move(loaned)));
  }

  // Drain all 32 valid notifications in strict ascending order [8..39];
  // the 8 overwritten notifications [0..7] must be dropped by generation check.
  std::vector<uint64_t> received_seqs;
  for (int i = 0; i < 32; ++i) {
    auto guard = sub.Take(200);
    ASSERT_TRUE(guard.Valid()) << "Missing expected frame at i=" << i;
    received_seqs.push_back(guard->seq);
  }
  // Confirm no extra notifications remain (and non-blocking Take(0) terminates).
  EXPECT_FALSE(sub.Take(0).Valid());

  EXPECT_EQ(sub.stale_notification_drops(), 8u);
  EXPECT_EQ(sub.notification_overflow_events(), 0u);
  EXPECT_EQ(sub.notification_timeouts(), 0u);
  ASSERT_EQ(received_seqs.size(), 32u);
  for (size_t i = 0; i < received_seqs.size(); ++i) {
    EXPECT_EQ(received_seqs[i], 8u + i)
        << "Expected strictly ordered non-ABA sequence at index " << i;
  }

  pub.Shutdown();
  sub.Shutdown();
}

}  // namespace transport
}  // namespace cyber
}  // namespace apollo
