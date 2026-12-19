// Copyright 2026 The CyberRT V11 Authors. All Rights Reserved.
#include "cyber/benchmark/frame_ledger.h"
#include "cyber/benchmark/receive_window.h"

#include "gtest/gtest.h"

namespace apollo::cyber::benchmark {
namespace {

constexpr int64_t kDeadline = 1'000'000;
constexpr Frame kProbe{101, 0, 1, 2, 3};

void Record(FrameLedger* ledger, uint64_t seq, int64_t delay_ns) {
  const Frame f{101, seq, 1000, 1200, 1300};
  ledger->Observe(&f, sizeof(f), 1000 + delay_ns);
}

TEST(ReceiveWindowTest, LateAckAndFirstDataEachExtendExactlyOnce) {
  ReceiveWindow window{10'000'000'000};
  window.OnAck(9'995'000'000);
  EXPECT_TRUE(window.acknowledged);
  EXPECT_FALSE(window.started);
  EXPECT_EQ(window.end_ns, 11'995'000'000);
  window.OnAck(11'990'000'000);
  EXPECT_EQ(window.end_ns, 11'995'000'000);
  window.OnData(10'005'000'000, 30'000'000'000);
  window.OnData(11'000'000'000, 30'000'000'000);
  EXPECT_TRUE(window.started);
  EXPECT_EQ(window.end_ns, 42'005'000'000);
  ReceiveWindow early{10'000'000'000};
  early.OnAck(1);
  EXPECT_EQ(early.end_ns, 10'000'000'000);
}

TEST(FrameLedgerTest, ProbeAndBoundaryAtDeadline) {
  FrameLedger ledger(2, sizeof(Frame));
  ledger.Observe(&kProbe, sizeof(Frame), 10);
  ledger.Observe(&kProbe, sizeof(Frame), 20);
  EXPECT_EQ(ledger.run(), 101u);
  EXPECT_EQ(ledger.received(), 0u);
  Record(&ledger, 1, kDeadline);
  Record(&ledger, 2, 500);
  const auto report = ledger.Summarize(kDeadline);
  EXPECT_TRUE(report.ok(0));
  ASSERT_EQ(report.scheduled.size(), 2u);
  EXPECT_EQ(report.first_scheduled_ns, kDeadline);
  EXPECT_EQ(report.scheduled.front(), 500);
  EXPECT_EQ(report.wake.front(), 200);
  EXPECT_EQ(report.loan.front(), 100);
  EXPECT_EQ(report.transport.front(), 200);
  EXPECT_EQ(report.longest_miss_run, 0u);
}

TEST(FrameLedgerTest, LateAndMissingOccupyTheirOwnSlots) {
  FrameLedger ledger(6, sizeof(Frame));
  EXPECT_EQ(ledger.Summarize(kDeadline).missing, 6u);
  ledger.Observe(&kProbe, sizeof(Frame), 10);
  Record(&ledger, 1, 500);
  Record(&ledger, 3, kDeadline + 1);
  Record(&ledger, 5, 500);
  auto report = ledger.Summarize(kDeadline);
  EXPECT_EQ(report.late, 1u);
  EXPECT_EQ(report.missing, 3u);
  EXPECT_EQ(report.longest_miss_run, 3u);
  EXPECT_FALSE(report.ok(100));
  FrameLedger late(1, sizeof(Frame));
  late.Observe(&kProbe, sizeof(Frame), 10);
  Record(&late, 1, kDeadline + 1);
  EXPECT_FALSE(late.Summarize(kDeadline).ok(0));
  EXPECT_TRUE(late.Summarize(kDeadline).ok(1));
}

TEST(FrameLedgerTest, DuplicateCannotReplaceMissingAndReorderingFails) {
  FrameLedger ledger(3, sizeof(Frame));
  ledger.Observe(&kProbe, sizeof(Frame), 10);
  Record(&ledger, 3, 500);
  Record(&ledger, 3, 500);
  Record(&ledger, 1, 500);
  const auto report = ledger.Summarize(kDeadline);
  EXPECT_EQ(report.received, 2u);
  EXPECT_EQ(report.missing, 1u);
  EXPECT_EQ(report.duplicates, 1u);
  EXPECT_EQ(report.out_of_order, 1u);
  Record(&ledger, 2, 500);
  EXPECT_FALSE(ledger.Summarize(kDeadline).ok(0));
}

TEST(FrameLedgerTest, UnprobedForeignMalformedOrImpossibleTimeFails) {
  FrameLedger ledger(1, sizeof(Frame));
  Record(&ledger, 1, 500);
  ledger.Observe(&kProbe, sizeof(Frame), 10);
  const Frame foreign{102, 1, 1, 2, 3};
  ledger.Observe(&foreign, sizeof(Frame), 10);
  ledger.Observe(nullptr, sizeof(Frame), 10);
  ledger.Observe(&kProbe, sizeof(Frame) - 1, 10);
  Record(&ledger, 1, 250);
  Record(&ledger, 2, 500);
  Record(&ledger, 1, 500);
  const auto report = ledger.Summarize(kDeadline);
  EXPECT_EQ(report.received, 1u);
  EXPECT_EQ(report.invalid, 6u);
  EXPECT_FALSE(report.ok(0));
}

TEST(FrameLedgerTest, TxChecksPlanAndWriteResults) {
  EXPECT_TRUE((TxCounts{20, 20, 0, 0, 0}.ok()));
  EXPECT_FALSE((TxCounts{20, 19, 0, 0, 1}.ok()));
  EXPECT_FALSE((TxCounts{20, 20, 1, 0, 0}.ok()));
  EXPECT_FALSE((TxCounts{20, 20, 0, 1, 0}.ok()));
}

}  // namespace
}  // namespace apollo::cyber::benchmark
