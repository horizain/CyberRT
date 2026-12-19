// Copyright 2026 The CyberRT V11 Authors. All Rights Reserved.
#include "cyber/benchmark/frame_trace.h"

#include <sstream>

#include "gtest/gtest.h"

namespace apollo::cyber::benchmark {
namespace {

TEST(FrameTraceTest, TxHasOneAbsoluteRowPerTickIncludingAllFailurePaths) {
  const std::vector<TxTrace> rows{{100, 90, 101, 102, 103, 0, 0, true, 97, 31},
                                  {200, 190, 300, -1, -1, 0, 2},
                                  {300, 301, 302, -1, -1, 22, 2},
                                  {400, 390, 405, 406, -1, 0, 3},
                                  {500, 490, 501, 502, 503, 0, 3, false}};
  std::ostringstream out;
  ASSERT_TRUE(WriteTraceCsv(out, 42, rows));
  EXPECT_EQ(
      out.str(),
      "run,seq,planned_ns,before_ns,wake_ns,loan_ns,send_ns,rc,status,pub_cpu,"
      "sleep_until_ns,pub_tid\n"
      "42,1,100,90,101,102,103,0,sent,0,97,31\n"
      "42,2,200,190,300,-1,-1,0,skipped,2,-1,-1\n"
      "42,3,300,301,302,-1,-1,22,sleep_error,2,-1,-1\n"
      "42,4,400,390,405,406,-1,0,loan_failed,3,-1,-1\n"
      "42,5,500,490,501,502,503,0,write_failed,3,-1,-1\n");
}

TEST(FrameTraceTest,
     RxFollowsLedgerAcceptanceAndPreservesHolesAndFirstArrival) {
  FrameLedger ledger(3, sizeof(Frame));
  std::vector<RxTrace> rows(3);
  auto observe = [&](uint64_t run, uint64_t seq, int64_t now) {
    const Frame f{run, seq, 100, 110, 120};
    ObserveTraced(&ledger, &f, sizeof(f), {130, 140, 150, 160, 170, now, 0, 5, 24, 35},
                  &rows);
  };
  observe(42, 2, 180);  // No probe yet.
  observe(42, 0, 180);
  observe(43, 2, 190);
  observe(42, 4, 200);
  observe(42, 3, 210);
  observe(42, 3, 220);
  observe(42, 1, 230);
  ObserveTraced(&ledger, nullptr, 0, {}, &rows);

  const auto stats = ledger.Summarize(120);
  EXPECT_EQ(stats.received, 2u);
  EXPECT_EQ(stats.invalid, 4u);
  EXPECT_EQ(stats.duplicates, 1u);
  EXPECT_EQ(stats.out_of_order, 1u);
  EXPECT_EQ(stats.late, 1u);
  EXPECT_EQ(stats.missing, 1u);
  EXPECT_FALSE(stats.ok(3));
  std::ostringstream out;
  ASSERT_TRUE(WriteTraceCsv(out, ledger.run(), rows));
  EXPECT_EQ(out.str(),
            "run,seq,ingress_ns,copied_ns,enqueued_ns,dequeued_ns,parsed_ns,"
            "callback_ns,ingress_cpu,callback_cpu,ingress_tid,callback_tid\n"
            "42,1,130,140,150,160,170,230,0,5,24,35\n"
            "42,2,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1\n"
            "42,3,130,140,150,160,170,210,0,5,24,35\n");
}

TEST(FrameTraceTest, UnobservedTimingStagesBecomeMinusOneButCpuZeroIsValid) {
  std::ostringstream out;
  RxTrace{100, 0, 0, 0, 180, 190, 0, 0}.Write(out);
  EXPECT_EQ(out.str(), "100,-1,-1,-1,180,190,0,0,-1,-1");
}

TEST(FrameTraceTest, AbsentRunAndFailedOutputAreExplicit) {
  const std::vector<RxTrace> rows(1);
  std::ostringstream out;
  ASSERT_TRUE(WriteTraceCsv(out, 0, rows));
  EXPECT_NE(out.str().find("\n-1,1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1\n"),
            std::string::npos);
  out.setstate(std::ios::badbit);
  EXPECT_FALSE(WriteTraceCsv(out, 42, rows));
  EXPECT_FALSE(SaveTraceCsv("", 42, rows));
}

}  // namespace
}  // namespace apollo::cyber::benchmark
