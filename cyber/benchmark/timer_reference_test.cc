// Copyright 2026 The CyberRT V11 Authors. All Rights Reserved.
#include "cyber/benchmark/timer_reference.h"

#include <stdlib.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <fstream>
#include <limits>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include "gtest/gtest.h"

namespace apollo::cyber::benchmark {
namespace {

constexpr int64_t kTickNs = 1'000'000;
constexpr uint64_t kRun = std::numeric_limits<uint64_t>::max();

int64_t NowNs() {
  timespec now{};
  EXPECT_EQ(::clock_gettime(CLOCK_MONOTONIC, &now), 0);
  return static_cast<int64_t>(now.tv_sec) * 1'000'000'000 + now.tv_nsec;
}

class TimerReferenceTest : public ::testing::Test {
 protected:
  struct Row {
    uint64_t run;
    size_t seq;
    int64_t planned_ns, before_ns, wake_ns;
    int rc, cpu, tid;
  };

  void SetUp() override {
    const int fd = ::mkstemp(path_);
    ASSERT_GE(fd, 0);
    ASSERT_EQ(::close(fd), 0);
  }

  void TearDown() override { ::unlink(path_); }

  void CheckCsv(const TimerReference& timer, int64_t epoch, size_t count) {
    ASSERT_TRUE(timer.Save(path_, kRun));
    std::ifstream csv(path_);
    std::string line;
    ASSERT_TRUE(std::getline(csv, line));
    EXPECT_EQ(line, "run,seq,planned_ns,before_ns,wake_ns,rc,cpu,tid");
    rows_.clear();
    size_t missed = 0;
    for (size_t i = 0; i < count; ++i) {
      SCOPED_TRACE(i);
      ASSERT_TRUE(std::getline(csv, line));
      ASSERT_EQ(std::count(line.begin(), line.end(), ','), 7);
      std::replace(line.begin(), line.end(), ',', ' ');
      std::istringstream fields(line);
      Row row{};
      ASSERT_TRUE(fields >> row.run >> row.seq >> row.planned_ns >>
                  row.before_ns >> row.wake_ns >> row.rc >> row.cpu >> row.tid);
      EXPECT_TRUE(fields.eof());
      EXPECT_EQ(row.run, kRun);
      EXPECT_EQ(row.seq, i + 1);
      EXPECT_EQ(row.planned_ns, epoch + static_cast<int64_t>(i) * kTickNs);
      EXPECT_GE(row.before_ns, rows_.empty() ? 0 : rows_.back().wake_ns);
      EXPECT_GE(row.wake_ns, row.planned_ns);
      EXPECT_GE(row.wake_ns, row.before_ns);
      if (row.before_ns >= row.planned_ns) {
        EXPECT_EQ(row.wake_ns, row.before_ns);
      }
      EXPECT_EQ(row.rc, 0);
      EXPECT_GE(row.cpu, 0);
      EXPECT_EQ(row.tid, ::syscall(SYS_gettid));
      if (row.wake_ns - row.planned_ns > kTickNs) ++missed;
      rows_.push_back(row);
    }
    EXPECT_FALSE(std::getline(csv, line));
    EXPECT_TRUE(csv.eof());
    EXPECT_EQ(timer.missed(), missed);
  }

  char path_[64] = "/tmp/cyber-timer-reference-XXXXXX";
  std::vector<Row> rows_;
};

TEST(TimerReferenceBoundaryTest, NormalizesOnlyTheCallingThread) {
  const int original = ::sched_getscheduler(0);
  int rc = -1, policy = -1;
  std::thread worker([&] {
    sched_param param{};
    // Some containers reject policy changes. The normal-schedule check
    // must also work when no transition is needed.
    ::sched_setscheduler(0, SCHED_BATCH, &param);
    rc = timer_reference_detail::UseNormalSchedule();
    policy = ::sched_getscheduler(0);
  });
  worker.join();
  EXPECT_EQ(rc, 0);
  EXPECT_EQ(policy, SCHED_OTHER);
  EXPECT_EQ(::sched_getscheduler(0), original);
}

TEST_F(TimerReferenceTest, RecordsAbsoluteTicksAndCallingThread) {
  TimerReference timer(4);
  const int64_t start = NowNs();
  const int64_t epoch = start + 2 * kTickNs;
  timer.Run(epoch);
  const int64_t end = NowNs();
  ASSERT_TRUE(timer.ok());
  ASSERT_NO_FATAL_FAILURE(CheckCsv(timer, epoch, 4));
  // The test remains valid even if this thread was descheduled for the run.
  EXPECT_GE(rows_.front().before_ns, start);
  EXPECT_LE(rows_.back().wake_ns, end);
}

TEST_F(TimerReferenceTest, ExpiredTicksShareOneObservationAndKeepEveryRow) {
  TimerReference timer(8);
  const int64_t epoch = NowNs() - 10 * kTickNs;
  timer.Run(epoch);
  ASSERT_TRUE(timer.ok());
  EXPECT_EQ(timer.missed(), 8u);
  ASSERT_NO_FATAL_FAILURE(CheckCsv(timer, epoch, 8));
  for (const auto& row : rows_) {
    EXPECT_EQ(row.before_ns, rows_.front().before_ns);
    EXPECT_EQ(row.wake_ns, row.before_ns);
    EXPECT_GT(row.before_ns - row.planned_ns, kTickNs);
  }
}

TEST(TimerReferenceBoundaryTest, OnlyStrictlyMoreThanOneMillisecondIsMissed) {
  using timer_reference_detail::MissedTicks;
  EXPECT_EQ(MissedTicks(kTickNs - 1, 1), 0u);
  EXPECT_EQ(MissedTicks(kTickNs, 1), 0u);
  EXPECT_EQ(MissedTicks(kTickNs + 1, 1), 1u);
  EXPECT_EQ(MissedTicks(3 * kTickNs, 4), 2u);
  EXPECT_EQ(MissedTicks(3 * kTickNs + 1, 4), 3u);
  EXPECT_EQ(MissedTicks(10 * kTickNs, 1), 1u);
}

TEST(TimerReferenceBoundaryTest, RetriesOnlyEintrAndKeepsAbsoluteTarget) {
  int calls = 0;
  auto sleep = [&](clockid_t clock, int flags, const timespec* target,
                   timespec* remaining) {
    EXPECT_EQ(clock, CLOCK_MONOTONIC);
    EXPECT_EQ(flags, TIMER_ABSTIME);
    EXPECT_EQ(target->tv_sec, 12);
    EXPECT_EQ(target->tv_nsec, 345'678'901);
    EXPECT_EQ(remaining, nullptr);
    ++calls;
    return calls == 1 ? EINTR : EINVAL;
  };
  EXPECT_EQ(timer_reference_detail::SleepUntil(12'345'678'901, sleep), EINVAL);
  EXPECT_EQ(calls, 2);
}

TEST_F(TimerReferenceTest, RejectsEmptyUnstartedAndOverflowingSchedules) {
  TimerReference empty(0);
  empty.Run(1);
  EXPECT_FALSE(empty.ok());
  EXPECT_FALSE(empty.Save(path_, kRun));

  TimerReference oversized(std::numeric_limits<size_t>::max());
  oversized.Run(1);
  EXPECT_FALSE(oversized.ok());

  TimerReference timer(2);
  EXPECT_FALSE(timer.ok());
  EXPECT_FALSE(timer.Save(path_, kRun));
  timer.Run(1);
  ASSERT_TRUE(timer.ok());
  timer.Run(0);
  EXPECT_FALSE(timer.ok());
  EXPECT_EQ(timer.missed(), 0u);
  EXPECT_FALSE(timer.Save(path_, kRun));
  timer.Run(-1);
  EXPECT_FALSE(timer.ok());
  timer.Run(std::numeric_limits<int64_t>::max() - kTickNs + 1);
  EXPECT_FALSE(timer.ok());
  EXPECT_FALSE(timer.Save(path_, kRun));
}

TEST_F(TimerReferenceTest, ReportsOpenAndBufferedWriteFailuresSeparately) {
  TimerReference timer(1);
  timer.Run(1);
  ASSERT_TRUE(timer.ok());
  EXPECT_FALSE(timer.Save("", kRun));
  EXPECT_FALSE(timer.Save("/dev/full", kRun));
  EXPECT_TRUE(timer.ok());
  EXPECT_TRUE(timer.Save(path_, kRun));
}

}  // namespace
}  // namespace apollo::cyber::benchmark
