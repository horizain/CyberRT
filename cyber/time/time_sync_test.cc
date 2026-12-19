// SPDX-License-Identifier: Apache-2.0
#include "cyber/time/time_sync.h"

#include <cmath>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <future>
#include <string>

#include "gtest/gtest.h"

namespace apollo::cyber {
namespace {
class TimeSyncTest : public ::testing::Test {
 protected:
  void SetUp() override {
    const char* dir = std::getenv("CYBER_TIMESYNC_DIR");
    if (dir) saved_ = dir;
    char pattern[] = "/tmp/cyber-clock-XXXXXX";
    ASSERT_NE(mkdtemp(pattern), nullptr);
    path_ = std::filesystem::path(pattern) / "status";
    ASSERT_EQ(setenv("CYBER_TIMESYNC_DIR", pattern, 1), 0);
  }

  void TearDown() override {
    if (saved_.empty()) {
      unsetenv("CYBER_TIMESYNC_DIR");
    } else {
      setenv("CYBER_TIMESYNC_DIR", saved_.c_str(), 1);
    }
    std::filesystem::remove(path_.parent_path() / "status.shm");
    std::filesystem::remove(path_);
    std::filesystem::remove(path_.parent_path());
  }

  void Write(const std::string& mode, int64_t offset, int64_t elapsed = 0,
             int64_t jump = 0, int64_t age = 0, int64_t error = 10000) {
    int64_t mono = Time::MonoTime().ToNanosecond();
    int64_t wall = Time::Now().ToNanosecond();
    std::ofstream(path_) << "CTS1 " << mode << " locked 0 " << mono - elapsed
                         << ' ' << wall - elapsed - jump << ' ' << offset
                         << " 20000 1000 " << error << " 5000000 " << age
                         << " 8000000000\n";
  }

  // A fresh thread is also a new cache, just like an independent reader.
  TimeSyncStatus Read() {
    return std::async(std::launch::async,
                      [] {
                        Time t(123);
                        TimeSyncStatus s;
                        bool ok = TimeSync::TrySyncedNow(&t, &s);
                        EXPECT_EQ(ok, !t.IsZero());
                        EXPECT_EQ(ok, s.state == TimeSyncState::kLocked);
                        EXPECT_EQ(ok, TimeSync::IsSynced());
                        EXPECT_EQ(ok, !Time::SyncedNow().IsZero());
                        EXPECT_EQ(ok,
                                  TimeSync::GetUncertaintyNs() != UINT64_MAX);
                        return s;
                      })
        .get();
  }

  std::filesystem::path path_;
  std::string saved_;
};

TEST_F(TimeSyncTest, InvalidAndMissingRecordsFailClosed) {
  EXPECT_FALSE(TimeSync::TrySyncedNow(nullptr));
  EXPECT_EQ(Read().state, TimeSyncState::kUnsynced);
  std::ofstream(path_) << "CTS1 virtual locked 0 12";
  EXPECT_EQ(Read().state, TimeSyncState::kFault);
  Write("system", INT64_MIN);
  EXPECT_EQ(Read().state, TimeSyncState::kFault);
  Write("garbage", 0);
  EXPECT_EQ(Read().state, TimeSyncState::kFault);
  Write("system", 0);
  std::filesystem::permissions(path_, std::filesystem::perms::others_write,
                               std::filesystem::perm_options::add);
  EXPECT_EQ(Read().state, TimeSyncState::kFault);
}

TEST_F(TimeSyncTest, DistinguishesPtpFromFallbackAndRejectsUnknownSources) {
  Write("system", 0);
  EXPECT_EQ(Read().source, TimeSyncSource::kNtp);
  for (const std::string source : {"ptp", "ntp_fallback", "none", "unknown"}) {
    std::ofstream(path_) << "CTS2 system locked 0 "
                         << Time::MonoTime().ToNanosecond() << ' '
                         << Time::Now().ToNanosecond()
                         << " 0 0 0 10000 5000000 0 3000000000 " << source << '\n';
    auto st = Read();
    if (source == "ptp" || source == "ntp_fallback") {
      EXPECT_EQ(st.state, TimeSyncState::kLocked);
      EXPECT_EQ(source, st.SourceName());
    } else {
      EXPECT_EQ(st.state, TimeSyncState::kFault);
    }
  }
}

TEST_F(TimeSyncTest, CorrectsBothSignsWithFrequencyOnlyInVirtualMode) {
  for (int64_t delta : {-8317000000LL, 8317000000LL}) {
    for (const std::string mode : {"virtual", "system"}) {
      Write(mode, delta, 500000000);
      std::async(std::launch::async, [&] {
        Time value;
        TimeSyncStatus st;
        int64_t before = Time::Now().ToNanosecond();
        ASSERT_TRUE(TimeSync::TrySyncedNow(&value, &st));
        int64_t after = Time::Now().ToNanosecond();
        int64_t expected =
            mode == "virtual"
                ? delta - std::llround(st.sample_age_ns * 20.0 / 1e6)
                : 0;
        EXPECT_GE(static_cast<int64_t>(value.ToNanosecond()),
                  before + expected);
        EXPECT_LE(static_cast<int64_t>(value.ToNanosecond()), after + expected);
        EXPECT_GE(st.uncertainty_ns, 10500u);
      }).get();
    }
  }
}

TEST_F(TimeSyncTest, RejectsJumpStaleSourceOldHeartbeatAndOversizedError) {
  Write("virtual", 0, 3000000000LL);
  EXPECT_EQ(Read().state, TimeSyncState::kFault);
  Write("virtual", 0, 0, -20000000);
  EXPECT_EQ(Read().state, TimeSyncState::kFault);
  Write("system", 0, 0, 20000000);
  EXPECT_EQ(Read().state, TimeSyncState::kFault);
  Write("virtual", 0, 0, 0, 9000000000LL);
  EXPECT_EQ(Read().state, TimeSyncState::kHoldover);
  Write("virtual", 0, 0, 0, 0, 6000000);
  EXPECT_EQ(Read().state, TimeSyncState::kSyncing);
  Write("virtual", 0);
  EXPECT_EQ(Read().state, TimeSyncState::kLocked);
}

TEST_F(TimeSyncTest, SeqlockMmapReadsLiveUpdatesAndFailsClosedOnOddOrUnsafe) {
  struct ShmRec {
    uint32_t magic = 0x4D535443u;
    uint32_t version = 1u;
    uint64_t seq = 2u;
    uint8_t mode = 1u;   // virtual
    uint8_t state = 2u;  // locked
    uint8_t source = 3u;  // ptp
    uint8_t local_reference = 0u;
    uint32_t flags = 1u;  // CTS2
    int64_t mono_ns = 0;
    int64_t wall_ns = 0;
    int64_t offset_ns = 5000000;
    int64_t freq_mppb = 0;
    int64_t skew_ppb = 1000;
    int64_t error_ns = 10000;
    int64_t limit_ns = 5000000;
    int64_t age_ns = 0;
    int64_t timeout_ns = 3000000000LL;
    uint64_t writer_pid = 1234;
    uint64_t reserved[3] = {0, 0, 0};
  };
  static_assert(sizeof(ShmRec) == 128, "ShmRec must be 128 bytes");

  const auto shm_path = path_.parent_path() / "status.shm";
  ShmRec rec;
  rec.mono_ns = static_cast<int64_t>(Time::MonoTime().ToNanosecond());
  rec.wall_ns = static_cast<int64_t>(Time::Now().ToNanosecond());
  {
    std::ofstream out(shm_path, std::ios::binary | std::ios::trunc);
    out.write(reinterpret_cast<const char*>(&rec), sizeof(rec));
  }

  // Same thread sees immediate live updates via mmap without waiting 50 ms.
  std::async(std::launch::async, [&] {
    Time t1;
    TimeSyncStatus st1;
    ASSERT_TRUE(TimeSync::TrySyncedNow(&t1, &st1));
    EXPECT_EQ(st1.state, TimeSyncState::kLocked);
    EXPECT_EQ(st1.mode, TimeSyncMode::kVirtual);
    EXPECT_EQ(st1.source, TimeSyncSource::kPtp);
    EXPECT_EQ(st1.offset_ns, 5000000);

    // Update offset in-place in status.shm (simulating daemon update).
    rec.seq = 4u;
    rec.offset_ns = -7000000;
    rec.source = 4u;  // ntp_fallback
    rec.mono_ns = static_cast<int64_t>(Time::MonoTime().ToNanosecond());
    rec.wall_ns = static_cast<int64_t>(Time::Now().ToNanosecond());
    {
      std::fstream out(shm_path, std::ios::binary | std::ios::in | std::ios::out);
      out.seekp(0);
      out.write(reinterpret_cast<const char*>(&rec), sizeof(rec));
    }
    Time t2;
    TimeSyncStatus st2;
    ASSERT_TRUE(TimeSync::TrySyncedNow(&t2, &st2));
    EXPECT_EQ(st2.source, TimeSyncSource::kNtpFallback);
    EXPECT_EQ(st2.offset_ns, -7000000);

    // Odd seqlock (writer in progress / torn write) fails closed.
    rec.seq = 5u;
    {
      std::fstream out(shm_path, std::ios::binary | std::ios::in | std::ios::out);
      out.seekp(0);
      out.write(reinterpret_cast<const char*>(&rec), sizeof(rec));
    }
    Time t3;
    TimeSyncStatus st3;
    EXPECT_FALSE(TimeSync::TrySyncedNow(&t3, &st3));
    EXPECT_EQ(st3.state, TimeSyncState::kFault);

    // Unsynced state on shutdown propagates immediately.
    rec.seq = 6u;
    rec.state = 0u;
    {
      std::fstream out(shm_path, std::ios::binary | std::ios::in | std::ios::out);
      out.seekp(0);
      out.write(reinterpret_cast<const char*>(&rec), sizeof(rec));
    }
    Time t4;
    TimeSyncStatus st4;
    EXPECT_FALSE(TimeSync::TrySyncedNow(&t4, &st4));
    EXPECT_EQ(st4.state, TimeSyncState::kUnsynced);
  }).get();

  // Group/world writable status.shm must fail closed even if text status is valid.
  Write("system", 0);
  rec.seq = 8u;
  rec.state = 2u;
  rec.source = 3u;
  rec.mono_ns = static_cast<int64_t>(Time::MonoTime().ToNanosecond());
  rec.wall_ns = static_cast<int64_t>(Time::Now().ToNanosecond());
  {
    std::ofstream out(shm_path, std::ios::binary | std::ios::trunc);
    out.write(reinterpret_cast<const char*>(&rec), sizeof(rec));
  }
  std::filesystem::permissions(shm_path, std::filesystem::perms::others_write,
                               std::filesystem::perm_options::add);
  EXPECT_EQ(Read().state, TimeSyncState::kFault);
}
}  // namespace
}  // namespace apollo::cyber
