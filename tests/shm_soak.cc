#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <signal.h>
#include <time.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <new>
#include <string>
#include <vector>

#include "cyber/transport/shm/futex_notifier.h"
#include "cyber/transport/shm/posix_segment.h"

namespace {

using apollo::cyber::transport::FutexNotifier;
using apollo::cyber::transport::PosixSegment;
using apollo::cyber::transport::ReadableBlock;
using apollo::cyber::transport::ReadableInfo;
using apollo::cyber::transport::WritableBlock;

using u = uint64_t;

constexpr u kNsPerSec = 1000000000ULL;
constexpr u kFrameIntervalNs = 500000ULL;
constexpr u kReportIntervalNs = 60ULL * kNsPerSec;
constexpr u kStallNs = 10ULL * kNsPerSec;
constexpr u kTickSlipNs = 5000000ULL;
constexpr int kSizeB[] = {65536, 524288};
constexpr int kGracefulExitMs = 2000;
constexpr int kTerminateMs = 1000;
constexpr uint32_t kNotifierSpinUs = 15;
constexpr int kNotifierTimeoutMs = 50;
constexpr int kReadyTimeoutMs = 5000;

constexpr u SaturatingElapsedNs(u now_ns, u then_ns) {
  return now_ns > then_ns ? now_ns - then_ns : 0;
}

constexpr bool IsStalled(u last_ns, u now_ns, u limit_ns) {
  return SaturatingElapsedNs(now_ns, last_ns) > limit_ns;
}

constexpr bool ClockSelfTest() {
  return SaturatingElapsedNs(100, 100) == 0 &&
         SaturatingElapsedNs(150, 100) == 50 &&
         SaturatingElapsedNs(100, 150) == 0 &&
         !IsStalled(100, 100, 10) && !IsStalled(150, 100, 10) &&
         !IsStalled(100, 110, 10) && IsStalled(100, 111, 10);
}
static_assert(ClockSelfTest(), "clock elapsed/stall arithmetic regressed");
static_assert(std::atomic<u>::is_always_lock_free,
              "process-shared counters require lock-free 64-bit atomics");

u NowNs() {
  timespec ts {};
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return static_cast<u>(ts.tv_sec) * kNsPerSec +
         static_cast<u>(ts.tv_nsec);
}

long RssKb(int pid) {
  char path[80];
  snprintf(path, sizeof(path), "/proc/%d/statm", pid);
  FILE* file = fopen(path, "r");
  if (file == nullptr) return 0;
  long size_pages = 0;
  long resident_pages = 0;
  const int scanned = fscanf(file, "%ld %ld", &size_pages, &resident_pages);
  fclose(file);
  if (scanned != 2 || resident_pages < 0) return 0;
  return resident_pages * (sysconf(_SC_PAGESIZE) / 1024);
}

struct alignas(64) Stats {
  std::atomic<u> rx[2];
  std::atomic<u> gap;
  std::atomic<u> dup;
  std::atomic<u> bad;
  std::atomic<u> readfail;
  std::atomic<u> last;
  std::atomic<u> worst;
  std::atomic<u> slow;
  std::atomic<u> done;
  std::atomic<u> ready;

  Stats() {
    rx[0].store(0, std::memory_order_relaxed);
    rx[1].store(0, std::memory_order_relaxed);
    gap.store(0, std::memory_order_relaxed);
    dup.store(0, std::memory_order_relaxed);
    bad.store(0, std::memory_order_relaxed);
    readfail.store(0, std::memory_order_relaxed);
    last.store(0, std::memory_order_relaxed);
    worst.store(0, std::memory_order_relaxed);
    slow.store(0, std::memory_order_relaxed);
    done.store(0, std::memory_order_relaxed);
    ready.store(0, std::memory_order_relaxed);
  }
};

struct StatsMapping {
  void* raw = MAP_FAILED;
  Stats* stats = nullptr;

  StatsMapping() {
    raw = mmap(nullptr, sizeof(Stats), PROT_READ | PROT_WRITE,
               MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (raw != MAP_FAILED) {
      stats = new (raw) Stats();
    }
  }
  ~StatsMapping() {
    if (stats != nullptr) stats->~Stats();
    if (raw != MAP_FAILED) munmap(raw, sizeof(Stats));
  }
};

struct RunNames {
  u channel_base = 0;
  std::string notifier;
};

std::string SegmentShmName(u id) {
  return "/cyber_shm_" + std::to_string(id);
}

std::string MappingLockName(u id) {
  return "/cyber_map_lock_" + std::to_string(id);
}

RunNames MakeRunNames() {
  const u seed = (static_cast<u>(getpid()) << 32) ^ NowNs();
  u base = seed & ~1ULL;
  if (base < 2) base = 2;
  return RunNames{base, "/cyber_shm_soak_futex_" + std::to_string(getpid()) +
                            "_" + std::to_string(NowNs())};
}

struct ChildWaiter {
  pid_t pid = -1;
  int status = 0;
  bool reaped = false;
  bool status_valid = false;

  bool Poll() {
    if (reaped) return true;
    for (;;) {
      const pid_t rc = waitpid(pid, &status, WNOHANG);
      if (rc == pid) {
        reaped = true;
        status_valid = true;
        return true;
      }
      if (rc == 0) return false;
      if (errno == EINTR) continue;
      reaped = true;
      status_valid = false;
      return true;
    }
  }

  bool WaitFor(int timeout_ms) {
    if (reaped) return true;
    const u deadline =
        NowNs() + static_cast<u>(timeout_ms) * 1000000ULL;
    for (;;) {
      if (Poll()) return true;
      if (NowNs() >= deadline) return false;
      usleep(10000);
    }
  }

  void Terminate() {
    if (reaped || pid <= 0) return;
    kill(pid, SIGTERM);
    if (WaitFor(kTerminateMs)) return;
    kill(pid, SIGKILL);
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
    }
    reaped = true;
    status_valid = true;
  }
};

struct ChildGuard {
  ChildWaiter& waiter;
  Stats* stats;
  RunNames names;
  bool stopped = false;

  void Stop(int grace_ms = 0) {
    if (stopped) return;
    stopped = true;
    if (stats != nullptr) stats->done.store(1, std::memory_order_release);
    if (!waiter.reaped) {
      if (grace_ms > 0) waiter.WaitFor(grace_ms);
      if (!waiter.reaped) waiter.Terminate();
    }
    shm_unlink(names.notifier.c_str());
    for (int i = 0; i < 2; ++i) {
      const u id = names.channel_base + static_cast<u>(i);
      shm_unlink(SegmentShmName(id).c_str());
      shm_unlink(MappingLockName(id).c_str());
    }
  }
  ~ChildGuard() { Stop(); }
};

int RunChild(const RunNames& names, Stats* stats, int handshake_fd,
             pid_t parent_pid) {
  prctl(PR_SET_PDEATHSIG, SIGKILL);
  if (getppid() != parent_pid) return 12;

  char go = 0;
  ssize_t got = 0;
  do {
    got = read(handshake_fd, &go, 1);
  } while (got < 0 && errno == EINTR);
  close(handshake_fd);
  if (got != 1) return 12;

  FutexNotifier notifier(names.notifier);
  if (!notifier.ok()) return 13;
  PosixSegment seg_a(names.channel_base);
  PosixSegment seg_b(names.channel_base + 1);
  PosixSegment* segs[2] = {&seg_a, &seg_b};
  if (!seg_a.InitOnly(kSizeB[0]) || !seg_b.InitOnly(kSizeB[1])) return 14;

  u prev[2] = {0, 0};
  std::vector<unsigned char> patterns[4];
  for (int i = 0; i < 4; ++i) {
    patterns[i].assign(kSizeB[1], static_cast<unsigned char>(i + 31));
  }
  stats->last.store(NowNs(), std::memory_order_release);
  stats->ready.store(1, std::memory_order_release);

  for (;;) {
    ReadableInfo info;
    if (!notifier.ListenWithSpin(kNotifierTimeoutMs, kNotifierSpinUs, &info)) {
      if (stats->done.load(std::memory_order_acquire)) break;
      continue;
    }
    const u index = info.channel_id() - names.channel_base;
    if (index > 1) {
      stats->bad.fetch_add(1, std::memory_order_relaxed);
      continue;
    }
    const int j = static_cast<int>(index);
    ReadableBlock block;
    block.index = static_cast<uint32_t>(info.block_index());
    block.expected_generation = info.block_generation();
    if (!segs[j]->AcquireBlockToRead(&block)) {
      stats->readfail.fetch_add(1, std::memory_order_relaxed);
      continue;
    }
    u header[2] = {0, 0};
    u tail = 0;
    memcpy(header, block.buf, 16);
    memcpy(&tail, block.buf + kSizeB[j] - 8, 8);
    const u id = header[0];
    const u now_ns = NowNs();
    if (block.block->msg_size() != static_cast<u>(kSizeB[j]) || tail != ~id ||
        id == 0 || header[1] > now_ns ||
        memcmp(block.buf + 16, patterns[id % 4].data(),
               static_cast<size_t>(kSizeB[j] - 24)) != 0) {
      stats->bad.fetch_add(1, std::memory_order_relaxed);
    }
    if (id <= prev[j]) {
      stats->dup.fetch_add(1, std::memory_order_relaxed);
    } else {
      stats->gap.fetch_add(id - prev[j] - 1, std::memory_order_relaxed);
      prev[j] = id;
    }
    segs[j]->ReleaseReadBlock(block);
    stats->rx[j].fetch_add(1, std::memory_order_relaxed);
    stats->last.store(now_ns, std::memory_order_release);
    const u us = SaturatingElapsedNs(now_ns, header[1]) / 1000ULL;
    if (us > stats->worst.load(std::memory_order_relaxed)) {
      stats->worst.store(us, std::memory_order_relaxed);
    }
    if (us > 1000) stats->slow.fetch_add(1, std::memory_order_relaxed);
  }
  return 0;
}

int RunParent(const RunNames& names, Stats* stats, pid_t kid,
              int handshake_write_fd, u duration) {
  struct SigpipeGuard {
    struct sigaction saved {};
    bool active = false;
    SigpipeGuard() {
      struct sigaction ign {};
      ign.sa_handler = SIG_IGN;
      sigemptyset(&ign.sa_mask);
      if (sigaction(SIGPIPE, &ign, &saved) == 0) active = true;
    }
    ~SigpipeGuard() {
      if (active) sigaction(SIGPIPE, &saved, nullptr);
    }
  } sigpipe_guard;

  ChildWaiter waiter;
  waiter.pid = kid;
  ChildGuard guard{waiter, stats, names};

  setvbuf(stdout, nullptr, _IOLBF, 0);

  FutexNotifier notifier(names.notifier);
  if (!notifier.ok()) {
    close(handshake_write_fd);
    guard.Stop(kGracefulExitMs);
    return 13;
  }
  PosixSegment seg_a(names.channel_base);
  PosixSegment seg_b(names.channel_base + 1);
  PosixSegment* segs[2] = {&seg_a, &seg_b};
  if (!seg_a.InitOnly(kSizeB[0]) || !seg_b.InitOnly(kSizeB[1])) {
    close(handshake_write_fd);
    guard.Stop(kGracefulExitMs);
    return 14;
  }

  const char go = 1;
  ssize_t sent = 0;
  do {
    sent = write(handshake_write_fd, &go, 1);
  } while (sent < 0 && errno == EINTR);
  close(handshake_write_fd);
  if (sent != 1) {
    guard.Stop(kGracefulExitMs);
    return 12;
  }

  bool ready = false;
  const u ready_deadline = NowNs() + kReadyTimeoutMs * 1000000ULL;
  while (NowNs() < ready_deadline) {
    if (stats->ready.load(std::memory_order_acquire)) {
      ready = true;
      break;
    }
    if (waiter.Poll()) break;
    usleep(1000);
  }
  if (!ready) {
    guard.Stop(kGracefulExitMs);
    return 15;
  }

  const u start = NowNs();
  const u end = start + duration * kNsPerSec;
  u tick = start;
  u next_report = start + 5 * kNsPerSec;
  u seq[2] = {0, 0};
  u tx[2] = {0, 0};
  u fault = 0;
  u skips = 0;
  u frames = 0;

  auto report = [&](const char* state) {
    const u last_ns = stats->last.load(std::memory_order_acquire);
    const u now_ns = NowNs();
    const u elapsed = SaturatingElapsedNs(now_ns, last_ns);
    const u uptime = SaturatingElapsedNs(now_ns, start);
    printf(
        "%s wall=%ld seconds=%.3f tx64=%lu rx64=%lu tx512=%lu rx512=%lu "
        "write_errors=%lu read_errors=%lu gaps=%lu dup=%lu corrupt=%lu "
        "lag_ms=%lu worst_us=%lu over1ms=%lu rss_tx_kb=%ld rss_rx_kb=%ld "
        "clock_slips=%lu\n",
        state, static_cast<long>(time(nullptr)),
        static_cast<double>(uptime) / static_cast<double>(kNsPerSec), tx[0],
        stats->rx[0].load(std::memory_order_relaxed), tx[1],
        stats->rx[1].load(std::memory_order_relaxed), fault,
        stats->readfail.load(std::memory_order_relaxed),
        stats->gap.load(std::memory_order_relaxed),
        stats->dup.load(std::memory_order_relaxed),
        stats->bad.load(std::memory_order_relaxed),
        elapsed / static_cast<u>(1000000),
        stats->worst.load(std::memory_order_relaxed),
        stats->slow.load(std::memory_order_relaxed), RssKb(getpid()),
        RssKb(kid), skips);
  };

  while (true) {
    const u loop_now = NowNs();
    if (loop_now >= end) break;
    if (loop_now >= next_report) {
      report("RUN");
      next_report += kReportIntervalNs;
    }
    const u last_ns = stats->last.load(std::memory_order_acquire);
    const u watchdog_now = NowNs();
    if (IsStalled(last_ns, watchdog_now, kStallNs)) {
      report("STALL");
      guard.Stop(kGracefulExitMs);
      return 16;
    }
    for (int j = 0; j < 2; ++j) {
      if (j && (frames % 16) != 0) continue;
      WritableBlock writable;
      const u id = ++seq[j];
      if (!segs[j]->AcquireBlockToWrite(kSizeB[j], &writable)) {
        ++fault;
        continue;
      }
      const u head[2] = {id, NowNs()};
      const u tail = ~id;
      memcpy(writable.buf, head, 16);
      memset(writable.buf + 16, static_cast<int>(31 + id % 4),
             static_cast<size_t>(kSizeB[j] - 24));
      memcpy(writable.buf + kSizeB[j] - 8, &tail, 8);
      writable.block->set_msg_size(kSizeB[j]);
      writable.block->set_msg_info_size(0);
      segs[j]->ReleaseWrittenBlock(writable);
      if (notifier.Notify(ReadableInfo(0, static_cast<int32_t>(writable.index),
                                       names.channel_base + j, -1,
                                       writable.generation))) {
        ++tx[j];
      } else {
        ++fault;
      }
    }
    frames++;
    tick += kFrameIntervalNs;
    if (NowNs() > tick + kTickSlipNs) {
      tick = NowNs() + kFrameIntervalNs;
      ++skips;
    }
    timespec ts {static_cast<time_t>(tick / kNsPerSec),
                 static_cast<long>(tick % kNsPerSec)};
    clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &ts, nullptr);
  }

  report("DRAIN");
  stats->done.store(1, std::memory_order_release);
  const bool exited_gracefully = waiter.WaitFor(kGracefulExitMs);
  const bool child_ok = exited_gracefully && waiter.status_valid &&
                        WIFEXITED(waiter.status) &&
                        WEXITSTATUS(waiter.status) == 0;
  guard.Stop();
  const bool ok =
      child_ok && tx[0] == stats->rx[0].load(std::memory_order_relaxed) &&
      tx[1] == stats->rx[1].load(std::memory_order_relaxed) && fault == 0 &&
      stats->readfail.load(std::memory_order_relaxed) == 0 &&
      stats->gap.load(std::memory_order_relaxed) == 0 &&
      stats->dup.load(std::memory_order_relaxed) == 0 &&
      stats->bad.load(std::memory_order_relaxed) == 0;
  report(ok ? "PASS" : "FAIL");
  return ok ? 0 : 17;
}

}  // namespace

int main(int argc, char** argv) {
  if (argc != 2) {
    fprintf(stderr, "usage: %s <duration_seconds>\n", argv[0]);
    return 9;
  }
  char* end = nullptr;
  errno = 0;
  const unsigned long long parsed = strtoull(argv[1], &end, 10);
  if (errno != 0 || end == argv[1] || *end != '\0' || parsed == 0 ||
      parsed > 86400ULL) {
    return 10;
  }
  const u duration = static_cast<u>(parsed);

  StatsMapping shared;
  if (shared.stats == nullptr) return 11;
  const RunNames names = MakeRunNames();

  int handshake[2] = {-1, -1};
  if (pipe(handshake) != 0) return 11;
  const pid_t parent = getpid();
  const pid_t kid = fork();
  if (kid < 0) {
    close(handshake[0]);
    close(handshake[1]);
    return 11;
  }
  if (kid == 0) {
    close(handshake[1]);
    _exit(RunChild(names, shared.stats, handshake[0], parent));
  }
  close(handshake[0]);
  return RunParent(names, shared.stats, kid, handshake[1], duration);
}
