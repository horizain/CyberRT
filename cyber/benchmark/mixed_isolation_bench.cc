/******************************************************************************
 * Copyright 2026 The CyberRT V11 Authors. All Rights Reserved.
 *
 * Cross-process 3-stream concurrent isolation benchmark for CyberRT V11:
 *   Stream A (Control):    1 KB  @ 1000 Hz via iceoryx2_zc (Loan + spin_us=50)
 *   Stream B (Perception): 4 MiB @   30 Hz via iceoryx2_zc (Loan)
 *   Stream C (Telemetry):  64 KB @   20 Hz via zenoh
 *
 * Usage:
 *   mixed_isolation_bench --role=sub --mode=solo|mixed --duration-sec=5 \
 *       --iox-plugin=/path/to/libcyber_transport_iceoryx2.so \
 *       --zenoh-plugin=/path/to/libcyber_transport_zenoh.so
 *   mixed_isolation_bench --role=pub --mode=solo|mixed --duration-sec=5 \
 *       --iox-plugin=... --zenoh-plugin=...
 *
 * Optional control instrumentation (pass thread settings to their own role):
 *   both: --trace-prefix=/tmp/run (sub requires --sub-mode=reader)
 *   pub:  --ctrl-pub-cpu=-1 --ctrl-pub-fifo=0 --ctrl-spin-us=0
 *   sub:  --sub-mode=reader --ctrl-rx-cpu=-1 --ctrl-rx-fifo=0
 *         --ctrl-delivery=dedicated --ctrl-worker-cpu=-1 --ctrl-worker-fifo=0
 * --spin-us controls native receive polling, independently of --ctrl-spin-us.
 * --timer-cpu=N adds a separate same-epoch timer to a publisher trace.
 * --perc-bytes=N --perc-phase-us=N --perc-workload=marker|image
 * tune the perception stream only, with identical options on both roles.
 *****************************************************************************/

#include <pthread.h>
#include <sched.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <iostream>
#include <latch>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include <nlohmann/json.hpp>

#include "cyber/proto/role_attributes.pb.h"

#include "cyber/benchmark/frame_ledger.h"
#include "cyber/benchmark/receive_window.h"
#include "cyber/benchmark/frame_trace.h"
#include "cyber/benchmark/perception_workload.h"
#include "cyber/benchmark/timer_reference.h"
#include "cyber/message/raw_message.h"
#include "cyber/node/reader.h"
#include "cyber/node/writer.h"
#include "cyber/transport/backend/subscription_delivery.h"
#include "cyber/transport/backend/rx_thread.h"
#include "cyber/transport/backend/thread_settings.h"
#include "cyber/transport/backend/transport_backend.h"

namespace {

int64_t NowNs() {
  struct timespec ts {};
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return static_cast<int64_t>(ts.tv_sec) * 1000000000LL + ts.tv_nsec;
}

bool ParseIntInRange(const std::string& s, int min_v, int max_v, int* out) {
  int val = 0;
  const char* begin = s.data();
  const char* end = s.data() + s.size();
  auto res = std::from_chars(begin, end, val);
  if (res.ec != std::errc() || res.ptr != end) {
    return false;
  }
  if (val < min_v || val > max_v) {
    return false;
  }
  *out = val;
  return true;
}

apollo::cyber::proto::RoleAttributes MakeAttr(const std::string& node,
                                              const std::string& ch) {
  apollo::cyber::proto::RoleAttributes attr;
  attr.set_node_name(node);
  attr.set_channel_name(ch);
  attr.set_channel_id(apollo::cyber::common::GlobalData::RegisterChannel(ch));
  attr.mutable_qos_profile()->set_depth(64);
  return attr;
}

using apollo::cyber::benchmark::Frame;
using apollo::cyber::benchmark::FrameLedger;
using apollo::cyber::benchmark::ObserveTraced;
using apollo::cyber::benchmark::PerceptionWorkload;
using apollo::cyber::benchmark::RxTrace;
using apollo::cyber::benchmark::TimerReference;
using apollo::cyber::benchmark::SaveTraceCsv;
using apollo::cyber::benchmark::Summary;
using apollo::cyber::benchmark::TxCounts;
using apollo::cyber::benchmark::TxTrace;
using apollo::cyber::message::RawMessage;
using apollo::cyber::transport::DeliveryMode;
using apollo::cyber::transport::DeliveryOptions;
using apollo::cyber::transport::DeliveryStats;
using apollo::cyber::transport::HybridTransportRouter;
using apollo::cyber::transport::MessageInfo;
using apollo::cyber::transport::SubscriptionDelivery;
using apollo::cyber::transport::ThreadSettings;
using Reader = apollo::cyber::Reader<RawMessage>;
using Writer = apollo::cyber::Writer<RawMessage>;
using Json = nlohmann::json;

constexpr int64_t kSecond = 1000000000LL;
constexpr char kAckChannel[] = "/ctrl/bench_ack";

struct Stream {
  std::string name;
  std::string channel;
  int hz;
  size_t bytes;
  bool loan;
};

struct Options {
  const int64_t startup_ns = NowNs();
  int duration_sec = 5;
  int timeout_ms = 10000;
  int max_ctrl_late = 0;
  bool skip_overdue = true;
  std::string mode = "mixed";
  std::string sub_mode = "zc";
  std::string role = "sub";
  std::string trace_prefix;
  int spin_us = 50;
  int ctrl_spin_us = 0;
  int timer_cpu = -1;
  int perc_bytes = 4 * 1024 * 1024;
  int perc_phase_us = 0;
  std::string perc_workload = "marker";
  std::string ctrl_delivery = "default";
  ThreadSettings ctrl_pub, ctrl_rx, ctrl_worker;

  bool Trace() const { return !trace_prefix.empty(); }
  std::string TracePath() const {
    return trace_prefix + (role == "pub" ? ".tx.csv" : ".rx.csv");
  }

  std::string ValidateControl() const {
    if (timer_cpu >= 0 && (!Trace() || role != "pub")) {
      return "--timer-cpu requires --role=pub and --trace-prefix";
    }
    if (mode != "mixed" && (perc_phase_us || perc_workload != "marker" ||
                            perc_bytes != 4 * 1024 * 1024)) {
      return "Perception options require --mode=mixed";
    }
    if (perc_workload == "image" && sub_mode != "reader") {
      return "--perc-workload=image requires --sub-mode=reader";
    }
    if (!ctrl_pub.Valid() || !ctrl_rx.Valid() || !ctrl_worker.Valid()) {
      return "Invalid control CPU or FIFO priority";
    }
    if (ctrl_worker.Enabled() && ctrl_delivery != "dedicated") {
      return "--ctrl-worker-* requires --ctrl-delivery=dedicated";
    }
    const bool rx_options = ctrl_rx.Enabled() || ctrl_delivery == "dedicated";
    if (role == "pub") {
      if (rx_options) {
        return "--ctrl-rx-*, delivery and worker settings require --role=sub";
      }
    } else {
      if (ctrl_pub.Enabled() || ctrl_spin_us) {
        return "--ctrl-pub-* and --ctrl-spin-us require --role=pub";
      }
      if (sub_mode != "reader" && (rx_options || Trace())) {
        return "Control tracing and receive settings require --sub-mode=reader";
      }
    }
    return {};
  }

  Json InitialReport() const {
    Json j{{"role", role},
           {"mode", mode},
           {"sub_mode", sub_mode},
           {"spin_us", spin_us},
           {"ready", false},
           {"ok", false},
           {"trace_path", Trace() ? Json(TracePath()) : Json(nullptr)}};
    // Each report describes this process only. The runner passes the
    // publisher and subscriber flags to their respective processes.
    auto settings = [&](const std::string& name, const ThreadSettings& thread,
                        bool local) {
      j[name + "_cpu"] = thread.cpu;
      j[name + "_fifo"] = thread.fifo_priority;
      j[name + "_thread"] = !local             ? "not_applicable"
                            : thread.Enabled() ? "pending"
                                               : "default";
    };
    settings("ctrl_pub", ctrl_pub, role == "pub");
    settings("ctrl_rx", ctrl_rx, role == "sub");
    settings("ctrl_worker", ctrl_worker, role == "sub");
    if (mode == "mixed") {
      j["perc_phase_us"] = perc_phase_us;
      j["perc_bytes"] = perc_bytes;
      j["perc_workload"] = perc_workload;
    }
    if (timer_cpu >= 0) {
      j["timer_cpu"] = timer_cpu;
      j["timer_ok"] = false;
      j["timer_rows"] = 0;
      j["timer_path"] = trace_prefix + ".timer.csv";
    }
    j["ctrl_spin_us"] = ctrl_spin_us;
    j["ctrl_delivery_requested"] = ctrl_delivery;
    // Report a delivery mode only once Reader::Init has confirmed startup.
    j["ctrl_delivery"] = nullptr;
    if (Trace()) {
      j["trace_version"] = 2;
      j["trace_ok"] = false;
      j["trace_rows"] = 0;
    }
    return j;
  }

  std::vector<Stream> Streams() const {
    std::vector<Stream> s{{"ctrl", "/ctrl/bench_cmd", 1000, 1024, true}};
    if (mode == "mixed") {
      s.push_back({"perc", "/perception/bench_4mb", 30,
                   static_cast<size_t>(perc_bytes), true});
      s.push_back({"cloud", "/cloud/bench_telem", 20, 65536, false});
    }
    return s;
  }
};

int Fail(Json& report, const std::string& error, int rc = 1) {
  std::cerr << error << '\n';
  report["error"] = error;
  report["ok"] = false;
  std::cout << report.dump() << std::endl;
  return rc;
}

template <class Row>
bool SaveControlTrace(const Options& opt, uint64_t run,
                      const std::vector<Row>& rows, Json& report) {
  if (!opt.Trace()) return true;
  const bool saved = SaveTraceCsv(opt.TracePath(), run, rows);
  report["trace_ok"] = saved;
  report["trace_rows"] = saved ? rows.size() : 0;
  if (!saved) {
    report["error"] = "Cannot write control trace " + opt.TracePath();
    std::cerr << report["error"].get<std::string>() << '\n';
  }
  return saved;
}

Json Percentile(const std::vector<int64_t>& sorted, double fraction) {
  if (sorted.empty()) return nullptr;
  size_t rank = static_cast<size_t>(std::ceil(fraction * sorted.size()));
  return sorted.at(rank - 1) / 1000.0;
}

void Report(const Stream& s, const Summary& stats, Json* out) {
  auto& j = *out;
  const auto p = s.name + "_";
  const auto planned = stats.received + stats.missing;
  j[p + "expected"] = planned;
  j[p + "rx"] = stats.received;
  j[p + "missing"] = stats.missing;
  j[p + "invalid"] = stats.invalid;
  j[p + "duplicates"] = stats.duplicates;
  j[p + "out_of_order"] = stats.out_of_order;
  j[p + "late"] = stats.late;
  j[p + "longest_miss_run"] = stats.longest_miss_run;
  j[p + "first_us"] = stats.first_scheduled_ns < 0
                          ? Json(nullptr)
                          : Json(stats.first_scheduled_ns / 1000.0);
  j[p + "p50_us"] = Percentile(stats.scheduled, 0.50);
  j[p + "p99_us"] = Percentile(stats.scheduled, 0.99);
  j[p + "p999_us"] = Percentile(stats.scheduled, 0.999);
  j[p + "max_us"] = Percentile(stats.scheduled, 1.0);
  j[p + "wake_p99_us"] = Percentile(stats.wake, 0.99);
  j[p + "loan_p99_us"] = Percentile(stats.loan, 0.99);
  j[p + "transport_p99_us"] = Percentile(stats.transport, 0.99);
  if (s.name == "ctrl") {
    j["ctrl_miss_gt_1ms_pct"] = 100.0 * (stats.late + stats.missing) / planned;
  }
}

// Count work independently of callback entry latency. Capacity is reserved
// before probing. Only accepted measurement frames contribute to percentiles.
static_assert(sizeof(Frame) == 40, "Image payload starts after the frame header");
struct ImageStats {
  explicit ImageStats(size_t count, size_t size) : image(size) {
    cost.reserve(count);
    finish.reserve(count);
  }
  static void ReportTimes(std::vector<int64_t>& times, const std::string& name,
                          Json& out) {
    std::sort(times.begin(), times.end());
    out[name + "_samples"] = times.size();
    out[name + "_p99_us"] = Percentile(times, 0.99);
    out[name + "_max_us"] = Percentile(times, 1.0);
  }
  PerceptionWorkload image;
  std::vector<int64_t> cost, finish;
  size_t invalid = 0;
  size_t late = 0;
  uint64_t result = 0;
};

// The transport owns callback copies. Closing under the same mutex as Observe
// makes the snapshot stable even when an adapter finishes callbacks late.
struct Receiver {
  Receiver(size_t count, size_t bytes, bool trace)
      : ledger(count, bytes), rows(trace ? count : 0) {}
  void OnMessage(const void* data, size_t size) {
    const auto now = NowNs();
    const int cpu = rows.empty() ? -1 : sched_getcpu();
    std::lock_guard<std::mutex> lock(mutex);
    if (closed) return;
    if (rows.empty()) {
      if (!work) {
        ledger.Observe(data, size, now);
        return;
      }
      Frame f{};
      const auto status = work->image.Observe(ledger, data, size, now, f);
      if (status == PerceptionWorkload::Observation::kInvalidPayload) {
        ++work->invalid;
        return;
      }
      if (status == PerceptionWorkload::Observation::kProcessed) {
        const auto end = NowNs();
        work->cost.push_back(end - now);
        work->finish.push_back(end - f.planned_ns);
        if (end - f.planned_ns > kSecond / 30) ++work->late;
        work->result += work->image.result();
      }
      return;
    }
    const auto t = SubscriptionDelivery::CurrentTiming();
    ObserveTraced(&ledger, data, size,
                  {t.ingress_ns, t.copied_ns, t.enqueued_ns, t.dequeued_ns,
                   t.parsed_ns, now, t.ingress_cpu, cpu, t.ingress_tid,
                   static_cast<int>(::syscall(SYS_gettid))},
                  &rows);
  }
  std::pair<uint64_t, size_t> Progress() {
    std::lock_guard<std::mutex> lock(mutex);
    return {ledger.run(), ledger.received()};
  }
  Summary Close(int hz) {
    std::lock_guard<std::mutex> lock(mutex);
    closed = true;
    return ledger.Summarize(kSecond / hz);
  }
  std::mutex mutex;
  FrameLedger ledger;
  std::vector<RxTrace> rows;
  std::unique_ptr<ImageStats> work;
  std::shared_ptr<DeliveryStats> stats;
  bool closed = false;
};

int Subscribe(const Options& opt, HybridTransportRouter* router, Json& report) {
  const auto streams = opt.Streams();
  std::vector<std::shared_ptr<Receiver>> receivers;
  std::vector<std::unique_ptr<Reader>> readers;
  std::vector<HybridTransportRouter::SubscriptionId> subscriptions;
  auto stop = [&]() {
    for (auto& reader : readers) reader->Shutdown();
    for (auto sid : subscriptions) router->UnsubscribeScoped(sid);
  };
  for (const auto& s : streams) {
    const bool ctrl = s.name == "ctrl";
    auto rx = std::make_shared<Receiver>(opt.duration_sec * s.hz, s.bytes,
                                         ctrl && opt.Trace());
    if (s.name == "perc" && opt.perc_workload == "image") {
      rx->work = std::make_unique<ImageStats>(opt.duration_sec * s.hz, s.bytes);
    }
    receivers.push_back(rx);
    if (opt.sub_mode == "reader") {
      auto reader = std::make_unique<Reader>(
          MakeAttr("bench_" + s.name + "_sub", s.channel),
          [rx](const std::shared_ptr<RawMessage>& msg) {
            if (msg) rx->OnMessage(msg->message.data(), msg->message.size());
          });
      auto delivery = DeliveryOptions::ReaderDefaults();
      if (ctrl && opt.ctrl_delivery == "dedicated") {
        delivery.mode = DeliveryMode::kDedicated;
        delivery.worker_thread = opt.ctrl_worker;
      }
      delivery.trace_timing = ctrl && opt.Trace();
      if (opt.Trace() && (ctrl || s.name == "perc")) {
        rx->stats = std::make_shared<DeliveryStats>();
        delivery.stats = rx->stats;
      }
      if ((ctrl || rx->stats) && !reader->SetDeliveryOptions(delivery)) {
        stop();
        return Fail(report,
                    "Rejected Reader delivery options for " + s.channel);
      }
      // Init waits for both the native receive thread and the dedicated
      // delivery worker to confirm their requested settings before SUB_READY.
      if (!reader->Init()) {
        stop();
        if (ctrl) {
          if (opt.ctrl_rx.Enabled()) report["ctrl_rx_thread"] = "init_failed";
          if (opt.ctrl_worker.Enabled()) {
            report["ctrl_worker_thread"] = "init_failed";
          }
        }
        return Fail(report, "Cannot create reader for " + s.channel);
      }
      if (ctrl) {
        report["ctrl_delivery"] =
            delivery.mode == DeliveryMode::kDedicated ? "dedicated" : "default";
        if (opt.ctrl_rx.Enabled()) {
          if (!apollo::cyber::transport::RxThreadApplied(
                  router->ResolveBackend(s.channel), s.channel, opt.ctrl_rx)) {
            report["ctrl_rx_thread"] = "unconfirmed";
            stop();
            return Fail(report, "Cannot verify control RX thread");
          }
          report["ctrl_rx_thread"] = "applied";
        }
        if (opt.ctrl_worker.Enabled()) report["ctrl_worker_thread"] = "applied";
      }
      readers.push_back(std::move(reader));
    } else {
      auto sid = router->SubscribeScoped(
          s.channel, [rx](const void* data, size_t bytes, const MessageInfo&) {
            rx->OnMessage(data, bytes);
          });
      if (!sid) {
        stop();
        return Fail(report, "Cannot subscribe to " + s.channel);
      }
      subscriptions.push_back(sid);
    }
  }

  // SUB_READY only signals that the publisher may start. The measured epoch
  // requires a matching full-size probe on every path and a reverse ACK.
  const auto subscribed = NowNs();
  std::cout << "SUB_READY" << std::endl;
  apollo::cyber::benchmark::ReceiveWindow window{
      NowNs() + opt.timeout_ms * 1000000LL};
  uint64_t run = 0;
  while (NowNs() < window.end_ns) {
    bool probed = true, complete = true, data_received = false;
    for (size_t i = 0; i < streams.size(); ++i) {
      const auto [id, count] = receivers[i]->Progress();
      if (i == 0) run = id;
      probed &= id != 0 && id == run;
      complete &=
          count == static_cast<size_t>(opt.duration_sec * streams[i].hz);
      data_received |= count != 0;
    }
    if (!window.started && data_received) {
      window.OnData(NowNs(), opt.duration_sec * kSecond);
    }
    if (complete) break;
    if (probed && !window.started &&
        router->Publish(kAckChannel, &run, sizeof(run), MessageInfo{})) {
      window.OnAck(NowNs());
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
  stop();
  bool ok = window.acknowledged && window.started;
  report.update({{"setup_us", (subscribed - opt.startup_ns) / 1000.0},
                 {"run", run},
                 {"ready", ok},
                 {"max_ctrl_late", opt.max_ctrl_late},
                 {"perc_rx", 0},
                 {"perc_expected", 0},
                 {"cloud_rx", 0},
                 {"cloud_expected", 0}});
  for (size_t i = 0; i < streams.size(); ++i) {
    const auto result = receivers[i]->Close(streams[i].hz);
    Report(streams[i], result, &report);
    if (const auto& work = receivers[i]->work) {
      ImageStats::ReportTimes(work->cost, "perc_processing", report);
      ImageStats::ReportTimes(work->finish, "perc_finish", report);
      report["perc_payload_invalid"] = work->invalid;
      report["perc_result"] = work->result;
      // Diagnostic only. The 1 ms control deadline remains the primary gate.
      report["perc_finish_late"] = work->late;
      ok &= work->invalid == 0 && work->cost.size() == result.received;
    }
    // Reader lifetime counts include full-size probes, unlike FrameLedger.
    if (const auto& stats = receivers[i]->stats) {
      const auto p = streams[i].name + "_";
      report[p + "raw_handoffs"] = stats->raw_handoffs.load();
      report[p + "raw_handoff_bytes"] = stats->raw_handoff_bytes.load();
      report[p + "raw_buffer_reuses"] = stats->raw_buffer_reuses.load();
      report[p + "raw_payload_allocations"] = stats->raw_payload_allocations.load();
      report[p + "delivery_received"] = stats->received.load();
      report[p + "delivery_expired"] = stats->expired.load();
      report[p + "delivery_overflow"] = stats->overflow.load();
      report[p + "delivery_oversize"] = stats->oversize.load();
      report[p + "delivery_cancelled"] = stats->cancelled.load();
      report[p + "delivery_exceptions"] = stats->exceptions.load();
      report[p + "delivery_peak_pending"] = stats->peak_pending.load();
      report[p + "delivery_max_queue_ns"] = stats->max_queue_ns.load();
      report[p + "delivery_max_callback_ns"] = stats->max_callback_ns.load();
    }
    // Only control has a latency budget. Completeness is mandatory for all.
    ok &= result.ok(i == 0 ? opt.max_ctrl_late : result.received);
  }
  if (!window.started) {
    report["error"] = "Timed out waiting for probe ACK or first data";
    std::cerr << report["error"].get<std::string>() << '\n';
  }
  ok &= SaveControlTrace(opt, run, receivers.front()->rows, report);
  report["ok"] = ok;
  std::cout << report.dump() << std::endl;
  return ok ? 0 : 1;
}

// One sender per stream. Reuse the telemetry payload and start each stream
// from the same absolute epoch; a delayed tick never shifts later deadlines.
struct Sender {
  Sender(const Stream& stream, const Options& opt)
      : spec(stream),
        counts{opt.duration_sec * stream.hz},
        spin_ns(spec.name == "ctrl" ? opt.ctrl_spin_us * 1000 : 0),
        phase_ns(spec.name == "perc" ? opt.perc_phase_us * 1000 : 0),
        rows(spec.name == "ctrl" && opt.Trace() ? counts.planned : 0),
        writer(MakeAttr("bench_" + spec.name + "_pub", spec.channel)) {
    if (!spec.loan) payload.message.resize(spec.bytes, 'C');
    if (spec.name == "perc" && opt.perc_workload == "image") {
      work = std::make_unique<ImageStats>(counts.planned, spec.bytes);
    }
  }

  bool Send(Frame frame, TxCounts* stats, TxTrace* row = nullptr) {
    ++stats->attempted;
    bool ok;
    if (spec.loan) {
      auto buf = writer.LoanRaw(spec.bytes);
      if (!buf.valid() || !buf.is_zero_copy() || buf.size() < spec.bytes) {
        if (row) row->loan_ns = NowNs();
        ++stats->loan_failed;
        return false;
      }
      frame.after_loan_ns = NowNs();
      if (row) row->loan_ns = frame.after_loan_ns;
      std::memcpy(buf.data(), &frame, sizeof(frame));
      if (work) {
        work->image.Fill(buf.data(), frame.sequence);
        if (frame.sequence) work->cost.push_back(NowNs() - frame.after_loan_ns);
      } else {
        buf.data()[spec.bytes - 1] = 0x55;
      }
      ok = writer.WriteLoaned(std::move(buf));
      if (row) {
        row->send_ns = NowNs();
        row->sent = ok;
      }
    } else {
      frame.after_loan_ns = frame.start_ns;
      std::memcpy(payload.message.data(), &frame, sizeof(frame));
      ok = writer.Write(payload);
    }
    if (!ok) ++stats->write_failed;
    return ok;
  }

  void Run(uint64_t run, int64_t epoch, bool skip) {
    epoch += phase_ns;
    stream_epoch_ns = epoch;
    for (int i = 0; i < counts.planned; ++i) {
      const int64_t planned = epoch + i * kSecond / spec.hz;
      const int64_t sleep_until = planned - spin_ns;
      const timespec ts{static_cast<time_t>(sleep_until / kSecond),
                        static_cast<long>(sleep_until % kSecond)};
      auto* row = rows.empty() ? nullptr : &rows[i];
      if (row) {
        row->planned_ns = planned;
        row->sleep_until_ns = sleep_until;
        row->before_ns = NowNs();
      }
      int rc;
      do {
        rc = clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &ts, nullptr);
      } while (rc == EINTR);
      int64_t start = NowNs();
      if (spin_ns && !rc) {
        while (start < planned) start = NowNs();
      }
      if (row) {
        row->wake_ns = start;
        row->rc = rc;
        row->pub_cpu = sched_getcpu();
        row->pub_tid = static_cast<int>(::syscall(SYS_gettid));
      }
      if (rc || (skip && start >= epoch + (i + 1) * kSecond / spec.hz)) {
        ++counts.skipped;
        continue;
      }
      Send({run, static_cast<uint64_t>(i + 1), planned, start, 0}, &counts,
           row);
    }
  }

  Stream spec;
  TxCounts counts;
  const int64_t spin_ns;
  const int64_t phase_ns;
  int64_t stream_epoch_ns = 0;
  std::unique_ptr<ImageStats> work;
  std::vector<TxTrace> rows;
  Writer writer;
  RawMessage payload;
};

int Publish(const Options& opt, HybridTransportRouter* router, Json& report) {
  const int64_t init = NowNs();
  const uint64_t run = static_cast<uint64_t>(init);
  std::vector<std::unique_ptr<Sender>> senders;
  for (const auto& s : opt.Streams()) {
    auto sender = std::make_unique<Sender>(s, opt);
    if (!sender->writer.Init() ||
        (s.loan && !sender->writer.PrepareLoan(s.bytes))) {
      return Fail(report, "Cannot prepare native writer for " + s.channel);
    }
    senders.push_back(std::move(sender));
  }
  const int64_t prepared = NowNs();
  auto ready = std::make_shared<std::atomic<bool>>(false);
  auto ack = router->SubscribeScoped(
      kAckChannel,
      [ready, run](const void* data, size_t size, const MessageInfo&) {
        uint64_t echoed;
        if (!data || size != sizeof(echoed)) return;
        std::memcpy(&echoed, data, sizeof(echoed));
        if (echoed == run) ready->store(true);
      });
  if (!ack) return Fail(report, "Cannot subscribe to the readiness ACK");

  // Configure the actual control sender before probing. Never promote the
  // main thread (or implicitly pass its affinity/policy to other streams).
  std::vector<std::thread> workers;
  std::unique_ptr<TimerReference> timer;
  if (opt.timer_cpu >= 0) {
    timer = std::make_unique<TimerReference>(opt.duration_sec * 1000);
  }
  std::thread timer_thread;
  std::latch configured(1), start(1), armed(1);
  int config_error = 0;
  int64_t epoch = 0;
  if (opt.ctrl_pub.Enabled()) {
    workers.emplace_back([&] {
      config_error = opt.ctrl_pub.ApplyToCurrent();
      configured.count_down();
      if (config_error) return;
      start.wait();
      if (epoch) senders.front()->Run(run, epoch, opt.skip_overdue);
    });
    configured.wait();
    report["ctrl_pub_errno"] = config_error;
    if (config_error) {
      workers.front().join();
      router->UnsubscribeScoped(ack);
      report["ctrl_pub_thread"] = "failed";
      return Fail(report,
                  std::string("Control publisher thread setup failed: ") +
                      std::strerror(config_error));
    }
    report["ctrl_pub_thread"] = "applied";
  }

  if (timer) {
    // A separate ordinary-priority timer starts from the control epoch. Its
    // misses are counted independently and never used to excuse a late frame.
    int timer_error = 0;
    timer_thread = std::thread([&] {
      pthread_setname_np(pthread_self(), "cyber-clock");
      timer_error =
          apollo::cyber::benchmark::timer_reference_detail::UseNormalSchedule();
      if (!timer_error) {
        timer_error = ThreadSettings{opt.timer_cpu, 0}.ApplyToCurrent();
      }
      const bool active = timer_error == 0;
      armed.count_down();
      if (!active) return;
      start.wait();
      if (epoch) timer->Run(epoch);
    });
    armed.wait();
    if (timer_error) {
      start.count_down();
      for (auto& worker : workers) worker.join();
      timer_thread.join();
      router->UnsubscribeScoped(ack);
      report["timer_errno"] = timer_error;
      return Fail(report, "Cannot configure the timer reference");
    }
  }

  TxCounts probes;
  const auto deadline = opt.startup_ns + opt.timeout_ms * 1000000LL;
  while (!ready->load() && NowNs() < deadline) {
    for (auto& s : senders) {
      const auto now = NowNs();
      s->Send({run, 0, now, now, 0}, &probes);
    }
    for (int i = 0; i < 20 && !ready->load(); ++i) {
      std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
  }
  const auto ready_at = NowNs();
  router->UnsubscribeScoped(ack);
  bool ok = ready->load() && ready_at <= deadline;
  report.update({{"run", run},
                 {"ready", ok},
                 {"backend_us", (init - opt.startup_ns) / 1000.0},
                 {"prepare_us", (prepared - init) / 1000.0},
                 {"handshake_us", (ready_at - prepared) / 1000.0},
                 {"ready_us", (ready_at - opt.startup_ns) / 1000.0},
                 {"probes", probes.attempted},
                 {"probe_loan_failed", probes.loan_failed},
                 {"probe_write_failed", probes.write_failed},
                 {"overrun", opt.skip_overdue ? "skip" : "catch-up"}});
  if (ok) epoch = NowNs() + 10'000'000LL;
  // A zero epoch cancels the configured sender on a handshake timeout.
  if (opt.ctrl_pub.Enabled() || timer) start.count_down();
  if (ok) {
    for (size_t i = workers.size(); i < senders.size(); ++i) {
      workers.emplace_back(&Sender::Run, senders[i].get(), run, epoch,
                           opt.skip_overdue);
    }
  } else {
    report["error"] = "Timed out waiting for a matching all-stream ACK";
    std::cerr << report["error"].get<std::string>() << '\n';
  }
  for (auto& worker : workers) worker.join();
  if (timer_thread.joinable()) {
    timer_thread.join();
    const bool saved = timer->Save(opt.trace_prefix + ".timer.csv", run);
    report["timer_ok"] = saved && timer->ok();
    report["timer_rows"] = saved ? opt.duration_sec * 1000 : 0;
    report["timer_missed"] = timer->missed();
    if (epoch && (!saved || !timer->ok())) {
      report["error"] = "Timer reference collection failed";
      ok = false;
    }
  }
  for (auto& sender : senders) {
    const auto p = sender->spec.name + "_";
    const auto& stats = sender->counts;
    report[p + "epoch_ns"] = sender->stream_epoch_ns;
    report[p + "expected"] = stats.planned;
    report[p + "attempted"] = stats.attempted;
    report[p + "loan_failed"] = stats.loan_failed;
    report[p + "write_failed"] = stats.write_failed;
    report[p + "skipped"] = stats.skipped;
    report[p + "sent"] = stats.sent();
    if (sender->work) {
      ImageStats::ReportTimes(sender->work->cost, "perc_fill", report);
      ok &= sender->work->cost.size() ==
            static_cast<size_t>(stats.attempted - stats.loan_failed);
    }
    ok &= stats.ok();
    sender->writer.Shutdown();
  }
  ok &= SaveControlTrace(opt, run, senders.front()->rows, report);
  report["ok"] = ok;
  std::cout << report.dump() << std::endl;
  return ok ? 0 : 1;
}

}  // namespace

int main(int argc, char** argv) {
  Options opt;
  auto& role = opt.role;
  auto& mode = opt.mode;
  std::string iox_plugin;
  std::string zenoh_plugin;
  auto& spin_us = opt.spin_us;
  int zenoh_port = 7449;
  auto& sub_mode = opt.sub_mode;
  auto invalid = [&](const std::string& error) {
    auto report = opt.InitialReport();
    return Fail(report, error, 2);
  };

  for (int i = 1; i < argc; ++i) {
    std::string arg(argv[i]);
    auto eq = arg.find('=');
    if (eq == std::string::npos) {
      return invalid("Expected --key=value, got " + arg);
    }
    std::string k = arg.substr(0, eq);
    std::string v = arg.substr(eq + 1);
    if (k == "--role") {
      role = v;
    } else if (k == "--mode") {
      mode = v;
    } else if (k == "--iox-plugin") {
      iox_plugin = v;
    } else if (k == "--zenoh-plugin") {
      zenoh_plugin = v;
    } else if (k == "--duration-sec") {
      if (!ParseIntInRange(v, 1, 3600, &opt.duration_sec)) {
        return invalid("Invalid --duration-sec (expected 1..3600): " + v);
      }
    } else if (k == "--max-ctrl-late") {
      if (!ParseIntInRange(v, 0, 3600000, &opt.max_ctrl_late)) {
        return invalid("Invalid --max-ctrl-late (expected 0..3600000): " + v);
      }
    } else if (k == "--ready-timeout-ms") {
      if (!ParseIntInRange(v, 1, 60000, &opt.timeout_ms)) {
        return invalid("Invalid --ready-timeout-ms (expected 1..60000): " + v);
      }
    } else if (k == "--overrun") {
      if (v != "skip" && v != "catch-up") {
        return invalid("Invalid --overrun (expected skip|catch-up): " + v);
      }
      opt.skip_overdue = v == "skip";
    } else if (k == "--spin-us") {
      if (!ParseIntInRange(v, 0, 5000, &spin_us)) {
        return invalid("Invalid --spin-us (expected 0..5000): " + v);
      }
    } else if (k == "--zenoh-port") {
      if (!ParseIntInRange(v, 1024, 65535, &zenoh_port)) {
        return invalid("Invalid --zenoh-port (expected 1024..65535): " + v);
      }
    } else if (k == "--sub-mode") {
      sub_mode = v;
    } else if (k == "--trace-prefix") {
      if (v.empty()) return invalid("Empty --trace-prefix");
      opt.trace_prefix = v;
    } else if (k == "--timer-cpu") {
      if (!ParseIntInRange(v, 0, CPU_SETSIZE - 1, &opt.timer_cpu)) {
        return invalid("Invalid timer CPU: " + v);
      }
    } else if (k == "--perc-bytes") {
      if (!ParseIntInRange(v, 4096, 4194304, &opt.perc_bytes)) {
        return invalid("Invalid perception size: " + v);
      }
    } else if (k == "--perc-phase-us") {
      if (!ParseIntInRange(v, 0, 33332, &opt.perc_phase_us)) {
        return invalid("Invalid perception phase: " + v);
      }
    } else if (k == "--perc-workload") {
      if (v != "marker" && v != "image") {
        return invalid("Invalid perception workload: " + v);
      }
      opt.perc_workload = v;
    } else if (k == "--ctrl-delivery") {
      if (v != "default" && v != "dedicated") {
        return invalid(
            "Invalid --ctrl-delivery (expected default|dedicated): " + v);
      }
      opt.ctrl_delivery = v;
    } else if (k == "--ctrl-spin-us") {
      if (!ParseIntInRange(v, 0, 300, &opt.ctrl_spin_us)) {
        return invalid("Invalid --ctrl-spin-us (expected 0..300): " + v);
      }
    } else if (k == "--ctrl-pub-cpu" || k == "--ctrl-pub-fifo" ||
               k == "--ctrl-rx-cpu" || k == "--ctrl-rx-fifo" ||
               k == "--ctrl-worker-cpu" || k == "--ctrl-worker-fifo") {
      auto& thread = k.starts_with("--ctrl-pub-")  ? opt.ctrl_pub
                     : k.starts_with("--ctrl-rx-") ? opt.ctrl_rx
                                                   : opt.ctrl_worker;
      const bool cpu = k.ends_with("-cpu");
      const int max = cpu ? CPU_SETSIZE - 1 : 99;
      if (!ParseIntInRange(v, cpu ? -1 : 0, max,
                           cpu ? &thread.cpu : &thread.fifo_priority)) {
        return invalid("Invalid " + k +
                       (cpu ? " (expected -1.." : " (expected 0..") +
                       std::to_string(max) + "): " + v);
      }
    } else {
      return invalid("Unknown argument: " + k);
    }
  }

  if (role != "sub" && role != "pub") {
    return invalid("Invalid --role (expected sub|pub): " + role);
  }
  if (mode != "solo" && mode != "mixed") {
    return invalid("Invalid --mode (expected solo|mixed): " + mode);
  }
  if (sub_mode != "zc" && sub_mode != "reader") {
    return invalid("Invalid --sub-mode (expected zc|reader): " + sub_mode);
  }
  if (const auto error = opt.ValidateControl(); !error.empty()) {
    return invalid(error);
  }
  auto report = opt.InitialReport();

  auto* reg = apollo::cyber::transport::TransportRegistry::Instance();
  std::string iname, zname;
  if (iox_plugin.empty() || !reg->LoadPlugin(iox_plugin, &iname)) {
    return Fail(report, "Failed to load iceoryx2 plugin: " + iox_plugin);
  }
  auto iox = reg->GetBackend("iceoryx2");
  std::string iox_cfg = "shm_hint=65536;buffer_size=32;wait_ms=1;spin_us=" +
                        std::to_string(spin_us);
  if (opt.ctrl_rx.Enabled()) {
    iox_cfg += ";rx_thread=ctrl/bench_cmd," + std::to_string(opt.ctrl_rx.cpu) +
               "," + std::to_string(opt.ctrl_rx.fifo_priority);
  }
  if (!apollo::cyber::transport::InitTransportBackend(iox, iox_cfg)) {
    if (opt.ctrl_rx.Enabled()) report["ctrl_rx_thread"] = "init_failed";
    return Fail(report, "Failed to init iceoryx2");
  }

  if (mode == "mixed") {
    if (zenoh_plugin.empty() || !reg->LoadPlugin(zenoh_plugin, &zname)) {
      return Fail(report, "Failed to load zenoh plugin: " + zenoh_plugin);
    }
    auto zen = reg->GetBackend("zenoh");
    const std::string endpoint = "tcp/127.0.0.1:" + std::to_string(zenoh_port);
    const std::string zen_cfg =
        (role == "sub") ? ("mode=peer;multicast=0;shm=0;listen=" + endpoint)
                        : ("mode=peer;multicast=0;shm=0;connect=" + endpoint);
    if (!zen || !zen->Init(zen_cfg)) {
      return Fail(report, "Failed to init zenoh");
    }
  }

  auto* router = apollo::cyber::transport::HybridTransportRouter::Global();
  // Resolve environment once before fixing the workload's routes. A later
  // Reader/Writer initialization must not replace them underneath the test.
  if (!router->LoadFromEnv()) return Fail(report, "Invalid transport environment");
  router->ClearRoutes();
  router->AddRoute("/ctrl/", "iceoryx2");
  router->AddRoute("/perception/", "iceoryx2");
  if (mode == "mixed") {
    router->AddRoute("/cloud/", "zenoh");
  }

  for (const auto& s : opt.Streams()) {
    const auto backend = router->ResolveBackend(s.channel);
    if (!backend || backend != (s.name == "cloud" ? reg->GetBackend(zname) : iox)) {
      return Fail(report, "Unexpected route for " + s.channel);
    }
  }
  const int rc = role == "sub" ? Subscribe(opt, router, report)
                               : Publish(opt, router, report);
  reg->UnloadAllPlugins();
  return rc;
}
