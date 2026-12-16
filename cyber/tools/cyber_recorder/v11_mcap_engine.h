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

#ifndef CYBER_TOOLS_CYBER_RECORDER_V11_MCAP_ENGINE_H_
#define CYBER_TOOLS_CYBER_RECORDER_V11_MCAP_ENGINE_H_

#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <csignal>
#include <cstdint>
#include <deque>
#include <limits>
#include <map>
#include <memory>
#include <mutex>
#include <queue>
#include <set>
#include <string>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

#include "cyber/record/mcap_reader.h"
#include "cyber/record/mcap_writer.h"
#include "cyber/service_discovery/zenoh_topology_beacon.h"
#include "cyber/time/v11_clock_sync.h"
#include "cyber/transport/backend/transport_backend.h"

namespace apollo {
namespace cyber {
namespace record {

namespace v11_detail {

inline uint64_t NowSystemNs() {
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::nanoseconds>(
          std::chrono::system_clock::now().time_since_epoch())
          .count());
}

inline uint64_t NowMonoNs() {
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::nanoseconds>(
          std::chrono::steady_clock::now().time_since_epoch())
          .count());
}

inline uint64_t SaturatingAdd(uint64_t a, uint64_t b) noexcept {
  return (a > std::numeric_limits<uint64_t>::max() - b)
             ? std::numeric_limits<uint64_t>::max()
             : (a + b);
}

inline bool DoubleSecondsToNs(double seconds, uint64_t* out_ns) noexcept {
  if (!std::isfinite(seconds) || seconds < 0.0) return false;
  constexpr double kMaxSeconds = 1e9;  // ~31.7 years, safely fits uint64_t ns
  if (seconds > kMaxSeconds) return false;
  *out_ns = static_cast<uint64_t>(seconds * 1e9);
  return true;
}

inline bool IsInternalControlTopic(const std::string& topic) {
  return topic.rfind("/cyber/topology/", 0) == 0 ||
         topic.rfind("/cyber/lifecycle/", 0) == 0 ||
         topic.rfind("/cyber/health/", 0) == 0;
}

}  // namespace v11_detail

struct V11McapRecordOptions {
  std::string output_path;
  McapCompression compression = McapCompression::kZstd;
  std::size_t chunk_size_bytes = 4 * 1024 * 1024;
  bool record_all = false;
  std::vector<std::string> white_channels;
  std::vector<std::string> black_channels;
  std::size_t max_pending_messages = 4096;  // Bounded async disk queue
  std::string pinned_backend;  // Empty = HybridTransportRouter default
  // Optional topic -> Protobuf full message type name (e.g. "apollo.cyber.proto.Chatter").
  // When resolved in DescriptorPool::generated_pool(), V11McapRecorder embeds
  // a Foxglove-compatible FileDescriptorSet schema and sets encoding="protobuf".
  std::map<std::string, std::string> channel_message_types;
};

/**
 * @brief Zero-DDS V11 MCAP Recorder.
 *
 * - Transport callbacks capture ONLY a ref-counted SharedState (never raw
 *   `this`), eliminating use-after-free during Stop()/destruction.
 * - Topology beacon updates enqueue pending channel subscriptions onto the
 *   non-Tokio writer thread so Zenoh subscribe/unsubscribe is never invoked
 *   reentrantly from inside a Zenoh Tokio callback.
 */
class V11McapRecorder {
 public:
  V11McapRecorder() = default;
  ~V11McapRecorder() { (void)Stop(); }

  V11McapRecorder(const V11McapRecorder&) = delete;
  V11McapRecorder& operator=(const V11McapRecorder&) = delete;

  bool Start(const V11McapRecordOptions& opts,
             transport::TransportBackendPtr beacon_backend = nullptr,
             std::string* error = nullptr) {
    std::lock_guard<std::mutex> lk(life_mtx_);
    if (running_.load(std::memory_order_acquire)) {
      if (error) *error = "V11McapRecorder already running";
      return false;
    }
    if (opts.output_path.empty()) {
      if (error) *error = "Output MCAP path is empty";
      return false;
    }
    if (!opts.record_all && opts.white_channels.empty()) {
      if (error) *error = "Must specify record_all or at least one white channel";
      return false;
    }

    transport::TransportBackendPtr pinned_ptr;
    if (!opts.pinned_backend.empty()) {
      pinned_ptr = transport::TransportRegistry::Instance()->GetBackend(
          opts.pinned_backend);
      if (!pinned_ptr) {
        if (error) {
          *error = "Pinned transport backend not found: " + opts.pinned_backend;
        }
        return false;
      }
    }

    if (opts.record_all && opts.white_channels.empty() && !beacon_backend) {
      if (error) {
        *error =
            "record_all without explicit channels requires a topology beacon "
            "backend";
      }
      return false;
    }

    opts_ = opts;
    opts_.max_pending_messages =
        std::clamp<std::size_t>(opts_.max_pending_messages, 64, 65536);
    pinned_backend_ptr_ = std::move(pinned_ptr);
    white_set_.clear();
    white_set_.insert(opts_.white_channels.begin(), opts_.white_channels.end());
    black_set_.clear();
    black_set_.insert(opts_.black_channels.begin(), opts_.black_channels.end());

    McapWriterOptions wopts;
    wopts.compression = opts_.compression;
    wopts.chunk_size_bytes = opts_.chunk_size_bytes;
    wopts.profile = "cyber";
    wopts.library = "CyberRT-V11";
    if (!writer_.Open(opts_.output_path, wopts)) {
      if (error) *error = "Failed to open MCAP output: " + opts_.output_path;
      return false;
    }

    state_ = std::make_shared<SharedState>();
    state_->max_pending_messages = opts_.max_pending_messages;
    state_->alive.store(true, std::memory_order_release);
    running_.store(true, std::memory_order_release);

    recorder_node_name_ =
        "cyber_v11_recorder_" + std::to_string(getpid()) + "_" +
        std::to_string(v11_detail::NowMonoNs() & 0xFFFFFu);

    writer_thread_ = std::thread([this, st = state_]() { WriterLoop(st); });

    // Subscribe immediately to explicitly requested channels.
    for (const auto& ch : opts_.white_channels) {
      if (ChannelAllowed(ch)) {
        EnsureSubscribed(ch, opts_.pinned_backend);
      }
    }

    // Attach to zero-DDS ZenohTopologyBeacon for dynamic channel discovery.
    if (beacon_backend) {
      service_discovery::TopologyNodeSnapshot snap;
      snap.node_name = recorder_node_name_;
      snap.pid = static_cast<int32_t>(getpid());
      auto st = state_;
      const bool beacon_ok = beacon_.Start(
          std::move(beacon_backend), std::move(snap),
          [this, st](const service_discovery::TopologyNodeSnapshot& peer) {
            if (!st->alive.load(std::memory_order_acquire)) return;
            OnPeerTopology(st, peer);
          });
      if (!beacon_ok && opts_.record_all && opts_.white_channels.empty()) {
        // Roll back cleanly so caller never silently records 0 messages.
        if (error) *error = "Failed to start ZenohTopologyBeacon for record_all";
        StopInternal(nullptr);
        return false;
      }
      if (beacon_ok) {
        (void)beacon_.RequestRefresh();
      }
    }

    return true;
  }

  bool Stop(std::string* error = nullptr) {
    std::lock_guard<std::mutex> lk(life_mtx_);
    return StopInternal(error);
  }

  bool RequestDiscoveryRefresh() const { return beacon_.RequestRefresh(); }

  uint64_t recorded_messages() const {
    auto st = state_;
    return st ? st->recorded_messages.load(std::memory_order_acquire) : 0;
  }
  uint64_t dropped_messages() const {
    auto st = state_;
    return st ? st->dropped_messages.load(std::memory_order_acquire) : 0;
  }
  std::size_t subscribed_channel_count() const {
    std::lock_guard<std::mutex> slk(sub_mtx_);
    return sub_handles_.size();
  }

 private:
  struct PendingRecord {
    std::string topic;
    std::string backend;
    uint64_t log_time_ns = 0;
    uint64_t publish_time_ns = 0;
    std::string payload;
  };

  struct SharedState {
    std::atomic<bool> alive{false};
    std::atomic<bool> stop_writer{false};
    std::size_t max_pending_messages = 4096;
    std::mutex queue_mtx;
    std::condition_variable queue_cv;
    std::deque<PendingRecord> queue;
    std::vector<std::pair<std::string, std::string>> pending_subs;
    std::atomic<uint64_t> recorded_messages{0};
    std::atomic<uint64_t> dropped_messages{0};
  };

  bool StopInternal(std::string* error) {
    if (!running_.exchange(false, std::memory_order_acq_rel)) {
      return true;
    }
    auto st = state_;
    if (st) {
      st->alive.store(false, std::memory_order_release);
    }
    // 1. Stop beacon first so no new dynamic subscriptions arrive.
    beacon_.Stop();

    // 2. Wake writer thread to finish any in-flight work and exit.
    if (st) {
      {
        std::lock_guard<std::mutex> qlk(st->queue_mtx);
        st->pending_subs.clear();
        st->stop_writer.store(true, std::memory_order_release);
      }
      st->queue_cv.notify_all();
    }

    // 3. Unsubscribe all channels BEFORE joining writer thread so no new
    //    messages arrive; drain remaining queued records in writer_thread_.
    std::vector<uint64_t> sub_ids;
    {
      std::lock_guard<std::mutex> slk(sub_mtx_);
      sub_ids.reserve(sub_handles_.size());
      for (const auto& kv : sub_handles_) {
        sub_ids.push_back(kv.second);
      }
      sub_handles_.clear();
    }
    auto* router = transport::HybridTransportRouter::Global();
    for (uint64_t id : sub_ids) {
      router->UnsubscribeScoped(id);
    }

    if (writer_thread_.joinable()) {
      writer_thread_.join();
    }

    // Re-check sub_handles_ in case writer_thread_ subscribed just before stop.
    sub_ids.clear();
    {
      std::lock_guard<std::mutex> slk(sub_mtx_);
      for (const auto& kv : sub_handles_) {
        sub_ids.push_back(kv.second);
      }
      sub_handles_.clear();
    }
    for (uint64_t id : sub_ids) {
      router->UnsubscribeScoped(id);
    }

    channel_ids_.clear();
    channel_seqs_.clear();
    pinned_backend_ptr_.reset();
    const bool closed = writer_.Close();
    if (!closed && error) {
      *error = "Failed to finalize MCAP file";
    }
    return closed;
  }

  bool ChannelAllowed(const std::string& ch) const {
    if (ch.empty() || v11_detail::IsInternalControlTopic(ch)) return false;
    if (black_set_.count(ch) > 0) return false;
    if (opts_.record_all) return true;
    return white_set_.count(ch) > 0;
  }

  // Runs on Zenoh Tokio callback thread: NEVER call Zenoh/Router subscribe here!
  void OnPeerTopology(const std::shared_ptr<SharedState>& st,
                      const service_discovery::TopologyNodeSnapshot& snap) {
    if (snap.node_name.empty() || snap.node_name == recorder_node_name_) return;
    std::vector<std::pair<std::string, std::string>> to_add;
    for (const auto& ch : snap.writers) {
      if (!ChannelAllowed(ch)) continue;
      std::string backend = opts_.pinned_backend;
      if (backend.empty()) {
        auto bit = snap.channel_backends.find(ch);
        if (bit != snap.channel_backends.end() && !bit->second.empty()) {
          backend = bit->second;
        }
      }
      to_add.emplace_back(ch, std::move(backend));
    }
    if (to_add.empty()) return;
    {
      std::lock_guard<std::mutex> qlk(st->queue_mtx);
      if (!st->alive.load(std::memory_order_acquire)) return;
      for (auto& p : to_add) {
        st->pending_subs.push_back(std::move(p));
      }
    }
    st->queue_cv.notify_one();
  }

  void EnsureSubscribed(const std::string& channel,
                        const std::string& backend_hint) {
    {
      std::lock_guard<std::mutex> slk(sub_mtx_);
      if (sub_handles_.find(channel) != sub_handles_.end()) return;
    }
    if (!running_.load(std::memory_order_acquire)) return;

    transport::TransportBackendPtr pinned_ptr = pinned_backend_ptr_;
    if (!pinned_ptr && !backend_hint.empty()) {
      pinned_ptr =
          transport::TransportRegistry::Instance()->GetBackend(backend_hint);
    }

    auto st = state_;
    const std::string ch_copy = channel;
    const std::string be_copy =
        pinned_ptr ? pinned_ptr->Name() : backend_hint;
    const uint64_t sub_id =
        transport::HybridTransportRouter::Global()->SubscribeScoped(
            channel,
            [st, ch_copy, be_copy](const void* data, std::size_t size,
                                   const transport::MessageInfo& /*info*/) {
              if (!st->alive.load(std::memory_order_acquire)) return;
              EnqueueSample(st, ch_copy, be_copy, data, size, 0);
            },
            pinned_ptr);
    if (sub_id == 0) return;

    bool should_unsub = false;
    {
      std::lock_guard<std::mutex> slk(sub_mtx_);
      if (!running_.load(std::memory_order_acquire) ||
          sub_handles_.find(channel) != sub_handles_.end()) {
        should_unsub = true;
      } else {
        sub_handles_[channel] = sub_id;
      }
    }
    // Never call UnsubscribeScoped while holding sub_mtx_.
    if (should_unsub) {
      transport::HybridTransportRouter::Global()->UnsubscribeScoped(sub_id);
    }
  }

  static void EnqueueSample(const std::shared_ptr<SharedState>& st,
                            const std::string& topic,
                            const std::string& backend, const void* data,
                            std::size_t size, uint64_t publish_time_ns) {
    const uint64_t now_ns = v11_detail::NowSystemNs();
    PendingRecord rec;
    rec.topic = topic;
    rec.backend = backend;
    rec.log_time_ns = now_ns;
    rec.publish_time_ns = (publish_time_ns != 0) ? publish_time_ns : now_ns;
    if (data != nullptr && size > 0) {
      rec.payload.assign(static_cast<const char*>(data), size);
    }

    {
      std::lock_guard<std::mutex> qlk(st->queue_mtx);
      if (st->queue.size() >= st->max_pending_messages) {
        st->dropped_messages.fetch_add(1, std::memory_order_relaxed);
        return;
      }
      st->queue.push_back(std::move(rec));
    }
    st->queue_cv.notify_one();
  }

  void WriterLoop(std::shared_ptr<SharedState> st) {
    std::deque<PendingRecord> batch;
    std::vector<std::pair<std::string, std::string>> subs_to_add;
    while (true) {
      batch.clear();
      subs_to_add.clear();
      {
        std::unique_lock<std::mutex> qlk(st->queue_mtx);
        st->queue_cv.wait(qlk, [&]() {
          return !st->queue.empty() || !st->pending_subs.empty() ||
                 st->stop_writer.load(std::memory_order_acquire);
        });
        if (st->queue.empty() && st->pending_subs.empty() &&
            st->stop_writer.load(std::memory_order_acquire)) {
          break;
        }
        batch.swap(st->queue);
        subs_to_add.swap(st->pending_subs);
      }

      // Process deferred subscriptions on non-Tokio thread.
      if (running_.load(std::memory_order_acquire)) {
        for (const auto& p : subs_to_add) {
          EnsureSubscribed(p.first, p.second);
        }
      }

      for (auto& rec : batch) {
        uint16_t cid = 0;
        auto it = channel_ids_.find(rec.topic);
        if (it == channel_ids_.end()) {
          std::map<std::string, std::string> meta;
          if (!rec.backend.empty()) meta["backend"] = rec.backend;
          uint16_t sid = 0;
          std::string msg_encoding = "raw";
          auto mt_it = opts_.channel_message_types.find(rec.topic);
          if (mt_it != opts_.channel_message_types.end() &&
              !mt_it->second.empty()) {
            sid = writer_.AddProtobufSchemaByName(mt_it->second);
            if (sid != 0) {
              msg_encoding = "protobuf";
              meta["message_type"] = mt_it->second;
            } else {
              meta["unresolved_message_type"] = mt_it->second;
            }
          }
          cid = writer_.AddChannel(rec.topic, msg_encoding, sid, meta);
          if (cid == 0) {
            st->dropped_messages.fetch_add(1, std::memory_order_relaxed);
            continue;
          }
          channel_ids_[rec.topic] = cid;
        } else {
          cid = it->second;
        }
        const uint32_t seq = ++channel_seqs_[cid];
        if (writer_.WriteMessage(cid, seq, rec.log_time_ns, rec.publish_time_ns,
                                 rec.payload.data(), rec.payload.size())) {
          st->recorded_messages.fetch_add(1, std::memory_order_release);
        } else {
          st->dropped_messages.fetch_add(1, std::memory_order_relaxed);
        }
      }
    }
  }

  V11McapRecordOptions opts_;
  transport::TransportBackendPtr pinned_backend_ptr_;
  std::set<std::string> white_set_;
  std::set<std::string> black_set_;
  std::string recorder_node_name_;

  std::mutex life_mtx_;
  std::atomic<bool> running_{false};
  std::shared_ptr<SharedState> state_;

  mutable std::mutex sub_mtx_;
  std::unordered_map<std::string, uint64_t> sub_handles_;

  std::thread writer_thread_;

  // Owned exclusively by writer_thread_ (and cleared/closed after join).
  McapWriter writer_;
  std::unordered_map<std::string, uint16_t> channel_ids_;
  std::unordered_map<uint16_t, uint32_t> channel_seqs_;

  // Declared LAST so its destructor runs FIRST.
  service_discovery::ZenohTopologyBeacon beacon_;
};

struct V11McapPlayOptions {
  std::vector<std::string> file_paths;
  std::vector<std::string> white_channels;
  std::vector<std::string> black_channels;
  double play_rate = 1.0;
  bool loop = false;
  uint64_t begin_time_ns = 0;
  uint64_t end_time_ns = std::numeric_limits<uint64_t>::max();
  double start_offset_s = 0.0;
  double delay_s = 0.0;
  std::string pinned_backend;
  bool publish_clock = false;
  double clock_hz = 100.0;
  std::string clock_channel = "/clock";
};

/**
 * @brief Zero-DDS V11 MCAP Player.
 *
 * Streams messages via McapStreamReader (with k-way min-heap merge across
 * multiple MCAP files) and publishes directly through HybridTransportRouter
 * with saturating monotonic rate pacing, async-signal-safe stop checking,
 * and optional ZenohTopologyBeacon announcements.
 */
class V11McapPlayer {
 public:
  V11McapPlayer() = default;
  ~V11McapPlayer() {
    RequestStop();
    std::unique_lock<std::mutex> lk(play_mtx_);
    play_cv_.wait(lk, [this]() { return !playing_; });
  }

  V11McapPlayer(const V11McapPlayer&) = delete;
  V11McapPlayer& operator=(const V11McapPlayer&) = delete;

  void RequestStop() { stop_requested_.store(true, std::memory_order_release); }
  void ResetStop() { stop_requested_.store(false, std::memory_order_release); }

  uint64_t played_messages() const {
    return played_messages_.load(std::memory_order_acquire);
  }
  uint64_t clock_ticks_published() const {
    return clock_ticks_published_.load(std::memory_order_acquire);
  }

  bool Play(const V11McapPlayOptions& opts,
            transport::TransportBackendPtr beacon_backend = nullptr,
            std::string* error = nullptr,
            const volatile sig_atomic_t* external_stop = nullptr) {
    {
      std::lock_guard<std::mutex> lk(play_mtx_);
      if (playing_) {
        if (error) *error = "V11McapPlayer already playing";
        return false;
      }
      playing_ = true;
    }
    struct PlayGuard {
      V11McapPlayer* self;
      ~PlayGuard() {
        std::lock_guard<std::mutex> lk(self->play_mtx_);
        self->playing_ = false;
        self->play_cv_.notify_all();
      }
    } guard{this};

    if (opts.file_paths.empty()) {
      if (error) *error = "No MCAP files provided to V11McapPlayer";
      return false;
    }
    if (!std::isfinite(opts.play_rate) || opts.play_rate <= 0.0 ||
        opts.play_rate > 1e6) {
      if (error) *error = "Playback rate must be finite and in (0, 1e6]";
      return false;
    }
    if (opts.publish_clock) {
      if (!std::isfinite(opts.clock_hz) || opts.clock_hz < kMinClockPublishHz ||
          opts.clock_hz > kMaxClockPublishHz) {
        if (error) *error = "clock_hz must be finite and in [0.01, 10000]";
        return false;
      }
      if (opts.clock_channel.empty()) {
        if (error) *error = "clock_channel must not be empty";
        return false;
      }
    }
    uint64_t delay_ns = 0;
    if (!v11_detail::DoubleSecondsToNs(opts.delay_s, &delay_ns)) {
      if (error) *error = "Invalid delay_s value";
      return false;
    }
    uint64_t start_offset_ns = 0;
    if (!v11_detail::DoubleSecondsToNs(opts.start_offset_s, &start_offset_ns)) {
      if (error) *error = "Invalid start_offset_s value";
      return false;
    }

    transport::TransportBackendPtr pinned_ptr;
    if (!opts.pinned_backend.empty()) {
      pinned_ptr = transport::TransportRegistry::Instance()->GetBackend(
          opts.pinned_backend);
      if (!pinned_ptr) {
        if (error) {
          *error = "Pinned transport backend not found: " + opts.pinned_backend;
        }
        return false;
      }
    }

    played_messages_.store(0, std::memory_order_relaxed);
    clock_ticks_published_.store(0, std::memory_order_relaxed);

    auto should_stop = [this, external_stop]() -> bool {
      return stop_requested_.load(std::memory_order_acquire) ||
             (external_stop != nullptr && *external_stop != 0);
    };

    if (delay_ns > 0) {
      SleepInterruptibleNs(delay_ns, external_stop);
      if (should_stop()) return true;
    }

    McapReadOptions ropts;
    ropts.begin_time_ns = opts.begin_time_ns;
    ropts.end_time_ns = opts.end_time_ns;
    ropts.include_topics.insert(opts.white_channels.begin(),
                                opts.white_channels.end());
    ropts.exclude_topics.insert(opts.black_channels.begin(),
                                opts.black_channels.end());
    if (opts.publish_clock) {
      ropts.exclude_topics.insert(opts.clock_channel);
    }

    auto topic_allowed = [&](const std::string& topic) -> bool {
      if (topic.empty()) return false;
      if (ropts.exclude_topics.count(topic) > 0) return false;
      if (!ropts.include_topics.empty() &&
          ropts.include_topics.count(topic) == 0) {
        return false;
      }
      return true;
    };

    // Open all readers once and keep them alive across probe/play/loop.
    std::vector<std::unique_ptr<McapStreamReader>> readers;
    readers.reserve(opts.file_paths.size());
    std::set<std::string> announced_topics;
    uint64_t global_first_time = std::numeric_limits<uint64_t>::max();

    for (const auto& path : opts.file_paths) {
      auto r = std::make_unique<McapStreamReader>();
      if (!r->Open(path, ropts, error)) return false;
      if (r->statistics().message_start_time != 0) {
        global_first_time =
            std::min(global_first_time, r->statistics().message_start_time);
      }
      for (const auto& kv : r->channels()) {
        if (topic_allowed(kv.second.topic)) {
          announced_topics.insert(kv.second.topic);
        }
      }
      readers.push_back(std::move(r));
    }

    uint64_t effective_begin_ns = ropts.begin_time_ns;
    if (start_offset_ns > 0) {
      if (global_first_time == std::numeric_limits<uint64_t>::max()) {
        // Fallback when Statistics record is absent: peek first message time.
        for (auto& r : readers) {
          McapMessage peek_msg;
          std::string peek_topic;
          std::string peek_err;
          if (r->ReadNextMessage(&peek_msg, &peek_topic, &peek_err)) {
            global_first_time = std::min(global_first_time, peek_msg.log_time);
          }
          (void)r->Reset();
        }
      }
      if (global_first_time != std::numeric_limits<uint64_t>::max()) {
        effective_begin_ns = std::max(
            effective_begin_ns,
            v11_detail::SaturatingAdd(global_first_time, start_offset_ns));
      }
    }

    auto* router = transport::HybridTransportRouter::Global();
    std::unique_ptr<ClockPublisher> clock_pub;
    uint64_t clock_period_ns = 10000000ULL;
    if (opts.publish_clock) {
      clock_pub = std::make_unique<ClockPublisher>();
      ClockPublisherConfig ccfg;
      ccfg.channel = opts.clock_channel;
      static std::atomic<uint64_t> player_clock_seq{0};
      ccfg.source_name =
          "cyber_v11_player_" + std::to_string(getpid()) + "_" +
          std::to_string(player_clock_seq.fetch_add(1, std::memory_order_relaxed));
      ccfg.rate_scale = opts.play_rate;
      ccfg.use_sim_flag = true;
      ccfg.backend = pinned_ptr;
      if (!clock_pub->Init(ccfg, error)) return false;
      clock_period_ns = clock_sync_detail::HzToPeriodNs(opts.clock_hz);
      announced_topics.insert(opts.clock_channel);
    }

    service_discovery::ZenohTopologyBeacon beacon;
    if (beacon_backend && !announced_topics.empty()) {
      service_discovery::TopologyNodeSnapshot snap;
      snap.node_name =
          "cyber_v11_player_" + std::to_string(getpid()) + "_" +
          std::to_string(v11_detail::NowMonoNs() & 0xFFFFFu);
      snap.pid = static_cast<int32_t>(getpid());
      snap.writers.assign(announced_topics.begin(), announced_topics.end());
      for (const auto& t : snap.writers) {
        snap.channel_backends[t] = pinned_ptr ? pinned_ptr->Name()
                                              : router->ResolveBackendName(t);
      }
      (void)beacon.Start(std::move(beacon_backend), std::move(snap));
    }

    struct HeapEntry {
      uint64_t log_time = 0;
      std::size_t reader_idx = 0;
      McapMessage msg;
      std::string topic;
    };
    struct HeapCompare {
      bool operator()(const HeapEntry& a, const HeapEntry& b) const {
        if (a.log_time != b.log_time) return a.log_time > b.log_time;
        return a.reader_idx > b.reader_idx;
      }
    };

    bool ok = true;
    bool first_pass = true;
    do {
      if (!first_pass) {
        for (auto& r : readers) {
          if (!r->Reset(error)) {
            ok = false;
            break;
          }
        }
        if (!ok) break;
      }
      first_pass = false;

      std::priority_queue<HeapEntry, std::vector<HeapEntry>, HeapCompare> heap;
      for (std::size_t i = 0; i < readers.size(); ++i) {
        HeapEntry e;
        e.reader_idx = i;
        std::string read_err;
        if (readers[i]->ReadNextMessage(&e.msg, &e.topic, &read_err)) {
          e.log_time = e.msg.log_time;
          heap.push(std::move(e));
        } else if (!read_err.empty()) {
          if (error) *error = std::move(read_err);
          ok = false;
          break;
        }
      }
      if (!ok) break;

      bool have_base = false;
      uint64_t base_log_ns = 0;
      uint64_t base_wall_ns = 0;
      uint64_t last_clock_ns = 0;
      bool have_clock_tick = false;

      while (!should_stop() && !heap.empty()) {
        HeapEntry cur = std::move(const_cast<HeapEntry&>(heap.top()));
        heap.pop();

        // Advance the reader that produced |cur|.
        HeapEntry next;
        next.reader_idx = cur.reader_idx;
        std::string read_err;
        if (readers[cur.reader_idx]->ReadNextMessage(&next.msg, &next.topic,
                                                     &read_err)) {
          next.log_time = next.msg.log_time;
          heap.push(std::move(next));
        } else if (!read_err.empty()) {
          if (error) *error = std::move(read_err);
          ok = false;
          break;
        }

        if (cur.topic.empty() || cur.msg.log_time < effective_begin_ns) {
          continue;
        }

        if (!have_base || cur.msg.log_time < base_log_ns) {
          have_base = true;
          base_log_ns = cur.msg.log_time;
          base_wall_ns = v11_detail::NowMonoNs();
          if (clock_pub) {
            if (clock_pub->Publish(cur.msg.log_time, /*seek_reset=*/true,
                                   /*paused=*/false, opts.play_rate)) {
              clock_ticks_published_.fetch_add(1, std::memory_order_release);
            }
            last_clock_ns = cur.msg.log_time;
            have_clock_tick = true;
          }
        } else if (cur.msg.log_time > base_log_ns) {
          const double delta_log_ns =
              static_cast<double>(cur.msg.log_time - base_log_ns);
          const double scaled_d = delta_log_ns / opts.play_rate;
          constexpr double kMaxWaitNs = 3.6e12;  // Clamp single step to 1 hour
          const uint64_t scaled_ns =
              (!std::isfinite(scaled_d) || scaled_d >= kMaxWaitNs)
                  ? static_cast<uint64_t>(kMaxWaitNs)
                  : static_cast<uint64_t>(scaled_d);
          const uint64_t target_wall_ns =
              v11_detail::SaturatingAdd(base_wall_ns, scaled_ns);
          const uint64_t now_wall_ns = v11_detail::NowMonoNs();
          if (target_wall_ns > now_wall_ns) {
            if (clock_pub) {
              SleepWithClockTicks(target_wall_ns, base_wall_ns, base_log_ns,
                                  cur.msg.log_time, opts.play_rate,
                                  clock_period_ns, clock_pub.get(),
                                  &last_clock_ns, &have_clock_tick,
                                  external_stop);
            } else {
              SleepInterruptibleNs(target_wall_ns - now_wall_ns, external_stop);
            }
          }
        }

        if (should_stop()) break;

        if (clock_pub &&
            (!have_clock_tick || cur.msg.log_time > last_clock_ns)) {
          if (clock_pub->Publish(cur.msg.log_time, /*seek_reset=*/false,
                                 /*paused=*/false, opts.play_rate)) {
            clock_ticks_published_.fetch_add(1, std::memory_order_release);
          }
          last_clock_ns = cur.msg.log_time;
          have_clock_tick = true;
        }

        transport::MessageInfo info;
        info.set_seq_num(cur.msg.sequence);
        if (pinned_ptr) {
          (void)pinned_ptr->Publish(cur.topic, cur.msg.data.data(),
                                    cur.msg.data.size(), info);
        } else {
          (void)router->Publish(cur.topic, cur.msg.data.data(),
                                cur.msg.data.size(), info);
        }
        played_messages_.fetch_add(1, std::memory_order_release);
      }
    } while (ok && opts.loop && !should_stop());

    beacon.Stop();
    return ok;
  }

 private:
  void SleepInterruptibleNs(uint64_t duration_ns,
                            const volatile sig_atomic_t* external_stop) {
    const uint64_t end_ns =
        v11_detail::SaturatingAdd(v11_detail::NowMonoNs(), duration_ns);
    while (!stop_requested_.load(std::memory_order_acquire) &&
           (external_stop == nullptr || *external_stop == 0)) {
      const uint64_t now_ns = v11_detail::NowMonoNs();
      if (now_ns >= end_ns) break;
      const uint64_t rem = end_ns - now_ns;
      const uint64_t step = std::min<uint64_t>(rem, 10000000ULL);  // 10 ms max
      std::this_thread::sleep_for(std::chrono::nanoseconds(step));
    }
  }

  std::mutex play_mtx_;
  std::condition_variable play_cv_;
  bool playing_ = false;
  void SleepWithClockTicks(uint64_t target_wall_ns, uint64_t base_wall_ns,
                           uint64_t base_log_ns, uint64_t max_sim_ns,
                           double play_rate, uint64_t clock_period_ns,
                           ClockPublisher* clock_pub, uint64_t* last_clock_ns,
                           bool* have_clock_tick,
                           const volatile sig_atomic_t* external_stop) {
    const uint64_t slice_ns =
        std::min<uint64_t>(clock_period_ns, 10000000ULL);  // <= 10 ms
    uint64_t next_tick_wall_ns =
        v11_detail::SaturatingAdd(v11_detail::NowMonoNs(), clock_period_ns);
    while (!stop_requested_.load(std::memory_order_acquire) &&
           (external_stop == nullptr || *external_stop == 0)) {
      uint64_t now_ns = v11_detail::NowMonoNs();
      if (now_ns >= target_wall_ns) break;
      if (now_ns >= next_tick_wall_ns) {
        const uint64_t elapsed_wall =
            (now_ns > base_wall_ns) ? (now_ns - base_wall_ns) : 0ULL;
        const uint64_t adv = clock_sync_detail::DoubleToUint64Sat(
            static_cast<double>(elapsed_wall) * play_rate);
        const uint64_t interp_sim_ns =
            std::min(max_sim_ns, v11_detail::SaturatingAdd(base_log_ns, adv));
        if (!*have_clock_tick || interp_sim_ns > *last_clock_ns) {
          if (clock_pub->Publish(interp_sim_ns, /*seek_reset=*/false,
                                 /*paused=*/false, play_rate)) {
            clock_ticks_published_.fetch_add(1, std::memory_order_release);
          }
          *last_clock_ns = interp_sim_ns;
          *have_clock_tick = true;
        }
        if (stop_requested_.load(std::memory_order_acquire) ||
            (external_stop != nullptr && *external_stop != 0)) {
          break;
        }
        now_ns = v11_detail::NowMonoNs();
        if (now_ns >= target_wall_ns) break;
        const uint64_t missed = (now_ns - next_tick_wall_ns) / clock_period_ns;
        next_tick_wall_ns = v11_detail::SaturatingAdd(
            next_tick_wall_ns, (missed + 1ULL) * clock_period_ns);
      }
      const uint64_t rem = target_wall_ns - now_ns;
      const uint64_t to_tick = (next_tick_wall_ns > now_ns)
                                   ? (next_tick_wall_ns - now_ns)
                                   : slice_ns;
      const uint64_t step = std::min({rem, to_tick, slice_ns});
      if (step > 0) {
        std::this_thread::sleep_for(std::chrono::nanoseconds(step));
      }
    }
  }

  std::atomic<bool> stop_requested_{false};
  std::atomic<uint64_t> played_messages_{0};
  std::atomic<uint64_t> clock_ticks_published_{0};
};

}  // namespace record
}  // namespace cyber
}  // namespace apollo

#endif  // CYBER_TOOLS_CYBER_RECORDER_V11_MCAP_ENGINE_H_
