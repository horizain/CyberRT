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

#include <atomic>
#include <cctype>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <deque>
#include <memory>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>
#include <type_traits>
#include <unordered_map>
#include <utility>
#include <vector>

#if defined(__linux__)
#include <sys/syscall.h>
#include <unistd.h>
#endif

#include "cyber/transport/backend/callback_thread.h"
#include "cyber/transport/backend/rx_thread.h"
#include "cyber/transport/backend/thread_settings.h"
#include "cyber/transport/backend/transport_backend.h"

#ifdef CYBER_HAS_ICEORYX2
#include "iox2/iceoryx2.hpp"
#endif

namespace apollo {
namespace cyber {
namespace transport {

namespace {

// Normalize CyberRT channel names (e.g. "/apollo/control") to a clean relative
// key ("apollo/control"), rejecting NUL, control characters, whitespace, or
// lengths exceeding iceoryx2's 255-byte ServiceName limit (accounting for
// "cyber/ps/" or "cyber/ev/" 9-byte prefix).
constexpr size_t kIox2MaxKeyLen = 240;

std::string NormalizeIox2Key(const std::string& channel) {
  std::string out;
  out.reserve(channel.size());
  bool prev_slash = true;
  for (char c : channel) {
    const unsigned char uc = static_cast<unsigned char>(c);
    if (uc < 0x20 || uc == 0x7f || std::isspace(uc)) {
      return "";
    }
    if (c == '/') {
      if (!prev_slash) {
        out.push_back('/');
        prev_slash = true;
      }
    } else {
      out.push_back(c);
      prev_slash = false;
    }
  }
  while (!out.empty() && out.back() == '/') {
    out.pop_back();
  }
  if (out.empty() || out.size() > kIox2MaxKeyLen) {
    return "";
  }
  return out;
}

std::string Trim(const std::string& s) {
  size_t start = 0;
  while (start < s.size() &&
         std::isspace(static_cast<unsigned char>(s[start]))) {
    ++start;
  }
  size_t end = s.size();
  while (end > start &&
         std::isspace(static_cast<unsigned char>(s[end - 1]))) {
    --end;
  }
  return s.substr(start, end - start);
}

using RxThreads = std::unordered_map<std::string, ThreadSettings>;

// Require an exact normalized service key. Never silently trim, collapse or
// overwrite a key: a typo must not change a different channel's worker.
bool ParseRxThreads(const std::string& config, RxThreads* threads) {
  if (config.find("rx_thread") == std::string::npos) return true;
  std::istringstream stream(config);
  std::string token;
  while (std::getline(stream, token, ';')) {
    token = Trim(token);
    if (!token.starts_with("rx_thread")) continue;
    if (!token.starts_with("rx_thread=")) return false;
    const auto first = token.find(',');
    if (first == std::string::npos) return false;
    const auto second = token.find(',', first + 1);
    if (second == std::string::npos) return false;
    constexpr size_t begin = sizeof("rx_thread=") - 1;
    const std::string key = token.substr(begin, first - begin);
    if (key.empty() || key.find_first_of("=|") != std::string::npos ||
        NormalizeIox2Key(key) != key) {
      return false;
    }

    const auto parse = [](std::string_view field, int* value) {
      if (field.empty() || (field.front() == '-' && field != "-1")) {
        return false;
      }
      const auto* end = field.data() + field.size();
      const auto result = std::from_chars(field.data(), end, *value);
      return result.ec == std::errc{} && result.ptr == end;
    };
    const std::string_view fields(token);
    ThreadSettings settings;
    if (!parse(fields.substr(first + 1, second - first - 1), &settings.cpu) ||
        !parse(fields.substr(second + 1), &settings.fifo_priority) ||
        !settings.Valid() || !threads->emplace(key, settings).second) {
      return false;
    }
  }
  return true;
}

#ifdef CYBER_HAS_ICEORYX2
struct CyberIox2Header {
  static constexpr const char* IOX2_TYPE_NAME = "CyberV11MessageInfoHeader";
  uint32_t meta_len = 0;
  uint32_t reserved = 0;
  uint64_t send_time = 0;
  uint8_t meta_bytes[64] = {0};
};

static_assert(std::is_trivially_copyable_v<CyberIox2Header>,
              "CyberIox2Header must be trivially copyable for SHM IPC");
static_assert(std::is_standard_layout_v<CyberIox2Header>,
              "CyberIox2Header must be standard layout for cross-process ABI");
static_assert(sizeof(CyberIox2Header) == 80,
              "CyberIox2Header expected packed 80-byte layout");

bool ParseUnsignedU64(const std::string& s, uint64_t* out) {
  if (s.empty() || s.front() == '-') return false;
  uint64_t val = 0;
  auto res = std::from_chars(s.data(), s.data() + s.size(), val);
  if (res.ec != std::errc() || res.ptr != s.data() + s.size()) return false;
  *out = val;
  return true;
}
#endif

}  // namespace

/**
 * @brief Optional iceoryx2 zero-copy transport backend plugin.
 *
 * Built as a standalone dynamically loadable shared object
 * (`libcyber_transport_iceoryx2.so`) to keep CyberRT core 100% pure C++20.
 * When `iceoryx2-cxx` is available (`CYBER_HAS_ICEORYX2=1`), uses real
 * `ServiceType::Ipc` shared-memory dynamic-slice pub/sub (`BestFit` strategy)
 * with `CyberIox2Header` user headers, copy-on-write callback dispatch, and
 * event-driven `Notifier`/`Listener` wakeup (zero busy-wait).
 */
class Iceoryx2TransportBackend final : public ITransportBackend {
 public:
  struct HandleLifeGuard {
    std::shared_mutex mtx;
    std::atomic<bool> alive{true};
  };

  ~Iceoryx2TransportBackend() override {
    {
      std::unique_lock<std::shared_mutex> glk(handle_life_guard_->mtx);
      handle_life_guard_->alive.store(false, std::memory_order_release);
    }
    Shutdown();
#ifdef CYBER_HAS_ICEORYX2
    ReapRetiredSubscribers();
#endif
  }

  std::string Name() const override { return "iceoryx2"; }

 private:
  std::shared_ptr<HandleLifeGuard> handle_life_guard_ =
      std::make_shared<HandleLifeGuard>();

 public:

#ifdef CYBER_HAS_ICEORYX2
  // Inspect the active instance without taking init_shutdown_mtx_. Shutdown
  // holds that lock while joining callbacks, which may reload their config.
  bool RxConfigMatches(const std::string& config) {
    RxThreads requested;
    if (!ParseRxThreads(config, &requested)) return false;
    std::lock_guard<std::mutex> lk(mtx_);
    return initialized_.load(std::memory_order_acquire) &&
           (config == config_ || (requested.empty() && rx_threads_.empty()));
  }

  bool RxApplied(const std::string& channel, int cpu, int fifo) {
    const auto key = NormalizeIox2Key(channel);
    std::lock_guard<std::mutex> lk(mtx_);
    const auto rule = rx_threads_.find(key);
    const auto sub = subscribers_.find(key);
    if (rule == rx_threads_.end() || rule->second.cpu != cpu ||
        rule->second.fifo_priority != fifo || sub == subscribers_.end() ||
        sub->second->stop.load(std::memory_order_acquire) ||
        sub->second->startup.load(std::memory_order_acquire) != 0) {
      return false;
    }
#if defined(__linux__)
    const auto tid = sub->second->rx_tid;
    if (tid <= 0) return false;
    if (cpu >= 0) {
      cpu_set_t mask{};
      if (cpu >= CPU_SETSIZE ||
          sched_getaffinity(tid, sizeof(mask), &mask) != 0 ||
          CPU_COUNT(&mask) != 1 || !CPU_ISSET(cpu, &mask)) {
        return false;
      }
    }
    if (fifo > 0) {
      sched_param params{};
      if (sched_getscheduler(tid) != SCHED_FIFO ||
          sched_getparam(tid, &params) != 0 || params.sched_priority != fifo) {
        return false;
      }
    }
    return true;
#else
    return false;
#endif
  }

  bool Init(const std::string& config) override {
    std::lock_guard<std::mutex> is_lk(init_shutdown_mtx_);
    std::lock_guard<std::mutex> lk(mtx_);
    RxThreads requested;
    if (!ParseRxThreads(config, &requested)) return false;
    if (initialized_.load(std::memory_order_acquire)) {
      // Live workers cannot be reconfigured by another Init().
      return config == config_ || (requested.empty() && rx_threads_.empty());
    }

    // Sensible defaults that avoid /dev/shm OOM even under 4 MiB LiDAR streams.
    initial_slice_hint_ = 4096;
    buffer_size_ = 8;
    max_pubs_ = 4;
    max_subs_ = 4;
    wait_ms_ = 5;
    spin_us_ = 0;
    reliable_timeout_ms_ = 200;

    std::string normalized = Trim(config);
    std::stringstream ss(normalized);
    std::string token;
    while (std::getline(ss, token, ';')) {
      token = Trim(token);
      const auto eq = token.find('=');
      if (eq == std::string::npos) continue;
      const std::string k = Trim(token.substr(0, eq));
      const std::string v = Trim(token.substr(eq + 1));
      uint64_t parsed = 0;
      if (!ParseUnsignedU64(v, &parsed)) continue;
      if (k == "initial_slice" || k == "shm_hint") {
        initial_slice_hint_ =
            std::max<uint64_t>(64, std::min<uint64_t>(64ULL << 20, parsed));
      } else if (k == "buffer_size") {
        buffer_size_ = static_cast<size_t>(
            std::max<uint64_t>(2, std::min<uint64_t>(64, parsed)));
      } else if (k == "max_pubs") {
        max_pubs_ = static_cast<size_t>(
            std::max<uint64_t>(1, std::min<uint64_t>(32, parsed)));
      } else if (k == "max_subs") {
        max_subs_ = static_cast<size_t>(
            std::max<uint64_t>(1, std::min<uint64_t>(32, parsed)));
      } else if (k == "wait_ms") {
        wait_ms_ = std::max<uint64_t>(1, std::min<uint64_t>(1000, parsed));
      } else if (k == "spin_us") {
        spin_us_ = std::min<uint64_t>(5000, parsed);
      } else if (k == "reliable_timeout_ms") {
        reliable_timeout_ms_ =
            std::max<uint64_t>(1, std::min<uint64_t>(30000, parsed));
      }
    }

    iox2::set_log_level(iox2::LogLevel::Warn);
    auto node_res =
        iox2::NodeBuilder()
            .signal_handling_mode(iox2::SignalHandlingMode::Disabled)
            .create<iox2::ServiceType::Ipc>();
    if (!node_res.has_value()) {
      return false;
    }
    node_ = std::make_shared<iox2::Node<iox2::ServiceType::Ipc>>(
        std::move(node_res.value()));
    config_ = config;
    rx_threads_ = std::move(requested);
    lifecycle_epoch_.fetch_add(1, std::memory_order_acq_rel);
    initialized_.store(true, std::memory_order_release);
    return true;
  }

  void Shutdown() override {
    std::lock_guard<std::mutex> is_lk(init_shutdown_mtx_);
    std::unordered_map<std::string, std::shared_ptr<PubEntry>> pubs;
    std::unordered_map<std::string, std::shared_ptr<SubEntry>> subs;
    {
      std::lock_guard<std::mutex> lk(mtx_);
      if (!initialized_.exchange(false, std::memory_order_acq_rel)) {
        return;
      }
      lifecycle_epoch_.fetch_add(1, std::memory_order_acq_rel);
      pubs.swap(publishers_);
      channel_qos_.clear();
      pub_qos_refs_.clear();
      {
        std::lock_guard<std::mutex> llk(latch_mtx_);
        latch_caches_.clear();
        active_latch_count_.store(0, std::memory_order_release);
      }
      subs.swap(subscribers_);
    }

    for (auto& kv : subs) {
      StopSubscriberEntry(kv.second);
    }
    subs.clear();
    ReapRetiredSubscribers();

    // Wait for all in-flight Publish() calls before dropping ports and node_.
    {
      std::unique_lock<std::shared_mutex> life_lk(lifecycle_mtx_);
      pubs.clear();
      std::lock_guard<std::mutex> lk(mtx_);
      node_.reset();
    }
  }

  bool Publish(const std::string& channel, const void* data, size_t size,
               const MessageInfo& info) override {
    if (!initialized_.load(std::memory_order_acquire) || channel.empty()) {
      return false;
    }
    if (size > 0 && data == nullptr) {
      return false;
    }
    const std::string key = NormalizeIox2Key(channel);
    if (key.empty()) {
      return false;
    }

    std::shared_lock<std::shared_mutex> life_lk(lifecycle_mtx_);
    if (!initialized_.load(std::memory_order_acquire)) {
      return false;
    }

    std::shared_ptr<PubEntry> entry;
    {
      std::lock_guard<std::mutex> lk(mtx_);
      if (!initialized_.load(std::memory_order_acquire) || !node_) {
        return false;
      }
      auto it = publishers_.find(key);
      if (it != publishers_.end()) {
        entry = it->second;
      } else {
        entry = CreatePublisherEntryLocked(key, static_cast<uint64_t>(size));
        if (!entry) {
          return false;
        }
        publishers_.emplace(key, entry);
      }
    }

    std::lock_guard<std::mutex> pub_lk(entry->mtx);
    // Guard against upstream iceoryx2-cxx 0.10.1 loan_slice_uninit() calling
    // placement_default(sample) before checking result == IOX2_OK on exhaustion.
    if (entry->active_loans >= entry->max_loaned_samples) {
      return false;
    }
    auto sample_res = entry->publisher.loan_slice_uninit(size);
    if (!sample_res.has_value()) {
      return false;
    }
    auto sample = std::move(sample_res.value());

    CyberIox2Header& hdr = sample.user_header_mut();
    if (MessageInfo::kSize > sizeof(hdr.meta_bytes)) {
      return false;
    }
    hdr.meta_len = static_cast<uint32_t>(MessageInfo::kSize);
    hdr.reserved = 0;
    hdr.send_time = info.send_time();
    if (!info.SerializeTo(reinterpret_cast<char*>(hdr.meta_bytes),
                          hdr.meta_len)) {
      return false;
    }
    if (hdr.meta_len < sizeof(hdr.meta_bytes)) {
      std::memset(hdr.meta_bytes + hdr.meta_len, 0,
                  sizeof(hdr.meta_bytes) - hdr.meta_len);
    }

    if (size > 0) {
      auto dst = sample.payload_mut();
      std::memcpy(dst.data(), data, size);
    }

    auto send_res = iox2::send(iox2::assume_init(std::move(sample)));
    if (!send_res.has_value()) {
      (void)entry->notifier->notify();
      return false;
    }
    RecordNativeLatch(key, data, size, info);
    (void)entry->notifier->notify();
    return true;
  }

  bool SupportsZeroCopyLoan() const override { return true; }

  LoanedBuffer Loan(const std::string& channel, size_t size) override {
    if (!initialized_.load(std::memory_order_acquire) || channel.empty()) {
      return LoanedBuffer{};
    }
    const std::string key = NormalizeIox2Key(channel);
    if (key.empty()) {
      return LoanedBuffer{};
    }

    std::shared_lock<std::shared_mutex> life_lk(lifecycle_mtx_);
    if (!initialized_.load(std::memory_order_acquire)) {
      return LoanedBuffer{};
    }

    std::shared_ptr<iox2::Node<iox2::ServiceType::Ipc>> node_ref;
    std::shared_ptr<PubEntry> entry;
    uint64_t epoch = 0;
    {
      std::lock_guard<std::mutex> lk(mtx_);
      if (!initialized_.load(std::memory_order_acquire) || !node_) {
        return LoanedBuffer{};
      }
      node_ref = node_;
      epoch = lifecycle_epoch_.load(std::memory_order_acquire);
      auto it = publishers_.find(key);
      if (it != publishers_.end()) {
        entry = it->second;
      } else {
        entry = CreatePublisherEntryLocked(key, static_cast<uint64_t>(size));
        if (!entry) {
          return LoanedBuffer{};
        }
        publishers_.emplace(key, entry);
      }
    }

    // Allocate state before acquiring pub_lk so a std::bad_alloc can never
    // unwind an active sample outside pub_entry->mtx or leak active_loans.
    auto state = std::make_shared<Iox2LoanState>();
    state->node = std::move(node_ref);
    state->pub_entry = entry;
    state->epoch = epoch;
    {
      std::lock_guard<std::mutex> pub_lk(entry->mtx);
      // Guard against upstream iceoryx2-cxx 0.10.1 loan_slice_uninit() calling
      // placement_default(sample) before checking result == IOX2_OK on
      // ExceedsMaxLoanedSamples (note: /dev/shm OOM or ExceedsMaxLoanSize
      // remains subject to the upstream 0.10.1 C++ binding).
      if (entry->active_loans >= entry->max_loaned_samples) {
        return LoanedBuffer{};
      }
      auto sample_res = entry->publisher.loan_slice_uninit(size);
      if (!sample_res.has_value()) {
        return LoanedBuffer{};
      }
      state->sample.emplace(std::move(sample_res.value()));
      ++entry->active_loans;
    }

    uint8_t* dst_ptr = nullptr;
    if (size > 0) {
      auto dst = state->sample->payload_mut();
      dst_ptr = dst.data();
    }
    return MakeLoanedBuffer(dst_ptr, size, size, /*is_zero_copy=*/true,
                            std::move(state), key);
  }

  bool PublishLoaned(const std::string& channel, LoanedBuffer&& buffer,
                     const MessageInfo& info) override {
    if (!buffer.valid()) {
      return false;
    }
    if (channel.empty() || buffer.backend_id() != backend_id()) {
      buffer.reset();
      return false;
    }
    const std::string key = NormalizeIox2Key(channel);
    if (key.empty() || key != buffer.channel_key()) {
      buffer.reset();
      return false;
    }
    if (!buffer.is_zero_copy()) {
      const bool ok = Publish(channel, buffer.data(), buffer.size(), info);
      buffer.reset();
      return ok;
    }

    std::shared_lock<std::shared_mutex> life_lk(lifecycle_mtx_);
    const size_t logical_size = buffer.size();
    const size_t cap = buffer.capacity();
    const uint8_t* raw_data = buffer.data();
    auto raw_owner = TakeLoanOwner(buffer);
    auto state = std::static_pointer_cast<Iox2LoanState>(std::move(raw_owner));
    if (!initialized_.load(std::memory_order_acquire) || !state ||
        state->consumed || !state->sample.has_value() || !state->pub_entry ||
        state->epoch != lifecycle_epoch_.load(std::memory_order_acquire)) {
      return false;
    }
    if (logical_size != cap) {
      // Caller shrunk payload via resize(); copy exact logical_size bytes and
      // release the SHM loan before Publish() so a full loan pool
      // (active_loans == max_loaned_samples) does not cause Publish() to fail.
      std::vector<uint8_t> tmp;
      if (logical_size > 0 && raw_data != nullptr) {
        tmp.assign(raw_data, raw_data + logical_size);
      }
      state.reset();
      life_lk.unlock();
      static const uint8_t kEmptyByte = 0;
      const uint8_t* ptr = tmp.empty() ? &kEmptyByte : tmp.data();
      return Publish(channel, ptr, logical_size, info);
    }

    CyberIox2Header& hdr = state->sample->user_header_mut();
    if (MessageInfo::kSize > sizeof(hdr.meta_bytes)) {
      return false;
    }
    hdr.meta_len = static_cast<uint32_t>(MessageInfo::kSize);
    hdr.reserved = 0;
    hdr.send_time = info.send_time();
    if (!info.SerializeTo(reinterpret_cast<char*>(hdr.meta_bytes),
                          hdr.meta_len)) {
      return false;
    }
    if (hdr.meta_len < sizeof(hdr.meta_bytes)) {
      std::memset(hdr.meta_bytes + hdr.meta_len, 0,
                  sizeof(hdr.meta_bytes) - hdr.meta_len);
    }

    std::string latch_copy;
    const bool need_latch =
        HasNativeLatch(key) &&
        logical_size <= TransportQos::kMaxLatchBytesPerChannel;
    if (need_latch && logical_size > 0 && raw_data != nullptr) {
      latch_copy.assign(reinterpret_cast<const char*>(raw_data), logical_size);
    }

    std::lock_guard<std::mutex> pub_lk(state->pub_entry->mtx);
    auto sample = std::move(*state->sample);
    state->sample.reset();
    state->consumed = true;
    auto send_res = iox2::send(iox2::assume_init(std::move(sample)));
    if (state->pub_entry->active_loans > 0) {
      --state->pub_entry->active_loans;
    }
    if (!send_res.has_value()) {
      (void)state->pub_entry->notifier->notify();
      return false;
    }
    if (need_latch) {
      RecordNativeLatch(key, latch_copy.data(), latch_copy.size(), info);
    }
    (void)state->pub_entry->notifier->notify();
    return true;
  }

  PublisherHandlePtr CreatePublisherHandle(
      const std::string& channel) override {
    if (channel.empty()) {
      return nullptr;
    }
    const std::string key = NormalizeIox2Key(channel);
    if (key.empty()) {
      return nullptr;
    }
    return std::make_shared<BoundPublisherHandle>(
        this, handle_life_guard_, backend_id(), channel, key);
  }

 private:
  struct PubEntry;

  class BoundPublisherHandle final : public IPublisherHandle {
   public:
    BoundPublisherHandle(Iceoryx2TransportBackend* owner,
                         std::shared_ptr<HandleLifeGuard> life_guard,
                         uint64_t bid, std::string channel, std::string key)
        : owner_(owner),
          life_guard_(std::move(life_guard)),
          backend_id_(bid),
          channel_(std::move(channel)),
          key_(std::move(key)) {}

    uint64_t backend_id() const noexcept override { return backend_id_; }
    const std::string& channel() const noexcept override { return channel_; }
    bool SupportsZeroCopyLoan() const noexcept override {
      std::shared_lock<std::shared_mutex> glk(life_guard_->mtx);
      if (!life_guard_->alive.load(std::memory_order_acquire)) {
        return false;
      }
      return owner_->initialized_.load(std::memory_order_acquire);
    }

    LoanedBuffer Loan(size_t size) override {
      std::shared_lock<std::shared_mutex> glk(life_guard_->mtx);
      if (!life_guard_->alive.load(std::memory_order_acquire)) {
        return LoanedBuffer{};
      }
      return owner_->LoanBound(key_, size, &cache_mtx_, &cached_entry_,
                               &cached_node_, &cached_epoch_);
    }

    bool Publish(const void* data, size_t size,
                 const MessageInfo& info) override {
      std::shared_lock<std::shared_mutex> glk(life_guard_->mtx);
      if (!life_guard_->alive.load(std::memory_order_acquire)) {
        return false;
      }
      return owner_->PublishBound(key_, data, size, info, &cache_mtx_,
                                  &cached_entry_, &cached_node_,
                                  &cached_epoch_);
    }

    bool PublishLoaned(LoanedBuffer&& buffer,
                       const MessageInfo& info) override {
      std::shared_lock<std::shared_mutex> glk(life_guard_->mtx);
      if (!life_guard_->alive.load(std::memory_order_acquire)) {
        buffer.reset();
        return false;
      }
      return owner_->PublishLoanedBound(key_, std::move(buffer), info,
                                        &cache_mtx_, &cached_entry_,
                                        &cached_node_, &cached_epoch_);
    }

   private:
    Iceoryx2TransportBackend* owner_;
    std::shared_ptr<HandleLifeGuard> life_guard_;
    uint64_t backend_id_;
    std::string channel_;
    std::string key_;
    std::mutex cache_mtx_;
    std::weak_ptr<PubEntry> cached_entry_;
    std::weak_ptr<iox2::Node<iox2::ServiceType::Ipc>> cached_node_;
    uint64_t cached_epoch_{0};
  };

  bool ResolveBoundEntry(
      const std::string& key, size_t size_hint, std::mutex* cache_mtx,
      std::weak_ptr<PubEntry>* cached_entry,
      std::weak_ptr<iox2::Node<iox2::ServiceType::Ipc>>* cached_node,
      uint64_t* cached_epoch, std::shared_ptr<PubEntry>* out_entry,
      std::shared_ptr<iox2::Node<iox2::ServiceType::Ipc>>* out_node,
      uint64_t* out_epoch) {
    const uint64_t cur_epoch =
        lifecycle_epoch_.load(std::memory_order_acquire);
    {
      std::lock_guard<std::mutex> clk(*cache_mtx);
      if (*cached_epoch == cur_epoch) {
        auto e = cached_entry->lock();
        auto n = cached_node->lock();
        if (e && n) {
          *out_entry = std::move(e);
          *out_node = std::move(n);
          *out_epoch = cur_epoch;
          return true;
        }
      }
    }
    std::shared_ptr<PubEntry> entry;
    std::shared_ptr<iox2::Node<iox2::ServiceType::Ipc>> node_ref;
    {
      std::lock_guard<std::mutex> lk(mtx_);
      if (!initialized_.load(std::memory_order_acquire) || !node_) {
        return false;
      }
      node_ref = node_;
      const uint64_t locked_epoch =
          lifecycle_epoch_.load(std::memory_order_acquire);
      auto it = publishers_.find(key);
      if (it != publishers_.end()) {
        entry = it->second;
      } else {
        entry = CreatePublisherEntryLocked(key, static_cast<uint64_t>(size_hint));
        if (!entry) {
          return false;
        }
        publishers_.emplace(key, entry);
      }
      *out_epoch = locked_epoch;
    }
    {
      std::lock_guard<std::mutex> clk(*cache_mtx);
      if (*cached_epoch <= *out_epoch) {
        *cached_entry = entry;
        *cached_node = node_ref;
        *cached_epoch = *out_epoch;
      }
    }
    *out_entry = std::move(entry);
    *out_node = std::move(node_ref);
    return true;
  }

  bool PublishBound(
      const std::string& key, const void* data, size_t size,
      const MessageInfo& info, std::mutex* cache_mtx,
      std::weak_ptr<PubEntry>* cached_entry,
      std::weak_ptr<iox2::Node<iox2::ServiceType::Ipc>>* cached_node,
      uint64_t* cached_epoch) {
    if (!initialized_.load(std::memory_order_acquire)) {
      return false;
    }
    if (size > 0 && data == nullptr) {
      return false;
    }
    std::shared_lock<std::shared_mutex> life_lk(lifecycle_mtx_);
    if (!initialized_.load(std::memory_order_acquire)) {
      return false;
    }
    std::shared_ptr<PubEntry> entry;
    std::shared_ptr<iox2::Node<iox2::ServiceType::Ipc>> node_ref;
    uint64_t epoch = 0;
    if (!ResolveBoundEntry(key, size, cache_mtx, cached_entry, cached_node,
                           cached_epoch, &entry, &node_ref, &epoch)) {
      return false;
    }
    std::lock_guard<std::mutex> pub_lk(entry->mtx);
    if (entry->active_loans >= entry->max_loaned_samples) {
      return false;
    }
    auto sample_res = entry->publisher.loan_slice_uninit(size);
    if (!sample_res.has_value()) {
      return false;
    }
    auto sample = std::move(sample_res.value());
    CyberIox2Header& hdr = sample.user_header_mut();
    if (MessageInfo::kSize > sizeof(hdr.meta_bytes)) {
      return false;
    }
    hdr.meta_len = static_cast<uint32_t>(MessageInfo::kSize);
    hdr.reserved = 0;
    hdr.send_time = info.send_time();
    if (!info.SerializeTo(reinterpret_cast<char*>(hdr.meta_bytes),
                          hdr.meta_len)) {
      return false;
    }
    if (hdr.meta_len < sizeof(hdr.meta_bytes)) {
      std::memset(hdr.meta_bytes + hdr.meta_len, 0,
                  sizeof(hdr.meta_bytes) - hdr.meta_len);
    }
    if (size > 0) {
      auto dst = sample.payload_mut();
      std::memcpy(dst.data(), data, size);
    }
    auto send_res = iox2::send(iox2::assume_init(std::move(sample)));
    if (!send_res.has_value()) {
      (void)entry->notifier->notify();
      return false;
    }
    RecordNativeLatch(key, data, size, info);
    (void)entry->notifier->notify();
    return true;
  }

  LoanedBuffer LoanBound(
      const std::string& key, size_t size, std::mutex* cache_mtx,
      std::weak_ptr<PubEntry>* cached_entry,
      std::weak_ptr<iox2::Node<iox2::ServiceType::Ipc>>* cached_node,
      uint64_t* cached_epoch) {
    if (!initialized_.load(std::memory_order_acquire)) {
      return LoanedBuffer{};
    }
    std::shared_lock<std::shared_mutex> life_lk(lifecycle_mtx_);
    if (!initialized_.load(std::memory_order_acquire)) {
      return LoanedBuffer{};
    }
    std::shared_ptr<PubEntry> entry;
    std::shared_ptr<iox2::Node<iox2::ServiceType::Ipc>> node_ref;
    uint64_t epoch = 0;
    if (!ResolveBoundEntry(key, size, cache_mtx, cached_entry, cached_node,
                           cached_epoch, &entry, &node_ref, &epoch)) {
      return LoanedBuffer{};
    }
    auto state = std::make_shared<Iox2LoanState>();
    state->node = std::move(node_ref);
    state->pub_entry = entry;
    state->epoch = epoch;
    {
      std::lock_guard<std::mutex> pub_lk(entry->mtx);
      if (entry->active_loans >= entry->max_loaned_samples) {
        return LoanedBuffer{};
      }
      auto sample_res = entry->publisher.loan_slice_uninit(size);
      if (!sample_res.has_value()) {
        return LoanedBuffer{};
      }
      state->sample.emplace(std::move(sample_res.value()));
      ++entry->active_loans;
    }
    uint8_t* dst_ptr = nullptr;
    if (size > 0) {
      auto dst = state->sample->payload_mut();
      dst_ptr = dst.data();
    }
    return MakeLoanedBuffer(dst_ptr, size, size, /*is_zero_copy=*/true,
                            std::move(state), key);
  }

  bool PublishLoanedBound(
      const std::string& key, LoanedBuffer&& buffer, const MessageInfo& info,
      std::mutex* cache_mtx, std::weak_ptr<PubEntry>* cached_entry,
      std::weak_ptr<iox2::Node<iox2::ServiceType::Ipc>>* cached_node,
      uint64_t* cached_epoch) {
    if (!buffer.valid()) {
      return false;
    }
    if (buffer.backend_id() != backend_id() || key != buffer.channel_key()) {
      buffer.reset();
      return false;
    }
    if (!buffer.is_zero_copy()) {
      const bool ok = PublishBound(key, buffer.data(), buffer.size(), info,
                                   cache_mtx, cached_entry, cached_node,
                                   cached_epoch);
      buffer.reset();
      return ok;
    }
    std::shared_lock<std::shared_mutex> life_lk(lifecycle_mtx_);
    const size_t logical_size = buffer.size();
    const size_t cap = buffer.capacity();
    const uint8_t* raw_data = buffer.data();
    auto raw_owner = TakeLoanOwner(buffer);
    auto state = std::static_pointer_cast<Iox2LoanState>(std::move(raw_owner));
    if (!initialized_.load(std::memory_order_acquire) || !state ||
        state->consumed || !state->sample.has_value() || !state->pub_entry ||
        state->epoch != lifecycle_epoch_.load(std::memory_order_acquire)) {
      return false;
    }
    if (logical_size != cap) {
      std::vector<uint8_t> tmp;
      if (logical_size > 0 && raw_data != nullptr) {
        tmp.assign(raw_data, raw_data + logical_size);
      }
      state.reset();
      life_lk.unlock();
      static const uint8_t kEmptyByte = 0;
      const uint8_t* ptr = tmp.empty() ? &kEmptyByte : tmp.data();
      return PublishBound(key, ptr, logical_size, info, cache_mtx, cached_entry,
                          cached_node, cached_epoch);
    }
    CyberIox2Header& hdr = state->sample->user_header_mut();
    if (MessageInfo::kSize > sizeof(hdr.meta_bytes)) {
      return false;
    }
    hdr.meta_len = static_cast<uint32_t>(MessageInfo::kSize);
    hdr.reserved = 0;
    hdr.send_time = info.send_time();
    if (!info.SerializeTo(reinterpret_cast<char*>(hdr.meta_bytes),
                          hdr.meta_len)) {
      return false;
    }
    if (hdr.meta_len < sizeof(hdr.meta_bytes)) {
      std::memset(hdr.meta_bytes + hdr.meta_len, 0,
                  sizeof(hdr.meta_bytes) - hdr.meta_len);
    }
    std::string latch_copy;
    const bool need_latch =
        HasNativeLatch(key) &&
        logical_size <= TransportQos::kMaxLatchBytesPerChannel;
    if (need_latch && logical_size > 0 && raw_data != nullptr) {
      latch_copy.assign(reinterpret_cast<const char*>(raw_data), logical_size);
    }
    std::lock_guard<std::mutex> pub_lk(state->pub_entry->mtx);
    auto sample = std::move(*state->sample);
    state->sample.reset();
    state->consumed = true;
    auto send_res = iox2::send(iox2::assume_init(std::move(sample)));
    if (state->pub_entry->active_loans > 0) {
      --state->pub_entry->active_loans;
    }
    if (!send_res.has_value()) {
      (void)state->pub_entry->notifier->notify();
      return false;
    }
    if (need_latch) {
      RecordNativeLatch(key, latch_copy.data(), latch_copy.size(), info);
    }
    (void)state->pub_entry->notifier->notify();
    return true;
  }

 public:

  bool Subscribe(const std::string& channel,
                 RawMessageCallback callback) override {
    return SubscribeImpl(NormalizeIox2Key(channel), std::move(callback), nullptr);
  }

 private:
  bool SubscribeImpl(const std::string& key, RawMessageCallback callback,
                     const TransportQos* qos) {
    if (key.empty() || !callback) return false;

    // Both lookups run under mtx_. An existing worker has already confirmed
    // its settings, including when another Subscribe won the history-flush race.
    const auto append_callback = [&](const std::shared_ptr<SubEntry>& existing) {
      std::lock_guard<std::mutex> cb_lk(existing->cb_mtx);
      auto next = std::make_shared<CallbackList>(*existing->callbacks);
      next->push_back(std::move(callback));
      if (qos && !pub_qos_refs_.contains(key)) {
        auto [it, inserted] = channel_qos_.try_emplace(key, *qos);
        if (!inserted) it->second = MergeChannelQos(it->second, *qos);
      }
      existing->callbacks = std::move(next);
    };

    std::shared_lock<std::shared_mutex> life_lk(lifecycle_mtx_);
    std::shared_ptr<SubEntry> entry;
    std::shared_ptr<PubEntry> local_pub;
    {
      std::lock_guard<std::mutex> lk(mtx_);
      if (!initialized_.load(std::memory_order_acquire) || !node_) {
        return false;
      }

      auto it = subscribers_.find(key);
      if (it != subscribers_.end()) {
        append_callback(it->second);
        return true;
      }

      // Pass pending QoS to service creation without publishing it in the
      // channel map before we own a subscriber.
      auto pubsub_svc = OpenOrCreatePubSubService(key, qos);
      if (!pubsub_svc.has_value()) {
        return false;
      }

      auto evt_svc = OpenOrCreateEventService(key);
      if (!evt_svc.has_value()) {
        return false;
      }
      auto listener = evt_svc->listener_builder().create();
      auto wake_notifier = evt_svc->notifier_builder().create();
      if (!listener.has_value() || !wake_notifier.has_value()) {
        return false;
      }

      // The subscriber becomes visible to active publishers immediately, so
      // set up the event endpoints first to avoid accumulating payloads while
      // iceoryx2 syncs event metadata on disk.
      auto sub = pubsub_svc->subscriber_builder().create();
      if (!sub.has_value()) {
        return false;
      }

      auto pit = publishers_.find(key);
      if (pit != publishers_.end()) {
        local_pub = pit->second;
      }
      entry = std::make_shared<SubEntry>(
          node_, std::move(sub.value()), std::move(listener.value()),
          std::move(wake_notifier.value()), wait_ms_, spin_us_);
    }

    // If an in-process publisher already exists on this channel, flush its
    // service-level history buffer into this fresh subscriber and discard those
    // pre-subscription samples before starting the worker thread. In-process
    // TRANSIENT_LOCAL replay is served deterministically from latch_caches_ via
    // ReplayLatch(), so VOLATILE subscribers never receive pre-existing history
    // and TRANSIENT_LOCAL subscribers never receive duplicates.
    if (local_pub) {
      std::lock_guard<std::mutex> plk(local_pub->mtx);
      (void)local_pub->publisher.update_connections();
      for (;;) {
        auto rx = entry->subscriber.receive();
        if (!rx.has_value() || !rx->has_value()) {
          break;
        }
      }
    }

    std::unique_lock<std::mutex> lk(mtx_);
    if (!initialized_.load(std::memory_order_acquire) || !node_) {
      return false;
    }
    auto it = subscribers_.find(key);
    if (it != subscribers_.end()) {
      append_callback(it->second);
      return true;
    }

    auto init_cbs = std::make_shared<CallbackList>();
    init_cbs->push_back(std::move(callback));
    entry->callbacks = std::move(init_cbs);

    // Insert into map BEFORE spawning worker thread to keep exception safety.
    auto [inserted_it, ok] = subscribers_.emplace(key, entry);
    if (!ok) {
      return false;
    }

    const auto rule = rx_threads_.find(key);
    const ThreadSettings settings =
        rule == rx_threads_.end() ? ThreadSettings{} : rule->second;
    const auto receive = [entry, settings]() {
      if (settings.Enabled()) {
        // This prefix must never acquire a backend lock or invoke user code:
        // Subscribe holds mtx_ until the startup result is visible.
#if defined(__linux__)
        entry->rx_tid = static_cast<pid_t>(syscall(SYS_gettid));
#endif
        const int error = ApplyCallbackThreadSettings(settings);
        entry->startup.store(error, std::memory_order_release);
        entry->startup.notify_one();
        if (error != 0) return;
      }
      const auto timeout = iox2::bb::Duration::from_millis(entry->wait_ms);
      auto drain = [&]() -> size_t {
        size_t drained = 0;
        while (!entry->stop.load(std::memory_order_acquire)) {
          auto rx = entry->subscriber.receive();
          if (!rx.has_value() || !rx->has_value()) {
            break;
          }
          ++drained;
          auto& sample = rx->value();
          const CyberIox2Header& hdr = sample.user_header();
          MessageInfo info;
          if (hdr.meta_len > 0 && hdr.meta_len <= sizeof(hdr.meta_bytes)) {
            info.DeserializeFrom(reinterpret_cast<const char*>(hdr.meta_bytes),
                                 hdr.meta_len);
          }
          info.set_send_time(hdr.send_time);

          auto payload = sample.payload();
          const void* ptr = payload.data();
          const size_t len = payload.number_of_bytes();

          // Copy-on-write shared_ptr snapshot: zero heap allocations per frame.
          std::shared_ptr<const CallbackList> cbs;
          {
            std::lock_guard<std::mutex> cb_lk(entry->cb_mtx);
            cbs = entry->callbacks;
          }
          if (cbs) {
            for (const auto& cb : *cbs) {
              if (cb) {
                cb(ptr, len, info);
              }
            }
          }
        }
        return drained;
      };

      size_t got = drain();
      while (!entry->stop.load(std::memory_order_acquire)) {
        if (got > 0 && entry->spin_us > 0) {
          const auto deadline = std::chrono::steady_clock::now() +
                                std::chrono::microseconds(entry->spin_us);
          got = 0;
          while (!entry->stop.load(std::memory_order_acquire) &&
                 std::chrono::steady_clock::now() < deadline) {
            got = drain();
            if (got > 0) break;
            std::this_thread::yield();
          }
          if (got > 0) continue;
        }
        auto wait_res = entry->listener.timed_wait([](auto) {}, timeout);
        if (entry->stop.load(std::memory_order_acquire)) {
          break;
        }
        got = drain();
        if (!wait_res.has_value() && got == 0 &&
            !entry->stop.load(std::memory_order_acquire)) {
          // Avoid 100% CPU spin on transient signal/error from timed_wait.
          std::this_thread::sleep_for(std::chrono::milliseconds(1));
          got = drain();
        }
      }
    };

    bool added_qos = false;
    const auto rollback = [&] {
      subscribers_.erase(inserted_it);
      if (added_qos) channel_qos_.erase(key);
      // Never hold backend locks across join or user callback destruction.
      lk.unlock();
      life_lk.unlock();
      if (entry->worker.joinable()) entry->worker.join();
    };
    try {
      if (qos) added_qos = channel_qos_.try_emplace(key, *qos).second;
      entry->worker = StartCallbackThread(receive);
    } catch (...) {
      rollback();
      return false;
    }

    if (settings.Enabled()) {
      entry->startup.wait(-1, std::memory_order_acquire);
      const int error = entry->startup.load(std::memory_order_acquire);
      if (error != 0) {
        rollback();
        std::fprintf(stderr,
                     "rx_thread failed for %s (cpu=%d fifo=%d errno=%d)\n",
                     key.c_str(), settings.cpu, settings.fifo_priority, error);
        return false;
      }
    }
    return true;
  }

 public:
  void Unsubscribe(const std::string& channel) override {
    ReapRetiredSubscribers();
    const std::string key = NormalizeIox2Key(channel);
    if (key.empty()) return;
    std::shared_ptr<SubEntry> removed;
    {
      std::lock_guard<std::mutex> lk(mtx_);
      auto it = subscribers_.find(key);
      if (it != subscribers_.end()) {
        removed = std::move(it->second);
        subscribers_.erase(it);
      }
      if (pub_qos_refs_.find(key) == pub_qos_refs_.end()) {
        channel_qos_.erase(key);
      }
    }
    if (removed) {
      StopSubscriberEntry(removed);
    }
  }

 private:
  using CallbackList = std::vector<RawMessageCallback>;
  using Iox2Publisher = iox2::Publisher<iox2::ServiceType::Ipc,
                                        iox2::bb::Slice<uint8_t>,
                                        CyberIox2Header>;
  using Iox2Subscriber = iox2::Subscriber<iox2::ServiceType::Ipc,
                                          iox2::bb::Slice<uint8_t>,
                                          CyberIox2Header>;
  using Iox2PubSubService =
      iox2::PortFactoryPublishSubscribe<iox2::ServiceType::Ipc,
                                        iox2::bb::Slice<uint8_t>,
                                        CyberIox2Header>;
  using Iox2EventService = iox2::PortFactoryEvent<iox2::ServiceType::Ipc>;
  using Iox2SampleMutUninit =
      std::decay_t<decltype(std::declval<Iox2Publisher&>()
                                .loan_slice_uninit(0)
                                .value())>;

  static constexpr size_t kMaxLoanedSamples = 16;

  struct Iox2LatchSample {
    std::string payload;
    MessageInfo info;
  };

  struct Iox2LatchCache {
    uint32_t max_depth = 1;
    size_t total_bytes = 0;
    std::deque<Iox2LatchSample> samples;
  };

  struct PubEntry {
    PubEntry(std::shared_ptr<iox2::Notifier<iox2::ServiceType::Ipc>> n,
             std::unique_ptr<iox2::BackpressureHandler> bp, Iox2Publisher&& p)
        : notifier(std::move(n)),
          backpressure_handler(std::move(bp)),
          publisher(std::move(p)),
          max_loaned_samples(std::max<size_t>(
              1, static_cast<size_t>(publisher.max_loaned_samples()))) {}
    std::mutex mtx;
    // Declared BEFORE publisher so publisher is destroyed before handler/notifier.
    std::shared_ptr<iox2::Notifier<iox2::ServiceType::Ipc>> notifier;
    std::unique_ptr<iox2::BackpressureHandler> backpressure_handler;
    Iox2Publisher publisher;
    size_t active_loans = 0;
    size_t max_loaned_samples = kMaxLoanedSamples;
  };

  // Declaration order guarantees sample is dropped before pub_entry and node.
  // Explicit destructor serializes sample drop under pub_entry->mtx because
  // iceoryx2 Publisher is not Sync.
  struct Iox2LoanState {
    std::shared_ptr<iox2::Node<iox2::ServiceType::Ipc>> node;
    std::shared_ptr<PubEntry> pub_entry;
    std::optional<Iox2SampleMutUninit> sample;
    uint64_t epoch = 0;
    bool consumed = false;
    ~Iox2LoanState() {
      if (sample.has_value() && pub_entry) {
        std::lock_guard<std::mutex> pub_lk(pub_entry->mtx);
        sample.reset();
        if (pub_entry->active_loans > 0) {
          --pub_entry->active_loans;
        }
      }
    }
  };

  struct SubEntry {
    SubEntry(std::shared_ptr<iox2::Node<iox2::ServiceType::Ipc>> n,
             Iox2Subscriber&& s, iox2::Listener<iox2::ServiceType::Ipc>&& l,
             iox2::Notifier<iox2::ServiceType::Ipc>&& wn, uint64_t wms,
             uint64_t sus)
        : node(std::move(n)),
          subscriber(std::move(s)),
          listener(std::move(l)),
          wake_notifier(std::move(wn)),
          wait_ms(wms),
          spin_us(sus) {}
    ~SubEntry() {
      stop.store(true, std::memory_order_release);
      (void)wake_notifier.notify();
      if (worker.joinable()) {
        // A callback can unsubscribe and release the last plugin reference.
        // The worker's capture then owns this entry until its final return.
        if (worker.get_id() == std::this_thread::get_id()) {
          worker.detach();
        } else {
          worker.join();
        }
      }
    }
    std::shared_ptr<iox2::Node<iox2::ServiceType::Ipc>> node;
    Iox2Subscriber subscriber;
    iox2::Listener<iox2::ServiceType::Ipc> listener;
    iox2::Notifier<iox2::ServiceType::Ipc> wake_notifier;
    uint64_t wait_ms = 5;
    uint64_t spin_us = 0;
    std::atomic<bool> stop{false};
#if defined(__linux__)
    pid_t rx_tid = -1;  // Published by startup's release store.
#endif
    std::atomic<int> startup{-1};  // Pending, then 0 or a positive errno.
    std::mutex cb_mtx;
    std::shared_ptr<const CallbackList> callbacks;
    std::thread worker;
  };

  // Try opening existing service first (so mismatched buffer_size/max_subs
  // across processes won't fail); create with configured defaults if absent.
  std::optional<Iox2PubSubService> OpenOrCreatePubSubService(
      const std::string& key, const TransportQos* pending_qos = nullptr) {
    auto svc_name = iox2::ServiceName::create(("cyber/ps/" + key).c_str());
    if (!svc_name.has_value()) return std::nullopt;

    auto opened = node_->service_builder(svc_name.value())
                      .publish_subscribe<iox2::bb::Slice<uint8_t>>()
                      .user_header<CyberIox2Header>()
                      .open();
    if (opened.has_value()) {
      return std::move(opened.value());
    }

    size_t eff_buf = buffer_size_;
    size_t eff_hist = 0;
    bool safe_overflow = false;  // Default RELIABLE: never silently overwrite.
    auto qit = channel_qos_.find(key);
    const auto* qos = qit != channel_qos_.end() ? &qit->second : pending_qos;
    if (qos) {
      // Only enable service-level safe overflow when a publisher explicitly
      // configured BEST_EFFORT, so a BEST_EFFORT subscriber joining first
      // cannot silently downgrade a subsequent RELIABLE publisher.
      if (pub_qos_refs_.find(key) != pub_qos_refs_.end()) {
        safe_overflow = qos->IsBestEffort();
      }
      const size_t d = std::min<size_t>(qos->EffectiveDepth(), 64);
      eff_buf = std::max(eff_buf, d);
      if (qos->IsTransientLocal()) {
        eff_hist = d;
      }
    }
    auto created = node_->service_builder(svc_name.value())
                       .publish_subscribe<iox2::bb::Slice<uint8_t>>()
                       .user_header<CyberIox2Header>()
                       .subscriber_max_buffer_size(eff_buf)
                       .history_size(eff_hist)
                       .max_publishers(max_pubs_)
                       .max_subscribers(max_subs_)
                       .enable_safe_overflow(safe_overflow)
                       .open_or_create();
    if (created.has_value()) {
      return std::move(created.value());
    }
    return std::nullopt;
  }

  std::shared_ptr<PubEntry> CreatePublisherEntryLocked(const std::string& key,
                                                       uint64_t size_hint) {
    auto pubsub_svc = OpenOrCreatePubSubService(key);
    if (!pubsub_svc.has_value()) {
      return nullptr;
    }
    auto evt_svc = OpenOrCreateEventService(key);
    if (!evt_svc.has_value()) {
      return nullptr;
    }
    auto notifier_res = evt_svc->notifier_builder().create();
    if (!notifier_res.has_value()) {
      return nullptr;
    }
    auto notifier = std::make_shared<iox2::Notifier<iox2::ServiceType::Ipc>>(
        std::move(notifier_res.value()));

    const uint64_t hint = std::max<uint64_t>(initial_slice_hint_, size_hint);
    bool is_best_effort = false;
    auto qit = channel_qos_.find(key);
    if (qit != channel_qos_.end()) {
      is_best_effort = qit->second.IsBestEffort();
    }

    std::unique_ptr<iox2::BackpressureHandler> bp_handler;
    auto builder = pubsub_svc->publisher_builder()
                       .initial_max_slice_len(hint)
                       .max_loaned_samples(kMaxLoanedSamples)
                       .allocation_strategy(iox2::AllocationStrategy::BestFit);
    if (!is_best_effort) {
      const uint64_t timeout_ms = reliable_timeout_ms_;
      bp_handler = std::make_unique<iox2::BackpressureHandler>(
          [this, timeout_ms, notifier](const iox2::BackpressureInfo& info)
              -> iox2::BackpressureAction {
            if (info.retries() == 0 || (info.retries() % 16) == 0) {
              (void)notifier->notify();
            }
            if (!initialized_.load(std::memory_order_acquire) ||
                info.elapsed_time() >=
                    iox2::bb::Duration::from_millis(timeout_ms)) {
              return iox2::BackpressureAction::DiscardDataAndFail;
            }
            std::this_thread::sleep_for(std::chrono::microseconds(200));
            return iox2::BackpressureAction::Retry;
          });
      builder = std::move(builder).set_backpressure_handler(bp_handler.get());
    } else {
      // Explicit DiscardData prevents BEST_EFFORT publishers from blocking
      // forever if attached to an existing enable_safe_overflow(false) service.
      builder = std::move(builder).backpressure_strategy(
          iox2::BackpressureStrategy::DiscardData);
    }
    auto pub = std::move(builder).create();
    if (!pub.has_value()) {
      return nullptr;
    }

    return std::make_shared<PubEntry>(std::move(notifier),
                                      std::move(bp_handler),
                                      std::move(pub.value()));
  }

  std::optional<Iox2EventService> OpenOrCreateEventService(
      const std::string& key) {
    auto evt_name = iox2::ServiceName::create(("cyber/ev/" + key).c_str());
    if (!evt_name.has_value()) return std::nullopt;

    auto opened = node_->service_builder(evt_name.value()).event().open();
    if (opened.has_value()) {
      return std::move(opened.value());
    }

    auto created = node_->service_builder(evt_name.value())
                       .event()
                       .max_notifiers(max_pubs_ + max_subs_)
                       .max_listeners(max_subs_)
                       .open_or_create();
    if (created.has_value()) {
      return std::move(created.value());
    }
    return std::nullopt;
  }

  void StopSubscriberEntry(const std::shared_ptr<SubEntry>& entry) {
    if (!entry) return;
    entry->stop.store(true, std::memory_order_release);
    (void)entry->wake_notifier.notify();
    if (!entry->worker.joinable()) return;
    if (entry->worker.get_id() == std::this_thread::get_id()) {
      std::lock_guard<std::mutex> rlk(reap_mtx_);
      retired_subs_.push_back(entry);
    } else {
      entry->worker.join();
    }
  }

  void ReapRetiredSubscribers() {
    std::vector<std::shared_ptr<SubEntry>> to_join;
    {
      std::lock_guard<std::mutex> rlk(reap_mtx_);
      for (auto it = retired_subs_.begin(); it != retired_subs_.end();) {
        if ((*it)->worker.get_id() != std::this_thread::get_id()) {
          to_join.push_back(std::move(*it));
          it = retired_subs_.erase(it);
        } else {
          ++it;
        }
      }
    }
    for (auto& e : to_join) {
      if (e->worker.joinable()) {
        e->worker.join();
      }
    }
  }

  std::mutex init_shutdown_mtx_;
  std::shared_mutex lifecycle_mtx_;
  std::mutex mtx_;
  std::mutex reap_mtx_;
  std::atomic<bool> initialized_{false};
  std::string config_;
  RxThreads rx_threads_;
  uint64_t initial_slice_hint_ = 4096;
  size_t buffer_size_ = 8;
  size_t max_pubs_ = 4;
  size_t max_subs_ = 4;
  uint64_t wait_ms_ = 5;
  uint64_t spin_us_ = 0;
  uint64_t reliable_timeout_ms_ = 200;
  std::atomic<uint64_t> lifecycle_epoch_{0};
  std::shared_ptr<iox2::Node<iox2::ServiceType::Ipc>> node_;
  std::unordered_map<std::string, std::shared_ptr<PubEntry>> publishers_;
 public:
  bool SupportsQos() const override { return true; }

  bool ConfigurePublisher(const std::string& channel,
                          const TransportQos& qos) override {
    const std::string key = NormalizeIox2Key(channel);
    if (key.empty()) return false;
    std::shared_lock<std::shared_mutex> life_lk(lifecycle_mtx_);
    std::shared_ptr<PubEntry> dropped_pub;
    {
      std::lock_guard<std::mutex> lk(mtx_);
      if (!initialized_.load(std::memory_order_acquire)) return false;
      bool qos_changed = true;
      auto qit = channel_qos_.find(key);
      if (qit == channel_qos_.end() ||
          pub_qos_refs_.find(key) == pub_qos_refs_.end()) {
        channel_qos_[key] = qos;
      } else {
        const TransportQos merged = MergeChannelQos(qit->second, qos);
        qos_changed =
            (merged.IsBestEffort() != qit->second.IsBestEffort()) ||
            (merged.IsTransientLocal() != qit->second.IsTransientLocal()) ||
            (merged.EffectiveDepth() != qit->second.EffectiveDepth());
        qit->second = merged;
      }
      ++pub_qos_refs_[key];
      if (qos_changed) {
        auto pit = publishers_.find(key);
        if (pit != publishers_.end()) {
          dropped_pub = std::move(pit->second);
          publishers_.erase(pit);
          lifecycle_epoch_.fetch_add(1, std::memory_order_acq_rel);
        }
      }
      if (qos.IsTransientLocal()) {
        std::lock_guard<std::mutex> llk(latch_mtx_);
        auto& c = latch_caches_[key];
        if (!c) {
          c = std::make_shared<Iox2LatchCache>();
          c->max_depth = qos.EffectiveDepth();
        } else {
          c->max_depth = std::max(c->max_depth, qos.EffectiveDepth());
        }
        active_latch_count_.store(static_cast<uint32_t>(latch_caches_.size()),
                                  std::memory_order_release);
      }
    }
    dropped_pub.reset();
    return true;
  }

  void ReleasePublisher(const std::string& channel) override {
    const std::string key = NormalizeIox2Key(channel);
    if (key.empty()) return;
    std::shared_lock<std::shared_mutex> life_lk(lifecycle_mtx_);
    std::shared_ptr<PubEntry> dropped_pub;
    {
      std::lock_guard<std::mutex> lk(mtx_);
      auto it = pub_qos_refs_.find(key);
      if (it != pub_qos_refs_.end()) {
        if (it->second > 1) {
          --it->second;
        } else {
          pub_qos_refs_.erase(it);
          channel_qos_.erase(key);
          auto pit = publishers_.find(key);
          if (pit != publishers_.end()) {
            dropped_pub = std::move(pit->second);
            publishers_.erase(pit);
            lifecycle_epoch_.fetch_add(1, std::memory_order_acq_rel);
          }
          std::lock_guard<std::mutex> llk(latch_mtx_);
          latch_caches_.erase(key);
          active_latch_count_.store(static_cast<uint32_t>(latch_caches_.size()),
                                    std::memory_order_release);
        }
      }
    }
    dropped_pub.reset();
  }

  bool ReplayLatch(const std::string& channel, const TransportQos& qos,
                   RawMessageCallback callback) override {
    if (!qos.IsTransientLocal() || !callback) return false;
    const std::string key = NormalizeIox2Key(channel);
    if (key.empty()) return false;
    std::shared_lock<std::shared_mutex> life_lk(lifecycle_mtx_);
    if (!initialized_.load(std::memory_order_acquire)) return false;

    std::vector<Iox2LatchSample> snap;
    bool handled = false;
    {
      std::lock_guard<std::mutex> llk(latch_mtx_);
      auto it = latch_caches_.find(key);
      if (it != latch_caches_.end() && it->second) {
        handled = true;
        const auto& samples = it->second->samples;
        const uint32_t lim = qos.EffectiveDepth();
        const size_t start =
            (samples.size() > lim) ? (samples.size() - lim) : 0;
        snap.assign(samples.begin() + static_cast<std::ptrdiff_t>(start),
                    samples.end());
      }
    }
    life_lk.unlock();
    for (const auto& s : snap) {
      callback(s.payload.data(), s.payload.size(), s.info);
    }
    return handled;
  }

  bool SubscribeWithQos(const std::string& channel, const TransportQos& qos,
                        RawMessageCallback callback,
                        QosEventCallback /*event_cb*/ = nullptr) override {
    const std::string key = NormalizeIox2Key(channel);
    if (key.empty() || !callback) return false;
    auto cb_copy = qos.IsTransientLocal() ? callback : nullptr;
    if (!SubscribeImpl(key, std::move(callback), &qos)) {
      return false;
    }
    if (qos.IsTransientLocal() && cb_copy) {
      if (!ReplayLatch(channel, qos, std::move(cb_copy))) {
        std::shared_lock<std::shared_mutex> life_lk(lifecycle_mtx_);
        std::shared_ptr<PubEntry> local_pub;
        {
          std::lock_guard<std::mutex> lk(mtx_);
          auto pit = publishers_.find(key);
          if (pit != publishers_.end()) {
            local_pub = pit->second;
          }
        }
        if (local_pub) {
          std::lock_guard<std::mutex> plk(local_pub->mtx);
          (void)local_pub->publisher.update_connections();
          (void)local_pub->notifier->notify();
        }
      }
    }
    return true;
  }

 private:
  bool HasNativeLatch(const std::string& key) const {
    if (active_latch_count_.load(std::memory_order_acquire) == 0) {
      return false;
    }
    std::lock_guard<std::mutex> llk(latch_mtx_);
    return latch_caches_.count(key) > 0;
  }

  void RecordNativeLatch(const std::string& key, const void* data, size_t size,
                         const MessageInfo& info) {
    if (size > TransportQos::kMaxLatchBytesPerChannel ||
        active_latch_count_.load(std::memory_order_acquire) == 0) {
      return;
    }
    std::lock_guard<std::mutex> llk(latch_mtx_);
    auto it = latch_caches_.find(key);
    if (it == latch_caches_.end() || !it->second) return;
    auto& c = *it->second;
    Iox2LatchSample s;
    if (data != nullptr && size > 0) {
      s.payload.assign(static_cast<const char*>(data), size);
    }
    s.info = info;
    c.total_bytes += s.payload.size();
    c.samples.push_back(std::move(s));
    while (c.samples.size() > c.max_depth ||
           (c.samples.size() > 1 &&
            c.total_bytes > TransportQos::kMaxLatchBytesPerChannel)) {
      c.total_bytes -= c.samples.front().payload.size();
      c.samples.pop_front();
    }
  }

  std::unordered_map<std::string, TransportQos> channel_qos_;
  std::unordered_map<std::string, uint32_t> pub_qos_refs_;
  mutable std::mutex latch_mtx_;
  std::atomic<uint32_t> active_latch_count_{0};
  std::unordered_map<std::string, std::shared_ptr<Iox2LatchCache>>
      latch_caches_;
  std::unordered_map<std::string, std::shared_ptr<SubEntry>> subscribers_;
  std::vector<std::shared_ptr<SubEntry>> retired_subs_;
#else
  bool Init(const std::string& config) override {
    // The shim invokes callbacks on publishers and has no receive thread.
    RxThreads requested;
    if (!ParseRxThreads(config, &requested) || !requested.empty()) return false;
    std::lock_guard<std::mutex> lk(mtx_);
    config_ = config;
    initialized_.store(true, std::memory_order_release);
    return true;
  }

  void Shutdown() override {
    std::lock_guard<std::mutex> lk(mtx_);
    initialized_.store(false, std::memory_order_release);
    subscribers_.clear();
    latch_caches_.clear();
    shim_pub_refs_.clear();
  }

  bool Publish(const std::string& channel, const void* data, size_t size,
               const MessageInfo& info) override {
    if (!initialized_.load(std::memory_order_acquire) || channel.empty()) {
      return false;
    }
    const std::string key = NormalizeIox2Key(channel);
    if (key.empty()) return false;
    return PublishShimKey(key, data, size, info);
  }

  PublisherHandlePtr CreatePublisherHandle(
      const std::string& channel) override {
    if (channel.empty()) {
      return nullptr;
    }
    const std::string key = NormalizeIox2Key(channel);
    if (key.empty()) {
      return nullptr;
    }
    return std::make_shared<ShimPublisherHandle>(
        this, handle_life_guard_, backend_id(), channel, key);
  }

 private:
  class ShimPublisherHandle final : public IPublisherHandle {
   public:
    ShimPublisherHandle(Iceoryx2TransportBackend* owner,
                        std::shared_ptr<HandleLifeGuard> life_guard,
                        uint64_t bid, std::string channel, std::string key)
        : owner_(owner),
          life_guard_(std::move(life_guard)),
          backend_id_(bid),
          channel_(std::move(channel)),
          key_(std::move(key)) {}

    uint64_t backend_id() const noexcept override { return backend_id_; }
    const std::string& channel() const noexcept override { return channel_; }
    bool SupportsZeroCopyLoan() const noexcept override { return false; }

    LoanedBuffer Loan(size_t size) override {
      std::shared_lock<std::shared_mutex> glk(life_guard_->mtx);
      if (!life_guard_->alive.load(std::memory_order_acquire)) {
        return LoanedBuffer{};
      }
      return owner_->ITransportBackend::Loan(channel_, size);
    }

    bool Publish(const void* data, size_t size,
                 const MessageInfo& info) override {
      std::shared_lock<std::shared_mutex> glk(life_guard_->mtx);
      if (!life_guard_->alive.load(std::memory_order_acquire)) {
        return false;
      }
      return owner_->PublishShimKey(key_, data, size, info);
    }

    bool PublishLoaned(LoanedBuffer&& buffer,
                       const MessageInfo& info) override {
      std::shared_lock<std::shared_mutex> glk(life_guard_->mtx);
      if (!life_guard_->alive.load(std::memory_order_acquire)) {
        buffer.reset();
        return false;
      }
      if (!buffer.valid() || buffer.backend_id() != backend_id_ ||
          NormalizeIox2Key(buffer.channel_key()) != key_) {
        buffer.reset();
        return false;
      }
      const bool ok =
          owner_->PublishShimKey(key_, buffer.data(), buffer.size(), info);
      buffer.reset();
      return ok;
    }

   private:
    Iceoryx2TransportBackend* owner_;
    std::shared_ptr<HandleLifeGuard> life_guard_;
    uint64_t backend_id_;
    std::string channel_;
    std::string key_;
  };

  bool PublishShimKey(const std::string& key, const void* data, size_t size,
                      const MessageInfo& info) {
    if (!initialized_.load(std::memory_order_acquire)) {
      return false;
    }
    if (size > 0 && data == nullptr) {
      return false;
    }
    std::vector<RawMessageCallback> cbs;
    {
      std::lock_guard<std::mutex> lk(mtx_);
      if (!initialized_.load(std::memory_order_acquire)) {
        return false;
      }
      auto it = subscribers_.find(key);
      if (it != subscribers_.end()) {
        cbs = it->second;
      }
      auto lit = latch_caches_.find(key);
      if (lit != latch_caches_.end() && lit->second &&
          size <= TransportQos::kMaxLatchBytesPerChannel) {
        auto& c = *lit->second;
        ShimLatchSample s;
        if (data != nullptr && size > 0) {
          s.payload.assign(static_cast<const char*>(data), size);
        }
        s.info = info;
        c.total_bytes += s.payload.size();
        c.samples.push_back(std::move(s));
        while (c.samples.size() > c.max_depth ||
               (c.samples.size() > 1 &&
                c.total_bytes > TransportQos::kMaxLatchBytesPerChannel)) {
          c.total_bytes -= c.samples.front().payload.size();
          c.samples.pop_front();
        }
      }
    }
    for (const auto& cb : cbs) {
      if (cb) {
        cb(data, size, info);
      }
    }
    return true;
  }

 public:

  bool Subscribe(const std::string& channel,
                 RawMessageCallback callback) override {
    if (channel.empty() || !callback) {
      return false;
    }
    const std::string key = NormalizeIox2Key(channel);
    if (key.empty()) return false;
    std::lock_guard<std::mutex> lk(mtx_);
    if (!initialized_.load(std::memory_order_acquire)) {
      return false;
    }
    subscribers_[key].push_back(std::move(callback));
    return true;
  }

  void Unsubscribe(const std::string& channel) override {
    const std::string key = NormalizeIox2Key(channel);
    if (key.empty()) return;
    std::lock_guard<std::mutex> lk(mtx_);
    subscribers_.erase(key);
  }

 private:
  std::mutex mtx_;
  std::atomic<bool> initialized_{false};
  std::string config_;
 public:
  bool SupportsQos() const override { return true; }

  bool ConfigurePublisher(const std::string& channel,
                          const TransportQos& qos) override {
    const std::string key = NormalizeIox2Key(channel);
    if (key.empty()) return false;
    std::lock_guard<std::mutex> lk(mtx_);
    if (!initialized_.load(std::memory_order_acquire)) return false;
    ++shim_pub_refs_[key];
    if (qos.IsTransientLocal()) {
      auto& c = latch_caches_[key];
      if (!c) {
        c = std::make_shared<ShimLatchCache>();
        c->max_depth = qos.EffectiveDepth();
      } else {
        c->max_depth = std::max(c->max_depth, qos.EffectiveDepth());
      }
    }
    return true;
  }

  void ReleasePublisher(const std::string& channel) override {
    const std::string key = NormalizeIox2Key(channel);
    if (key.empty()) return;
    std::lock_guard<std::mutex> lk(mtx_);
    auto pit = shim_pub_refs_.find(key);
    if (pit != shim_pub_refs_.end()) {
      if (pit->second > 1) {
        --pit->second;
        return;
      }
      shim_pub_refs_.erase(pit);
    }
    latch_caches_.erase(key);
  }

  bool ReplayLatch(const std::string& channel, const TransportQos& qos,
                   RawMessageCallback callback) override {
    if (!qos.IsTransientLocal() || !callback) return false;
    const std::string key = NormalizeIox2Key(channel);
    if (key.empty()) return false;
    std::vector<ShimLatchSample> snap;
    bool handled = false;
    {
      std::lock_guard<std::mutex> lk(mtx_);
      if (!initialized_.load(std::memory_order_acquire)) return false;
      auto it = latch_caches_.find(key);
      if (it != latch_caches_.end() && it->second) {
        handled = true;
        const auto& samples = it->second->samples;
        const uint32_t lim = qos.EffectiveDepth();
        const size_t start =
            (samples.size() > lim) ? (samples.size() - lim) : 0;
        snap.assign(samples.begin() + static_cast<std::ptrdiff_t>(start),
                    samples.end());
      }
    }
    for (const auto& s : snap) {
      callback(s.payload.data(), s.payload.size(), s.info);
    }
    return handled;
  }

  bool SubscribeWithQos(const std::string& channel, const TransportQos& qos,
                        RawMessageCallback callback,
                        QosEventCallback /*event_cb*/ = nullptr) override {
    if (channel.empty() || !callback) return false;
    const std::string key = NormalizeIox2Key(channel);
    if (key.empty()) return false;
    auto cb_copy = qos.IsTransientLocal() ? callback : nullptr;
    std::vector<ShimLatchSample> snap;
    {
      std::lock_guard<std::mutex> lk(mtx_);
      if (!initialized_.load(std::memory_order_acquire)) return false;
      subscribers_[key].push_back(std::move(callback));
      if (qos.IsTransientLocal()) {
        auto it = latch_caches_.find(key);
        if (it != latch_caches_.end() && it->second) {
          const auto& samples = it->second->samples;
          const uint32_t lim = qos.EffectiveDepth();
          const size_t start =
              (samples.size() > lim) ? (samples.size() - lim) : 0;
          snap.assign(samples.begin() + static_cast<std::ptrdiff_t>(start),
                      samples.end());
        }
      }
    }
    if (cb_copy) {
      for (const auto& s : snap) {
        cb_copy(s.payload.data(), s.payload.size(), s.info);
      }
    }
    return true;
  }

 private:
  struct ShimLatchSample {
    std::string payload;
    MessageInfo info;
  };
  struct ShimLatchCache {
    uint32_t max_depth = 1;
    size_t total_bytes = 0;
    std::deque<ShimLatchSample> samples;
  };
  std::unordered_map<std::string, std::vector<RawMessageCallback>> subscribers_;
  std::unordered_map<std::string, std::shared_ptr<ShimLatchCache>>
      latch_caches_;
  std::unordered_map<std::string, uint32_t> shim_pub_refs_;
#endif
};

}  // namespace transport
}  // namespace cyber
}  // namespace apollo

extern "C" {

__attribute__((visibility("default"))) uint32_t
cyber_transport_plugin_abi_version() {
  return apollo::cyber::transport::kTransportPluginAbiVersion;
}

__attribute__((visibility("default")))
apollo::cyber::transport::ITransportBackend*
cyber_create_transport_backend() {
  return new apollo::cyber::transport::Iceoryx2TransportBackend();
}

__attribute__((visibility("default"))) void cyber_destroy_transport_backend(
    apollo::cyber::transport::ITransportBackend* ptr) {
  delete ptr;
}

#ifdef CYBER_HAS_ICEORYX2
__attribute__((visibility("default"))) bool
cyber_transport_rx_config_matches_v1(
    apollo::cyber::transport::ITransportBackend* ptr, const char* config) {
  using apollo::cyber::transport::Iceoryx2TransportBackend;
  return ptr && config &&
         static_cast<Iceoryx2TransportBackend*>(ptr)->RxConfigMatches(config);
}

__attribute__((visibility("default"))) bool
cyber_transport_rx_thread_applied_v1(
    apollo::cyber::transport::ITransportBackend* ptr, const char* channel,
    int cpu, int fifo) {
  using apollo::cyber::transport::Iceoryx2TransportBackend;
  return ptr && channel &&
         static_cast<Iceoryx2TransportBackend*>(ptr)->RxApplied(channel, cpu,
                                                               fifo);
}
#endif

}  // extern "C"
