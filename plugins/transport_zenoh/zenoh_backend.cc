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

#include <array>
#include <atomic>
#include <cctype>
#include <charconv>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <sstream>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include "cyber/transport/backend/transport_backend.h"

#ifdef CYBER_HAS_ZENOHC
#include <zenoh.h>
#endif

namespace apollo {
namespace cyber {
namespace transport {

namespace {

// Normalize CyberRT channel names (e.g. "/apollo/control") into valid Zenoh
// key expressions ("apollo/control"). Rejects wildcards, control chars, or NUL.
std::string NormalizeZenohKeyExpr(const std::string& channel) {
  std::string out;
  out.reserve(channel.size());
  bool prev_slash = true;  // strip leading '/'
  for (char c : channel) {
    const unsigned char uc = static_cast<unsigned char>(c);
    if (uc < 0x20 || uc == 0x7f || c == '*' || c == '$' || c == '?' ||
        c == '#' || std::isspace(uc)) {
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
  return out;
}

#ifdef CYBER_HAS_ZENOHC
thread_local int g_zenoh_callback_depth = 0;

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

bool ParseUnsignedSize(const std::string& s, size_t* out) {
  if (s.empty() || s.front() == '-') return false;
  size_t val = 0;
  auto res = std::from_chars(s.data(), s.data() + s.size(), val);
  if (res.ec != std::errc() || res.ptr != s.data() + s.size()) return false;
  *out = val;
  return true;
}

std::string JsonStringEscape(const std::string& s) {
  std::string out;
  out.reserve(s.size() + 2);
  out.push_back('"');
  for (char c : s) {
    const unsigned char uc = static_cast<unsigned char>(c);
    if (c == '"' || c == '\\') {
      out.push_back('\\');
      out.push_back(c);
    } else if (c == '\n') {
      out += "\\n";
    } else if (c == '\r') {
      out += "\\r";
    } else if (c == '\t') {
      out += "\\t";
    } else if (uc >= 0x20 && uc != 0x7f) {
      out.push_back(c);
    }
  }
  out.push_back('"');
  return out;
}

// MessageInfo::kSize is 40 bytes (+ 8 bytes send_time = 48 bytes).
constexpr size_t kMaxMetaAttachmentBytes = 64;

bool SerializeMetaAttachment(const MessageInfo& info,
                             std::array<uint8_t, kMaxMetaAttachmentBytes>* out,
                             size_t* out_len) {
  const size_t base = MessageInfo::kSize;
  const size_t total = base + sizeof(uint64_t);
  if (total > out->size()) {
    return false;
  }
  if (!info.SerializeTo(reinterpret_cast<char*>(out->data()), base)) {
    return false;
  }
  const uint64_t send_time = info.send_time();
  std::memcpy(out->data() + base, &send_time, sizeof(uint64_t));
  *out_len = total;
  return true;
}

void DeserializeMetaAttachment(const uint8_t* data, size_t len,
                               MessageInfo* info) {
  const size_t base = MessageInfo::kSize;
  if (len >= base) {
    info->DeserializeFrom(reinterpret_cast<const char*>(data), base);
  }
  if (len >= base + sizeof(uint64_t)) {
    uint64_t send_time = 0;
    std::memcpy(&send_time, data + base, sizeof(uint64_t));
    info->set_send_time(send_time);
  }
}
#endif

}  // namespace

/**
 * @brief Optional Zenoh transport backend plugin.
 *
 * Built as a standalone dynamically loadable shared object
 * (`libcyber_transport_zenoh.so`) so CyberRT core stays 100% pure C++20
 * with zero Rust/Cargo build dependency. When `zenohc` is available at build
 * time (`CYBER_HAS_ZENOHC=1`), uses native Zenoh sessions, cached express
 * publishers, non-blocking POSIX SHM allocation, zero-copy contiguous view
 * reception, and stack-serialized MessageInfo attachments.
 */
class ZenohTransportBackend final : public ITransportBackend {
 public:
#ifdef CYBER_HAS_ZENOHC
  ZenohTransportBackend() {
    z_internal_null(&session_);
#if defined(Z_FEATURE_SHARED_MEMORY) && defined(Z_FEATURE_UNSTABLE_API)
    z_internal_null(&shm_provider_);
#endif
  }
#endif

  ~ZenohTransportBackend() override { Shutdown(); }

  std::string Name() const override { return "zenoh"; }

#ifdef CYBER_HAS_ZENOHC
  bool Init(const std::string& config) override {
    std::unique_lock<std::mutex> lk(mtx_);
    state_cv_.wait(lk, [&]() { return state_ != LifecycleState::kShuttingDown; });
    if (state_ == LifecycleState::kRunning) {
      return true;
    }

    z_owned_config_t zcfg;
    const std::string trimmed = Trim(config);
    bool use_shm = true;
    size_t shm_mb = 64;
    express_ = true;
    congestion_ = Z_CONGESTION_CONTROL_DROP;

    if (!trimmed.empty() && trimmed.front() == '{') {
      if (zc_config_from_str(&zcfg, trimmed.c_str()) != Z_OK) {
        return false;
      }
      // Respect explicit shared_memory setting in JSON5 if disabled.
      if (trimmed.find("shared_memory") != std::string::npos &&
          trimmed.find("false") != std::string::npos) {
        use_shm = false;
      }
    } else {
      if (z_config_default(&zcfg) != Z_OK) {
        return false;
      }
      // Parse semicolon-separated key=value options:
      //   mode=peer|client|router;connect=tcp/127.0.0.1:7447;
      //   listen=tcp/127.0.0.1:7447;multicast=0|1;shm=1|0;shm_mb=64;
      //   express=1|0;congestion=drop|block
      std::string mode;
      std::vector<std::string> connects;
      std::vector<std::string> listens;
      int multicast = -1;

      std::stringstream ss(trimmed);
      std::string token;
      while (std::getline(ss, token, ';')) {
        token = Trim(token);
        if (token.empty()) continue;
        const auto eq = token.find('=');
        if (eq == std::string::npos) continue;
        const std::string k = Trim(token.substr(0, eq));
        const std::string v = Trim(token.substr(eq + 1));
        if (k == "mode" && (v == "peer" || v == "client" || v == "router")) {
          mode = v;
        } else if (k == "connect" && !v.empty()) {
          connects.push_back(v);
        } else if (k == "listen" && !v.empty()) {
          listens.push_back(v);
        } else if (k == "multicast") {
          multicast = (v == "0" || v == "false") ? 0 : 1;
        } else if (k == "shm") {
          use_shm = !(v == "0" || v == "false");
        } else if (k == "shm_mb") {
          size_t parsed = 64;
          if (ParseUnsignedSize(v, &parsed)) {
            shm_mb = std::max<size_t>(4, std::min<size_t>(1024, parsed));
          }
        } else if (k == "express") {
          express_ = !(v == "0" || v == "false");
        } else if (k == "congestion") {
          congestion_ = (v == "block") ? Z_CONGESTION_CONTROL_BLOCK
                                       : Z_CONGESTION_CONTROL_DROP;
        }
      }

      auto insert_cfg = [&](const char* key, const std::string& json_val) {
        if (zc_config_insert_json5(z_loan_mut(zcfg), key, json_val.c_str()) !=
            Z_OK) {
          z_drop(z_move(zcfg));
          return false;
        }
        return true;
      };

      if (!mode.empty() && !insert_cfg("mode", JsonStringEscape(mode))) {
        return false;
      }
      if (!connects.empty()) {
        std::string arr = "[";
        for (size_t i = 0; i < connects.size(); ++i) {
          if (i > 0) arr += ",";
          arr += JsonStringEscape(connects[i]);
        }
        arr += "]";
        if (!insert_cfg("connect/endpoints", arr)) return false;
      }
      if (!listens.empty()) {
        std::string arr = "[";
        for (size_t i = 0; i < listens.size(); ++i) {
          if (i > 0) arr += ",";
          arr += JsonStringEscape(listens[i]);
        }
        arr += "]";
        if (!insert_cfg("listen/endpoints", arr)) return false;
      }
      if (multicast == 0) {
        if (!insert_cfg("scouting/multicast/enabled", "false")) return false;
      } else if (multicast == 1) {
        if (!insert_cfg("scouting/multicast/enabled", "true")) return false;
      }
      if (!insert_cfg("transport/shared_memory/enabled",
                      use_shm ? "true" : "false")) {
        return false;
      }
    }

    z_open_options_t open_opts;
    z_open_options_default(&open_opts);
    if (z_open(&session_, z_move(zcfg), &open_opts) != Z_OK) {
      z_internal_null(&session_);
      return false;
    }

#if defined(Z_FEATURE_SHARED_MEMORY) && defined(Z_FEATURE_UNSTABLE_API)
    {
      std::lock_guard<std::mutex> shm_lk(shm_mtx_);
      shm_pool_bytes_ = shm_mb * 1024ULL * 1024ULL;
      if (use_shm &&
          z_posix_shm_provider_new(&shm_provider_, shm_pool_bytes_) == Z_OK) {
        has_shm_provider_.store(true, std::memory_order_release);
      } else {
        z_internal_null(&shm_provider_);
        has_shm_provider_.store(false, std::memory_order_release);
      }
    }
#endif

    config_ = config;
    state_ = LifecycleState::kRunning;
    initialized_.store(true, std::memory_order_release);
    return true;
  }

  void Shutdown() override {
    // Reject synchronous re-entrant Shutdown() from Zenoh's own callback thread
    // to prevent self-deadlock inside z_drop(sub)/z_close(session).
    if (g_zenoh_callback_depth > 0) {
      initialized_.store(false, std::memory_order_release);
      return;
    }

    std::unordered_map<std::string, std::shared_ptr<PublisherHolder>> pubs;
    std::unordered_map<std::string, std::vector<std::shared_ptr<SubscriberHolder>>>
        subs;
    std::vector<std::shared_ptr<SubscriberHolder>> retired;
    {
      std::unique_lock<std::mutex> lk(mtx_);
      if (state_ != LifecycleState::kRunning) {
        state_cv_.wait(lk,
                       [&]() { return state_ != LifecycleState::kShuttingDown; });
        return;
      }
      state_ = LifecycleState::kShuttingDown;
      initialized_.store(false, std::memory_order_release);
      pubs.swap(publishers_);
      subs.swap(subscribers_);
      retired.swap(retired_subscribers_);
    }

    // Drop subscribers outside mtx_ to avoid callback lock-order inversions.
    subs.clear();
    retired.clear();

    // Wait for all in-flight Publish() calls before dropping publishers/session.
    {
      std::unique_lock<std::shared_mutex> life_lk(lifecycle_mtx_);
      pubs.clear();

#if defined(Z_FEATURE_SHARED_MEMORY) && defined(Z_FEATURE_UNSTABLE_API)
      {
        std::lock_guard<std::mutex> shm_lk(shm_mtx_);
        if (has_shm_provider_.exchange(false, std::memory_order_acq_rel)) {
          z_drop(z_move(shm_provider_));
          z_internal_null(&shm_provider_);
        }
      }
#endif

      z_close_options_t close_opts;
      z_close_options_default(&close_opts);
      z_close(z_loan_mut(session_), &close_opts);
      z_drop(z_move(session_));
      z_internal_null(&session_);
    }

    {
      std::lock_guard<std::mutex> lk(mtx_);
      state_ = LifecycleState::kStopped;
    }
    state_cv_.notify_all();
  }

  bool Publish(const std::string& channel, const void* data, size_t size,
               const MessageInfo& info) override {
    if (!initialized_.load(std::memory_order_acquire) || channel.empty()) {
      return false;
    }
    if (size > 0 && data == nullptr) {
      return false;
    }
    const std::string key = NormalizeZenohKeyExpr(channel);
    if (key.empty()) {
      return false;
    }

    std::shared_lock<std::shared_mutex> life_lk(lifecycle_mtx_);
    if (!initialized_.load(std::memory_order_acquire)) {
      return false;
    }

    std::shared_ptr<PublisherHolder> pub;
    {
      std::lock_guard<std::mutex> lk(mtx_);
      if (state_ != LifecycleState::kRunning) {
        return false;
      }
      auto it = publishers_.find(key);
      if (it != publishers_.end()) {
        pub = it->second;
      } else {
        z_view_keyexpr_t ke;
        if (z_view_keyexpr_from_str(&ke, key.c_str()) != Z_OK) {
          return false;
        }
        auto holder = std::make_shared<PublisherHolder>();
        z_publisher_options_t opts;
        z_publisher_options_default(&opts);
        opts.is_express = express_;
        opts.congestion_control = congestion_;
        if (z_declare_publisher(z_loan(session_), &holder->pub, z_loan(ke),
                                &opts) != Z_OK) {
          return false;
        }
        holder->valid = true;
        publishers_.emplace(key, holder);
        pub = std::move(holder);
      }
    }

    z_owned_bytes_t payload;
    bool built_payload = false;

#if defined(Z_FEATURE_SHARED_MEMORY) && defined(Z_FEATURE_UNSTABLE_API)
    if (has_shm_provider_.load(std::memory_order_acquire) && size >= 4096 &&
        size <= shm_pool_bytes_ / 2) {
      std::lock_guard<std::mutex> shm_lk(shm_mtx_);
      if (has_shm_provider_.load(std::memory_order_acquire)) {
        z_buf_layout_alloc_result_t alloc_res;
        // Non-blocking GC+defrag allocation to prevent deadlocks under bursts.
        z_shm_provider_alloc_gc_defrag(&alloc_res, z_loan(shm_provider_), size);
        if (alloc_res.status == ZC_BUF_LAYOUT_ALLOC_STATUS_OK) {
          uint8_t* dst = z_shm_mut_data_mut(z_loan_mut(alloc_res.buf));
          if (dst != nullptr && size > 0) {
            std::memcpy(dst, data, size);
          }
          if (z_bytes_from_shm_mut(&payload, z_move(alloc_res.buf)) == Z_OK) {
            built_payload = true;
          }
        }
      }
    }
#endif

    if (!built_payload) {
      static const uint8_t kEmpty = 0;
      const uint8_t* src =
          (size > 0) ? static_cast<const uint8_t*>(data) : &kEmpty;
      if (z_bytes_copy_from_buf(&payload, src, size) != Z_OK) {
        return false;
      }
    }

    std::array<uint8_t, kMaxMetaAttachmentBytes> meta_buf{};
    size_t meta_len = 0;
    if (!SerializeMetaAttachment(info, &meta_buf, &meta_len)) {
      z_drop(z_move(payload));
      return false;
    }

    z_owned_bytes_t attachment;
    if (z_bytes_copy_from_buf(&attachment, meta_buf.data(), meta_len) != Z_OK) {
      z_drop(z_move(payload));
      return false;
    }

    z_publisher_put_options_t put_opts;
    z_publisher_put_options_default(&put_opts);
    put_opts.attachment = z_move(attachment);

    const z_result_t rc =
        z_publisher_put(z_loan(pub->pub), z_move(payload), &put_opts);
    pub.reset();
    return rc == Z_OK;
  }

  bool Subscribe(const std::string& channel,
                 RawMessageCallback callback) override {
    if (channel.empty() || !callback) {
      return false;
    }
    const std::string key = NormalizeZenohKeyExpr(channel);
    if (key.empty()) {
      return false;
    }

    std::shared_lock<std::shared_mutex> life_lk(lifecycle_mtx_);
    std::lock_guard<std::mutex> lk(mtx_);
    if (state_ != LifecycleState::kRunning) {
      return false;
    }

    z_view_keyexpr_t ke;
    if (z_view_keyexpr_from_str(&ke, key.c_str()) != Z_OK) {
      return false;
    }

    auto* ctx = new CallbackCtx{std::move(callback)};
    z_owned_closure_sample_t closure;
    z_closure_sample(&closure, &ZenohTransportBackend::OnSample,
                     &ZenohTransportBackend::OnDrop, ctx);

    auto holder = std::make_shared<SubscriberHolder>();
    z_subscriber_options_t sub_opts;
    z_subscriber_options_default(&sub_opts);
    if (z_declare_subscriber(z_loan(session_), &holder->sub, z_loan(ke),
                             z_move(closure), &sub_opts) != Z_OK) {
      return false;
    }
    holder->valid = true;
    subscribers_[key].push_back(std::move(holder));
    return true;
  }

  void Unsubscribe(const std::string& channel) override {
    const std::string key = NormalizeZenohKeyExpr(channel);
    if (key.empty()) return;
    std::vector<std::shared_ptr<SubscriberHolder>> removed;
    std::vector<std::shared_ptr<SubscriberHolder>> retired;
    {
      std::lock_guard<std::mutex> lk(mtx_);
      auto it = subscribers_.find(key);
      if (it != subscribers_.end()) {
        removed.swap(it->second);
        subscribers_.erase(it);
      }
      if (g_zenoh_callback_depth > 0) {
        // Defer z_drop() until a non-callback thread calls Unsubscribe/Shutdown.
        for (auto& h : removed) {
          retired_subscribers_.push_back(std::move(h));
        }
        return;
      }
      retired.swap(retired_subscribers_);
    }
    removed.clear();
    retired.clear();
  }

 private:
  enum class LifecycleState { kStopped, kRunning, kShuttingDown };

  struct CallbackCtx {
    RawMessageCallback cb;
  };

  struct PublisherHolder {
    z_owned_publisher_t pub;
    bool valid = false;
    ~PublisherHolder() {
      if (valid) {
        z_drop(z_move(pub));
      }
    }
  };

  struct SubscriberHolder {
    z_owned_subscriber_t sub;
    bool valid = false;
    ~SubscriberHolder() {
      if (valid) {
        z_drop(z_move(sub));
      }
    }
  };

  static void OnSample(z_loaned_sample_t* sample, void* context) {
    auto* ctx = static_cast<CallbackCtx*>(context);
    if (!ctx || !ctx->cb || !sample) {
      return;
    }

    struct DepthGuard {
      DepthGuard() { ++g_zenoh_callback_depth; }
      ~DepthGuard() { --g_zenoh_callback_depth; }
    } depth_guard;

    const z_loaned_bytes_t* payload = z_sample_payload(sample);
    if (!payload) return;

    MessageInfo info;
    const z_loaned_bytes_t* att = z_sample_attachment(sample);
    if (att != nullptr) {
#if defined(Z_FEATURE_UNSTABLE_API)
      z_view_slice_t att_view;
      if (z_bytes_get_contiguous_view(att, &att_view) == Z_OK) {
        DeserializeMetaAttachment(z_slice_data(z_loan(att_view)),
                                  z_slice_len(z_loan(att_view)), &info);
      } else
#endif
      {
        z_owned_slice_t att_slice;
        if (z_bytes_to_slice(att, &att_slice) == Z_OK) {
          DeserializeMetaAttachment(z_slice_data(z_loan(att_slice)),
                                    z_slice_len(z_loan(att_slice)), &info);
          z_drop(z_move(att_slice));
        }
      }
    }

#if defined(Z_FEATURE_UNSTABLE_API)
    // Zero-copy fast path: directly view contiguous SHM or single-chunk bytes.
    z_view_slice_t payload_view;
    if (z_bytes_get_contiguous_view(payload, &payload_view) == Z_OK) {
      ctx->cb(z_slice_data(z_loan(payload_view)),
              z_slice_len(z_loan(payload_view)), info);
      return;
    }
#endif

    z_owned_slice_t payload_slice;
    if (z_bytes_to_slice(payload, &payload_slice) != Z_OK) {
      return;
    }
    ctx->cb(z_slice_data(z_loan(payload_slice)),
            z_slice_len(z_loan(payload_slice)), info);
    z_drop(z_move(payload_slice));
  }

  static void OnDrop(void* context) {
    delete static_cast<CallbackCtx*>(context);
  }

  std::shared_mutex lifecycle_mtx_;
  std::mutex mtx_;
  std::condition_variable state_cv_;
  LifecycleState state_ = LifecycleState::kStopped;
  std::atomic<bool> initialized_{false};
  bool express_ = true;
  z_congestion_control_t congestion_ = Z_CONGESTION_CONTROL_DROP;
  std::string config_;
  z_owned_session_t session_;
#if defined(Z_FEATURE_SHARED_MEMORY) && defined(Z_FEATURE_UNSTABLE_API)
  std::mutex shm_mtx_;
  z_owned_shm_provider_t shm_provider_;
  std::atomic<bool> has_shm_provider_{false};
  size_t shm_pool_bytes_ = 64ULL * 1024ULL * 1024ULL;
#endif
  std::unordered_map<std::string, std::shared_ptr<PublisherHolder>> publishers_;
  std::unordered_map<std::string, std::vector<std::shared_ptr<SubscriberHolder>>>
      subscribers_;
  std::vector<std::shared_ptr<SubscriberHolder>> retired_subscribers_;
#else
  bool Init(const std::string& config) override {
    std::lock_guard<std::mutex> lk(mtx_);
    config_ = config;
    initialized_.store(true, std::memory_order_release);
    return true;
  }

  void Shutdown() override {
    std::lock_guard<std::mutex> lk(mtx_);
    initialized_.store(false, std::memory_order_release);
    subscribers_.clear();
  }

  bool Publish(const std::string& channel, const void* data, size_t size,
               const MessageInfo& info) override {
    if (!initialized_.load(std::memory_order_acquire) || channel.empty()) {
      return false;
    }
    const std::string key = NormalizeZenohKeyExpr(channel);
    if (key.empty()) return false;
    std::vector<RawMessageCallback> cbs;
    {
      std::lock_guard<std::mutex> lk(mtx_);
      auto it = subscribers_.find(key);
      if (it != subscribers_.end()) {
        cbs = it->second;
      }
    }
    for (const auto& cb : cbs) {
      if (cb) {
        cb(data, size, info);
      }
    }
    return true;
  }

  bool Subscribe(const std::string& channel,
                 RawMessageCallback callback) override {
    if (channel.empty() || !callback) {
      return false;
    }
    const std::string key = NormalizeZenohKeyExpr(channel);
    if (key.empty()) return false;
    std::lock_guard<std::mutex> lk(mtx_);
    if (!initialized_.load(std::memory_order_acquire)) {
      return false;
    }
    subscribers_[key].push_back(std::move(callback));
    return true;
  }

  void Unsubscribe(const std::string& channel) override {
    const std::string key = NormalizeZenohKeyExpr(channel);
    if (key.empty()) return;
    std::lock_guard<std::mutex> lk(mtx_);
    subscribers_.erase(key);
  }

 private:
  std::mutex mtx_;
  std::atomic<bool> initialized_{false};
  std::string config_;
  std::unordered_map<std::string, std::vector<RawMessageCallback>> subscribers_;
#endif
};

}  // namespace transport
}  // namespace cyber
}  // namespace apollo

extern "C" {

__attribute__((visibility("default"))) uint32_t
cyber_transport_plugin_abi_version() {
  return 1;
}

__attribute__((visibility("default")))
apollo::cyber::transport::ITransportBackend*
cyber_create_transport_backend() {
  return new apollo::cyber::transport::ZenohTransportBackend();
}

__attribute__((visibility("default"))) void cyber_destroy_transport_backend(
    apollo::cyber::transport::ITransportBackend* ptr) {
  delete ptr;
}

}  // extern "C"
