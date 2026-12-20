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

#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <charconv>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <deque>
#include <memory>
#include <sys/resource.h>

#include <mutex>
#include <shared_mutex>
#include <sstream>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include "cyber/transport/backend/monitor_preview.h"
#include "cyber/transport/backend/transport_backend.h"
#include "cyber/transport/backend/zenoh_matching.h"
#include "cyber/transport/security/security_policy.h"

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

std::string NormalizeZenohRpcKeyExpr(const std::string& service_name) {
  const std::string norm = NormalizeZenohKeyExpr(service_name);
  if (norm.empty()) return "";
  return "cyber/rpc/" + norm;
}

// POD schema RPCs are multi-publisher discovery queries: replicas must remain
// addressable with target=ALL and must not shadow each other under
// BEST_MATCHING's nearest-complete selection. Ordinary RPC keeps defaults.
bool IsPodSchemaRpcKey(const std::string& normalized_rpc_key) {
  return normalized_rpc_key.rfind("cyber/rpc/cyber/pod_schema/v1/", 0) == 0;
}

bool IsSplitOptionKey(const std::string& key) {
  return key == "bulk_listen" || key == "bulk_connect" ||
         key == "control_listen" || key == "control_connect" ||
         key == "bulk_channel" || key == "control_channel";
}

struct LatchSample {
  std::string payload;
  MessageInfo info;
};

struct ChannelLatchCache {
  uint32_t max_depth = 1;
  uint32_t ref_count = 0;
  size_t total_bytes = 0;
  bool queryable_registered = false;
  std::deque<LatchSample> samples;
};

void AppendU32Le(std::string* out, uint32_t v) {
  uint8_t b[4] = {
      static_cast<uint8_t>(v & 0xFFu),
      static_cast<uint8_t>((v >> 8) & 0xFFu),
      static_cast<uint8_t>((v >> 16) & 0xFFu),
      static_cast<uint8_t>((v >> 24) & 0xFFu),
  };
  out->append(reinterpret_cast<const char*>(b), 4);
}

bool ReadU32Le(const uint8_t* p, size_t len, size_t* off, uint32_t* out) {
  if (*off > len || len - *off < 4) return false;
  *out = static_cast<uint32_t>(p[*off]) |
         (static_cast<uint32_t>(p[*off + 1]) << 8) |
         (static_cast<uint32_t>(p[*off + 2]) << 16) |
         (static_cast<uint32_t>(p[*off + 3]) << 24);
  *off += 4;
  return true;
}

void AppendU64Le(std::string* out, uint64_t v) {
  uint8_t b[8];
  for (int i = 0; i < 8; ++i) {
    b[i] = static_cast<uint8_t>((v >> (i * 8)) & 0xFFu);
  }
  out->append(reinterpret_cast<const char*>(b), 8);
}

bool ReadU64Le(const uint8_t* p, size_t len, size_t* off, uint64_t* out) {
  if (*off > len || len - *off < 8) return false;
  uint64_t v = 0;
  for (int i = 0; i < 8; ++i) {
    v |= (static_cast<uint64_t>(p[*off + i]) << (i * 8));
  }
  *off += 8;
  *out = v;
  return true;
}

std::string EncodeLatchBatch(const std::vector<LatchSample>& samples) {
  std::string out;
  out.append("ZLCH", 4);
  AppendU32Le(&out, static_cast<uint32_t>(samples.size()));
  for (const auto& s : samples) {
    std::string meta(MessageInfo::kSize, static_cast<char>(0));
    s.info.SerializeTo(meta.data(), MessageInfo::kSize);
    AppendU64Le(&meta, s.info.send_time());
    AppendU32Le(&out, static_cast<uint32_t>(meta.size()));
    out.append(meta);
    AppendU32Le(&out, static_cast<uint32_t>(s.payload.size()));
    out.append(s.payload);
  }
  return out;
}

bool DecodeLatchBatch(const std::string& bytes,
                      std::vector<LatchSample>* out) {
  if (bytes.size() < 8 || std::memcmp(bytes.data(), "ZLCH", 4) != 0) {
    return false;
  }
  const auto* p = reinterpret_cast<const uint8_t*>(bytes.data());
  const size_t len = bytes.size();
  size_t off = 4;
  uint32_t count = 0;
  if (!ReadU32Le(p, len, &off, &count) || count > TransportQos::kMaxDepth) {
    return false;
  }
  std::vector<LatchSample> decoded;
  decoded.reserve(count);
  size_t total_payload_bytes = 0;
  for (uint32_t i = 0; i < count; ++i) {
    uint32_t mlen = 0;
    if (!ReadU32Le(p, len, &off, &mlen) || mlen > len - off ||
        mlen < MessageInfo::kSize) {
      return false;
    }
    LatchSample s;
    if (!s.info.DeserializeFrom(reinterpret_cast<const char*>(p + off),
                                MessageInfo::kSize)) {
      return false;
    }
    if (mlen >= MessageInfo::kSize + sizeof(uint64_t)) {
      size_t st_off = off + MessageInfo::kSize;
      uint64_t st = 0;
      if (!ReadU64Le(p, off + mlen, &st_off, &st)) {
        return false;
      }
      s.info.set_send_time(st);
    }
    off += mlen;
    uint32_t plen = 0;
    if (!ReadU32Le(p, len, &off, &plen) || plen > len - off) return false;
    if (plen > TransportQos::kMaxLatchBytesPerChannel - total_payload_bytes) {
      return false;
    }
    total_payload_bytes += plen;
    s.payload.assign(reinterpret_cast<const char*>(p + off), plen);
    off += plen;
    decoded.push_back(std::move(s));
  }
  if (off != len) return false;
  *out = std::move(decoded);
  return true;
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

bool ParseBoundedSize(const std::string& s, size_t lo, size_t hi, size_t* out) {
  size_t val = 0;
  if (!ParseUnsignedSize(s, &val) || val < lo || val > hi) return false;
  *out = val;
  return true;
}

bool ParseStringBool(const std::string& s, bool* out) {
  return security::detail::ParseBoolValue(s, out);
}

int64_t SteadyNowNs() {
  return std::chrono::duration_cast<std::chrono::nanoseconds>(
             std::chrono::steady_clock::now().time_since_epoch())
      .count();
}

bool IsTopologyKey(const std::string& key) {
  return key == "cyber/topology/announce" ||
         key == "cyber/topology/discover";
}

bool IsPreviewExcludedKey(const std::string& key) {
  return IsTopologyKey(key) || key.rfind("cyber/topology/", 0) == 0 ||
         key.rfind("cyber/monitor/preview/", 0) == 0;
}

bool IsPrimaryReservedKey(const std::string& key) {
  return IsPreviewExcludedKey(key) || key == "cyber/rpc" ||
         key.rfind("cyber/rpc/", 0) == 0;
}

bool IsReservedSplitPinKey(const std::string& key) {
  return IsPrimaryReservedKey(key) || key == "cyber/topology" ||
         key == "cyber/monitor";
}

bool ValidateNativeEndpoint(const std::string& ep) {
  bool is_tls = ep.rfind("tls/", 0) == 0;
  bool is_tcp = ep.rfind("tcp/", 0) == 0;
  if (!is_tls && !is_tcp) return false;
  const std::string hp = ep.substr(4);
  if (hp.empty() || hp.find_first_of(" \t\r\n") != std::string::npos) {
    return false;
  }
  const auto colon = hp.rfind(':');
  if (colon == std::string::npos || colon == 0 || colon + 1 >= hp.size()) {
    return false;
  }
  if (hp.find(':') != colon) return false;
  const std::string host = hp.substr(0, colon);
  if (host.empty() || host.find('/') != std::string::npos) return false;
  const std::string port_s = hp.substr(colon + 1);
  if (port_s.size() > 1 && port_s.front() == '0') return false;
  size_t port = 0;
  return ParseBoundedSize(port_s, 1, 65535, &port);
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
#ifdef CYBER_HAS_ZENOHC
#define CYBER_ZENOH_MATCHING_BASE , public IZenohMatchingBackend
#else
#define CYBER_ZENOH_MATCHING_BASE
#endif
class ZenohTransportBackend final : public ITransportBackend
    CYBER_ZENOH_MATCHING_BASE {
 public:
  static constexpr int kPrimaryLane = 0;
  static constexpr int kBulkLane = 1;
  static constexpr int kControlLane = 2;
  static constexpr int kLaneCount = 3;
#ifdef CYBER_HAS_ZENOHC
  ZenohTransportBackend() {
    for (auto& s : sessions_) {
      z_internal_null(&s);
    }
  }
#endif

  struct HandleLifeGuard {
    std::shared_mutex mtx;
    std::atomic<bool> alive{true};
  };

  ~ZenohTransportBackend() override {
    {
      std::unique_lock<std::shared_mutex> glk(handle_life_guard_->mtx);
      handle_life_guard_->alive.store(false, std::memory_order_release);
    }
    Shutdown();
  }

 private:
  std::shared_ptr<HandleLifeGuard> handle_life_guard_ =
      std::make_shared<HandleLifeGuard>();

 public:

  std::string Name() const override { return "zenoh"; }

#ifdef CYBER_HAS_ZENOHC
  bool Init(const std::string& config) override {
    std::unique_lock<std::mutex> lk(mtx_);
    state_cv_.wait(lk, [&]() { return state_ != LifecycleState::kShuttingDown; });
    if (state_ == LifecycleState::kRunning) {
      return true;
    }

    static std::once_flag log_once;
    std::call_once(log_once, []() { zc_init_log_from_env_or("error"); });
    z_owned_config_t zcfg;
    const std::string trimmed = Trim(config);
    bool use_shm = true;
    size_t shm_mb = 64;
    bool explicit_shm_mb = false;
    shm_threshold_.store(4096, std::memory_order_release);
    express_ = false;
    congestion_ = Z_CONGESTION_CONTROL_BLOCK;
    monitor_preview_enabled_ = false;
    preview_ms_ = 100;
    preview_bytes_ = 256;
    bulk_threshold_ = 65536;
    bool tls_enabled = false;
    bool split_mode = false;
    bool split_listen = false;
    bool bulk_enabled = false;
    bool control_enabled = false;
    std::string primary_ep;
    std::string bulk_ep;
    std::string control_ep;
    std::unordered_set<std::string> split_bulk_pins;
    std::unordered_set<std::string> split_control_pins;

    if (!trimmed.empty() && trimmed.front() == '{') {
      if (zc_config_from_str(&zcfg, trimmed.c_str()) != Z_OK) {
        return false;
      }
      // Respect explicit transport/shared_memory/enabled setting in JSON5.
      {
        z_owned_string_t shm_cfg;
        z_internal_null(&shm_cfg);
        if (zc_config_get_from_str(z_loan(zcfg),
                                   "transport/shared_memory/enabled",
                                   &shm_cfg) == Z_OK) {
          std::string val(z_string_data(z_loan(shm_cfg)),
                          z_string_len(z_loan(shm_cfg)));
          z_drop(z_move(shm_cfg));
          if (Trim(val) == "false") {
            use_shm = false;
          }
        }
      }
      // Detect and validate TLS settings if present in JSON5 config.
      if (trimmed.find("tls") != std::string::npos) {
        auto get_json5_str = [&](const char* key) -> std::string {
          z_owned_string_t s;
          z_internal_null(&s);
          if (zc_config_get_from_str(z_loan(zcfg), key, &s) != Z_OK) {
            return "";
          }
          std::string val(z_string_data(z_loan(s)), z_string_len(z_loan(s)));
          z_drop(z_move(s));
          val = Trim(val);
          if (val.size() >= 2 && val.front() == '"' && val.back() == '"') {
            val = val.substr(1, val.size() - 2);
          }
          return val;
        };
        security::TlsConfig jcfg;
        jcfg.root_ca_cert = get_json5_str("transport/link/tls/root_ca_certificate");
        jcfg.cert_chain = get_json5_str("transport/link/tls/listen_certificate");
        if (jcfg.cert_chain.empty()) {
          jcfg.cert_chain = get_json5_str("transport/link/tls/connect_certificate");
        }
        jcfg.private_key = get_json5_str("transport/link/tls/listen_private_key");
        if (jcfg.private_key.empty()) {
          jcfg.private_key = get_json5_str("transport/link/tls/connect_private_key");
        }
        const std::string mtls_s = get_json5_str("transport/link/tls/enable_mtls");
        jcfg.enable_mtls = (mtls_s == "true");
        jcfg.enable_tls = jcfg.enable_mtls || !jcfg.root_ca_cert.empty() ||
                          !jcfg.cert_chain.empty() || !jcfg.private_key.empty();
        if (jcfg.IsEnabled()) {
          std::string tls_err;
          if (!security::ValidateTlsConfig(jcfg, &tls_err)) {
            z_drop(z_move(zcfg));
            return false;
          }
          tls_enabled = true;
        }
      }
    } else {
      // Parse semicolon-separated key=value options. Legacy keys keep their
      // historical lenient behavior (unknown keys ignored, ranges clamped);
      // newer keys reject invalid values. Optional bulk_*/control_* keys
      // select the strict split TCP/TLS session contract:
      //   mode=peer|client|router;connect=tcp/127.0.0.1:7447;
      //   listen=tcp/127.0.0.1:7447;multicast=0|1;shm=1|0;shm_mb=64;
      //   express=1|0;congestion=drop|block;monitor_preview=1;
      //   preview_ms=100;preview_bytes=256;block_timeout_ms=1500;
      //   reconnect_ms=1000;bulk_threshold=65536;bulk_connect=...;
      //   control_listen=...;bulk_channel=/x;control_channel=/y
      std::string mode;
      std::vector<std::string> connects;
      std::vector<std::string> listens;
      std::vector<std::string> bulk_connects;
      std::vector<std::string> bulk_listens;
      std::vector<std::string> control_connects;
      std::vector<std::string> control_listens;
      std::vector<std::string> bulk_pin_raw;
      std::vector<std::string> control_pin_raw;
      bool split_invalid = false;
      bool invalid_mode = false;
      bool primary_endpoint_empty = false;
      int multicast = -1;
      size_t parsed_shm_threshold = 4096;
      size_t kv_preview_ms = 100;
      size_t kv_preview_bytes = 256;
      size_t kv_block_timeout_ms = 1500;
      size_t kv_reconnect_ms = 1000;
      size_t kv_bulk_threshold = 65536;
      bool kv_monitor_preview = false;

      std::stringstream ss(trimmed);
      std::string token;
      while (std::getline(ss, token, ';')) {
        token = Trim(token);
        if (token.empty()) continue;
        const auto eq = token.find('=');
        if (eq == std::string::npos) {
          if (IsSplitOptionKey(token)) {
            split_mode = true;
            split_invalid = true;
          }
          continue;
        }
        const std::string k = Trim(token.substr(0, eq));
        const std::string v = Trim(token.substr(eq + 1));
        size_t parsed = 0;
        if (k == "mode") {
          if (v == "peer" || v == "client" || v == "router") {
            mode = v;
          } else {
            invalid_mode = true;
          }
        } else if (k == "connect") {
          if (v.empty()) {
            primary_endpoint_empty = true;
          } else {
            connects.push_back(v);
          }
        } else if (k == "listen") {
          if (v.empty()) {
            primary_endpoint_empty = true;
          } else {
            listens.push_back(v);
          }
        } else if (k == "bulk_connect" || k == "bulk_listen" ||
                   k == "control_connect" || k == "control_listen") {
          split_mode = true;
          if (v.empty()) {
            split_invalid = true;
          } else if (k == "bulk_connect") {
            bulk_connects.push_back(v);
          } else if (k == "bulk_listen") {
            bulk_listens.push_back(v);
          } else if (k == "control_connect") {
            control_connects.push_back(v);
          } else {
            control_listens.push_back(v);
          }
        } else if (k == "bulk_channel") {
          split_mode = true;
          bulk_pin_raw.push_back(v);
        } else if (k == "control_channel") {
          split_mode = true;
          control_pin_raw.push_back(v);
        } else if (k == "multicast") {
          multicast = (v == "0" || v == "false") ? 0 : 1;
        } else if (k == "shm" || k == "enable_shm") {
          use_shm = !(v == "0" || v == "false");
        } else if (k == "shm_mb" || k == "shm_pool_mb") {
          if (ParseUnsignedSize(v, &parsed)) {
            shm_mb = std::max<size_t>(1, std::min<size_t>(1024, parsed));
            explicit_shm_mb = true;
          }
        } else if (k == "shm_threshold") {
          if (ParseUnsignedSize(v, &parsed)) {
            parsed_shm_threshold =
                std::max<size_t>(64, std::min<size_t>(16ULL << 20, parsed));
          }
        } else if (k == "express") {
          express_ = !(v == "0" || v == "false");
        } else if (k == "congestion") {
          if (v == "block") {
            congestion_ = Z_CONGESTION_CONTROL_BLOCK;
          } else if (v == "drop") {
            congestion_ = Z_CONGESTION_CONTROL_DROP;
          } else {
            return false;
          }
        } else if (k == "monitor_preview") {
          if (!ParseStringBool(v, &kv_monitor_preview)) return false;
        } else if (k == "preview_ms") {
          if (!ParseBoundedSize(v, 10, 5000, &kv_preview_ms)) return false;
        } else if (k == "preview_bytes") {
          if (!ParseBoundedSize(v, 1, monitor_preview::kMaxBytes,
                                &kv_preview_bytes)) {
            return false;
          }
        } else if (k == "block_timeout_ms") {
          if (!ParseBoundedSize(v, 1, 60000, &kv_block_timeout_ms)) {
            return false;
          }
        } else if (k == "reconnect_ms") {
          if (!ParseBoundedSize(v, 100, 60000, &kv_reconnect_ms)) {
            return false;
          }
        } else if (k == "bulk_threshold") {
          if (!ParseBoundedSize(v, 1, 1073741824ULL, &kv_bulk_threshold)) {
            return false;
          }
        }
      }

      security::TlsConfig tls_cfg;
      std::string tls_err;
      if (!security::ParseTlsConfigFromKv(trimmed, &tls_cfg, &tls_err)) {
        return false;
      }
      if (tls_cfg.IsEnabled()) {
        if (!security::ValidateTlsConfig(tls_cfg, &tls_err)) {
          return false;
        }
        tls_enabled = true;
      }
      if (split_mode) {
        if (split_invalid || invalid_mode || primary_endpoint_empty ||
            mode == "router") {
          return false;
        }
        if (connects.empty() == listens.empty()) return false;
        split_listen = !listens.empty();
        const auto& peps = split_listen ? listens : connects;
        if (peps.size() != 1) return false;
        primary_ep = peps[0];
        auto parse_lane = [&](const std::vector<std::string>& lane_connects,
                              const std::vector<std::string>& lane_listens,
                              bool* enabled, std::string* ep) -> bool {
          if (lane_connects.empty() && lane_listens.empty()) return true;
          const auto& chosen = split_listen ? lane_listens : lane_connects;
          const auto& other = split_listen ? lane_connects : lane_listens;
          if (!other.empty() || chosen.size() != 1) return false;
          if (!ValidateNativeEndpoint(chosen[0])) return false;
          *enabled = true;
          *ep = chosen[0];
          return true;
        };
        auto parse_pins = [&](const std::vector<std::string>& raw,
                              std::unordered_set<std::string>* out) -> bool {
          for (const auto& pin : raw) {
            if (pin.empty() || pin.front() != '/') return false;
            const std::string norm = NormalizeZenohKeyExpr(pin);
            if (norm.empty() || IsReservedSplitPinKey(norm)) return false;
            if (!out->insert(norm).second) return false;
          }
          return true;
        };
        if (!parse_lane(bulk_connects, bulk_listens, &bulk_enabled,
                        &bulk_ep) ||
            !parse_lane(control_connects, control_listens, &control_enabled,
                        &control_ep)) {
          return false;
        }
        if (!parse_pins(bulk_pin_raw, &split_bulk_pins) ||
            !parse_pins(control_pin_raw, &split_control_pins)) {
          return false;
        }
        if ((!split_bulk_pins.empty() && !bulk_enabled) ||
            (!split_control_pins.empty() && !control_enabled)) {
          return false;
        }
        for (const auto& pin : split_bulk_pins) {
          if (split_control_pins.count(pin)) return false;
        }
        if (!ValidateNativeEndpoint(primary_ep) ||
            (bulk_enabled && !ValidateNativeEndpoint(bulk_ep)) ||
            (control_enabled && !ValidateNativeEndpoint(control_ep))) {
          return false;
        }
        const bool primary_tls = primary_ep.rfind("tls/", 0) == 0;
        if ((bulk_enabled &&
             (bulk_ep.rfind("tls/", 0) == 0) != primary_tls) ||
            (control_enabled &&
             (control_ep.rfind("tls/", 0) == 0) != primary_tls)) {
          return false;
        }
        std::unordered_set<std::string> all_eps;
        if (!all_eps.insert(primary_ep).second) return false;
        if (bulk_enabled && !all_eps.insert(bulk_ep).second) return false;
        if (control_enabled && !all_eps.insert(control_ep).second) {
          return false;
        }
        if (tls_cfg.IsEnabled() && !primary_tls) return false;
        if (multicast == 1) return false;
        mode = mode.empty() ? "peer" : mode;
        if (mode != "peer" && mode != "client") return false;
        if (split_listen && mode == "client") return false;
      } else if (tls_cfg.IsEnabled()) {
        // Prevent silent plaintext downgrade when TLS/mTLS is enabled.
        for (const auto& ep : connects) {
          if (ep.rfind("tls/", 0) != 0) return false;
        }
        for (const auto& ep : listens) {
          if (ep.rfind("tls/", 0) != 0) return false;
        }
      }
      if (z_config_default(&zcfg) != Z_OK) {
        return false;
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
        if (!split_mode) {
          std::string arr = "[";
          for (size_t i = 0; i < connects.size(); ++i) {
            if (i > 0) arr += ",";
            arr += JsonStringEscape(connects[i]);
          }
          arr += "]";
          if (!insert_cfg("connect/endpoints", arr)) return false;
        }
        const size_t retry_init_ms =
            std::min<size_t>(500, kv_reconnect_ms);
        const std::string retry =
            "{\"period_init_ms\":" + std::to_string(retry_init_ms) +
            ",\"period_max_ms\":" + std::to_string(kv_reconnect_ms) +
            ",\"period_increase_factor\":2}";
        if (!insert_cfg("connect/retry", retry)) return false;
      }
      if (!split_mode && !listens.empty()) {
        std::string arr = "[";
        for (size_t i = 0; i < listens.size(); ++i) {
          if (i > 0) arr += ",";
          arr += JsonStringEscape(listens[i]);
        }
        arr += "]";
        if (!insert_cfg("listen/endpoints", arr)) return false;
      }
      if (tls_cfg.IsEnabled()) {
        for (const auto& kv : security::BuildZenohTlsJson5Entries(tls_cfg)) {
          if (!insert_cfg(kv.first.c_str(), kv.second)) return false;
        }
      }
      if (split_mode) {
        if (!insert_cfg("scouting/multicast/enabled", "false") ||
            !insert_cfg("scouting/gossip/enabled", "false")) {
          return false;
        }
      } else if (multicast == 0) {
        if (!insert_cfg("scouting/multicast/enabled", "false")) return false;
      } else if (multicast == 1) {
        if (!insert_cfg("scouting/multicast/enabled", "true")) return false;
      }
      if (!insert_cfg("transport/shared_memory/enabled",
                      use_shm ? "true" : "false")) {
        return false;
      }
      if (!insert_cfg(
              "transport/link/tx/queue/congestion_control/block/"
              "wait_before_close",
              std::to_string(kv_block_timeout_ms * 1000ULL))) {
        return false;
      }
      if (!insert_cfg("transport/link/tx/queue/size/data_low", "12") ||
          !insert_cfg("transport/link/tx/queue/size/data_high", "8")) {
        return false;
      }
      if (!insert_cfg("transport/unicast/qos/enabled", "true")) {
        return false;
      }

      shm_threshold_.store(parsed_shm_threshold, std::memory_order_release);
      monitor_preview_enabled_ = kv_monitor_preview;
      preview_ms_ = static_cast<uint32_t>(kv_preview_ms);
      preview_bytes_ = kv_preview_bytes;
      bulk_threshold_ = kv_bulk_threshold;
    }

    z_open_options_t open_opts;
    z_open_options_default(&open_opts);
    bool opened_ok = true;
    std::array<bool, kLaneCount> opened_lanes{false, false, false};
    const std::array<bool, kLaneCount> want_lanes{
        true, bulk_enabled, control_enabled};
    if (split_mode && opened_ok) {
      auto insert_lane_ep = [&](z_owned_config_t* c, const std::string& ep) {
        const std::string arr = "[" + JsonStringEscape(ep) + "]";
        const char* key =
            split_listen ? "listen/endpoints" : "connect/endpoints";
        return zc_config_insert_json5(z_loan_mut(*c), key, arr.c_str()) ==
               Z_OK;
      };
      for (int lane = 0; lane < kLaneCount; ++lane) {
        if (!want_lanes[lane]) continue;
        const std::string& ep = lane == kPrimaryLane
                                    ? primary_ep
                                    : (lane == kBulkLane ? bulk_ep : control_ep);
        z_owned_config_t lane_cfg;
        z_internal_null(&lane_cfg);
        z_config_clone(&lane_cfg, z_loan(zcfg));
        if (!insert_lane_ep(&lane_cfg, ep)) {
          z_drop(z_move(lane_cfg));
          opened_ok = false;
          break;
        }
        if (z_open(&sessions_[lane], z_move(lane_cfg), &open_opts) != Z_OK) {
          z_internal_null(&sessions_[lane]);
          opened_ok = false;
          break;
        }
        opened_lanes[lane] = true;
      }
      z_drop(z_move(zcfg));
      if (opened_ok) {
        for (int lane = 0; lane < kLaneCount; ++lane) {
          session_valid_[lane] = opened_lanes[lane];
        }
      }
    } else {
      if (z_open(&sessions_[kPrimaryLane], z_move(zcfg), &open_opts) != Z_OK) {
        z_internal_null(&sessions_[kPrimaryLane]);
        return false;
      }
      session_valid_[kPrimaryLane] = true;
      opened_lanes[kPrimaryLane] = true;
    }
    if (!opened_ok) {
      for (int lane = 0; lane < kLaneCount; ++lane) {
        if (!opened_lanes[lane]) continue;
        z_close_options_t close_opts;
        z_close_options_default(&close_opts);
        z_close(z_loan_mut(sessions_[lane]), &close_opts);
        z_drop(z_move(sessions_[lane]));
        z_internal_null(&sessions_[lane]);
        session_valid_[lane] = false;
      }
      return false;
    }

#if defined(Z_FEATURE_SHARED_MEMORY) && defined(Z_FEATURE_UNSTABLE_API)
    {
      std::lock_guard<std::mutex> shm_lk(shm_mtx_);
      shm_provider_.reset();
      has_shm_provider_.store(false, std::memory_order_release);
      shm_pool_bytes_.store(0, std::memory_order_release);
      if (use_shm) {
        // Zenoh POSIX SHM locks pages (RLIMIT_MEMLOCK); cap initial attempt to
        // RLIMIT_MEMLOCK and gracefully step down by half (page-aligned).
        size_t try_bytes = shm_mb * 1024ULL * 1024ULL;
        constexpr size_t kMinShmBytes = 1ULL * 1024ULL * 1024ULL;
        struct rlimit rl {};
        if (getrlimit(RLIMIT_MEMLOCK, &rl) == 0 && rl.rlim_cur != RLIM_INFINITY) {
          // Cross-process Zenoh SHM also allocates internal watchdog + peer
          // mappings; if RLIMIT_MEMLOCK is below 32 MiB and the user did not
          // explicitly size shm_mb, skip SHM to avoid ENOMEM frame-drop thrash.
          constexpr size_t kMinCrossProcMemlock = 32ULL * 1024ULL * 1024ULL;
          if (!explicit_shm_mb && rl.rlim_cur < kMinCrossProcMemlock) {
            try_bytes = 0;
          } else {
            const size_t safe_budget = static_cast<size_t>(rl.rlim_cur) / 2;
            if (safe_budget < kMinShmBytes) {
              try_bytes = 0;
            } else if (try_bytes > safe_budget) {
              try_bytes = safe_budget & ~static_cast<size_t>(4095);
            }
          }
        }
        while (try_bytes >= kMinShmBytes) {
          auto holder = std::make_shared<ShmProviderHolder>();
          if (z_posix_shm_provider_new(&holder->provider, try_bytes) == Z_OK) {
            holder->valid = true;
            shm_provider_ = std::move(holder);
            shm_pool_bytes_.store(try_bytes, std::memory_order_release);
            has_shm_provider_.store(true, std::memory_order_release);
            break;
          }
          if (try_bytes == kMinShmBytes) break;
          try_bytes = std::max(kMinShmBytes, (try_bytes / 2) & ~static_cast<size_t>(4095));
        }
      }
    }
#endif

#if defined(Z_FEATURE_UNSTABLE_API)
    if (shutdown_cancel_valid_) {
      z_drop(z_move(shutdown_cancel_));
      shutdown_cancel_valid_ = false;
    }
    z_internal_null(&shutdown_cancel_);
    if (z_cancellation_token_new(&shutdown_cancel_) == Z_OK) {
      shutdown_cancel_valid_ = true;
    }
#endif

    if (tls_enabled) {
      security::SecurityPolicy::Global()->RecordTlsSession();
    }
    config_ = config;
    bulk_pins_ = split_bulk_pins;
    control_pins_ = split_control_pins;
    has_split_lanes_.store(
        session_valid_[kControlLane] || session_valid_[kBulkLane],
        std::memory_order_release);
    lifecycle_epoch_.fetch_add(1, std::memory_order_acq_rel);
    state_ = LifecycleState::kRunning;
    initialized_.store(true, std::memory_order_release);
    return true;
  }

  void Shutdown() override {
    // Reject synchronous re-entrant Shutdown() from Zenoh's own callback thread
    // to prevent self-deadlock inside z_drop(sub)/z_close(session).
    if (g_zenoh_callback_depth > 0) {
      return;
    }

    std::unordered_map<std::string, std::shared_ptr<PublisherHolder>> pubs;
    std::unordered_map<std::string, std::vector<std::shared_ptr<SubscriberHolder>>>
        subs;
    std::vector<std::shared_ptr<SubscriberHolder>> retired;
    std::vector<std::shared_ptr<PublisherHolder>> retired_pubs;
    std::unordered_map<std::string, std::shared_ptr<QueryableHolder>> qbls;
    std::vector<std::shared_ptr<QueryableHolder>> retired_qbls;
#if defined(Z_FEATURE_UNSTABLE_API)
    z_owned_cancellation_token_t cancel_to_trigger;
    z_internal_null(&cancel_to_trigger);
    bool has_cancel_to_trigger = false;
#endif
    {
      std::unique_lock<std::mutex> lk(mtx_);
      if (state_ != LifecycleState::kRunning) {
        state_cv_.wait(lk,
                       [&]() { return state_ != LifecycleState::kShuttingDown; });
        return;
      }
      state_ = LifecycleState::kShuttingDown;
      lifecycle_epoch_.fetch_add(1, std::memory_order_acq_rel);
      initialized_.store(false, std::memory_order_release);
      has_split_lanes_.store(false, std::memory_order_release);
#if defined(Z_FEATURE_UNSTABLE_API)
      if (shutdown_cancel_valid_) {
        z_cancellation_token_clone(&cancel_to_trigger, z_loan(shutdown_cancel_));
        has_cancel_to_trigger = true;
      }
#endif
      pubs.swap(publishers_);
      channel_qos_.clear();
      pub_qos_refs_.clear();
      {
        std::lock_guard<std::mutex> llk(latch_mtx_);
        latch_caches_.clear();
        active_latch_count_.store(0, std::memory_order_release);
      }
      subs.swap(subscribers_);
      retired.swap(retired_subscribers_);
      retired_pubs.swap(retired_publishers_);
      qbls.swap(queryables_);
      retired_qbls.swap(retired_queryables_);
      for (auto& kv : qbls) {
        if (kv.second && kv.second->active) {
          kv.second->active->store(false, std::memory_order_release);
        }
      }
    }

#if defined(Z_FEATURE_UNSTABLE_API)
    // Cancel all in-flight z_get() calls immediately before draining lifecycle_mtx_.
    if (has_cancel_to_trigger) {
      (void)z_cancellation_token_cancel(z_loan_mut(cancel_to_trigger));
      z_drop(z_move(cancel_to_trigger));
    }
#endif

    // Drop subscribers & queryables outside mtx_ to avoid callback lock-order inversions.
    subs.clear();
    retired.clear();
    retired_pubs.clear();
    qbls.clear();
    retired_qbls.clear();

    // Wait for all in-flight Publish() calls before dropping publishers/session.
    {
      std::unique_lock<std::shared_mutex> life_lk(lifecycle_mtx_);
      {
        std::lock_guard<std::mutex> lk(mtx_);
        bulk_pins_.clear();
        control_pins_.clear();
      }
      pubs.clear();

#if defined(Z_FEATURE_SHARED_MEMORY) && defined(Z_FEATURE_UNSTABLE_API)
      {
        std::lock_guard<std::mutex> shm_lk(shm_mtx_);
        has_shm_provider_.store(false, std::memory_order_release);
        shm_pool_bytes_.store(0, std::memory_order_release);
        shm_provider_.reset();
      }
#endif

      for (int lane = 0; lane < kLaneCount; ++lane) {
        if (!session_valid_[lane]) continue;
        z_close_options_t close_opts;
        z_close_options_default(&close_opts);
        z_close(z_loan_mut(sessions_[lane]), &close_opts);
        z_drop(z_move(sessions_[lane]));
        z_internal_null(&sessions_[lane]);
        session_valid_[lane] = false;
      }
#if defined(Z_FEATURE_UNSTABLE_API)
      if (shutdown_cancel_valid_) {
        z_drop(z_move(shutdown_cancel_));
        z_internal_null(&shutdown_cancel_);
        shutdown_cancel_valid_ = false;
      }
#endif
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
    std::shared_ptr<PublisherHolder> dropped_probe;
    {
      std::lock_guard<std::mutex> lk(mtx_);
      if (state_ != LifecycleState::kRunning) {
        return false;
      }
      pub = AcquireDataPublisherLocked(key, size, &dropped_probe);
    }
    dropped_probe.reset();
    if (!pub) {
      return false;
    }

    z_owned_bytes_t payload;
    bool built_payload = false;

#if defined(Z_FEATURE_SHARED_MEMORY) && defined(Z_FEATURE_UNSTABLE_API)
    const size_t pool_bytes = shm_pool_bytes_.load(std::memory_order_acquire);
    const size_t thresh = shm_threshold_.load(std::memory_order_acquire);
    if (has_shm_provider_.load(std::memory_order_acquire) && size >= thresh &&
        size <= (pool_bytes / 4) * 3) {
      std::lock_guard<std::mutex> shm_lk(shm_mtx_);
      if (has_shm_provider_.load(std::memory_order_acquire) && shm_provider_ &&
          shm_provider_->valid) {
        z_buf_layout_alloc_result_t alloc_res;
        // Non-blocking GC+defrag allocation to prevent deadlocks under bursts.
        z_shm_provider_alloc_gc_defrag(
            &alloc_res, z_loan(shm_provider_->provider), size);
        if (alloc_res.status == ZC_BUF_LAYOUT_ALLOC_STATUS_OK) {
          uint8_t* dst = z_shm_mut_data_mut(z_loan_mut(alloc_res.buf));
          if (dst != nullptr || size == 0) {
            if (size > 0) {
              std::memcpy(dst, data, size);
            }
            if (z_bytes_from_shm_mut(&payload, z_move(alloc_res.buf)) == Z_OK) {
              built_payload = true;
            }
          } else {
            z_drop(z_move(alloc_res.buf));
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

    PreviewPlan preview_plan = PreparePreviewForPut(pub, data, size);
    const z_result_t rc =
        z_publisher_put(z_loan(pub->pub), z_move(payload), &put_opts);
    if (rc == Z_OK) {
      RecordNativeLatch(key, data, size, info);
      FinishPreviewPut(pub, std::move(preview_plan));
    }
    pub.reset();
    return rc == Z_OK;
  }

  bool GetMatchingStatus(const std::string& channel,
                         bool* matching) override {
    if (matching == nullptr) {
      return false;
    }
    *matching = false;
    try {
      if (channel.empty() || !initialized_.load(std::memory_order_acquire)) {
        return false;
      }
      const std::string key = NormalizeZenohKeyExpr(channel);
      if (key.empty()) {
        return false;
      }

      std::shared_ptr<PublisherHolder> pub;
      std::shared_lock<std::shared_mutex> life_lk(lifecycle_mtx_);
      if (!initialized_.load(std::memory_order_acquire)) {
        return false;
      }
      {
        std::lock_guard<std::mutex> lk(mtx_);
        if (state_ != LifecycleState::kRunning) {
          return false;
        }
        pub = AcquirePublisherLocked(key, /*msg_size=*/0,
                                     /*match_probe=*/true);
      }
      if (!pub || !pub->valid) {
        pub.reset();
        return false;
      }

      z_matching_status_t status{false};
      const z_result_t rc =
          z_publisher_get_matching_status(z_loan(pub->pub), &status);
      pub.reset();
      if (rc != Z_OK) {
        return false;
      }
      *matching = status.matching;
      return true;
    } catch (...) {
      *matching = false;
      return false;
    }
  }

  bool SupportsZeroCopyLoan() const override {
#if defined(Z_FEATURE_SHARED_MEMORY) && defined(Z_FEATURE_UNSTABLE_API)
    if (!has_shm_provider_.load(std::memory_order_acquire)) {
      return false;
    }
    const size_t pool_bytes = shm_pool_bytes_.load(std::memory_order_acquire);
    const size_t thresh = shm_threshold_.load(std::memory_order_acquire);
    return (pool_bytes / 4) * 3 >= thresh;
#else
    return false;
#endif
  }

  LoanedBuffer Loan(const std::string& channel, size_t size) override {
    if (!initialized_.load(std::memory_order_acquire) || channel.empty()) {
      return LoanedBuffer{};
    }
    const std::string key = NormalizeZenohKeyExpr(channel);
    if (key.empty()) {
      return LoanedBuffer{};
    }

#if defined(Z_FEATURE_SHARED_MEMORY) && defined(Z_FEATURE_UNSTABLE_API)
    std::shared_lock<std::shared_mutex> life_lk(lifecycle_mtx_);
    if (!initialized_.load(std::memory_order_acquire)) {
      return LoanedBuffer{};
    }
    const size_t pool_bytes = shm_pool_bytes_.load(std::memory_order_acquire);
    const size_t thresh = shm_threshold_.load(std::memory_order_acquire);
    if (has_shm_provider_.load(std::memory_order_acquire) && size >= thresh &&
        size <= (pool_bytes / 4) * 3) {
      auto state = std::make_shared<ZenohLoanState>();
      std::lock_guard<std::mutex> shm_lk(shm_mtx_);
      if (has_shm_provider_.load(std::memory_order_acquire) && shm_provider_ &&
          shm_provider_->valid) {
        z_buf_layout_alloc_result_t alloc_res;
        z_shm_provider_alloc_gc_defrag(
            &alloc_res, z_loan(shm_provider_->provider), size);
        if (alloc_res.status == ZC_BUF_LAYOUT_ALLOC_STATUS_OK) {
          state->provider = shm_provider_;
          state->shm_buf = alloc_res.buf;
          state->epoch = lifecycle_epoch_.load(std::memory_order_acquire);
          state->consumed = false;
          uint8_t* ptr = z_shm_mut_data_mut(z_loan_mut(state->shm_buf));
          if (ptr != nullptr || size == 0) {
            return MakeLoanedBuffer(ptr, size, size, /*is_zero_copy=*/true,
                                    std::move(state), key);
          }
        }
      }
    }
#endif
    auto buf = std::make_shared<std::vector<uint8_t>>(size);
    uint8_t* ptr = buf->empty() ? nullptr : buf->data();
    return MakeLoanedBuffer(ptr, size, size, /*is_zero_copy=*/false,
                            std::move(buf), key);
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
    const std::string key = NormalizeZenohKeyExpr(channel);
    if (key.empty() || key != buffer.channel_key()) {
      buffer.reset();
      return false;
    }
#if defined(Z_FEATURE_SHARED_MEMORY) && defined(Z_FEATURE_UNSTABLE_API)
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
    auto state = std::static_pointer_cast<ZenohLoanState>(std::move(raw_owner));
    if (!initialized_.load(std::memory_order_acquire) || !state ||
        state->consumed ||
        state->epoch != lifecycle_epoch_.load(std::memory_order_acquire)) {
      return false;
    }
    if (logical_size != cap) {
      std::vector<uint8_t> tmp;
      if (raw_data != nullptr && logical_size > 0) {
        tmp.assign(raw_data, raw_data + logical_size);
      }
      state->consumed = true;
      state.reset();
      life_lk.unlock();
      return Publish(channel, tmp.empty() ? nullptr : tmp.data(), tmp.size(),
                     info);
    }

    std::shared_ptr<PublisherHolder> pub;
    std::shared_ptr<PublisherHolder> dropped_probe;
    {
      std::lock_guard<std::mutex> lk(mtx_);
      if (state_ != LifecycleState::kRunning) {
        return false;
      }
      pub = AcquireDataPublisherLocked(key, logical_size, &dropped_probe);
    }
    dropped_probe.reset();
    if (!pub) {
      return false;
    }

    std::string latch_copy;
    bool need_latch = HasNativeLatch(key);
    if (need_latch && logical_size <= TransportQos::kMaxLatchBytesPerChannel &&
        raw_data != nullptr && logical_size > 0) {
      latch_copy.assign(reinterpret_cast<const char*>(raw_data), logical_size);
    }
    PreviewPlan preview_plan =
        PreparePreviewForPut(pub, raw_data, logical_size);
    z_owned_bytes_t payload;
    state->consumed = true;
    if (z_bytes_from_shm_mut(&payload, z_move(state->shm_buf)) != Z_OK) {
      return false;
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
    if (rc == Z_OK) {
      if (need_latch && logical_size <= TransportQos::kMaxLatchBytesPerChannel) {
        RecordNativeLatch(key, latch_copy.data(), latch_copy.size(), info);
      }
      FinishPreviewPut(pub, std::move(preview_plan));
    }
    pub.reset();
    return rc == Z_OK;
#else
    return ITransportBackend::PublishLoaned(channel, std::move(buffer), info);
#endif
  }

  PublisherHandlePtr CreatePublisherHandle(
      const std::string& channel) override {
    if (channel.empty()) {
      return nullptr;
    }
    const std::string key = NormalizeZenohKeyExpr(channel);
    if (key.empty()) {
      return nullptr;
    }
    return std::make_shared<BoundPublisherHandle>(
        this, handle_life_guard_, backend_id(), channel, key);
  }

 private:
  struct PublisherHolder;

  class BoundPublisherHandle final : public IPublisherHandle {
   public:
    BoundPublisherHandle(ZenohTransportBackend* owner,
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
      return owner_->SupportsZeroCopyLoan();
    }

    LoanedBuffer Loan(size_t size) override {
      std::shared_lock<std::shared_mutex> glk(life_guard_->mtx);
      if (!life_guard_->alive.load(std::memory_order_acquire)) {
        return LoanedBuffer{};
      }
      return owner_->LoanWithNormalizedKey(key_, size);
    }

    bool Publish(const void* data, size_t size,
                 const MessageInfo& info) override {
      std::shared_lock<std::shared_mutex> glk(life_guard_->mtx);
      if (!life_guard_->alive.load(std::memory_order_acquire)) {
        return false;
      }
      return owner_->PublishBound(key_, data, size, info, &cache_mtx_,
                                  &cached_pub_, &cached_epoch_,
                                  &cached_lane_);
    }

    bool PublishLoaned(LoanedBuffer&& buffer,
                       const MessageInfo& info) override {
      std::shared_lock<std::shared_mutex> glk(life_guard_->mtx);
      if (!life_guard_->alive.load(std::memory_order_acquire)) {
        buffer.reset();
        return false;
      }
      return owner_->PublishLoanedBound(key_, std::move(buffer), info,
                                        &cache_mtx_, &cached_pub_,
                                        &cached_epoch_, &cached_lane_);
    }

   private:
    ZenohTransportBackend* owner_;
    std::shared_ptr<HandleLifeGuard> life_guard_;
    uint64_t backend_id_;
    std::string channel_;
    std::string key_;
    std::mutex cache_mtx_;
    std::weak_ptr<PublisherHolder> cached_pub_;
    uint64_t cached_epoch_{0};
    int cached_lane_{-1};
  };

  int SelectLaneForChannelLocked(const std::string& key,
                                 size_t msg_size) const noexcept {
    int lane = kPrimaryLane;
    if (!IsPrimaryReservedKey(key)) {
      if (control_pins_.count(key)) {
        if (!session_valid_[kControlLane]) return -1;
        lane = kControlLane;
      } else if (bulk_pins_.count(key)) {
        if (!session_valid_[kBulkLane]) return -1;
        lane = kBulkLane;
      } else if (session_valid_[kBulkLane] && msg_size >= bulk_threshold_) {
        lane = kBulkLane;
      }
    }
    return lane;
  }

  std::shared_ptr<PublisherHolder> ResolveBoundPublisher(
      const std::string& key, size_t msg_size, std::mutex* cache_mtx,
      std::weak_ptr<PublisherHolder>* cached_pub, uint64_t* cached_epoch,
      int* cached_lane) {
    const uint64_t cur_epoch =
        lifecycle_epoch_.load(std::memory_order_acquire);
    int desired_lane = kPrimaryLane;
    if (!has_split_lanes_.load(std::memory_order_acquire)) {
      std::lock_guard<std::mutex> clk(*cache_mtx);
      if (*cached_epoch == cur_epoch && *cached_lane == kPrimaryLane) {
        if (auto p = cached_pub->lock(); p && p->valid) {
          return p;
        }
      }
    }
    std::shared_ptr<PublisherHolder> pub;
    std::shared_ptr<PublisherHolder> dropped_probe;
    uint64_t locked_epoch = cur_epoch;
    {
      std::lock_guard<std::mutex> lk(mtx_);
      if (state_ != LifecycleState::kRunning) {
        return nullptr;
      }
      desired_lane = SelectLaneForChannelLocked(key, msg_size);
      if (desired_lane < 0) {
        return nullptr;
      }
      locked_epoch = lifecycle_epoch_.load(std::memory_order_acquire);
      pub = AcquireDataPublisherLocked(key, msg_size, &dropped_probe);
    }
    dropped_probe.reset();
    if (pub && pub->valid) {
      std::lock_guard<std::mutex> clk(*cache_mtx);
      if (*cached_epoch <= locked_epoch) {
        *cached_pub = pub;
        *cached_epoch = locked_epoch;
        *cached_lane = desired_lane;
      }
    }
    return pub;
  }

  LoanedBuffer LoanWithNormalizedKey(const std::string& key, size_t size) {
    if (!initialized_.load(std::memory_order_acquire)) {
      return LoanedBuffer{};
    }
#if defined(Z_FEATURE_SHARED_MEMORY) && defined(Z_FEATURE_UNSTABLE_API)
    std::shared_lock<std::shared_mutex> life_lk(lifecycle_mtx_);
    if (!initialized_.load(std::memory_order_acquire)) {
      return LoanedBuffer{};
    }
    const size_t pool_bytes = shm_pool_bytes_.load(std::memory_order_acquire);
    const size_t thresh = shm_threshold_.load(std::memory_order_acquire);
    if (has_shm_provider_.load(std::memory_order_acquire) && size >= thresh &&
        size <= (pool_bytes / 4) * 3) {
      auto state = std::make_shared<ZenohLoanState>();
      std::lock_guard<std::mutex> shm_lk(shm_mtx_);
      if (has_shm_provider_.load(std::memory_order_acquire) && shm_provider_ &&
          shm_provider_->valid) {
        z_buf_layout_alloc_result_t alloc_res;
        z_shm_provider_alloc_gc_defrag(
            &alloc_res, z_loan(shm_provider_->provider), size);
        if (alloc_res.status == ZC_BUF_LAYOUT_ALLOC_STATUS_OK) {
          state->provider = shm_provider_;
          state->shm_buf = alloc_res.buf;
          state->epoch = lifecycle_epoch_.load(std::memory_order_acquire);
          state->consumed = false;
          uint8_t* ptr = z_shm_mut_data_mut(z_loan_mut(state->shm_buf));
          if (ptr != nullptr || size == 0) {
            return MakeLoanedBuffer(ptr, size, size, /*is_zero_copy=*/true,
                                    std::move(state), key);
          }
        }
      }
    }
#endif
    auto buf = std::make_shared<std::vector<uint8_t>>(size);
    uint8_t* ptr = buf->empty() ? nullptr : buf->data();
    return MakeLoanedBuffer(ptr, size, size, /*is_zero_copy=*/false,
                            std::move(buf), key);
  }

  bool PublishBound(const std::string& key, const void* data, size_t size,
                    const MessageInfo& info, std::mutex* cache_mtx,
                    std::weak_ptr<PublisherHolder>* cached_pub,
                    uint64_t* cached_epoch, int* cached_lane) {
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
    auto pub = ResolveBoundPublisher(key, size, cache_mtx, cached_pub,
                                     cached_epoch, cached_lane);
    if (!pub) {
      return false;
    }
    z_owned_bytes_t payload;
    bool built_payload = false;
#if defined(Z_FEATURE_SHARED_MEMORY) && defined(Z_FEATURE_UNSTABLE_API)
    const size_t pool_bytes = shm_pool_bytes_.load(std::memory_order_acquire);
    const size_t thresh = shm_threshold_.load(std::memory_order_acquire);
    if (has_shm_provider_.load(std::memory_order_acquire) && size >= thresh &&
        size <= (pool_bytes / 4) * 3) {
      std::lock_guard<std::mutex> shm_lk(shm_mtx_);
      if (has_shm_provider_.load(std::memory_order_acquire) && shm_provider_ &&
          shm_provider_->valid) {
        z_buf_layout_alloc_result_t alloc_res;
        z_shm_provider_alloc_gc_defrag(
            &alloc_res, z_loan(shm_provider_->provider), size);
        if (alloc_res.status == ZC_BUF_LAYOUT_ALLOC_STATUS_OK) {
          uint8_t* dst = z_shm_mut_data_mut(z_loan_mut(alloc_res.buf));
          if (dst != nullptr || size == 0) {
            if (size > 0) {
              std::memcpy(dst, data, size);
            }
            if (z_bytes_from_shm_mut(&payload, z_move(alloc_res.buf)) == Z_OK) {
              built_payload = true;
            }
          } else {
            z_drop(z_move(alloc_res.buf));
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
    PreviewPlan preview_plan = PreparePreviewForPut(pub, data, size);
    const z_result_t rc =
        z_publisher_put(z_loan(pub->pub), z_move(payload), &put_opts);
    if (rc == Z_OK) {
      RecordNativeLatch(key, data, size, info);
      FinishPreviewPut(pub, std::move(preview_plan));
    }
    pub.reset();
    return rc == Z_OK;
  }

  bool PublishLoanedBound(const std::string& key, LoanedBuffer&& buffer,
                          const MessageInfo& info, std::mutex* cache_mtx,
                          std::weak_ptr<PublisherHolder>* cached_pub,
                          uint64_t* cached_epoch, int* cached_lane) {
    if (!buffer.valid()) {
      return false;
    }
    if (buffer.backend_id() != backend_id() || key != buffer.channel_key()) {
      buffer.reset();
      return false;
    }
#if defined(Z_FEATURE_SHARED_MEMORY) && defined(Z_FEATURE_UNSTABLE_API)
    if (!buffer.is_zero_copy()) {
      const bool ok = PublishBound(key, buffer.data(), buffer.size(), info,
                                   cache_mtx, cached_pub, cached_epoch,
                                   cached_lane);
      buffer.reset();
      return ok;
    }
    std::shared_lock<std::shared_mutex> life_lk(lifecycle_mtx_);
    const size_t logical_size = buffer.size();
    const size_t cap = buffer.capacity();
    const uint8_t* raw_data = buffer.data();
    auto raw_owner = TakeLoanOwner(buffer);
    auto state = std::static_pointer_cast<ZenohLoanState>(std::move(raw_owner));
    if (!initialized_.load(std::memory_order_acquire) || !state ||
        state->consumed ||
        state->epoch != lifecycle_epoch_.load(std::memory_order_acquire)) {
      return false;
    }
    if (logical_size != cap) {
      life_lk.unlock();
      return PublishBound(key, raw_data, logical_size, info, cache_mtx,
                          cached_pub, cached_epoch, cached_lane);
    }
    auto pub = ResolveBoundPublisher(key, logical_size, cache_mtx, cached_pub,
                                     cached_epoch, cached_lane);
    if (!pub) {
      return false;
    }
    std::string latch_copy;
    bool need_latch = HasNativeLatch(key);
    if (need_latch && logical_size <= TransportQos::kMaxLatchBytesPerChannel &&
        raw_data != nullptr && logical_size > 0) {
      latch_copy.assign(reinterpret_cast<const char*>(raw_data), logical_size);
    }
    PreviewPlan preview_plan =
        PreparePreviewForPut(pub, raw_data, logical_size);
    z_owned_bytes_t payload;
    state->consumed = true;
    if (z_bytes_from_shm_mut(&payload, z_move(state->shm_buf)) != Z_OK) {
      return false;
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
    if (rc == Z_OK) {
      if (need_latch && logical_size <= TransportQos::kMaxLatchBytesPerChannel) {
        RecordNativeLatch(key, latch_copy.data(), latch_copy.size(), info);
      }
      FinishPreviewPut(pub, std::move(preview_plan));
    }
    pub.reset();
    return rc == Z_OK;
#else
    const bool ok = PublishBound(key, buffer.data(), buffer.size(), info,
                                 cache_mtx, cached_pub, cached_epoch,
                                 cached_lane);
    buffer.reset();
    return ok;
#endif
  }

 public:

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
    std::unique_lock<std::mutex> lk(mtx_);
    if (state_ != LifecycleState::kRunning) {
      return false;
    }

    z_view_keyexpr_t ke;
    if (z_view_keyexpr_from_str(&ke, key.c_str()) != Z_OK) {
      return false;
    }

    const bool primary_only = IsPrimaryReservedKey(key);
    std::vector<std::shared_ptr<SubscriberHolder>> declared;
    for (int lane = 0; lane < kLaneCount; ++lane) {
      if (!session_valid_[lane]) continue;
      if (lane != kPrimaryLane && primary_only) continue;
      auto* ctx = new CallbackCtx{callback};
      z_owned_closure_sample_t closure;
      z_closure_sample(&closure, &ZenohTransportBackend::OnSample,
                       &ZenohTransportBackend::OnDrop, ctx);
      auto holder = std::make_shared<SubscriberHolder>();
      z_subscriber_options_t sub_opts;
      z_subscriber_options_default(&sub_opts);
      if (z_declare_subscriber(z_loan(sessions_[lane]), &holder->sub,
                               z_loan(ke), z_move(closure),
                               &sub_opts) != Z_OK) {
        lk.unlock();
        declared.clear();
        return false;
      }
      holder->valid = true;
      declared.push_back(std::move(holder));
    }
    if (declared.empty()) return false;
    auto& vec = subscribers_[key];
    for (auto& h : declared) vec.push_back(std::move(h));
    return true;
  }

  void Unsubscribe(const std::string& channel) override {
    const std::string key = NormalizeZenohKeyExpr(channel);
    if (key.empty()) return;
    if (g_zenoh_callback_depth > 0) {
      std::lock_guard<std::mutex> lk(mtx_);
      auto it = subscribers_.find(key);
      if (it != subscribers_.end()) {
        for (auto& h : it->second) {
          retired_subscribers_.push_back(std::move(h));
        }
        subscribers_.erase(it);
      }
      return;
    }
    std::shared_lock<std::shared_mutex> life_lk(lifecycle_mtx_);
    std::vector<std::shared_ptr<SubscriberHolder>> removed;
    std::vector<std::shared_ptr<SubscriberHolder>> retired;
    {
      std::lock_guard<std::mutex> lk(mtx_);
      auto it = subscribers_.find(key);
      if (it != subscribers_.end()) {
        removed.swap(it->second);
        subscribers_.erase(it);
      }
      retired.swap(retired_subscribers_);
    }
    removed.clear();
    retired.clear();
  }

  bool SupportsRpc() const override { return true; }

  bool RegisterService(const std::string& service_name,
                       RpcRequestHandler handler) override {
    if (service_name.empty() || !handler) {
      return false;
    }
    const std::string key = NormalizeZenohRpcKeyExpr(service_name);
    if (key.empty()) return false;

    std::shared_lock<std::shared_mutex> life_lk(lifecycle_mtx_);
    std::vector<std::shared_ptr<QueryableHolder>> retired_to_drop;
    auto holder = std::make_shared<QueryableHolder>();
    auto active_flag = std::make_shared<std::atomic<bool>>(true);
    holder->active = active_flag;

    {
      std::lock_guard<std::mutex> lk(mtx_);
      if (state_ != LifecycleState::kRunning) {
        return false;
      }
      if (g_zenoh_callback_depth == 0) {
        retired_to_drop.swap(retired_queryables_);
      }
      if (queryables_.find(key) != queryables_.end()) {
        return false;
      }

      z_view_keyexpr_t ke;
      if (z_view_keyexpr_from_str(&ke, key.c_str()) != Z_OK) {
        return false;
      }

      // Reserve map bucket before declaring queryable so emplace cannot throw
      // and trigger z_drop(queryable) under mtx_.
      queryables_.reserve(queryables_.size() + 1);

      auto ctx = std::make_unique<QueryCtx>(
          QueryCtx{std::move(handler), active_flag, express_});
      z_owned_closure_query_t closure;
      z_closure_query(&closure, &ZenohTransportBackend::OnQuery,
                      &ZenohTransportBackend::OnQueryDrop, ctx.release());

      z_queryable_options_t q_opts;
      z_queryable_options_default(&q_opts);
      q_opts.complete = !IsPodSchemaRpcKey(key);
      if (z_declare_queryable(z_loan(sessions_[kPrimaryLane]), &holder->queryable,
                              z_loan(ke),
                              z_move(closure), &q_opts) != Z_OK) {
        return false;
      }
      holder->valid = true;
      queryables_.emplace(key, std::move(holder));
    }

    // Drain any previously callback-retired queryables outside mtx_, still
    // under shared_lock(lifecycle_mtx_).
    retired_to_drop.clear();
    return true;
  }

  void UnregisterService(const std::string& service_name) override {
    const std::string key = NormalizeZenohRpcKeyExpr(service_name);
    if (key.empty()) return;

    if (g_zenoh_callback_depth > 0) {
      std::lock_guard<std::mutex> lk(mtx_);
      auto it = queryables_.find(key);
      if (it != queryables_.end()) {
        if (it->second && it->second->active) {
          it->second->active->store(false, std::memory_order_release);
        }
        retired_queryables_.push_back(std::move(it->second));
        queryables_.erase(it);
      }
      return;
    }

    std::shared_lock<std::shared_mutex> life_lk(lifecycle_mtx_);
    std::shared_ptr<QueryableHolder> removed;
    std::vector<std::shared_ptr<QueryableHolder>> retired;
    {
      std::lock_guard<std::mutex> lk(mtx_);
      auto it = queryables_.find(key);
      if (it != queryables_.end()) {
        removed = std::move(it->second);
        if (removed && removed->active) {
          removed->active->store(false, std::memory_order_release);
        }
        queryables_.erase(it);
      }
      retired.swap(retired_queryables_);
    }
    removed.reset();
    retired.clear();
  }

  bool CallService(const std::string& service_name, const void* req_data,
                   size_t req_size, uint64_t timeout_ms,
                   std::string* out_resp_bytes) override {
    if (service_name.empty() || out_resp_bytes == nullptr ||
        (req_size > 0 && req_data == nullptr)) {
      return false;
    }
    // Prevent self-deadlock if called synchronously from a Zenoh/Tokio worker.
    if (g_zenoh_callback_depth > 0) {
      return false;
    }
    const std::string key = NormalizeZenohRpcKeyExpr(service_name);
    if (key.empty()) return false;

    std::shared_lock<std::shared_mutex> life_lk(lifecycle_mtx_);
    if (!initialized_.load(std::memory_order_acquire)) {
      return false;
    }

    z_view_keyexpr_t ke;
    if (z_view_keyexpr_from_str(&ke, key.c_str()) != Z_OK) {
      return false;
    }

    z_owned_closure_reply_t reply_cb;
    ScopedZenohReplyHandler reply_handler;
    z_fifo_channel_reply_new(&reply_cb, &reply_handler.handle, 4);
    reply_handler.valid = true;

    const bool schema_rpc = IsPodSchemaRpcKey(key);
    z_get_options_t get_opts;
    z_get_options_default(&get_opts);
    get_opts.target = schema_rpc ? Z_QUERY_TARGET_ALL
                                 : Z_QUERY_TARGET_BEST_MATCHING;
    get_opts.consolidation = z_query_consolidation_none();
    get_opts.is_express = express_;
    get_opts.timeout_ms = (timeout_ms == 0) ? 5000 : timeout_ms;

#if defined(Z_FEATURE_UNSTABLE_API)
    z_owned_cancellation_token_t get_cancel;
    z_internal_null(&get_cancel);
    {
      std::lock_guard<std::mutex> lk(mtx_);
      if (state_ != LifecycleState::kRunning) {
        z_drop(z_move(reply_cb));
        return false;
      }
      if (shutdown_cancel_valid_) {
        z_cancellation_token_clone(&get_cancel, z_loan(shutdown_cancel_));
        get_opts.cancellation_token = z_move(get_cancel);
      }
    }
#endif

    z_owned_bytes_t req_payload;
    z_internal_null(&req_payload);
    if (req_size > 0) {
      if (z_bytes_copy_from_buf(&req_payload,
                                static_cast<const uint8_t*>(req_data),
                                req_size) != Z_OK) {
        z_drop(z_move(reply_cb));
#if defined(Z_FEATURE_UNSTABLE_API)
        if (get_opts.cancellation_token != nullptr) {
          z_drop(get_opts.cancellation_token);
        }
#endif
        return false;
      }
      get_opts.payload = z_move(req_payload);
    }

    const z_result_t get_rc =
        z_get(z_loan(sessions_[kPrimaryLane]), z_loan(ke), "",
          z_move(reply_cb), &get_opts);
    if (get_rc != Z_OK) {
      return false;
    }

    bool got_ok = false;
    while (true) {
      ScopedZenohReply reply;
      if (z_fifo_handler_reply_recv(z_loan(reply_handler.handle),
                                    &reply.handle) != Z_OK) {
        break;
      }
      reply.valid = true;
      if (!got_ok && z_reply_is_ok(z_loan(reply.handle))) {
        const z_loaned_sample_t* sample = z_reply_ok(z_loan(reply.handle));
        const z_loaned_bytes_t* payload =
            sample ? z_sample_payload(sample) : nullptr;
        if (!payload) {
          out_resp_bytes->clear();
          got_ok = true;
        } else {
#if defined(Z_FEATURE_UNSTABLE_API)
          z_view_slice_t view;
          if (z_bytes_get_contiguous_view(payload, &view) == Z_OK) {
            const uint8_t* ptr = z_slice_data(z_loan(view));
            const size_t len = z_slice_len(z_loan(view));
            if (len == 0) {
              out_resp_bytes->clear();
            } else if (ptr != nullptr) {
              out_resp_bytes->assign(reinterpret_cast<const char*>(ptr), len);
            }
            got_ok = true;
          } else
#endif
          {
            ScopedZenohSlice slice;
            if (z_bytes_to_slice(payload, &slice.handle) == Z_OK) {
              slice.valid = true;
              const uint8_t* ptr = z_slice_data(z_loan(slice.handle));
              const size_t len = z_slice_len(z_loan(slice.handle));
              if (len == 0) {
                out_resp_bytes->clear();
              } else if (ptr != nullptr) {
                out_resp_bytes->assign(reinterpret_cast<const char*>(ptr), len);
              }
              got_ok = true;
            }
          }
        }
      }
      if (got_ok && !schema_rpc) {
        break;
      }
    }

    return got_ok;
  }

 private:
  enum class LifecycleState { kStopped, kRunning, kShuttingDown };

  struct CallbackCtx {
    RawMessageCallback cb;
  };

  struct PreviewState {
    std::mutex mutex;
    uint64_t pending_messages = 0;
    uint64_t pending_bytes = 0;
    int64_t last_preview_ns = 0;
    bool had_matching = false;
    uint32_t preview_ms = 100;
    size_t preview_bytes = 256;
  };

  struct PreviewPlan {
    std::shared_ptr<PreviewState> state;
    std::string prefix;
    size_t original_size = 0;
    bool enabled = false;
    bool matching = false;
    bool sampled = false;
  };

  struct PublisherHolder {
    z_owned_publisher_t pub;
    z_owned_publisher_t preview_pub;
    bool valid = false;
    bool preview_valid = false;
    bool match_probe = false;
    std::shared_ptr<PreviewState> preview_state;
    PublisherHolder() {
      z_internal_null(&pub);
      z_internal_null(&preview_pub);
    }
    ~PublisherHolder() {
      if (preview_valid) {
        z_drop(z_move(preview_pub));
      }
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

  struct ScopedZenohSlice {
    z_owned_slice_t handle;
    bool valid = false;
    ScopedZenohSlice() { z_internal_null(&handle); }
    ~ScopedZenohSlice() {
      if (valid) z_drop(z_move(handle));
    }
  };

  struct ScopedZenohReply {
    z_owned_reply_t handle;
    bool valid = false;
    ScopedZenohReply() { z_internal_null(&handle); }
    ~ScopedZenohReply() {
      if (valid) z_drop(z_move(handle));
    }
  };

  struct ScopedZenohReplyHandler {
    z_owned_fifo_handler_reply_t handle;
    bool valid = false;
    ScopedZenohReplyHandler() { z_internal_null(&handle); }
    ~ScopedZenohReplyHandler() {
      if (valid) z_drop(z_move(handle));
    }
  };

  struct QueryCtx {
    RpcRequestHandler handler;
    std::shared_ptr<std::atomic<bool>> active;
    bool express = true;
  };

  struct QueryableHolder {
    z_owned_queryable_t queryable;
    std::shared_ptr<std::atomic<bool>> active;
    bool valid = false;
    QueryableHolder() { z_internal_null(&queryable); }
    ~QueryableHolder() {
      if (valid) {
        z_drop(z_move(queryable));
      }
    }
  };

#if defined(Z_FEATURE_SHARED_MEMORY) && defined(Z_FEATURE_UNSTABLE_API)
  struct ShmProviderHolder {
    z_owned_shm_provider_t provider;
    bool valid = false;
    ShmProviderHolder() { z_internal_null(&provider); }
    ~ShmProviderHolder() {
      if (valid) {
        z_drop(z_move(provider));
      }
    }
  };

  // Declaration order ensures shm_buf is dropped BEFORE provider.
  struct ZenohLoanState {
    std::shared_ptr<ShmProviderHolder> provider;
    z_owned_shm_mut_t shm_buf;
    uint64_t epoch = 0;
    bool consumed = true;
    ZenohLoanState() { z_internal_null(&shm_buf); }
    ~ZenohLoanState() {
      if (!consumed) {
        z_drop(z_move(shm_buf));
      }
    }
  };
#endif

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

  static void OnQuery(z_loaned_query_t* query, void* context) {
    auto* ctx = static_cast<QueryCtx*>(context);
    if (!ctx || !ctx->handler || !query) {
      return;
    }

    auto reply_err = [query]() {
      z_owned_bytes_t err_payload;
      z_bytes_empty(&err_payload);
      z_query_reply_err_options_t eopts;
      z_query_reply_err_options_default(&eopts);
      (void)z_query_reply_err(query, z_move(err_payload), &eopts);
    };

    if (ctx->active && !ctx->active->load(std::memory_order_acquire)) {
      reply_err();
      return;
    }

    struct DepthGuard {
      DepthGuard() { ++g_zenoh_callback_depth; }
      ~DepthGuard() { --g_zenoh_callback_depth; }
    } depth_guard;

    std::string resp_bytes;
    bool ok = false;
    const z_loaned_bytes_t* req_payload = z_query_payload(query);
    try {
      if (!req_payload) {
        ok = ctx->handler(nullptr, 0, &resp_bytes);
      } else {
#if defined(Z_FEATURE_UNSTABLE_API)
        z_view_slice_t view;
        if (z_bytes_get_contiguous_view(req_payload, &view) == Z_OK) {
          const size_t len = z_slice_len(z_loan(view));
          const uint8_t* ptr = len > 0 ? z_slice_data(z_loan(view)) : nullptr;
          ok = ctx->handler(ptr, len, &resp_bytes);
        } else
#endif
        {
          ScopedZenohSlice slice;
          if (z_bytes_to_slice(req_payload, &slice.handle) == Z_OK) {
            slice.valid = true;
            const size_t len = z_slice_len(z_loan(slice.handle));
            const uint8_t* ptr =
                len > 0 ? z_slice_data(z_loan(slice.handle)) : nullptr;
            ok = ctx->handler(ptr, len, &resp_bytes);
          }
        }
      }
    } catch (...) {
      ok = false;
    }

    if (ok) {
      z_owned_bytes_t reply_payload;
      if (resp_bytes.empty()) {
        z_bytes_empty(&reply_payload);
      } else if (z_bytes_copy_from_buf(
                     &reply_payload,
                     reinterpret_cast<const uint8_t*>(resp_bytes.data()),
                     resp_bytes.size()) != Z_OK) {
        reply_err();
        return;
      }
      z_query_reply_options_t ropts;
      z_query_reply_options_default(&ropts);
      ropts.is_express = ctx->express;
      (void)z_query_reply(query, z_query_keyexpr(query), z_move(reply_payload),
                          &ropts);
    } else {
      reply_err();
    }
  }

  static void OnQueryDrop(void* context) {
    delete static_cast<QueryCtx*>(context);
  }

  std::shared_mutex lifecycle_mtx_;
  std::mutex mtx_;
  std::condition_variable state_cv_;
  LifecycleState state_ = LifecycleState::kStopped;
  std::atomic<bool> initialized_{false};
  std::atomic<uint64_t> lifecycle_epoch_{0};
  std::atomic<bool> has_split_lanes_{false};
  bool express_ = true;
  z_congestion_control_t congestion_ = Z_CONGESTION_CONTROL_DROP;
  bool monitor_preview_enabled_ = false;
  uint32_t preview_ms_ = 100;
  size_t preview_bytes_ = 256;
  size_t bulk_threshold_ = 65536;
  std::string config_;
  std::array<z_owned_session_t, kLaneCount> sessions_;
  std::array<bool, kLaneCount> session_valid_{false, false, false};
  std::unordered_set<std::string> bulk_pins_;
  std::unordered_set<std::string> control_pins_;
#if defined(Z_FEATURE_SHARED_MEMORY) && defined(Z_FEATURE_UNSTABLE_API)
  std::mutex shm_mtx_;
  std::shared_ptr<ShmProviderHolder> shm_provider_;
  std::atomic<bool> has_shm_provider_{false};
  std::atomic<size_t> shm_pool_bytes_{0};
  std::atomic<size_t> shm_threshold_{4096};
#endif
  std::unordered_map<std::string, std::shared_ptr<PublisherHolder>> publishers_;
  std::unordered_map<std::string, std::vector<std::shared_ptr<SubscriberHolder>>>
      subscribers_;
  std::vector<std::shared_ptr<SubscriberHolder>> retired_subscribers_;
  std::vector<std::shared_ptr<PublisherHolder>> retired_publishers_;
#if defined(Z_FEATURE_UNSTABLE_API)
  z_owned_cancellation_token_t shutdown_cancel_{};
  bool shutdown_cancel_valid_ = false;
#endif
 public:
  bool SupportsQos() const override { return true; }

  bool ConfigurePublisher(const std::string& channel,
                          const TransportQos& qos) override {
    const std::string key = NormalizeZenohKeyExpr(channel);
    if (key.empty()) return false;
    std::shared_lock<std::shared_mutex> life_lk(lifecycle_mtx_);
    std::shared_ptr<PublisherHolder> dropped_pub;
    bool need_register_queryable = false;
    {
      std::lock_guard<std::mutex> lk(mtx_);
      if (state_ != LifecycleState::kRunning) return false;
      bool rel_changed = true;
      auto qit = channel_qos_.find(key);
      if (qit == channel_qos_.end()) {
        channel_qos_[key] = qos;
      } else {
        const TransportQos merged = MergeChannelQos(qit->second, qos);
        rel_changed = (merged.reliability != qit->second.reliability);
        qit->second = merged;
      }
      ++pub_qos_refs_[key];
      if (rel_changed) {
        // Extract cached publisher under mtx_ and drop it outside mtx_.
        auto pit = publishers_.find(key);
        if (pit != publishers_.end()) {
          if (g_zenoh_callback_depth > 0) {
            retired_publishers_.push_back(std::move(pit->second));
          } else {
            dropped_pub = std::move(pit->second);
          }
          publishers_.erase(pit);
          lifecycle_epoch_.fetch_add(1, std::memory_order_acq_rel);
        }
      }
    }
    dropped_pub.reset();

    if (qos.IsTransientLocal()) {
      {
        std::lock_guard<std::mutex> llk(latch_mtx_);
        auto& c = latch_caches_[key];
        if (!c) {
          c = std::make_shared<ChannelLatchCache>();
          c->max_depth = qos.EffectiveDepth();
        } else {
          c->max_depth = std::max(c->max_depth, qos.EffectiveDepth());
        }
        if (!c->queryable_registered) {
          c->queryable_registered = true;
          need_register_queryable = true;
        }
        active_latch_count_.store(static_cast<uint32_t>(latch_caches_.size()),
                                  std::memory_order_release);
      }
      // Unlock lifecycle_mtx_ before RegisterService/UnregisterService since
      // they acquire lifecycle_mtx_ internally (avoids recursive shared_lock
      // UB & Shutdown() deadlock).
      life_lk.unlock();
      if (need_register_queryable) {
        const std::string svc = "__latch/" + key;
        const std::string kcopy = key;
        const bool reg_ok = RegisterService(
            svc, [this, kcopy](const void*, size_t, std::string* out_resp) {
              std::vector<LatchSample> snap;
              {
                std::lock_guard<std::mutex> llk(latch_mtx_);
                auto it = latch_caches_.find(kcopy);
                if (it != latch_caches_.end() && it->second) {
                  snap.assign(it->second->samples.begin(),
                              it->second->samples.end());
                }
              }
              *out_resp = EncodeLatchBatch(snap);
              return true;
            });
        bool need_cleanup = false;
        {
          std::lock_guard<std::mutex> llk(latch_mtx_);
          auto it = latch_caches_.find(kcopy);
          if (!reg_ok) {
            if (it != latch_caches_.end() && it->second) {
              it->second->queryable_registered = false;
            }
          } else if (it == latch_caches_.end()) {
            // Cache was released concurrently while RegisterService was running.
            need_cleanup = true;
          }
        }
        if (need_cleanup) {
          UnregisterService(svc);
        }
      }
    }
    return true;
  }

  void ReleasePublisher(const std::string& channel) override {
    const std::string key = NormalizeZenohKeyExpr(channel);
    if (key.empty()) return;
    std::shared_lock<std::shared_mutex> life_lk(lifecycle_mtx_);
    std::shared_ptr<PublisherHolder> dropped_pub;
    bool all_pubs_released = false;
    {
      std::lock_guard<std::mutex> lk(mtx_);
      auto it = pub_qos_refs_.find(key);
      if (it != pub_qos_refs_.end()) {
        if (it->second > 1) {
          --it->second;
        } else {
          pub_qos_refs_.erase(it);
          channel_qos_.erase(key);
          all_pubs_released = true;
          auto pit = publishers_.find(key);
          if (pit != publishers_.end()) {
            if (g_zenoh_callback_depth > 0) {
              retired_publishers_.push_back(std::move(pit->second));
            } else {
              dropped_pub = std::move(pit->second);
            }
            publishers_.erase(pit);
            lifecycle_epoch_.fetch_add(1, std::memory_order_acq_rel);
          }
        }
      }
    }
    dropped_pub.reset();

    if (all_pubs_released) {
      bool unregister_queryable = false;
      {
        std::lock_guard<std::mutex> llk(latch_mtx_);
        auto it = latch_caches_.find(key);
        if (it != latch_caches_.end() && it->second) {
          unregister_queryable = it->second->queryable_registered;
          latch_caches_.erase(it);
          active_latch_count_.store(static_cast<uint32_t>(latch_caches_.size()),
                                    std::memory_order_release);
        }
      }
      life_lk.unlock();
      if (unregister_queryable) {
        UnregisterService("__latch/" + key);
      }
    }
  }

  bool ReplayLatch(const std::string& channel, const TransportQos& qos,
                   RawMessageCallback callback) override {
    if (!qos.IsTransientLocal() || !callback) return false;
    const std::string key = NormalizeZenohKeyExpr(channel);
    if (key.empty()) return false;

    std::vector<LatchSample> snap;
    bool handled = false;
    {
      std::shared_lock<std::shared_mutex> life_lk(lifecycle_mtx_);
      if (!initialized_.load(std::memory_order_acquire)) return false;
      std::lock_guard<std::mutex> llk(latch_mtx_);
      auto it = latch_caches_.find(key);
      if (it != latch_caches_.end() && it->second &&
          !it->second->samples.empty()) {
        handled = true;
        const auto& samples = it->second->samples;
        const uint32_t lim = qos.EffectiveDepth();
        const size_t start =
            (samples.size() > lim) ? (samples.size() - lim) : 0;
        snap.assign(samples.begin() + static_cast<std::ptrdiff_t>(start),
                    samples.end());
      }
    }
    // CallService acquires lifecycle_mtx_ internally; life_lk is already
    // released so there is no recursive shared_lock or Shutdown() deadlock.
    if (!handled && g_zenoh_callback_depth == 0) {
      std::string resp;
      if (CallService("__latch/" + key, nullptr, 0, /*timeout_ms=*/200,
                      &resp)) {
        std::vector<LatchSample> remote;
        if (DecodeLatchBatch(resp, &remote)) {
          handled = true;
          const uint32_t lim = qos.EffectiveDepth();
          const size_t start =
              (remote.size() > lim) ? (remote.size() - lim) : 0;
          snap.assign(
              std::make_move_iterator(remote.begin() +
                                      static_cast<std::ptrdiff_t>(start)),
              std::make_move_iterator(remote.end()));
        }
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
    if (!callback) return false;
    auto cb_copy = qos.IsTransientLocal() ? callback : nullptr;
    if (!Subscribe(channel, std::move(callback))) {
      return false;
    }
    if (qos.IsTransientLocal() && cb_copy) {
      (void)ReplayLatch(channel, qos, std::move(cb_copy));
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
    LatchSample s;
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

  // `dropped` must be reset by the caller after releasing mtx_.
  std::shared_ptr<PublisherHolder> AcquireDataPublisherLocked(
      const std::string& key, size_t msg_size,
      std::shared_ptr<PublisherHolder>* dropped) noexcept {
    auto pub = AcquirePublisherLocked(key, msg_size);
    if (!pub || !pub->match_probe) return pub;
    const bool fixed_lane = IsPrimaryReservedKey(key) ||
                            control_pins_.count(key) ||
                            bulk_pins_.count(key);
    if (msg_size >= bulk_threshold_ && !fixed_lane) {
      auto it = publishers_.find(key);
      if (it != publishers_.end()) {
        *dropped = std::move(it->second);
        publishers_.erase(it);
      }
      pub = AcquirePublisherLocked(key, msg_size);
    }
    if (pub) pub->match_probe = false;
    return pub;
  }

  std::shared_ptr<PublisherHolder> AcquirePublisherLocked(
      const std::string& key, size_t msg_size,
      bool match_probe = false) noexcept {
    auto it = publishers_.find(key);
    if (it != publishers_.end()) {
      return it->second;
    }
    try {
      z_view_keyexpr_t ke;
      if (z_view_keyexpr_from_str(&ke, key.c_str()) != Z_OK) {
        return nullptr;
      }
      auto holder = std::make_shared<PublisherHolder>();
      z_publisher_options_t opts;
      z_publisher_options_default(&opts);
      opts.allowed_destination = Z_LOCALITY_ANY;
      opts.is_express = express_;
      opts.congestion_control = congestion_;
      if (IsTopologyKey(key)) {
        opts.priority = Z_PRIORITY_INTERACTIVE_HIGH;
        opts.congestion_control = Z_CONGESTION_CONTROL_DROP;
#if defined(Z_FEATURE_UNSTABLE_API)
        opts.reliability = Z_RELIABILITY_BEST_EFFORT;
#endif
      } else {
        opts.priority = (msg_size >= bulk_threshold_) ? Z_PRIORITY_DATA_LOW
                                                      : Z_PRIORITY_DATA_HIGH;
        auto qit = channel_qos_.find(key);
        if (qit != channel_qos_.end()) {
          if (qit->second.reliability == QosReliability::kBestEffort) {
            opts.congestion_control = Z_CONGESTION_CONTROL_DROP;
            opts.is_express = true;
#if defined(Z_FEATURE_UNSTABLE_API)
            opts.reliability = Z_RELIABILITY_BEST_EFFORT;
#endif
          } else if (qit->second.reliability == QosReliability::kReliable) {
            opts.congestion_control = Z_CONGESTION_CONTROL_BLOCK;
            opts.is_express = false;
#if defined(Z_FEATURE_UNSTABLE_API)
            opts.reliability = Z_RELIABILITY_RELIABLE;
#endif
          }
        }
      }
      const int lane = SelectLaneForChannelLocked(key, msg_size);
      if (lane < 0 || !session_valid_[lane]) return nullptr;
      if (z_declare_publisher(z_loan(sessions_[lane]), &holder->pub,
                              z_loan(ke), &opts) != Z_OK) {
        return nullptr;
      }
      holder->valid = true;
      holder->match_probe = match_probe;
      if (!IsPreviewExcludedKey(key)) {
        MaybeDeclarePreviewPublisherLocked(key, holder.get());
      }
      publishers_.emplace(key, holder);
      return holder;
    } catch (...) {
      return nullptr;
    }
  }

  void MaybeDeclarePreviewPublisherLocked(const std::string& key,
                                          PublisherHolder* holder) noexcept {
    if (!monitor_preview_enabled_ || holder == nullptr) return;
    try {
      const std::string preview_key = monitor_preview::Key(key);
      if (preview_key.empty()) return;
      z_view_keyexpr_t pke;
      if (z_view_keyexpr_from_str(&pke, preview_key.c_str()) != Z_OK) {
        return;
      }
      z_publisher_options_t opts;
      z_publisher_options_default(&opts);
      opts.allowed_destination = Z_LOCALITY_ANY;
      opts.priority = Z_PRIORITY_BACKGROUND;
      opts.congestion_control = Z_CONGESTION_CONTROL_DROP;
      opts.is_express = false;
#if defined(Z_FEATURE_UNSTABLE_API)
      opts.reliability = Z_RELIABILITY_BEST_EFFORT;
#endif
      if (z_declare_publisher(z_loan(sessions_[kPrimaryLane]),
                              &holder->preview_pub,
                              z_loan(pke), &opts) != Z_OK) {
        return;
      }
      holder->preview_valid = true;
      auto state = std::make_shared<PreviewState>();
      state->preview_ms = preview_ms_;
      state->preview_bytes =
          std::min(preview_bytes_, monitor_preview::kMaxBytes);
      holder->preview_state = std::move(state);
    } catch (...) {
    }
  }

  PreviewPlan PreparePreviewForPut(const std::shared_ptr<PublisherHolder>& pub,
                                   const void* data, size_t size) noexcept {
    PreviewPlan plan;
    try {
      if (!pub || !pub->preview_valid || !pub->preview_state) {
        return plan;
      }
      plan.enabled = true;
      plan.original_size = size;
      plan.state = pub->preview_state;
      z_matching_status_t status{false};
      if (z_publisher_get_matching_status(z_loan(pub->preview_pub), &status) !=
              Z_OK ||
          !status.matching) {
        return plan;
      }
      plan.matching = true;
      auto& state = *plan.state;
      const int64_t now_ns = SteadyNowNs();
      bool due = false;
      {
        // Contention loses telemetry metadata only; publishing never blocks.
        std::unique_lock<std::mutex> lk(state.mutex, std::try_to_lock);
        if (!lk.owns_lock()) return {};
        if (!state.had_matching) {
          state.had_matching = true;
          state.pending_messages = 0;
          state.pending_bytes = 0;
          state.last_preview_ns = 0;
        }
        const int64_t last = state.last_preview_ns;
        const int64_t interval_ns =
            static_cast<int64_t>(state.preview_ms) * 1000000LL;
        due = last == 0 || now_ns < last || now_ns - last >= interval_ns;
      }
      if (due) {
        plan.sampled = true;
        if (size > 0 && data != nullptr) {
          const size_t copy_len = std::min(size, state.preview_bytes);
          if (copy_len > 0) {
            plan.prefix.assign(static_cast<const char*>(data), copy_len);
          }
        }
      }
    } catch (...) {
      plan.prefix.clear();
      plan.sampled = false;
    }
    return plan;
  }

  void FinishPreviewPut(const std::shared_ptr<PublisherHolder>& pub,
                        PreviewPlan&& plan) noexcept {
    if (!plan.enabled || !plan.state) return;
    uint64_t messages = 0;
    uint64_t total_bytes = 0;
    bool send = false;
    try {
      auto& state = *plan.state;
      // Non-blocking short state update; contend drops telemetry only.
      std::unique_lock<std::mutex> lk(state.mutex, std::try_to_lock);
      if (!lk.owns_lock()) return;
      if (!plan.matching) {
        state.had_matching = false;
        state.pending_messages = 0;
        state.pending_bytes = 0;
        state.last_preview_ns = 0;
        return;
      }
      state.had_matching = true;
      ++state.pending_messages;
      state.pending_bytes += plan.original_size;
      if (plan.sampled) {
        const int64_t now_ns = SteadyNowNs();
        const int64_t last = state.last_preview_ns;
        const int64_t interval_ns =
            static_cast<int64_t>(state.preview_ms) * 1000000LL;
        if (last == 0 || now_ns < last || now_ns - last >= interval_ns) {
          messages = state.pending_messages;
          total_bytes = state.pending_bytes;
          state.pending_messages = 0;
          state.pending_bytes = 0;
          state.last_preview_ns = now_ns;
          send = true;
        }
      }
    } catch (...) {
      return;
    }
    if (!send || !pub || !pub->preview_valid) return;
    try {
      const std::string wire = monitor_preview::Encode(
          plan.original_size, messages, total_bytes, plan.prefix);
      z_owned_bytes_t payload;
      if (z_bytes_copy_from_buf(
              &payload, reinterpret_cast<const uint8_t*>(wire.data()),
              wire.size()) != Z_OK) {
        return;
      }
      z_publisher_put_options_t opts;
      z_publisher_put_options_default(&opts);
      (void)z_publisher_put(z_loan(pub->preview_pub), z_move(payload), &opts);
    } catch (...) {
    }
  }

  std::unordered_map<std::string, TransportQos> channel_qos_;
  std::unordered_map<std::string, uint32_t> pub_qos_refs_;
  mutable std::mutex latch_mtx_;
  std::atomic<uint32_t> active_latch_count_{0};
  std::unordered_map<std::string, std::shared_ptr<ChannelLatchCache>>
      latch_caches_;
  std::unordered_map<std::string, std::shared_ptr<QueryableHolder>> queryables_;
  std::vector<std::shared_ptr<QueryableHolder>> retired_queryables_;
#else
  bool Init(const std::string& config) override {
    std::lock_guard<std::mutex> lk(mtx_);
    if (initialized_.load(std::memory_order_acquire)) {
      return true;
    }
    auto trim_copy = [](const std::string& s) {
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
    };
    const std::string shim_trimmed = trim_copy(config);
    if (shim_trimmed.empty() || shim_trimmed.front() != '{') {
      std::stringstream ss(shim_trimmed);
      std::string token;
      while (std::getline(ss, token, ';')) {
        token = trim_copy(token);
        if (token.empty()) continue;
        const auto eq = token.find('=');
        const std::string k =
            trim_copy(eq == std::string::npos ? token : token.substr(0, eq));
        if (IsSplitOptionKey(k)) return false;
      }
    }
    security::TlsConfig tls_cfg;
    std::string tls_err;
    if (!security::ParseTlsConfigFromKv(config, &tls_cfg, &tls_err)) {
      return false;
    }
    if (tls_cfg.IsEnabled()) {
      if (!security::ValidateTlsConfig(tls_cfg, &tls_err)) {
        return false;
      }
      security::SecurityPolicy::Global()->RecordTlsSession();
    }
    config_ = config;
    initialized_.store(true, std::memory_order_release);
    return true;
  }

  void Shutdown() override {
    std::lock_guard<std::mutex> lk(mtx_);
    initialized_.store(false, std::memory_order_release);
    subscribers_.clear();
    services_.clear();
    latch_caches_.clear();
  }

  bool Publish(const std::string& channel, const void* data, size_t size,
               const MessageInfo& info) override {
    if (!initialized_.load(std::memory_order_acquire) || channel.empty()) {
      return false;
    }
    const std::string key = NormalizeZenohKeyExpr(channel);
    if (key.empty()) return false;
    return PublishShimKey(key, data, size, info);
  }

  PublisherHandlePtr CreatePublisherHandle(
      const std::string& channel) override {
    if (channel.empty()) {
      return nullptr;
    }
    const std::string key = NormalizeZenohKeyExpr(channel);
    if (key.empty()) {
      return nullptr;
    }
    return std::make_shared<ShimPublisherHandle>(
        this, handle_life_guard_, backend_id(), channel, key);
  }

 private:
  class ShimPublisherHandle final : public IPublisherHandle {
   public:
    ShimPublisherHandle(ZenohTransportBackend* owner,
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
          NormalizeZenohKeyExpr(buffer.channel_key()) != key_) {
        buffer.reset();
        return false;
      }
      const bool ok =
          owner_->PublishShimKey(key_, buffer.data(), buffer.size(), info);
      buffer.reset();
      return ok;
    }

   private:
    ZenohTransportBackend* owner_;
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
      auto it = subscribers_.find(key);
      if (it != subscribers_.end()) {
        cbs = it->second;
      }
      auto lit = latch_caches_.find(key);
      if (lit != latch_caches_.end() && lit->second &&
          size <= TransportQos::kMaxLatchBytesPerChannel) {
        auto& c = *lit->second;
        LatchSample s;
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

  bool SupportsRpc() const override { return true; }

  bool RegisterService(const std::string& service_name,
                       RpcRequestHandler handler) override {
    if (service_name.empty() || !handler) return false;
    const std::string key = NormalizeZenohRpcKeyExpr(service_name);
    if (key.empty()) return false;
    std::lock_guard<std::mutex> lk(mtx_);
    if (!initialized_.load(std::memory_order_acquire)) return false;
    if (services_.find(key) != services_.end()) return false;
    services_.emplace(key, std::move(handler));
    return true;
  }

  void UnregisterService(const std::string& service_name) override {
    const std::string key = NormalizeZenohRpcKeyExpr(service_name);
    if (key.empty()) return;
    std::lock_guard<std::mutex> lk(mtx_);
    services_.erase(key);
  }

  bool CallService(const std::string& service_name, const void* req_data,
                   size_t req_size, uint64_t timeout_ms,
                   std::string* out_resp_bytes) override {
    (void)timeout_ms;
    if (service_name.empty() || out_resp_bytes == nullptr ||
        (req_size > 0 && req_data == nullptr)) {
      return false;
    }
    const std::string key = NormalizeZenohRpcKeyExpr(service_name);
    if (key.empty()) return false;
    RpcRequestHandler handler;
    {
      std::lock_guard<std::mutex> lk(mtx_);
      if (!initialized_.load(std::memory_order_acquire)) return false;
      auto it = services_.find(key);
      if (it == services_.end()) return false;
      handler = it->second;
    }
    if (!handler) return false;
    std::string resp_bytes;
    try {
      if (!handler(req_size > 0 ? req_data : nullptr, req_size, &resp_bytes)) {
        return false;
      }
    } catch (...) {
      return false;
    }
    *out_resp_bytes = std::move(resp_bytes);
    return true;
  }

 private:
  std::mutex mtx_;
  std::atomic<bool> initialized_{false};
  std::string config_;
  std::unordered_map<std::string, std::vector<RawMessageCallback>> subscribers_;

 public:
  bool SupportsQos() const override { return true; }

  bool ConfigurePublisher(const std::string& channel,
                          const TransportQos& qos) override {
    const std::string key = NormalizeZenohKeyExpr(channel);
    if (key.empty()) return false;
    std::lock_guard<std::mutex> lk(mtx_);
    if (!initialized_.load(std::memory_order_acquire)) return false;
    ++pub_qos_refs_[key];
    if (qos.IsTransientLocal()) {
      auto& c = latch_caches_[key];
      if (!c) {
        c = std::make_shared<ChannelLatchCache>();
        c->max_depth = qos.EffectiveDepth();
      } else {
        c->max_depth = std::max(c->max_depth, qos.EffectiveDepth());
      }
    }
    return true;
  }

  void ReleasePublisher(const std::string& channel) override {
    const std::string key = NormalizeZenohKeyExpr(channel);
    if (key.empty()) return;
    std::lock_guard<std::mutex> lk(mtx_);
    auto pit = pub_qos_refs_.find(key);
    if (pit != pub_qos_refs_.end()) {
      if (pit->second > 1) {
        --pit->second;
        return;
      }
      pub_qos_refs_.erase(pit);
    }
    latch_caches_.erase(key);
  }

  bool ReplayLatch(const std::string& channel, const TransportQos& qos,
                   RawMessageCallback callback) override {
    if (!qos.IsTransientLocal() || !callback) return false;
    const std::string key = NormalizeZenohKeyExpr(channel);
    if (key.empty()) return false;
    std::vector<LatchSample> snap;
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
    if (!callback) return false;
    auto cb_copy = qos.IsTransientLocal() ? callback : nullptr;
    if (!Subscribe(channel, std::move(callback))) return false;
    if (qos.IsTransientLocal() && cb_copy) {
      (void)ReplayLatch(channel, qos, std::move(cb_copy));
    }
    return true;
  }

 private:
  std::unordered_map<std::string, RpcRequestHandler> services_;
  std::unordered_map<std::string, std::shared_ptr<ChannelLatchCache>>
      latch_caches_;
  std::unordered_map<std::string, uint32_t> pub_qos_refs_;
#endif
};

#undef CYBER_ZENOH_MATCHING_BASE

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
  return new apollo::cyber::transport::ZenohTransportBackend();
}

__attribute__((visibility("default"))) void cyber_destroy_transport_backend(
    apollo::cyber::transport::ITransportBackend* ptr) {
  delete ptr;
}

}  // extern "C"
