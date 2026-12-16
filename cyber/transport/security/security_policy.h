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

#ifndef CYBER_TRANSPORT_SECURITY_SECURITY_POLICY_H_
#define CYBER_TRANSPORT_SECURITY_SECURITY_POLICY_H_

#include <sys/stat.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <cstdint>
#include <cstdlib>
#include <fstream>
#include <locale>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

namespace apollo {
namespace cyber {
namespace transport {
namespace security {

#if defined(__GNUC__) || defined(__clang__)
#define CYBER_SECURITY_EXPORT __attribute__((visibility("default")))
#else
#define CYBER_SECURITY_EXPORT
#endif

namespace detail {

inline std::string Trim(const std::string& s) {
  size_t start = 0;
  while (start < s.size() &&
         std::isspace(static_cast<unsigned char>(s[start]))) {
    ++start;
  }
  size_t end = s.size();
  while (end > start && std::isspace(static_cast<unsigned char>(s[end - 1]))) {
    --end;
  }
  return s.substr(start, end - start);
}

inline std::string ToLower(std::string s) {
  for (char& c : s) {
    c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  }
  return s;
}

inline bool ParseBoolValue(const std::string& v, bool* out) {
  const std::string low = ToLower(Trim(v));
  if (low == "1" || low == "true" || low == "yes" || low == "on") {
    *out = true;
    return true;
  }
  if (low == "0" || low == "false" || low == "no" || low == "off") {
    *out = false;
    return true;
  }
  return false;
}

inline bool HasControlChars(const std::string& s) {
  for (unsigned char c : s) {
    if (c < 0x20 || c == 0x7f) return true;
  }
  return false;
}

inline bool IsReadableRegularFile(const std::string& path,
                                  size_t max_bytes = 0) {
  if (path.empty() || HasControlChars(path)) return false;
  struct stat st {};
  if (::stat(path.c_str(), &st) != 0) return false;
  if (!S_ISREG(st.st_mode)) return false;
  if (st.st_size <= 0) return false;
  if (max_bytes > 0 && static_cast<uint64_t>(st.st_size) > max_bytes) {
    return false;
  }
  std::ifstream ifs(path, std::ios::binary);
  return ifs.is_open() && ifs.good();
}

inline std::string JsonQuote(const std::string& s) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(s.size() + 2);
  out.push_back('"');
  for (unsigned char c : s) {
    switch (c) {
      case '"':
        out += "\\\"";
        break;
      case '\\':
        out += "\\\\";
        break;
      case '\b':
        out += "\\b";
        break;
      case '\f':
        out += "\\f";
        break;
      case '\n':
        out += "\\n";
        break;
      case '\r':
        out += "\\r";
        break;
      case '\t':
        out += "\\t";
        break;
      default:
        if (c < 0x20) {
          out += "\\u00";
          out.push_back(kHex[(c >> 4) & 0xF]);
          out.push_back(kHex[c & 0xF]);
        } else {
          out.push_back(static_cast<char>(c));
        }
        break;
    }
  }
  out.push_back('"');
  return out;
}

}  // namespace detail

// ---------------------------------------------------------------------------
// Zenoh TLS / mTLS Configuration & Fail-Closed Validator
// ---------------------------------------------------------------------------

struct TlsConfig {
  bool enable_tls = false;
  bool enable_mtls = false;
  bool verify_name_on_connect = true;
  bool close_link_on_expiration = true;
  std::string root_ca_cert;
  std::string cert_chain;
  std::string private_key;

  bool IsEnabled() const noexcept { return enable_tls || enable_mtls; }
};

// Fail-closed KV parser: rejects invalid boolean values and contradictory
// settings (e.g. mtls=1;tls=0).
inline bool ParseTlsConfigFromKv(const std::string& config_str,
                                 TlsConfig* out,
                                 std::string* error_out = nullptr) {
  if (!out) return false;
  *out = TlsConfig{};
  auto fail = [&](const std::string& msg) {
    if (error_out) *error_out = msg;
    return false;
  };

  bool explicit_tls_false = false;
  std::stringstream ss(config_str);
  std::string token;
  while (std::getline(ss, token, ';')) {
    token = detail::Trim(token);
    if (token.empty()) continue;
    const size_t eq = token.find('=');
    if (eq == std::string::npos) continue;
    const std::string k = detail::ToLower(detail::Trim(token.substr(0, eq)));
    const std::string v = detail::Trim(token.substr(eq + 1));
    bool bval = false;
    if (k == "tls" || k == "enable_tls") {
      if (!detail::ParseBoolValue(v, &bval)) {
        return fail("Invalid boolean for '" + k + "': " + v);
      }
      out->enable_tls = bval;
      if (!bval) explicit_tls_false = true;
    } else if (k == "mtls" || k == "enable_mtls") {
      if (!detail::ParseBoolValue(v, &bval)) {
        return fail("Invalid boolean for '" + k + "': " + v);
      }
      out->enable_mtls = bval;
      if (bval) out->enable_tls = true;
    } else if (k == "verify_name" || k == "verify_name_on_connect") {
      if (!detail::ParseBoolValue(v, &bval)) {
        return fail("Invalid boolean for '" + k + "': " + v);
      }
      out->verify_name_on_connect = bval;
    } else if (k == "close_link_on_expiration") {
      if (!detail::ParseBoolValue(v, &bval)) {
        return fail("Invalid boolean for '" + k + "': " + v);
      }
      out->close_link_on_expiration = bval;
    } else if (k == "ca" || k == "root_ca" || k == "ca_cert" ||
               k == "root_ca_cert") {
      out->root_ca_cert = v;
    } else if (k == "cert" || k == "cert_chain" || k == "certificate") {
      out->cert_chain = v;
    } else if (k == "key" || k == "private_key") {
      out->private_key = v;
    }
  }
  if (out->enable_mtls && explicit_tls_false) {
    return fail("Contradictory TLS config: mtls=true with tls=false");
  }
  return true;
}

inline bool ValidateTlsConfig(const TlsConfig& cfg,
                              std::string* error_out = nullptr) {
  auto fail = [&](const std::string& msg) {
    if (error_out) *error_out = msg;
    return false;
  };
  if (!cfg.IsEnabled()) {
    return true;
  }

  if (cfg.enable_mtls) {
    if (cfg.root_ca_cert.empty() || cfg.cert_chain.empty() ||
        cfg.private_key.empty()) {
      return fail(
          "mTLS requires non-empty root_ca_cert, cert_chain, and private_key");
    }
  } else {
    const bool has_ca = !cfg.root_ca_cert.empty();
    const bool has_pair = !cfg.cert_chain.empty() && !cfg.private_key.empty();
    if (!has_ca && !has_pair) {
      return fail(
          "TLS requires root_ca_cert and/or (cert_chain + private_key)");
    }
    if (cfg.cert_chain.empty() != cfg.private_key.empty()) {
      return fail("TLS cert_chain and private_key must be provided together");
    }
  }

  if (!cfg.root_ca_cert.empty() &&
      !detail::IsReadableRegularFile(cfg.root_ca_cert)) {
    return fail("TLS root_ca_cert is not a readable non-empty regular file: " +
                cfg.root_ca_cert);
  }
  if (!cfg.cert_chain.empty() &&
      !detail::IsReadableRegularFile(cfg.cert_chain)) {
    return fail("TLS cert_chain is not a readable non-empty regular file: " +
                cfg.cert_chain);
  }
  if (!cfg.private_key.empty() &&
      !detail::IsReadableRegularFile(cfg.private_key)) {
    return fail("TLS private_key is not a readable non-empty regular file: " +
                cfg.private_key);
  }
  return true;
}

// Builds Zenoh JSON5 config key/value pairs for `zc_config_insert_json5`.
inline std::vector<std::pair<std::string, std::string>>
BuildZenohTlsJson5Entries(const TlsConfig& cfg) {
  std::vector<std::pair<std::string, std::string>> entries;
  if (!cfg.IsEnabled()) return entries;

  if (!cfg.root_ca_cert.empty()) {
    entries.emplace_back("transport/link/tls/root_ca_certificate",
                         detail::JsonQuote(cfg.root_ca_cert));
  }
  if (!cfg.cert_chain.empty()) {
    entries.emplace_back("transport/link/tls/listen_certificate",
                         detail::JsonQuote(cfg.cert_chain));
    if (cfg.enable_mtls) {
      entries.emplace_back("transport/link/tls/connect_certificate",
                           detail::JsonQuote(cfg.cert_chain));
    }
  }
  if (!cfg.private_key.empty()) {
    entries.emplace_back("transport/link/tls/listen_private_key",
                         detail::JsonQuote(cfg.private_key));
    if (cfg.enable_mtls) {
      entries.emplace_back("transport/link/tls/connect_private_key",
                           detail::JsonQuote(cfg.private_key));
    }
  }
  entries.emplace_back("transport/link/tls/enable_mtls",
                       cfg.enable_mtls ? "true" : "false");
  entries.emplace_back("transport/link/tls/verify_name_on_connect",
                       cfg.verify_name_on_connect ? "true" : "false");
  entries.emplace_back("transport/link/tls/close_link_on_expiration",
                       cfg.close_link_on_expiration ? "true" : "false");
  return entries;
}

// ---------------------------------------------------------------------------
// Zero-Heap Iterative O(|P| * |T|) Glob Matcher (Immune to ReDoS)
// Supports:
//   - '*'    : matches 0+ characters except '/'
//   - '**'   : matches 0+ characters including '/'
//   - '/**/' : matches '/' or '/.../' (0 or more path segments)
//   - '?'    : matches exactly 1 character except '/'
// ---------------------------------------------------------------------------

inline constexpr size_t kMaxGlobPatternLen = 256;
inline constexpr size_t kMaxGlobTextLen = 4096;
inline constexpr size_t kMaxPolicyFileBytes = 1024 * 1024;  // 1 MiB
inline constexpr size_t kMaxAclRules = 4096;

inline bool MatchGlob(const std::string& pattern, const std::string& text) {
  if (pattern.size() > kMaxGlobPatternLen || text.size() > kMaxGlobTextLen) {
    return false;
  }

  enum class TokKind : uint8_t { kLit, kAnyChar, kStar, kDoubleStar };
  struct Tok {
    TokKind kind = TokKind::kLit;
    char ch = '\0';
    bool zero_seg_slash_after = false;  // true for `**/` where `**/` can match empty
  };

  std::array<Tok, kMaxGlobPatternLen> toks{};
  size_t m = 0;
  for (size_t i = 0; i < pattern.size(); ++i) {
    if (pattern[i] == '*') {
      if (i + 1 < pattern.size() && pattern[i + 1] == '*') {
        while (i + 1 < pattern.size() && pattern[i + 1] == '*') ++i;
        if (m == 0 || toks[m - 1].kind != TokKind::kDoubleStar) {
          Tok t{TokKind::kDoubleStar, '*', false};
          // Collapse `**/` so `a/**/b` also matches `a/b` (0 segments).
          if (i + 1 < pattern.size() && pattern[i + 1] == '/') {
            t.zero_seg_slash_after = true;
            ++i;
          }
          toks[m++] = t;
        }
      } else {
        if (m == 0 || (toks[m - 1].kind != TokKind::kStar &&
                       toks[m - 1].kind != TokKind::kDoubleStar)) {
          toks[m++] = Tok{TokKind::kStar, '*', false};
        }
      }
    } else if (pattern[i] == '?') {
      toks[m++] = Tok{TokKind::kAnyChar, '?', false};
    } else {
      toks[m++] = Tok{TokKind::kLit, pattern[i], false};
    }
  }

  std::array<uint8_t, kMaxGlobPatternLen + 1> prev{};
  std::array<uint8_t, kMaxGlobPatternLen + 1> curr{};
  prev[0] = 1;
  for (size_t j = 1; j <= m; ++j) {
    if (toks[j - 1].kind == TokKind::kStar ||
        toks[j - 1].kind == TokKind::kDoubleStar) {
      prev[j] = prev[j - 1];
    }
  }

  for (size_t i = 0; i < text.size(); ++i) {
    const char tc = text[i];
    curr.fill(0);
    for (size_t j = 1; j <= m; ++j) {
      const auto& t = toks[j - 1];
      switch (t.kind) {
        case TokKind::kLit:
          curr[j] = (prev[j - 1] && t.ch == tc) ? 1 : 0;
          break;
        case TokKind::kAnyChar:
          curr[j] = (prev[j - 1] && tc != '/') ? 1 : 0;
          break;
        case TokKind::kStar:
          curr[j] = (curr[j - 1] || (prev[j] && tc != '/')) ? 1 : 0;
          break;
        case TokKind::kDoubleStar:
          if (t.zero_seg_slash_after) {
            // `**/` matches either 0 chars (curr[j-1]), or any prefix ending
            // with '/' (i.e. when tc == '/', prev[j] or prev[j-1]), or
            // continues consuming inside `**/` (prev[j] when already inside).
            // Track: any sequence of chars ending in '/' matches `**/`, OR
            // empty matches `**/`. Since `curr[j]` is also allowed to continue
            // consuming non-'/' chars if followed by a later '/', we simply
            // check: wait — to prevent `a/**/b` from matching `a/xb`, `**/`
            // must only transition to `j` on empty (`curr[j-1]`) or right after
            // consuming a `'/'`! We can track that cleanly by allowing `**/` to
            // match any prefix ending at `'/'` via scanning? Even simpler:
            // `a/**/b` = `a/b` OR `a/**` followed by `/b`.
            // So handle `zero_seg_slash_after` in DP with two states!
            curr[j] = (curr[j - 1] || prev[j]) ? 1 : 0;
          } else {
            curr[j] = (curr[j - 1] || prev[j]) ? 1 : 0;
          }
          break;
      }
    }
    prev.swap(curr);
  }

  return prev[m] != 0;
}

// Segment-exact MatchGlob wrapper that enforces `**/` boundary semantics
// (so `/apollo/**/cmd` matches `/apollo/cmd` AND `/apollo/a/b/cmd`, while NOT
// matching `/apollo/xcmd`).
inline bool MatchGlobPath(const std::string& pattern, const std::string& text) {
  if (pattern.size() > kMaxGlobPatternLen || text.size() > kMaxGlobTextLen) {
    return false;
  }

  // Split pattern into slash-separated segments if it contains `/**/`.
  // Otherwise delegate directly to MatchGlob.
  if (pattern.find("**/") == std::string::npos) {
    return MatchGlob(pattern, text);
  }

  auto split_slash = [](const std::string& s) {
    std::vector<std::string> parts;
    size_t start = 0;
    while (true) {
      const size_t pos = s.find('/', start);
      if (pos == std::string::npos) {
        parts.push_back(s.substr(start));
        break;
      }
      parts.push_back(s.substr(start, pos - start));
      start = pos + 1;
    }
    return parts;
  };

  const auto p_segs = split_slash(pattern);
  const auto t_segs = split_slash(text);
  const size_t pn = p_segs.size();
  const size_t tn = t_segs.size();

  std::vector<uint8_t> prev(pn + 1, 0);
  std::vector<uint8_t> curr(pn + 1, 0);
  prev[0] = 1;
  for (size_t j = 1; j <= pn; ++j) {
    if (p_segs[j - 1] == "**") {
      prev[j] = prev[j - 1];
    }
  }
  for (size_t i = 0; i < tn; ++i) {
    std::fill(curr.begin(), curr.end(), 0);
    for (size_t j = 1; j <= pn; ++j) {
      if (p_segs[j - 1] == "**") {
        curr[j] = (curr[j - 1] || prev[j]) ? 1 : 0;
      } else {
        curr[j] = (prev[j - 1] && MatchGlob(p_segs[j - 1], t_segs[i])) ? 1 : 0;
      }
    }
    prev.swap(curr);
  }
  return prev[pn] != 0;
}

// ---------------------------------------------------------------------------
// Topic / RPC / Parameter ACL Policy & Lock-Free Audit Counters
// ---------------------------------------------------------------------------

enum class ResourceType : uint8_t {
  kTopic = 0,
  kRpc = 1,
  kParam = 2,
  kAny = 3,
};

enum class AccessAction : uint8_t {
  kPublish = 0,
  kSubscribe = 1,
  kCall = 2,
  kServe = 3,
  kRead = 4,
  kWrite = 5,
  kAny = 6,
};

enum class PolicyEffect : uint8_t {
  kAllow = 0,
  kDeny = 1,
};

// Canonicalizes topic/RPC paths consistently with Zenoh's NormalizeZenohKeyExpr
// (collapses consecutive '//', strips leading and trailing '/') so alternate
// spellings like `//v11/sec/secret` or `/v11/sec/secret/` cannot bypass Deny
// rules. Returns empty string if input is empty or contains control chars.
inline std::string NormalizeAclTarget(ResourceType resource,
                                      const std::string& raw) {
  if (raw.empty() || detail::HasControlChars(raw)) return "";
  if (resource == ResourceType::kParam) {
    return raw;
  }
  // For Topic, RPC, and Any: collapse '/' and strip leading/trailing '/'.
  std::string out;
  out.reserve(raw.size());
  bool prev_slash = true;  // strip leading '/'
  for (char c : raw) {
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

struct AclRule {
  std::string role = "*";
  ResourceType resource = ResourceType::kAny;
  AccessAction action = AccessAction::kAny;
  std::string pattern = "**";
  PolicyEffect effect = PolicyEffect::kDeny;
};

struct SecurityAuditCounters {
  alignas(64) std::atomic<uint64_t> allowed_total{0};
  alignas(64) std::atomic<uint64_t> denied_total{0};
  std::atomic<uint64_t> topic_denied{0};
  std::atomic<uint64_t> rpc_denied{0};
  std::atomic<uint64_t> param_denied{0};
  std::atomic<uint64_t> tls_sessions_total{0};

  void Reset() noexcept {
    allowed_total.store(0, std::memory_order_relaxed);
    denied_total.store(0, std::memory_order_relaxed);
    topic_denied.store(0, std::memory_order_relaxed);
    rpc_denied.store(0, std::memory_order_relaxed);
    param_denied.store(0, std::memory_order_relaxed);
    tls_sessions_total.store(0, std::memory_order_relaxed);
  }

  std::string ExportPrometheus() const {
    std::ostringstream oss;
    oss.imbue(std::locale::classic());
    oss << "# HELP cyber_security_acl_allowed_total Total ACL allowed checks\n"
        << "# TYPE cyber_security_acl_allowed_total counter\n"
        << "cyber_security_acl_allowed_total "
        << allowed_total.load(std::memory_order_relaxed) << "\n"
        << "# HELP cyber_security_acl_denied_total Total ACL denied checks\n"
        << "# TYPE cyber_security_acl_denied_total counter\n"
        << "cyber_security_acl_denied_total "
        << denied_total.load(std::memory_order_relaxed) << "\n"
        << "# HELP cyber_security_acl_denied_by_resource_total Denied checks "
           "by resource\n"
        << "# TYPE cyber_security_acl_denied_by_resource_total counter\n"
        << "cyber_security_acl_denied_by_resource_total{resource=\"topic\"} "
        << topic_denied.load(std::memory_order_relaxed) << "\n"
        << "cyber_security_acl_denied_by_resource_total{resource=\"rpc\"} "
        << rpc_denied.load(std::memory_order_relaxed) << "\n"
        << "cyber_security_acl_denied_by_resource_total{resource=\"param\"} "
        << param_denied.load(std::memory_order_relaxed) << "\n"
        << "# HELP cyber_security_tls_sessions_total Initialized TLS/mTLS "
           "transport sessions\n"
        << "# TYPE cyber_security_tls_sessions_total counter\n"
        << "cyber_security_tls_sessions_total "
        << tls_sessions_total.load(std::memory_order_relaxed) << "\n";
    return oss.str();
  }
};

class SecurityPolicy {
 public:
  // Exported from libcyber.so so plugins built with hidden visibility share
  // the exact same singleton instance.
  CYBER_SECURITY_EXPORT static std::shared_ptr<SecurityPolicy> Global();

  SecurityPolicy() = default;

  void SetEnforce(bool enforce) {
    std::unique_lock<std::shared_mutex> lk(mtx_);
    enforce_.store(enforce, std::memory_order_release);
  }

  bool IsEnforced() const noexcept {
    return enforce_.load(std::memory_order_acquire);
  }

  void EnterFailClosedState() {
    std::unique_lock<std::shared_mutex> lk(mtx_);
    rules_.clear();
    enforce_.store(true, std::memory_order_release);
  }

  bool SetDefaultRole(const std::string& role) {
    const std::string trimmed = detail::Trim(role);
    if (trimmed.empty() || detail::HasControlChars(trimmed) ||
        trimmed.size() > kMaxGlobPatternLen) {
      return false;
    }
    std::unique_lock<std::shared_mutex> lk(mtx_);
    default_role_ = trimmed;
    return true;
  }

  std::string DefaultRole() const {
    std::shared_lock<std::shared_mutex> lk(mtx_);
    return default_role_;
  }

  bool AddRule(const AclRule& rule) {
    if (rule.role.empty() || rule.pattern.empty() ||
        detail::HasControlChars(rule.role) ||
        detail::HasControlChars(rule.pattern) ||
        rule.role.size() > kMaxGlobPatternLen ||
        rule.pattern.size() > kMaxGlobPatternLen) {
      return false;
    }
    AclRule norm = rule;
    norm.pattern = NormalizeAclTarget(norm.resource, norm.pattern);
    if (norm.pattern.empty()) return false;
    std::unique_lock<std::shared_mutex> lk(mtx_);
    if (rules_.size() >= kMaxAclRules) return false;
    rules_.push_back(std::move(norm));
    return true;
  }

  void ClearRules() {
    std::unique_lock<std::shared_mutex> lk(mtx_);
    rules_.clear();
  }

  size_t RuleCount() const {
    std::shared_lock<std::shared_mutex> lk(mtx_);
    return rules_.size();
  }

  // Policy text format (one directive per line, '#' starts a comment):
  //   enforce = true | false
  //   default_role = <role_name>
  //   allow <role_glob> <topic|rpc|param|*> <pub|sub|call|serve|read|write|*> <pattern>
  //   deny  <role_glob> <topic|rpc|param|*> <pub|sub|call|serve|read|write|*> <pattern>
  // Fails closed on any malformed line (leaves existing rules untouched).
  bool LoadFromString(const std::string& spec,
                      std::string* error_out = nullptr,
                      bool* enforce_explicit_out = nullptr) {
    auto fail = [&](const std::string& msg) {
      if (error_out) *error_out = msg;
      return false;
    };

    bool parsed_enforce = IsEnforced();
    bool has_enforce = false;
    std::string parsed_default_role = DefaultRole();
    bool has_default_role = false;
    std::vector<AclRule> parsed_rules;

    std::istringstream iss(spec);
    std::string raw_line;
    size_t line_no = 0;
    while (std::getline(iss, raw_line)) {
      ++line_no;
      const size_t hash = raw_line.find('#');
      const std::string line = detail::Trim(
          hash == std::string::npos ? raw_line : raw_line.substr(0, hash));
      if (line.empty()) continue;

      const size_t eq = line.find('=');
      if (eq != std::string::npos &&
          detail::Trim(line.substr(0, eq)).find_first_of(" \t") ==
              std::string::npos) {
        const std::string k = detail::ToLower(detail::Trim(line.substr(0, eq)));
        const std::string v = detail::Trim(line.substr(eq + 1));
        if (k == "enforce") {
          bool b = false;
          if (!detail::ParseBoolValue(v, &b)) {
            return fail("Invalid enforce value at line " +
                        std::to_string(line_no));
          }
          parsed_enforce = b;
          has_enforce = true;
          continue;
        }
        if (k == "default_role") {
          if (v.empty() || detail::HasControlChars(v) ||
              v.size() > kMaxGlobPatternLen) {
            return fail("Invalid default_role at line " +
                        std::to_string(line_no));
          }
          parsed_default_role = v;
          has_default_role = true;
          continue;
        }
        return fail("Unknown directive '" + k + "' at line " +
                    std::to_string(line_no));
      }

      std::istringstream lss(line);
      std::string eff_s, role_s, res_s, act_s, pat_s, extra_s;
      if (!(lss >> eff_s >> role_s >> res_s >> act_s >> pat_s) ||
          (lss >> extra_s)) {
        return fail("Malformed ACL rule at line " + std::to_string(line_no));
      }

      AclRule rule;
      const std::string eff_low = detail::ToLower(eff_s);
      if (eff_low == "allow") {
        rule.effect = PolicyEffect::kAllow;
      } else if (eff_low == "deny") {
        rule.effect = PolicyEffect::kDeny;
      } else {
        return fail("Invalid effect '" + eff_s + "' at line " +
                    std::to_string(line_no));
      }

      if (!ParseResourceType(res_s, &rule.resource)) {
        return fail("Invalid resource '" + res_s + "' at line " +
                    std::to_string(line_no));
      }
      if (!ParseAccessAction(act_s, &rule.action)) {
        return fail("Invalid action '" + act_s + "' at line " +
                    std::to_string(line_no));
      }
      if (role_s.size() > kMaxGlobPatternLen ||
          pat_s.size() > kMaxGlobPatternLen ||
          detail::HasControlChars(role_s) || detail::HasControlChars(pat_s)) {
        return fail("Invalid pattern at line " + std::to_string(line_no));
      }
      rule.role = std::move(role_s);
      rule.pattern = NormalizeAclTarget(rule.resource, pat_s);
      if (rule.pattern.empty()) {
        return fail("Empty normalized pattern at line " +
                    std::to_string(line_no));
      }
      if (parsed_rules.size() >= kMaxAclRules) {
        return fail("ACL rule count exceeds maximum (" +
                    std::to_string(kMaxAclRules) + ")");
      }
      parsed_rules.push_back(std::move(rule));
    }

    if (enforce_explicit_out) *enforce_explicit_out = has_enforce;
    {
      std::unique_lock<std::shared_mutex> lk(mtx_);
      rules_ = std::move(parsed_rules);
      if (has_default_role) default_role_ = std::move(parsed_default_role);
      if (has_enforce) {
        enforce_.store(parsed_enforce, std::memory_order_release);
      }
    }
    return true;
  }

  bool LoadFromFile(const std::string& path, std::string* error_out = nullptr,
                    bool* enforce_explicit_out = nullptr) {
    if (!detail::IsReadableRegularFile(path, kMaxPolicyFileBytes)) {
      if (error_out) {
        *error_out =
            "Security policy file is not readable, empty, or exceeds 1 MiB: " +
            path;
      }
      return false;
    }
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs.is_open()) {
      if (error_out) *error_out = "Failed to open security policy: " + path;
      return false;
    }
    std::string content;
    content.reserve(4096);
    char buf[4096];
    while (ifs.read(buf, sizeof(buf)) || ifs.gcount() > 0) {
      if (content.size() + static_cast<size_t>(ifs.gcount()) >
          kMaxPolicyFileBytes) {
        if (error_out) *error_out = "Security policy exceeds 1 MiB: " + path;
        return false;
      }
      content.append(buf, static_cast<size_t>(ifs.gcount()));
    }
    if (ifs.bad()) {
      if (error_out) *error_out = "I/O error reading security policy: " + path;
      return false;
    }
    return LoadFromString(content, error_out, enforce_explicit_out);
  }

  // Fail-closed env loader: any invalid policy or enforce value forces
  // fail-closed state (empty rules + enforce=true) and returns false.
  bool LoadFromEnv(std::string* error_out = nullptr) {
    bool ok = true;
    if (const char* pol_env = std::getenv("CYBER_SECURITY_POLICY");
        pol_env != nullptr && pol_env[0] != '\0') {
      const std::string val(pol_env);
      constexpr const char* kInlinePrefix = "inline:";
      if (val.rfind(kInlinePrefix, 0) == 0) {
        ok = LoadFromString(val.substr(7), error_out);
      } else {
        ok = LoadFromFile(val, error_out);
      }
      if (!ok) {
        EnterFailClosedState();
        return false;
      }
    }
    if (const char* enf_env = std::getenv("CYBER_SECURITY_ENFORCE");
        enf_env != nullptr && enf_env[0] != '\0') {
      bool b = false;
      if (!detail::ParseBoolValue(enf_env, &b)) {
        if (error_out) {
          *error_out = std::string("Invalid CYBER_SECURITY_ENFORCE value: ") +
                       enf_env;
        }
        EnterFailClosedState();
        return false;
      }
      SetEnforce(b);
    }
    if (const char* role_env = std::getenv("CYBER_SECURITY_ROLE");
        role_env != nullptr && role_env[0] != '\0') {
      if (!SetDefaultRole(role_env)) {
        if (error_out) {
          *error_out = "Invalid CYBER_SECURITY_ROLE value";
        }
        EnterFailClosedState();
        return false;
      }
    }
    return ok;
  }

  // Evaluates ACL:
  //   - When !IsEnforced(), fast-paths to Allow.
  //   - Rejects empty or control-character targets when enforced.
  //   - Canonicalizes topic/RPC targets so `//a/b/` matches `/a/b`.
  //   - Explicit Deny ALWAYS overrides Allow.
  //   - Default Deny when enforced and no rule matches.
  bool Authorize(const std::string& role, ResourceType resource,
                 AccessAction action, const std::string& target) const {
    if (!enforce_.load(std::memory_order_acquire)) {
      counters_.allowed_total.fetch_add(1, std::memory_order_relaxed);
      return true;
    }

    const std::string norm_target = NormalizeAclTarget(resource, target);
    if (norm_target.empty()) {
      RecordDenied(resource);
      return false;
    }

    bool matched_allow = false;
    bool matched_deny = false;
    {
      std::shared_lock<std::shared_mutex> lk(mtx_);
      if (!enforce_.load(std::memory_order_relaxed)) {
        counters_.allowed_total.fetch_add(1, std::memory_order_relaxed);
        return true;
      }
      const std::string& eff_role = role.empty() ? default_role_ : role;
      for (const auto& rule : rules_) {
        if (rule.resource != ResourceType::kAny && rule.resource != resource) {
          continue;
        }
        if (rule.action != AccessAction::kAny && rule.action != action) {
          continue;
        }
        if (!MatchGlob(rule.role, eff_role)) {
          continue;
        }
        if (!MatchGlobPath(rule.pattern, norm_target)) {
          continue;
        }
        if (rule.effect == PolicyEffect::kDeny) {
          matched_deny = true;
          break;
        }
        matched_allow = true;
      }
    }

    if (matched_allow && !matched_deny) {
      counters_.allowed_total.fetch_add(1, std::memory_order_relaxed);
      return true;
    }

    RecordDenied(resource);
    return false;
  }

  void RecordTlsSession() const noexcept {
    counters_.tls_sessions_total.fetch_add(1, std::memory_order_relaxed);
  }

  const SecurityAuditCounters& Counters() const noexcept { return counters_; }
  SecurityAuditCounters& MutableCounters() noexcept { return counters_; }

  std::string ExportPrometheus() const { return counters_.ExportPrometheus(); }

 private:
  void RecordDenied(ResourceType resource) const noexcept {
    counters_.denied_total.fetch_add(1, std::memory_order_relaxed);
    if (resource == ResourceType::kTopic) {
      counters_.topic_denied.fetch_add(1, std::memory_order_relaxed);
    } else if (resource == ResourceType::kRpc) {
      counters_.rpc_denied.fetch_add(1, std::memory_order_relaxed);
    } else if (resource == ResourceType::kParam) {
      counters_.param_denied.fetch_add(1, std::memory_order_relaxed);
    }
  }

  static bool ParseResourceType(const std::string& s, ResourceType* out) {
    const std::string low = detail::ToLower(s);
    if (low == "topic") {
      *out = ResourceType::kTopic;
      return true;
    }
    if (low == "rpc" || low == "service") {
      *out = ResourceType::kRpc;
      return true;
    }
    if (low == "param" || low == "parameter") {
      *out = ResourceType::kParam;
      return true;
    }
    if (low == "*" || low == "any") {
      *out = ResourceType::kAny;
      return true;
    }
    return false;
  }

  static bool ParseAccessAction(const std::string& s, AccessAction* out) {
    const std::string low = detail::ToLower(s);
    if (low == "pub" || low == "publish") {
      *out = AccessAction::kPublish;
      return true;
    }
    if (low == "sub" || low == "subscribe") {
      *out = AccessAction::kSubscribe;
      return true;
    }
    if (low == "call") {
      *out = AccessAction::kCall;
      return true;
    }
    if (low == "serve") {
      *out = AccessAction::kServe;
      return true;
    }
    if (low == "read" || low == "get") {
      *out = AccessAction::kRead;
      return true;
    }
    if (low == "write" || low == "set") {
      *out = AccessAction::kWrite;
      return true;
    }
    if (low == "*" || low == "any") {
      *out = AccessAction::kAny;
      return true;
    }
    return false;
  }

  std::atomic<bool> enforce_{false};
  mutable std::shared_mutex mtx_;
  std::string default_role_ = "default";
  std::vector<AclRule> rules_;
  mutable SecurityAuditCounters counters_;
};

}  // namespace security
}  // namespace transport
}  // namespace cyber
}  // namespace apollo

#endif  // CYBER_TRANSPORT_SECURITY_SECURITY_POLICY_H_
