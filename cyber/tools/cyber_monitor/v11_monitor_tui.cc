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

#include "cyber/tools/cyber_monitor/v11_monitor_tui.h"

#include "cyber/time/time_sync.h"

#include <ncurses.h>  // NOLINT
#ifdef OK
#undef OK
#endif
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <iomanip>
#include <iostream>
#include <locale>
#include <sstream>
#include <string>
#include <vector>

namespace apollo {
namespace cyber {
namespace tools {

namespace {

constexpr short kPairHeader = 1;
constexpr short kPairGreen = 2;
constexpr short kPairYellow = 3;
constexpr short kPairRed = 4;
constexpr short kPairCyan = 5;
constexpr short kPairHighlight = 6;
constexpr short kPairDim = 7;

// Sanitize strings to printable 7-bit ASCII so untrusted channel names or
// payloads with control chars / non-ASCII bytes never corrupt narrow ncurses
// cursor positioning.
std::string SanitizeAscii(const std::string& s) {
  std::string out;
  out.reserve(s.size());
  for (unsigned char c : s) {
    if (c >= 0x20 && c <= 0x7E) {
      out.push_back(static_cast<char>(c));
    } else if (c == '\t') {
      out.push_back(' ');
    } else {
      out.push_back('?');
    }
  }
  return out;
}

void DrawClipped(int y, int x, int max_width, const std::string& text) {
  if (y < 0 || x < 0 || max_width <= 0 || x >= max_width) return;
  const int avail = max_width - x;
  const std::string safe = SanitizeAscii(text);
  mvaddnstr(y, x, safe.c_str(), avail);
}

void DrawFullRow(int y, int width, short pair, const std::string& text) {
  if (y < 0 || width <= 0) return;
  const std::string safe = SanitizeAscii(text);
  attron(COLOR_PAIR(pair));
  mvhline(y, 0, ' ', width);
  mvaddnstr(y, 0, safe.c_str(), width);
  attroff(COLOR_PAIR(pair));
}

std::string FitColumn(const std::string& s, size_t width) {
  if (width == 0) return "";
  const std::string safe = SanitizeAscii(s);
  if (safe.size() <= width) {
    return safe + std::string(width - safe.size(), ' ');
  }
  if (width <= 3) return safe.substr(0, width);
  return safe.substr(0, width - 3) + "...";
}

std::string FormatHz(double hz, bool subscribed) {
  if (!subscribed) return "-";
  std::ostringstream oss;
  oss.imbue(std::locale::classic());
  oss << std::fixed << std::setprecision(1) << hz;
  return oss.str();
}

}  // namespace

V11MonitorTui::V11MonitorTui(V11MonitorEngine* engine, TuiOptions opts)
    : engine_(engine), opts_(std::move(opts)) {
  opts_.refresh_ms = std::clamp(opts_.refresh_ms, 50, 2000);
}

V11MonitorTui::~V11MonitorTui() { ShutdownCurses(); }

bool V11MonitorTui::InitCurses() {
  if (curses_active_) return true;
  if (!isatty(STDIN_FILENO) || !isatty(STDOUT_FILENO)) {
    std::cerr << "Error: cyber_monitor requires an interactive TTY terminal.\n";
    return false;
  }

  // Use newterm() instead of initscr() so invalid TERM returns nullptr cleanly
  // rather than calling exit(1) and bypassing CyberRT shutdown.
  SCREEN* scr = newterm(nullptr, stdout, stdin);
  if (scr == nullptr) {
    std::cerr << "Error: failed to initialize terminal (check TERM).\n";
    return false;
  }
  set_term(scr);
  screen_ = scr;
  curses_active_ = true;

  cbreak();
  noecho();
  keypad(stdscr, TRUE);
  curs_set(0);
  set_escdelay(25);           // Eliminate 1-second Esc key stall.
  timeout(opts_.refresh_ms);  // Kernel poll wait: instant keys, zero busy-spin!

  if (has_colors()) {
    start_color();
    use_default_colors();
    init_pair(kPairHeader, COLOR_BLACK, COLOR_CYAN);
    init_pair(kPairGreen, COLOR_GREEN, -1);
    init_pair(kPairYellow, COLOR_YELLOW, -1);
    init_pair(kPairRed, COLOR_RED, -1);
    init_pair(kPairCyan, COLOR_CYAN, -1);
    init_pair(kPairHighlight, COLOR_BLACK, COLOR_WHITE);
    init_pair(kPairDim, COLOR_WHITE, -1);
  }

  erase();
  refresh();
  return true;
}

void V11MonitorTui::ShutdownCurses() {
  if (curses_active_) {
    endwin();
    curses_active_ = false;
  }
  if (screen_ != nullptr) {
    delscreen(static_cast<SCREEN*>(screen_));
    screen_ = nullptr;
  }
}

void V11MonitorTui::SetStatusMessage(const std::string& msg) {
  status_msg_ = msg;
  status_expire_ns_ = detail::NowMonoNs() + 3000000000ULL;
}

void V11MonitorTui::EnterChannel(const std::string& channel_name) {
  if (channel_name.empty()) return;
  std::string err;
  if (!engine_->AttachChannel(channel_name, /*pin=*/false, &err)) {
    SetStatusMessage("Attach failed: " + err);
    if (!engine_->HasChannel(channel_name)) {
      return;
    }
  }
  active_channel_ = channel_name;
  detail_scroll_ = 0;
  detail_tab_ = DetailTab::kPayload;
  view_mode_ = ViewMode::kDetail;
}

void V11MonitorTui::LeaveChannel() {
  if (!active_channel_.empty()) {
    // Auto-detach transient inspection to restore zero observer effect.
    engine_->DetachChannel(active_channel_, /*force_unpin=*/false);
    active_channel_.clear();
  }
  detail_scroll_ = 0;
  view_mode_ = ViewMode::kOverview;
}

int V11MonitorTui::Run(volatile std::sig_atomic_t* stop_flag) {
  if (engine_ == nullptr) return 1;
  if (!InitCurses()) return 1;

  if (!opts_.initial_channel.empty()) {
    EnterChannel(opts_.initial_channel);
  }

  uint64_t last_auto_refresh_ns = detail::NowMonoNs();

  while (true) {
    if ((stop_flag && *stop_flag != 0) || !apollo::cyber::OK()) {
      break;
    }

    // Periodic lightweight topology refresh (every 3s) for Zenoh peers.
    const uint64_t now_ns = detail::NowMonoNs();
    if (engine_->ZenohAttached() &&
        now_ns - last_auto_refresh_ns >= 3000000000ULL) {
      (void)engine_->RequestTopologyRefresh();
      last_auto_refresh_ns = now_ns;
    }

    // Build ONE snapshot per frame and pass it to both RenderFrame and
    // HandleKey so user selection always matches what is rendered on screen.
    const MonitorOverview ov =
        engine_->BuildOverviewSnapshot(filter_text_, sort_mode_);
    RenderFrame(ov);

    const int ch = getch();
    if (ch == ERR) {
      continue;  // Timeout elapsed; re-render fresh metrics.
    }
    if (ch == KEY_RESIZE) {
      clearok(stdscr, TRUE);
      continue;
    }
    if (!HandleKey(ch, ov)) {
      break;
    }
  }

  LeaveChannel();
  ShutdownCurses();
  return 0;
}

void V11MonitorTui::RenderFrame(const MonitorOverview& ov) {
  int height = 0;
  int width = 0;
  getmaxyx(stdscr, height, width);
  if (height < 7 || width < 24) {
    erase();
    DrawClipped(0, 0, width, "Terminal too small (min 24x7)");
    refresh();
    return;
  }

  erase();
  RenderHeader(ov, width);

  switch (view_mode_) {
    case ViewMode::kOverview:
      RenderOverview(ov, width, height);
      break;
    case ViewMode::kDetail:
      RenderDetail(width, height);
      break;
    case ViewMode::kHelp:
      RenderHelp(width, height);
      break;
  }

  RenderFooter(width, height);
  refresh();
}

void V11MonitorTui::RenderHeader(const MonitorOverview& ov, int width) {
  std::ostringstream oss;
  oss << " CyberRT V11 Monitor | " << opts_.discovery_mode_label;
  const auto sync = TimeSync::GetStatus();
  if (sync.state != TimeSyncState::kUnsynced) {
    oss << " | " << sync.ModeName() << "/" << sync.StateName()
        << "/" << sync.SourceName();
    if (sync.state == TimeSyncState::kLocked && width >= 120) {
      oss << " +/-" << sync.uncertainty_ns / 1000 << "us";
    }
  }
  oss << " | Nodes:" << ov.total_nodes << " | Ch:" << ov.channels.size() << "/"
      << ov.total_channels << " | Subs:" << ov.active_subs << " (Pin:"
      << ov.pinned_subs << "/" << ov.max_active_subs << ")"
      << " | Sort:" << SortModeLabel(sort_mode_)
      << " | " << opts_.refresh_ms << "ms";
  if (engine_ != nullptr && engine_->config().zenoh_preview) {
    oss << " | ZenohPreview:sampled/approx";
  }
  if (!filter_text_.empty() || editing_filter_) {
    oss << " | Filter:/" << filter_text_ << (editing_filter_ ? "_" : "");
  }
  DrawFullRow(0, width, kPairHeader, oss.str());
}

void V11MonitorTui::RenderFooter(int width, int height) {
  const uint64_t now_ns = detail::NowMonoNs();
  if (!status_msg_.empty() && now_ns < status_expire_ns_) {
    DrawFullRow(height - 1, width, kPairYellow, " " + status_msg_);
    return;
  }
  status_msg_.clear();

  if (editing_filter_) {
    DrawFullRow(height - 1, width, kPairHeader,
                " Filter mode: type text, Enter to apply, Esc to clear");
    return;
  }

  if (view_mode_ == ViewMode::kOverview) {
    DrawFullRow(height - 1, width, kPairHeader,
                " j/k:Move  Enter:Inspect  Space:Pin/Unpin  /:Filter  o:Sort  "
                "r:Refresh  c:Clear  h:Help  q:Quit");
  } else if (view_mode_ == ViewMode::kDetail) {
    DrawFullRow(height - 1, width, kPairHeader,
                " Esc/Left:Back(Auto-Detach)  b:Payload  i:Topology  p:Pause  "
                "Space:Pin  j/k/PgUp/PgDn:Scroll  q:Quit");
  } else {
    DrawFullRow(height - 1, width, kPairHeader,
                " Press Esc, Backspace, or h to close help | q:Quit");
  }
}

void V11MonitorTui::RenderOverview(const MonitorOverview& ov, int width,
                                   int height) {
  const int list_top = 2;
  const int list_rows = std::max(1, height - 3);

  // Column widths adapted to terminal width.
  const size_t w_backend = 10;
  const size_t w_sub = 8;
  const size_t w_wr = 7;
  const size_t w_hz = 8;
  const size_t w_bw = 12;
  const size_t fixed_cols = w_backend + w_sub + w_wr + w_hz + w_bw + 6;
  const size_t w_ch =
      (static_cast<size_t>(width) > fixed_cols + 16)
          ? std::min<size_t>(42, static_cast<size_t>(width) - fixed_cols)
          : 16;

  std::string hdr = FitColumn("CHANNEL", w_ch) + " " +
                    FitColumn("BACKEND", w_backend) + " " +
                    FitColumn("SUB", w_sub) + " " + FitColumn("W/R", w_wr) +
                    " " + FitColumn("HZ", w_hz) + " " + FitColumn("BW", w_bw) +
                    " TYPE";
  attron(A_BOLD);
  DrawClipped(1, 0, width, hdr);
  attroff(A_BOLD);

  const int total = static_cast<int>(ov.channels.size());
  if (total == 0) {
    selected_row_ = 0;
    overview_scroll_ = 0;
    attron(COLOR_PAIR(kPairYellow));
    DrawClipped(list_top + 1, 2, width,
                filter_text_.empty()
                    ? "(No channels discovered yet -- press 'r' to refresh)"
                    : "(No channels match filter '/" + filter_text_ + "')");
    attroff(COLOR_PAIR(kPairYellow));
    return;
  }

  selected_row_ = std::clamp(selected_row_, 0, total - 1);
  if (selected_row_ < overview_scroll_) {
    overview_scroll_ = selected_row_;
  } else if (selected_row_ >= overview_scroll_ + list_rows) {
    overview_scroll_ = selected_row_ - list_rows + 1;
  }

  for (int row = 0; row < list_rows && (overview_scroll_ + row) < total;
       ++row) {
    const int idx = overview_scroll_ + row;
    const auto& ch = ov.channels[static_cast<size_t>(idx)];
    const bool is_sel = (idx == selected_row_);

    const std::string sub_str =
        ch.subscribed
            ? (ch.preview_sampled ? (ch.pinned ? "[PIN~]" : "[PRV~]")
                                  : (ch.pinned ? "[PIN]" : "[ON]"))
            : "[lazy]";
    const std::string wr_str = std::to_string(ch.writers.size()) + "/" +
                               std::to_string(ch.readers.size());
    const std::string hz_str =
        FormatHz(ch.hz, ch.subscribed) +
        ((ch.subscribed && ch.preview_sampled) ? "~" : "");
    const std::string bw_str =
        ch.subscribed
            ? (ch.preview_sampled ? "~" + FormatBytesPerSec(ch.bytes_per_sec)
                                  : FormatBytesPerSec(ch.bytes_per_sec))
            : "-";
    const std::string type_str =
        ch.message_type.empty() ? "-" : ch.message_type;

    std::string line = FitColumn(ch.channel_name, w_ch) + " " +
                       FitColumn(ch.backend, w_backend) + " " +
                       FitColumn(sub_str, w_sub) + " " +
                       FitColumn(wr_str, w_wr) + " " +
                       FitColumn(hz_str, w_hz) + " " +
                       FitColumn(bw_str, w_bw) + " " + type_str;

    short pair = kPairCyan;
    if (is_sel) {
      pair = kPairHighlight;
    } else if (ch.writers.empty() && !ch.subscribed) {
      pair = kPairRed;
    } else if (ch.subscribed) {
      pair = (!ch.stale && ch.total_msgs > 0) ? kPairGreen : kPairYellow;
    }

    if (is_sel) {
      DrawFullRow(list_top + row, width, pair, line);
    } else {
      attron(COLOR_PAIR(pair));
      DrawClipped(list_top + row, 0, width, line);
      attroff(COLOR_PAIR(pair));
    }
  }
}

void V11MonitorTui::RenderDetail(int width, int height) {
  ChannelSnapshot snap;
  if (!engine_->BuildChannelDetail(active_channel_, &snap)) {
    DrawClipped(2, 0, width, "Channel no longer exists: " + active_channel_);
    return;
  }

  int y = 1;
  std::ostringstream meta1;
  meta1.imbue(std::locale::classic());
  meta1 << "Channel: " << snap.channel_name << "   Backend: " << snap.backend
        << "   Sub: "
        << (snap.subscribed ? (snap.pinned ? "PINNED" : "TRANSIENT") : "OFF")
        << (snap.paused ? " [PAUSED]" : "")
        << (snap.preview_sampled ? " [PREVIEW sampled/approx]" : "");
  attron(A_BOLD | COLOR_PAIR(kPairCyan));
  DrawClipped(y++, 0, width, meta1.str());
  attroff(A_BOLD | COLOR_PAIR(kPairCyan));

  std::ostringstream meta2;
  meta2.imbue(std::locale::classic());
  meta2 << (snap.preview_sampled ? "Rate(approx): " : "Rate: ") << std::fixed
        << std::setprecision(1) << snap.hz << " Hz   BW"
        << (snap.preview_sampled ? "(approx)" : "") << ": "
        << FormatBytesPerSec(snap.bytes_per_sec)
        << "   LastSize: " << FormatByteSize(snap.last_msg_size)
        << "   Msgs" << (snap.preview_sampled ? "(approx)" : "") << ": "
        << snap.total_msgs << " (Sampled:" << snap.sampled_msgs
        << " Throttled:" << snap.throttled_msgs << ")";
  DrawClipped(y++, 0, width, meta2.str());

  std::ostringstream meta3;
  meta3 << "Type: "
        << (snap.message_type.empty() ? "(auto/pod)" : snap.message_type)
        << "   Kind: " << PayloadKindLabel(snap.payload_kind)
        << "   Writers: " << snap.writers.size()
        << "   Readers: " << snap.readers.size()
        << "   Tab: "
        << (detail_tab_ == DetailTab::kPayload ? "[Payload]" : "[Topology]");
  DrawClipped(y++, 0, width, meta3.str());

  mvhline(y++, 0, '-', width);

  std::vector<std::string> body;
  if (detail_tab_ == DetailTab::kPayload) {
    body = DecodePayloadPreviewLines(snap);
  } else {
    body.push_back("Writers (" + std::to_string(snap.writers.size()) + "):");
    if (snap.writers.empty()) {
      body.push_back("  (none)");
    } else {
      for (const auto& w : snap.writers) body.push_back("  - " + w);
    }
    body.push_back("");
    body.push_back("Readers (" + std::to_string(snap.readers.size()) + "):");
    if (snap.readers.empty()) {
      body.push_back("  (none)");
    } else {
      for (const auto& r : snap.readers) body.push_back("  - " + r);
    }
  }

  const int body_rows = std::max(1, height - y - 1);
  const int max_scroll = std::max(0, static_cast<int>(body.size()) - body_rows);
  detail_scroll_ = std::clamp(detail_scroll_, 0, max_scroll);

  for (int i = 0;
       i < body_rows && (detail_scroll_ + i) < static_cast<int>(body.size());
       ++i) {
    DrawClipped(y + i, 0, width, body[static_cast<size_t>(detail_scroll_ + i)]);
  }
}

void V11MonitorTui::RenderHelp(int width, int height) {
  static const char* const kHelpLines[] = {
      "CyberRT V11 Monitor -- Zero-DDS Lazy-Subscribing Interactive TUI",
      "",
      "Design Principles:",
      "  * Zero Observer Effect: channels are NOT subscribed until inspected or pinned.",
      "  * Single Shared Node: avoids creating N nodes for N channels.",
      "  * Lock-Free Hot Path: atomic Hz/BW counters + throttled bounded payload preview.",
      "  * Capped Redraw Rate: kernel-blocked getch() timeout; <0.5% idle CPU.",
      "  * Zenoh Preview (--zenoh-preview): reads sampled preview keys; ~ marks approximate stats.",
      "",
      "Overview Keys:",
      "  Up / Down / k / j / w / s   Move selection",
      "  PgUp / PgDn / ^u / ^d       Page scroll",
      "  Enter / Right / d           Inspect channel (auto-subscribes; auto-detaches on back)",
      "  Space                       Pin / Unpin live Hz & bandwidth probe",
      "  /                           Filter channels by name, backend, or type",
      "  o                           Cycle sort mode (Name, Hz, Bandwidth, Backend, Writers)",
      "  r                           Request immediate Zenoh topology refresh",
      "  c                           Clear accumulated counters",
      "  h / ?                       Toggle this help screen",
      "  q / Q                       Quit",
      "",
      "Detail View Keys:",
      "  Left / Backspace / Esc / a  Return to overview (auto-detaches if not pinned)",
      "  b                           Payload view (ExternalMemoryDescriptor / Protobuf / POD Hex)",
      "  i                           Topology view (Writers / Readers / Backend)",
      "  p                           Pause / Resume payload preview (Hz/BW keep updating)",
      "  Space                       Pin / Unpin channel so it stays active after leaving",
  };

  int y = 2;
  for (const char* line : kHelpLines) {
    if (y >= height - 1) break;
    DrawClipped(y++, 2, width, line);
  }
}

void V11MonitorTui::HandleFilterKey(int ch) {
  if (ch == '\n' || ch == '\r') {
    editing_filter_ = false;
    selected_row_ = 0;
    overview_scroll_ = 0;
    return;
  }
  if (ch == 27) {  // Esc cancels and clears filter.
    filter_text_.clear();
    editing_filter_ = false;
    selected_row_ = 0;
    overview_scroll_ = 0;
    return;
  }
  if (ch == KEY_BACKSPACE || ch == 127 || ch == 8) {
    if (!filter_text_.empty()) filter_text_.pop_back();
    selected_row_ = 0;
    overview_scroll_ = 0;
    return;
  }
  if (ch >= 0x20 && ch <= 0x7E && filter_text_.size() < 64) {
    filter_text_.push_back(static_cast<char>(ch));
    selected_row_ = 0;
    overview_scroll_ = 0;
  }
}

bool V11MonitorTui::HandleKey(int ch, const MonitorOverview& ov) {
  if (editing_filter_) {
    HandleFilterKey(ch);
    return true;
  }

  if (ch == 'q' || ch == 'Q') {
    return false;
  }

  if (view_mode_ == ViewMode::kHelp) {
    if (ch == 27 || ch == KEY_BACKSPACE || ch == 127 || ch == 'h' ||
        ch == 'H' || ch == '?') {
      view_mode_ = help_return_mode_;
    }
    return true;
  }

  if (ch == 'h' || ch == 'H' || ch == '?') {
    help_return_mode_ = view_mode_;
    view_mode_ = ViewMode::kHelp;
    return true;
  }

  if (view_mode_ == ViewMode::kOverview) {
    const int total = static_cast<int>(ov.channels.size());
    if (total > 0) {
      selected_row_ = std::clamp(selected_row_, 0, total - 1);
    } else {
      selected_row_ = 0;
    }

    int height = 0;
    int width = 0;
    getmaxyx(stdscr, height, width);
    const int page = std::max(1, height - 4);

    switch (ch) {
      case KEY_DOWN:
      case 'j':
      case 's':
      case 'S':
        if (total > 0) selected_row_ = std::min(total - 1, selected_row_ + 1);
        break;
      case KEY_UP:
      case 'k':
      case 'w':
      case 'W':
        if (total > 0) selected_row_ = std::max(0, selected_row_ - 1);
        break;
      case KEY_NPAGE:
      case 4:  // Ctrl-D
        if (total > 0) selected_row_ = std::min(total - 1, selected_row_ + page);
        break;
      case KEY_PPAGE:
      case 21:  // Ctrl-U
        if (total > 0) selected_row_ = std::max(0, selected_row_ - page);
        break;
      case KEY_HOME:
      case 'g':
        selected_row_ = 0;
        break;
      case KEY_END:
      case 'G':
        if (total > 0) selected_row_ = total - 1;
        break;
      case '\n':
      case '\r':
      case KEY_RIGHT:
      case 'd':
      case 'D':
        if (total > 0) {
          EnterChannel(
              ov.channels[static_cast<size_t>(selected_row_)].channel_name);
        }
        break;
      case ' ':
        if (total > 0) {
          const auto& ch_name =
              ov.channels[static_cast<size_t>(selected_row_)].channel_name;
          std::string err;
          if (!engine_->TogglePin(ch_name, &err)) {
            SetStatusMessage(err);
          }
        }
        break;
      case '/':
        editing_filter_ = true;
        break;
      case 27:  // Esc clears active filter if set.
        if (!filter_text_.empty()) {
          filter_text_.clear();
          selected_row_ = 0;
          overview_scroll_ = 0;
        }
        break;
      case 'o':
      case 'O':
        sort_mode_ = NextSortMode(sort_mode_);
        SetStatusMessage(std::string("Sorted by ") + SortModeLabel(sort_mode_));
        break;
      case 'r':
      case 'R':
        if (engine_->RequestTopologyRefresh()) {
          SetStatusMessage("Requested Zenoh topology refresh");
        } else {
          SetStatusMessage("Zenoh topology beacon not attached");
        }
        break;
      case 'c':
      case 'C':
        engine_->ClearStats();
        SetStatusMessage("Cleared all channel counters");
        break;
      default:
        break;
    }
    return true;
  }

  // Detail view
  int height = 0;
  int width = 0;
  getmaxyx(stdscr, height, width);
  const int page = std::max(1, height - 7);

  switch (ch) {
    case 27:
    case KEY_LEFT:
    case KEY_BACKSPACE:
    case 127:
    case 'a':
    case 'A':
      LeaveChannel();
      break;
    case 'b':
    case 'B':
      detail_tab_ = DetailTab::kPayload;
      detail_scroll_ = 0;
      break;
    case 'i':
    case 'I':
      detail_tab_ = DetailTab::kTopology;
      detail_scroll_ = 0;
      break;
    case 'p':
    case 'P': {
      const bool now_paused = engine_->TogglePause(active_channel_);
      SetStatusMessage(now_paused ? "Preview PAUSED (Hz/BW still live)"
                                  : "Preview RESUMED");
      break;
    }
    case ' ': {
      std::string err;
      if (!engine_->TogglePin(active_channel_, &err)) {
        SetStatusMessage(err);
      }
      break;
    }
    case KEY_DOWN:
    case 'j':
    case 's':
    case 'S':
      ++detail_scroll_;
      break;
    case KEY_UP:
    case 'k':
    case 'w':
    case 'W':
      detail_scroll_ = std::max(0, detail_scroll_ - 1);
      break;
    case KEY_NPAGE:
    case 4:
      detail_scroll_ += page;
      break;
    case KEY_PPAGE:
    case 21:
      detail_scroll_ = std::max(0, detail_scroll_ - page);
      break;
    case KEY_HOME:
    case 'g':
      detail_scroll_ = 0;
      break;
    case 'c':
    case 'C':
      engine_->ClearStats();
      SetStatusMessage("Cleared channel counters");
      break;
    default:
      break;
  }
  return true;
}

}  // namespace tools
}  // namespace cyber
}  // namespace apollo
