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

#ifndef CYBER_TOOLS_CYBER_MONITOR_MONITOR_TUI_H_
#define CYBER_TOOLS_CYBER_MONITOR_MONITOR_TUI_H_

#include <csignal>
#include <cstdint>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "cyber/message/pod_decoder.h"
#include "cyber/tools/cyber_monitor/monitor_engine.h"
#include "cyber/tools/pod_trend.h"

namespace apollo {
namespace cyber {
namespace tools {

struct TuiOptions {
  int refresh_ms = 200;               // Capped TUI redraw interval (50..2000ms)
  std::string initial_channel;        // Optional -c <channel> auto-inspect
  std::string discovery_mode_label;   // e.g. "Zenoh (Zero-DDS)", "Zenoh+DDS"
};

class V11MonitorTui {
 public:
  V11MonitorTui(V11MonitorEngine* engine, TuiOptions opts);
  ~V11MonitorTui();

  V11MonitorTui(const V11MonitorTui&) = delete;
  V11MonitorTui& operator=(const V11MonitorTui&) = delete;

  // Runs the blocking ncurses event loop until user quits or signal arrives.
  // Returns 0 on normal exit, 1 if terminal initialization failed (e.g. non-TTY).
  int Run(volatile std::sig_atomic_t* stop_flag);

 private:
  enum class ViewMode {
    kOverview,
    kDetail,
    kHelp,
    kTrend,
  };

  enum class DetailTab {
    kPayload,
    kTopology,
  };

  bool InitCurses();
  void ShutdownCurses();
  void RenderFrame(const MonitorOverview& ov);
  void RenderHeader(const MonitorOverview& ov, int width);
  void RenderFooter(int width, int height);
  void RenderOverview(const MonitorOverview& ov, int width, int height);
  void RenderDetail(int width, int height);
  void RenderTrend(int width, int height);
  void RenderHelp(int width, int height);

  bool HandleKey(int ch, const MonitorOverview& ov);
  bool HandleTrendKey(int ch);
  void HandleFilterKey(int ch);
  void HandleFieldFilterKey(int ch);
  void EnterChannel(const std::string& channel_name);
  void LeaveChannel();
  void ResetPodViewState();
  void ToggleSelectedPodRow();
  void StartTrendForSelectedRow();
  void StopTrendTracking();
  void ResetTrendState();
  void SetStatusMessage(const std::string& msg);

  V11MonitorEngine* engine_;
  TuiOptions opts_;
  void* screen_ = nullptr;  // Opaque ncurses SCREEN* to keep header clean
  bool curses_active_ = false;

  ViewMode view_mode_ = ViewMode::kOverview;
  ViewMode help_return_mode_ = ViewMode::kOverview;
  DetailTab detail_tab_ = DetailTab::kPayload;

  ChannelSortMode sort_mode_ = ChannelSortMode::kName;
  std::string filter_text_;
  bool editing_filter_ = false;

  int selected_row_ = 0;
  int overview_scroll_ = 0;

  std::string active_channel_;
  int detail_scroll_ = 0;

  // Interactive POD inspection state (Detail View -> Payload tab).
  bool detail_hex_mode_ = false;
  bool pod_view_active_ = false;
  int pod_selected_row_ = 0;
  std::string pod_field_filter_;
  bool editing_field_filter_ = false;
  bool pod_expand_all_ = false;
  std::unordered_set<std::string> pod_expanded_paths_;
  std::unordered_set<std::string> pod_collapsed_paths_;
  std::vector<apollo::cyber::message::DecodedPodRow> last_pod_rows_;
  uint64_t pod_last_sampled_msgs_ = 0;
  std::unordered_map<std::string, std::string> pod_prev_values_;
  std::unordered_map<std::string, std::string> pod_curr_values_;

  // Trend view state (Detail -> selected numeric field -> 'g').
  bool trend_active_ = false;
  bool trend_follow_ = true;
  std::string trend_channel_;
  std::string trend_path_;
  long double trend_window_ns_ = 10e9L;
  long double trend_view_end_ns_ = 0.0L;
  std::vector<PodTrendPoint> trend_points_;
  std::string trend_status_;

  std::string status_msg_;
  uint64_t status_expire_ns_ = 0;
};

}  // namespace tools
}  // namespace cyber
}  // namespace apollo

#endif  // CYBER_TOOLS_CYBER_MONITOR_MONITOR_TUI_H_
