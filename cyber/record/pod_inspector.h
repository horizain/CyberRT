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

#ifndef CYBER_RECORD_POD_INSPECTOR_H_
#define CYBER_RECORD_POD_INSPECTOR_H_

#include <cstdint>
#include <iosfwd>
#include <limits>
#include <string>

namespace apollo {
namespace cyber {
namespace record {

enum class PodDecodeFormat : uint8_t {
  kText = 0,
  kCsv = 1,
  kPlot = 2,
};

struct PodDecodeOptions {
  std::string input_file;
  std::string channel;
  std::string field;
  std::string schema_file;
  PodDecodeFormat format = PodDecodeFormat::kText;
  bool has_limit = false;
  uint64_t limit = 0;
  bool has_begin_ns = false;
  uint64_t begin_ns = 0;
  bool has_end_ns = false;
  uint64_t end_ns = std::numeric_limits<uint64_t>::max();
  int plot_width = 80;
  int plot_height = 24;
  std::ostream* out = nullptr;
  std::ostream* err = nullptr;
};

struct PodDecodeResult {
  uint64_t decoded = 0;
  uint64_t failed = 0;
  uint64_t skipped = 0;
  bool fatal = false;
  std::string error;
};

// Streaming, fully offline POD decoder for MCAP and legacy .record files.
// Never loads transport plugins, calls cyber::Init(), or touches the global
// PodSchemaRegistry or local schema cache files.
PodDecodeResult InspectPodFile(const PodDecodeOptions& options);

}  // namespace record
}  // namespace cyber
}  // namespace apollo

#endif  // CYBER_RECORD_POD_INSPECTOR_H_
