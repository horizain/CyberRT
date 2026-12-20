/******************************************************************************
 * Copyright 2018 The Apollo Authors. All Rights Reserved.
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

#include <string.h>

#include <csignal>
#include <list>
#include <string>

#include "cyber/common/global_data.h"
#include "cyber/common/log.h"
#include "cyber/init.h"
#include "cyber/mainboard/module_argument.h"
#include "cyber/mainboard/module_controller.h"
#include "cyber/state.h"
#include "cyber/sysmo/runtime_governance.h"

#if defined(CYBER_ENABLE_GPERFTOOLS) && __has_include("gperftools/profiler.h")
#define CYBER_HAS_GPERFTOOLS 1
#include "gperftools/heap-profiler.h"
#include "gperftools/malloc_extension.h"
#include "gperftools/profiler.h"
#else
#define CYBER_HAS_GPERFTOOLS 0
#endif

using apollo::cyber::mainboard::ModuleArgument;
using apollo::cyber::mainboard::ModuleController;

int main(int argc, char** argv) {
  ModuleArgument module_args;
  module_args.ParseArgument(argc, argv);

  auto dag_list = module_args.GetDAGConfList();

  std::string dag_info;
  for (auto&& i = dag_list.begin(); i != dag_list.end(); i++) {
    size_t pos = 0;
    for (size_t j = 0; j < (*i).length(); j++) {
      pos = ((*i)[j] == '/') ? j : pos;
    }
    if (i != dag_list.begin()) dag_info += "_";

    if (pos == 0) {
      dag_info += *i;
    } else {
      dag_info +=
          (pos == (*i).length() - 1) ? (*i).substr(pos) : (*i).substr(pos + 1);
    }
  }

  if (module_args.GetProcessGroup() !=
      apollo::cyber::mainboard::DEFAULT_process_group_) {
    dag_info = module_args.GetProcessGroup();
  }

  apollo::cyber::Init(argv[0], dag_info);

  static bool enable_cpu_profile = module_args.GetEnableCpuprofile();
  static bool enable_mem_profile = module_args.GetEnableHeapprofile();
  std::signal(SIGTERM, [](int sig) {
    apollo::cyber::OnShutdown(sig);
#if CYBER_HAS_GPERFTOOLS
    if (enable_cpu_profile) {
      ProfilerStop();
    }
    if (enable_mem_profile) {
      HeapProfilerDump("Before shutdown");
      HeapProfilerStop();
    }
#else
    (void)enable_cpu_profile;
    (void)enable_mem_profile;
#endif
  });

#if CYBER_HAS_GPERFTOOLS
  if (module_args.GetEnableHeapprofile()) {
    auto profile_filename = module_args.GetHeapProfileFilename();
    HeapProfilerStart(profile_filename.c_str());
  }
#endif

  ModuleController controller(module_args);
  if (!controller.Init()) {
    controller.Clear();
    AERROR << "module start error.";
    return -1;
  }
  apollo::cyber::sysmo::RuntimeGovernance::Instance()->NotifyRuntimeReady();

#if CYBER_HAS_GPERFTOOLS
  if (module_args.GetEnableCpuprofile()) {
    auto profile_filename = module_args.GetProfileFilename();
    ProfilerStart(profile_filename.c_str());
  }
#endif

  apollo::cyber::WaitForShutdown();

#if CYBER_HAS_GPERFTOOLS
  if (module_args.GetEnableCpuprofile()) {
    ProfilerStop();
  }
  if (module_args.GetEnableHeapprofile()) {
    HeapProfilerDump("Before shutdown");
    HeapProfilerStop();
  }
#endif

  apollo::cyber::sysmo::RuntimeGovernance::Instance()->NotifyRuntimeStopping();
  controller.Clear();
  apollo::cyber::sysmo::RuntimeGovernance::Instance()->Stop();
  AINFO << "exit mainboard.";

  return 0;
}
