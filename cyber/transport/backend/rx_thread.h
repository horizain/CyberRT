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

#ifndef CYBER_TRANSPORT_BACKEND_RX_THREAD_H_
#define CYBER_TRANSPORT_BACKEND_RX_THREAD_H_

#include <string>

#include "cyber/transport/backend/thread_settings.h"
#include "cyber/transport/backend/transport_backend.h"

namespace apollo {
namespace cyber {
namespace transport {

// ABI v6 predates rx_thread. Check the loaded object's optional capability
// before passing settings that an older plugin could silently ignore.
bool InitTransportBackend(const TransportBackendPtr& backend,
                          const std::string& config);
// Check a live subscription and each explicitly requested kernel setting.
// The result is a snapshot. Call again after any application-side retuning.
bool RxThreadApplied(const TransportBackendPtr& backend,
                     const std::string& channel, ThreadSettings expected);

}  // namespace transport
}  // namespace cyber
}  // namespace apollo

#endif  // CYBER_TRANSPORT_BACKEND_RX_THREAD_H_
