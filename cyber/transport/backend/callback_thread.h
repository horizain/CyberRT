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

#ifndef CYBER_TRANSPORT_BACKEND_CALLBACK_THREAD_H_
#define CYBER_TRANSPORT_BACKEND_CALLBACK_THREAD_H_

#include <functional>
#include <thread>

#include "cyber/transport/backend/thread_settings.h"

namespace apollo {
namespace cyber {
namespace transport {

// Use for both native RX and dedicated delivery workers. A nested callback
// may be the first thread to start the shared pool. Carry the original
// context over each thread boundary without changing caller policy.
std::thread StartCallbackThread(std::function<void()> body);
int ApplyCallbackThreadSettings(ThreadSettings settings) noexcept;

}  // namespace transport
}  // namespace cyber
}  // namespace apollo

#endif  // CYBER_TRANSPORT_BACKEND_CALLBACK_THREAD_H_
