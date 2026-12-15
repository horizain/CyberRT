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

#ifndef CYBER_MESSAGE_PAYLOAD_TRAITS_H_
#define CYBER_MESSAGE_PAYLOAD_TRAITS_H_

#include <concepts>
#include <cstddef>
#include <type_traits>

namespace apollo {
namespace cyber {
namespace message {

/**
 * @brief C++20 concept identifying unqualified, non-empty plain-old-data types
 *        eligible for zero-copy shared-memory placement (LoanedMessage<T>).
 */
template <typename T>
concept ZeroCopyPod = std::same_as<T, std::remove_cvref_t<T>> &&
                      std::is_trivially_copyable_v<T> &&
                      std::is_trivially_default_constructible_v<T> &&
                      std::is_standard_layout_v<T> &&
                      !std::is_empty_v<T> &&
                      !std::is_pointer_v<T> &&
                      !std::is_member_pointer_v<T> &&
                      !std::is_array_v<T>;

/**
 * @brief Primary PayloadTraits template for non-POD / serialized messages
 *        (e.g., Protobuf messages) or void.
 */
template <typename T>
struct PayloadTraits {
  static constexpr bool kZeroCopy = false;
  static constexpr std::size_t kFixedSize = 0;
  static constexpr std::size_t kAlignment =
      alignof(std::conditional_t<std::is_void_v<T>, char, T>);
};

/**
 * @brief Specialization for C++20 ZeroCopyPod types that can be constructed
 *        and read directly in shared memory without serialization or copies.
 */
template <ZeroCopyPod T>
struct PayloadTraits<T> {
  static constexpr bool kZeroCopy = true;
  static constexpr std::size_t kFixedSize = sizeof(T);
  static constexpr std::size_t kAlignment = alignof(T);
};

}  // namespace message
}  // namespace cyber
}  // namespace apollo

#endif  // CYBER_MESSAGE_PAYLOAD_TRAITS_H_
