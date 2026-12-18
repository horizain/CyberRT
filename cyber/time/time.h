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

#ifndef CYBER_TIME_TIME_H_
#define CYBER_TIME_TIME_H_

#include <limits>
#include <string>

#include "cyber/time/duration.h"

namespace apollo {
namespace cyber {

/**
 * @brief Cyber has builtin time type Time.
 */
class Time {
 public:
  static const Time MAX;
  static const Time MIN;
  Time() = default;
  explicit Time(uint64_t nanoseconds);
  explicit Time(int nanoseconds);
  explicit Time(double seconds);
  Time(uint32_t seconds, uint32_t nanoseconds);
  Time(const Time& other);
  Time& operator=(const Time& other);

  /**
   * @brief get the current wall-clock time (CLOCK_REALTIME).
   *
   * @return return the current time.
   */
  static Time Now();

  // Distributed time, or Time::MIN when the sync service has no valid lock.
  // Use TimeSync::TrySyncedNow to retrieve quality and time atomically.
  static Time SyncedNow();

  /**
   * @brief get monotonic time (CLOCK_MONOTONIC), immune to NTP/PTP jumps.
   */
  static Time MonoTime();
  static Time MonoNow() { return MonoTime(); }

  /**
   * @brief Sleep Until wall-clock time.
   *
   * @param time the Time object.
   */
  static void SleepUntil(const Time& time);

  /**
   * @brief Sleep Until monotonic time using clock_nanosleep(TIMER_ABSTIME).
   *
   * @param mono_time monotonic Time target from Time::MonoTime().
   */
  static void SleepUntilMono(const Time& mono_time);

  double ToSecond() const;
  uint64_t ToMicrosecond() const;
  uint64_t ToNanosecond() const;
  std::string ToString() const;
  bool IsZero() const;

  Duration operator-(const Time& rhs) const;
  Time operator+(const Duration& rhs) const;
  Time operator-(const Duration& rhs) const;
  Time& operator+=(const Duration& rhs);
  Time& operator-=(const Duration& rhs);
  bool operator==(const Time& rhs) const;
  bool operator!=(const Time& rhs) const;
  bool operator>(const Time& rhs) const;
  bool operator<(const Time& rhs) const;
  bool operator>=(const Time& rhs) const;
  bool operator<=(const Time& rhs) const;

 private:
  uint64_t nanoseconds_ = 0;
};

std::ostream& operator<<(std::ostream& os, const Time& rhs);

}  // namespace cyber
}  // namespace apollo

#endif  // CYBER_TIME_TIME_H_
