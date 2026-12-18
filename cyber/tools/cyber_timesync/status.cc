// SPDX-License-Identifier: Apache-2.0
#include <iostream>
#include <string>

#include "cyber/time/time_sync.h"

int main() {
  using namespace apollo::cyber;
  Time value;
  TimeSyncStatus st;
  const bool ok = TimeSync::TrySyncedNow(&value, &st);
  std::cout << "state=" << st.StateName() << " mode=" << st.ModeName()
            << " source=" << st.SourceName()
            << " local_reference=" << st.local_reference
            << " offset_ns=" << st.offset_ns
            << " frequency_ppm=" << st.frequency_ppm << " uncertainty_ns="
            << (ok ? std::to_string(st.uncertainty_ns) : "unknown")
            << " sample_age_ns=" << st.sample_age_ns
            << " source_age_ns=" << st.source_age_ns
            << " synced_ns=" << value.ToNanosecond() << '\n';
  return ok ? 0 : 1;
}
