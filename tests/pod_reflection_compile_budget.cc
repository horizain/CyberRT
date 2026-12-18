#include <array>
#include <cstdint>

#include "cyber/message/pod_reflection.h"

namespace {

struct LargePodAggregate {
  std::uint8_t bytes[16u * 1024u * 1024u];
};

static_assert(
    apollo::cyber::message::pod_reflect::kCanAutoReflectV<LargePodAggregate>);

}  // namespace
