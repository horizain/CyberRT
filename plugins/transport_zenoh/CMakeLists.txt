# Optional Zenoh transport backend plugin (dlopen-loaded .so).
# Core CyberRT has zero Rust/Zenoh dependency; this plugin is only built when
# -DCYBER_ENABLE_ZENOH=ON (or during plugin ABI verification tests).

find_package(zenohc QUIET)

add_library(cyber_transport_zenoh SHARED
  zenoh_backend.cc
)

target_link_libraries(cyber_transport_zenoh
  PRIVATE
    cyber::core
)

set_target_properties(cyber_transport_zenoh PROPERTIES
  CXX_VISIBILITY_PRESET hidden
  VISIBILITY_INLINES_HIDDEN ON
  INSTALL_RPATH "$ORIGIN;$ORIGIN/../.."
  INSTALL_RPATH_USE_LINK_PATH TRUE
)

if(zenohc_FOUND)
  target_compile_definitions(cyber_transport_zenoh PRIVATE CYBER_HAS_ZENOHC=1)
  target_link_libraries(cyber_transport_zenoh PRIVATE zenohc::lib)
  message(STATUS "CyberRT Zenoh plugin: linked against zenohc")
else()
  message(STATUS "CyberRT Zenoh plugin: zenohc not found, building pure C++20 loopback bridge shim")
endif()
