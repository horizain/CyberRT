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
)

if(zenohc_FOUND)
  target_compile_definitions(cyber_transport_zenoh PRIVATE CYBER_HAS_ZENOHC=1)
  # Keep the plugin relocatable. Prefer the SDK's static archive (like the
  # iceoryx2 plugin) and keep its Rust symbols private to this DSO.
  # Some shared-only packages declare the static target unconditionally.
  if(TARGET zenohc::static)
    get_target_property(_zenoh_archive zenohc::static IMPORTED_LOCATION)
  endif()
  if(TARGET zenohc::static AND EXISTS "${_zenoh_archive}")
    target_link_libraries(cyber_transport_zenoh PRIVATE zenohc::static)
    target_link_options(cyber_transport_zenoh PRIVATE -Wl,--exclude-libs,ALL)
  else()
    target_link_libraries(cyber_transport_zenoh PRIVATE zenohc::lib)
    get_target_property(_zenoh_type zenohc::lib TYPE)
    if(_zenoh_type STREQUAL "SHARED_LIBRARY")
      get_target_property(_zenoh_runtime zenohc::lib ALIASED_TARGET)
      if(NOT _zenoh_runtime)
        set(_zenoh_runtime zenohc::lib)
      endif()
      install(IMPORTED_RUNTIME_ARTIFACTS ${_zenoh_runtime}
        LIBRARY DESTINATION "${CMAKE_INSTALL_LIBDIR}/cyber/plugins")
    endif()
  endif()
  message(STATUS "CyberRT Zenoh plugin: linked against zenohc")
else()
  if(CYBER_REQUIRE_NATIVE_PLUGINS)
    message(FATAL_ERROR "CYBER_REQUIRE_NATIVE_PLUGINS=ON but zenohc SDK was not found")
  endif()
  message(STATUS "CyberRT Zenoh plugin: zenohc not found, building pure C++20 loopback bridge shim")
endif()
