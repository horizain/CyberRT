# Optional iceoryx2 zero-copy transport backend plugin (dlopen-loaded .so).
# Core CyberRT has zero Rust/iceoryx2 dependency; this plugin is only built
# when -DCYBER_ENABLE_ICEORYX2=ON (or during plugin ABI verification tests).

find_package(iceoryx2-cxx QUIET)

add_library(cyber_transport_iceoryx2 SHARED
  iceoryx2_backend.cc
)

target_link_libraries(cyber_transport_iceoryx2
  PRIVATE
    cyber::core
)

set_target_properties(cyber_transport_iceoryx2 PROPERTIES
  CXX_VISIBILITY_PRESET hidden
  VISIBILITY_INLINES_HIDDEN ON
  INSTALL_RPATH "$ORIGIN;$ORIGIN/../.."
)

if(iceoryx2-cxx_FOUND)
  target_compile_definitions(cyber_transport_iceoryx2 PRIVATE CYBER_HAS_ICEORYX2=1)
  target_link_libraries(cyber_transport_iceoryx2 PRIVATE iceoryx2-cxx::static-lib-cxx)
  target_link_options(cyber_transport_iceoryx2 PRIVATE -Wl,--exclude-libs,ALL)
  message(STATUS "CyberRT iceoryx2 plugin: linked against iceoryx2-cxx")
else()
  if(CYBER_REQUIRE_NATIVE_PLUGINS)
    message(FATAL_ERROR "CYBER_REQUIRE_NATIVE_PLUGINS=ON but iceoryx2-cxx SDK was not found")
  endif()
  message(STATUS "CyberRT iceoryx2 plugin: iceoryx2-cxx not found, building pure C++20 SHM-compatible plugin shim")
endif()
