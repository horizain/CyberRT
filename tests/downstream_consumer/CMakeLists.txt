cmake_minimum_required(VERSION 3.16)
project(cyberrt_downstream_smoke LANGUAGES CXX)

# Intentionally do NOT set CMAKE_CXX_STANDARD here: CyberRT::cyber must
# propagate cxx_std_20 automatically via INTERFACE_COMPILE_FEATURES.
find_package(CyberRT 11.0 REQUIRED COMPONENTS core record proto)

if(NOT CyberRT_VERSION VERSION_GREATER_EQUAL "11.0.0")
  message(FATAL_ERROR "Expected CyberRT_VERSION >= 11.0.0, got: '${CyberRT_VERSION}'")
endif()
foreach(_req_target IN ITEMS CyberRT::cyber CyberRT::core CyberRT::record CyberRT::proto cyber::cyber cyber::core cyber::proto)
  if(NOT TARGET ${_req_target})
    message(FATAL_ERROR "Expected imported target ${_req_target}")
  endif()
endforeach()
if(NOT DEFINED CyberRT_PLUGIN_DIR OR NOT IS_DIRECTORY "${CyberRT_PLUGIN_DIR}")
  message(FATAL_ERROR "Expected CyberRT_PLUGIN_DIR to be an existing directory, got: '${CyberRT_PLUGIN_DIR}'")
endif()

if(DEFINED EXPECTED_INSTALL_PREFIX AND NOT EXPECTED_INSTALL_PREFIX STREQUAL "")
  string(FIND "${CyberRT_INCLUDE_DIRS}" "${EXPECTED_INSTALL_PREFIX}" _inc_pos)
  if(NOT _inc_pos EQUAL 0)
    message(FATAL_ERROR "CyberRT_INCLUDE_DIRS (${CyberRT_INCLUDE_DIRS}) leaked outside ${EXPECTED_INSTALL_PREFIX}")
  endif()
  string(FIND "${CyberRT_PLUGIN_DIR}" "${EXPECTED_INSTALL_PREFIX}" _plug_pos)
  if(NOT _plug_pos EQUAL 0)
    message(FATAL_ERROR "CyberRT_PLUGIN_DIR (${CyberRT_PLUGIN_DIR}) leaked outside ${EXPECTED_INSTALL_PREFIX}")
  endif()
endif()

# Verify calling find_package(cyber) after find_package(CyberRT) is idempotent.
find_package(cyber 11.0 REQUIRED COMPONENTS core)

add_executable(downstream_smoke main.cc)
target_link_libraries(downstream_smoke PRIVATE CyberRT::cyber)
target_compile_definitions(downstream_smoke PRIVATE
  CYBERRT_PLUGIN_DIR="${CyberRT_PLUGIN_DIR}"
)
