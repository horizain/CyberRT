cmake_minimum_required(VERSION 3.22)

project(cyber VERSION 11.0.0 LANGUAGES C CXX ASM)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(TARGET_NAME ${PROJECT_NAME})
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE RelWithDebInfo CACHE STRING "Choose the build type" FORCE)
endif()

option(CYBER_BUILD_TESTS "Build CyberRT unit tests and register with CTest" ON)
option(CYBER_BUILD_TOOLS "Build CyberRT CLI tools (cyber_monitor, cyber_recorder)" ON)
option(CYBER_BUILD_BENCHMARK "Build CyberRT V11 benchmark suite" ON)
option(CYBER_BUILD_EXAMPLES "Build CyberRT examples" ON)
option(CYBER_BUILD_PYTHON "Build CyberRT Python bindings" OFF)
option(CYBER_BUILD_ROS_BRIDGE "Build CyberRT ROS bridge" OFF)
option(CYBER_USE_BVAR "Link legacy external bvar library instead of built-in metrics" OFF)
option(CYBER_ENABLE_GPERFTOOLS "Enable gperftools CPU/Heap profiler support" OFF)
option(CYBER_ENABLE_DDS "Enable Fast-DDS/RTPS network transport and discovery" ON)
option(CYBER_ENABLE_ZENOH "Build optional Zenoh transport backend plugin (.so)" OFF)
option(CYBER_ENABLE_ICEORYX2 "Build optional iceoryx2 transport backend plugin (.so)" OFF)
option(CYBER_REQUIRE_NATIVE_PLUGINS
       "Fail configure if enabled Zenoh/iceoryx2 native SDKs are missing" OFF)

include(CMakePackageConfigHelpers)
include(GNUInstallDirs)

# Optional ccache
find_program(CCACHE_FOUND ccache)
if(CCACHE_FOUND)
  message(STATUS "CyberRT: using ccache")
  set(CMAKE_C_COMPILER_LAUNCHER "${CCACHE_FOUND}")
  set(CMAKE_CXX_COMPILER_LAUNCHER "${CCACHE_FOUND}")
endif()

if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64)$")
  set(CROUTINE_FILE "cyber/croutine/detail/swap_x86_64.S")
else()
  set(CROUTINE_FILE "cyber/croutine/detail/swap_aarch64.S")
endif()
message(STATUS "CyberRT: processor=${CMAKE_SYSTEM_PROCESSOR}, croutine=${CROUTINE_FILE}")

find_package(Threads REQUIRED)
find_package(PkgConfig REQUIRED)
if(CYBER_ENABLE_DDS)
  find_package(fastrtps REQUIRED)
  find_package(fastcdr REQUIRED)
endif()
find_package(glog REQUIRED)
find_package(Protobuf REQUIRED)
find_program(CYBER_PROTOC_EXECUTABLE protoc)
if(NOT CYBER_PROTOC_EXECUTABLE)
  set(CYBER_PROTOC_EXECUTABLE $<TARGET_FILE:protobuf::protoc>)
endif()
include(CheckCXXSourceCompiles)
set(CMAKE_REQUIRED_INCLUDES ${glog_INCLUDE_DIRS})
check_cxx_source_compiles("
  #include <glog/logging.h>
  struct ProbeLogger : google::base::Logger {
    void Write(bool, time_t, const char*, size_t) override {}
    void Flush() override {}
    uint32_t LogSize() override { return 0; }
  };
  int main() { return 0; }
" CYBER_GLOG_WRITE_USES_SIZE_T)

find_package(Eigen3 REQUIRED)

pkg_check_modules(Uuid REQUIRED IMPORTED_TARGET uuid)
pkg_check_modules(TinyXML2 REQUIRED IMPORTED_TARGET tinyxml2)
pkg_check_modules(Zstd REQUIRED IMPORTED_TARGET libzstd)
pkg_check_modules(Lz4 REQUIRED IMPORTED_TARGET liblz4)
pkg_check_modules(Gflags REQUIRED IMPORTED_TARGET gflags)

find_package(nlohmann_json QUIET)
if(NOT nlohmann_json_FOUND)
  pkg_check_modules(NlohmannJson REQUIRED IMPORTED_TARGET nlohmann_json)
  set(CYBER_JSON_TARGET PkgConfig::NlohmannJson)
else()
  set(CYBER_JSON_TARGET nlohmann_json::nlohmann_json)
endif()

if(CYBER_ENABLE_GPERFTOOLS)
  pkg_check_modules(GperfTools REQUIRED IMPORTED_TARGET libtcmalloc)
endif()

if(CYBER_BUILD_PYTHON)
  find_package(Python3 REQUIRED COMPONENTS Interpreter Development)
  set(CYBER_PYTHON_PATH "lib/python${Python3_VERSION_MAJOR}.${Python3_VERSION_MINOR}/site-packages/cyber/python")
  set(CYBER_PYTHON_INTERNAL_PATH "${CYBER_PYTHON_PATH}/internal")
  set(CYBER_PYTHON_PROTOBUF_PATH "lib/python${Python3_VERSION_MAJOR}.${Python3_VERSION_MINOR}/site-packages/cyber/proto")
endif()

# -----------------------------------------------------------------------------
# Out-of-tree Protobuf code generation (zero source-tree pollution)
# -----------------------------------------------------------------------------
set(CYBER_GENERATED_DIR "${CMAKE_BINARY_DIR}/generated")
file(MAKE_DIRECTORY "${CYBER_GENERATED_DIR}")

file(GLOB_RECURSE CYBER_PROTO_FILES CONFIGURE_DEPENDS
  "${CMAKE_CURRENT_SOURCE_DIR}/cyber/proto/*.proto"
  "${CMAKE_CURRENT_SOURCE_DIR}/cyber/examples/proto/*.proto"
  "${CMAKE_CURRENT_SOURCE_DIR}/modules/common_msgs/*.proto"
)

set(CYBER_PROTO_SRCS "")
set(CYBER_PROTO_HDRS "")

foreach(PROTO_FILE ${CYBER_PROTO_FILES})
  file(RELATIVE_PATH REL_PROTO "${CMAKE_CURRENT_SOURCE_DIR}" "${PROTO_FILE}")
  string(REGEX REPLACE "\\.proto$" ".pb.cc" GEN_CC "${REL_PROTO}")
  string(REGEX REPLACE "\\.proto$" ".pb.h" GEN_H "${REL_PROTO}")
  set(OUT_CC "${CYBER_GENERATED_DIR}/${GEN_CC}")
  set(OUT_H "${CYBER_GENERATED_DIR}/${GEN_H}")
  get_filename_component(OUT_DIR "${OUT_CC}" DIRECTORY)

  add_custom_command(
    OUTPUT "${OUT_CC}" "${OUT_H}"
    COMMAND ${CMAKE_COMMAND} -E make_directory "${OUT_DIR}"
    COMMAND ${CYBER_PROTOC_EXECUTABLE}
            -I "${CMAKE_CURRENT_SOURCE_DIR}"
            --cpp_out "${CYBER_GENERATED_DIR}"
            "${PROTO_FILE}"
    DEPENDS "${PROTO_FILE}"
    COMMENT "Generating protobuf C++ sources for ${REL_PROTO}"
    VERBATIM
  )
  list(APPEND CYBER_PROTO_SRCS "${OUT_CC}")
  list(APPEND CYBER_PROTO_HDRS "${OUT_H}")
endforeach()

add_library(cyber_proto STATIC ${CYBER_PROTO_SRCS} ${CYBER_PROTO_HDRS})
add_library(cyber::proto ALIAS cyber_proto)
target_include_directories(cyber_proto
  PUBLIC
    $<BUILD_INTERFACE:${CYBER_GENERATED_DIR}>
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
)
target_link_libraries(cyber_proto PUBLIC protobuf::libprotobuf)

# -----------------------------------------------------------------------------
# Opt-in dynamic POD generator (new schemas only; normal *.proto glob untouched)
# -----------------------------------------------------------------------------
include("${CMAKE_CURRENT_SOURCE_DIR}/cmake/CyberDynamic.cmake")
include("${CMAKE_CURRENT_SOURCE_DIR}/cmake/CyberBridge.cmake")
set(CYBER_PROTOC_GEN_CYBER_EXECUTABLE "" CACHE FILEPATH
  "Optional prebuilt host protoc-gen-cyber executable (skips building tools/protoc-gen-cyber.cc)")

set(CYBER_DYNAMIC_PLUGIN "")
if(CYBER_PROTOC_GEN_CYBER_EXECUTABLE)
  if(NOT EXISTS "${CYBER_PROTOC_GEN_CYBER_EXECUTABLE}")
    message(FATAL_ERROR
      "CYBER_PROTOC_GEN_CYBER_EXECUTABLE not found: ${CYBER_PROTOC_GEN_CYBER_EXECUTABLE}")
  endif()
  set(CYBER_DYNAMIC_PLUGIN "${CYBER_PROTOC_GEN_CYBER_EXECUTABLE}")
elseif(NOT CMAKE_CROSSCOMPILING
       AND TARGET protobuf::libprotoc
       AND TARGET protobuf::libprotobuf)
  add_executable(protoc-gen-cyber tools/protoc-gen-cyber.cc)
  target_link_libraries(protoc-gen-cyber
    PRIVATE
      protobuf::libprotoc
      protobuf::libprotobuf
  )
  set_target_properties(protoc-gen-cyber PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/tools"
  )
  install(TARGETS protoc-gen-cyber
    RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}"
  )
  set(CYBER_DYNAMIC_PLUGIN protoc-gen-cyber)
endif()

if(CYBER_DYNAMIC_PLUGIN
   AND (CYBER_BUILD_TESTS OR CYBER_BUILD_TOOLS
        OR CYBER_BUILD_BENCHMARK OR CYBER_BUILD_EXAMPLES))
  cyber_generate_dynamic(
    TARGET cyber_dynamic_scan
    TARGET_TYPE STATIC
    PROTO_ROOT "${CMAKE_CURRENT_SOURCE_DIR}"
    PROTO "${CMAKE_CURRENT_SOURCE_DIR}/examples/dynamic/scan.proto"
    OUTPUT_DIR "${CYBER_GENERATED_DIR}"
    PROTOC "${CYBER_PROTOC_EXECUTABLE}"
    PLUGIN "${CYBER_DYNAMIC_PLUGIN}"
  )
  set_target_properties(cyber_dynamic_scan PROPERTIES
    POSITION_INDEPENDENT_CODE ON
  )
  message(STATUS "CyberRT dynamic POD generation: enabled (cyber_dynamic_scan)")
elseif(NOT CYBER_DYNAMIC_PLUGIN)
  message(STATUS
    "CyberRT dynamic POD generation: disabled (host protoc-gen-cyber unavailable)")
endif()

install(FILES
  "${CMAKE_CURRENT_SOURCE_DIR}/cmake/CyberDynamic.cmake"
  "${CMAKE_CURRENT_SOURCE_DIR}/cmake/CyberBridge.cmake"
  "${CMAKE_CURRENT_SOURCE_DIR}/cyber/tools/cyber_bridge/main.cc"
  DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/${TARGET_NAME}"
)
install(FILES
  "${CMAKE_CURRENT_SOURCE_DIR}/cmake/CyberDynamic.cmake"
  "${CMAKE_CURRENT_SOURCE_DIR}/cmake/CyberBridge.cmake"
  "${CMAKE_CURRENT_SOURCE_DIR}/cyber/tools/cyber_bridge/main.cc"
  DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/CyberRT"
)

# -----------------------------------------------------------------------------
# Core & Record libraries
# -----------------------------------------------------------------------------
file(GLOB CYBER_CORE_SRCS CONFIGURE_DEPENDS
  "cyber/base/*.cc"
  "cyber/blocker/*.cc"
  "cyber/class_loader/*.cc"
  "cyber/class_loader/*/*.cc"
  "cyber/common/*.cc"
  "cyber/component/*.cc"
  "cyber/croutine/*.cc"
  "cyber/croutine/*/*.cc"
  "cyber/data/*.cc"
  "cyber/event/*.cc"
  "cyber/io/*.cc"
  "cyber/logger/*.cc"
  "cyber/message/*.cc"
  "cyber/node/*.cc"
  "cyber/parameter/*.cc"
  "cyber/plugin_manager/*.cc"
  "cyber/scheduler/*.cc"
  "cyber/scheduler/*/*.cc"
  "cyber/service/*.cc"
  "cyber/service_discovery/*.cc"
  "cyber/service_discovery/*/*.cc"
  "cyber/task/*.cc"
  "cyber/time/*.cc"
  "cyber/timer/*.cc"
  "cyber/transport/*.cc"
  "cyber/transport/*/*.cc"
  "cyber/*.cc"
  "cyber/sysmo/*.cc"
  "cyber/statistics/*.cc"
  "${CROUTINE_FILE}"
)

file(GLOB CYBER_RECORD_SRCS CONFIGURE_DEPENDS
  "cyber/record/*.cc"
  "cyber/record/*/*.cc"
)

list(FILTER CYBER_CORE_SRCS EXCLUDE REGEX ".*test\\.cc$")
list(FILTER CYBER_CORE_SRCS EXCLUDE REGEX ".*/cyber/class_loader/test/.*")
list(REMOVE_ITEM CYBER_CORE_SRCS "${CMAKE_CURRENT_SOURCE_DIR}/cyber/class_loader/shared_library/sample.cc")
list(FILTER CYBER_RECORD_SRCS EXCLUDE REGEX ".*test\\.cc$")
if(NOT CYBER_ENABLE_DDS)
  list(FILTER CYBER_CORE_SRCS EXCLUDE REGEX ".*/cyber/transport/rtps/.*")
  list(FILTER CYBER_CORE_SRCS EXCLUDE REGEX ".*/cyber/transport/qos/qos_filler\\.cc$")
  list(FILTER CYBER_CORE_SRCS EXCLUDE REGEX ".*/cyber/transport/dispatcher/subscriber_listener\\.cc$")
  list(FILTER CYBER_CORE_SRCS EXCLUDE REGEX ".*/cyber/service_discovery/communication/.*")
endif()

add_library(${TARGET_NAME} SHARED
  ${CYBER_CORE_SRCS}
  ${CYBER_RECORD_SRCS}
)
set_target_properties(${TARGET_NAME} PROPERTIES
  VERSION "${PROJECT_VERSION}"
  SOVERSION "${PROJECT_VERSION_MAJOR}"
)
add_library(cyber::cyber ALIAS ${TARGET_NAME})
add_library(cyber::core ALIAS ${TARGET_NAME})
add_library(cyber::record ALIAS ${TARGET_NAME})
add_library(CyberRT::cyber ALIAS ${TARGET_NAME})
add_library(CyberRT::core ALIAS ${TARGET_NAME})
add_library(CyberRT::record ALIAS ${TARGET_NAME})
add_library(CyberRT::proto ALIAS cyber_proto)
target_compile_features(${TARGET_NAME} PUBLIC cxx_std_20)

target_include_directories(${TARGET_NAME}
  PUBLIC
    $<BUILD_INTERFACE:${CYBER_GENERATED_DIR}>
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
)

if(TARGET glog::glog)
  set(CYBER_GLOG_TARGET glog::glog)
else()
  set(CYBER_GLOG_TARGET glog)
endif()

target_link_libraries(${TARGET_NAME}
  PUBLIC
    cyber_proto
    ${CYBER_GLOG_TARGET}
    Threads::Threads
  PRIVATE
    PkgConfig::Gflags
    ${CYBER_JSON_TARGET}
    PkgConfig::Uuid
    PkgConfig::TinyXML2
    PkgConfig::Zstd
    PkgConfig::Lz4
    Eigen3::Eigen
    atomic
    ${CMAKE_DL_LIBS}
    rt
)
if(CYBER_GLOG_WRITE_USES_SIZE_T)
  target_compile_definitions(${TARGET_NAME} PUBLIC CYBER_GLOG_WRITE_LEN_TYPE=size_t)
else()
  target_compile_definitions(${TARGET_NAME} PUBLIC CYBER_GLOG_WRITE_LEN_TYPE=int)
endif()

if(CYBER_ENABLE_DDS)
  target_compile_definitions(${TARGET_NAME} PUBLIC CYBER_ENABLE_DDS=1)
  target_link_libraries(${TARGET_NAME} PUBLIC fastrtps fastcdr)
endif()

if(CYBER_USE_BVAR)
  target_compile_definitions(${TARGET_NAME} PUBLIC CYBER_USE_BVAR=1)
  target_link_libraries(${TARGET_NAME} PUBLIC bvar)
endif()

if(CYBER_ENABLE_GPERFTOOLS)
  target_compile_definitions(${TARGET_NAME} PUBLIC CYBER_ENABLE_GPERFTOOLS=1)
  target_link_libraries(${TARGET_NAME} PRIVATE PkgConfig::GperfTools profiler)
endif()

# -----------------------------------------------------------------------------
# Subdirectories
# -----------------------------------------------------------------------------
add_subdirectory(cyber/mainboard)

# Zero-DDS V11 CLI diagnostic & parameter control tool
if(CYBER_BUILD_TOOLS OR CYBER_BUILD_TESTS)
  add_executable(cyber_v11_ctl cyber/tools/cyber_v11_ctl/cyber_v11_ctl.cc)
  target_link_libraries(cyber_v11_ctl PRIVATE ${TARGET_NAME})
  file(RELATIVE_PATH _cyber_ctl_rel_libdir "${CMAKE_INSTALL_FULL_BINDIR}" "${CMAKE_INSTALL_FULL_LIBDIR}")
  set_target_properties(cyber_v11_ctl PROPERTIES
    INSTALL_RPATH "$ORIGIN/${_cyber_ctl_rel_libdir}:$ORIGIN/${_cyber_ctl_rel_libdir}/cyber/plugins"
    INSTALL_RPATH_USE_LINK_PATH TRUE
  )
endif()

if(CYBER_BUILD_ROS_BRIDGE)
  add_subdirectory(cyber/ros_bridge)
endif()

if(CYBER_BUILD_EXAMPLES)
  add_subdirectory(cyber/examples)
endif()

if(CYBER_BUILD_PYTHON)
  add_subdirectory(cyber/python)
endif()

if(CYBER_BUILD_TOOLS)
  add_subdirectory(cyber/tools)
endif()

if(CYBER_BUILD_BENCHMARK)
  add_subdirectory(cyber/benchmark)
endif()

if(CYBER_ENABLE_ZENOH OR CYBER_BUILD_TESTS)
  add_subdirectory(plugins/transport_zenoh)
endif()
if(CYBER_ENABLE_ICEORYX2 OR CYBER_BUILD_TESTS)
  add_subdirectory(plugins/transport_iceoryx2)
endif()

# Standalone dynamic POD -> Zenoh protobuf outbound bridge binary.
if(TARGET cyber_dynamic_scan
   AND CYBER_BUILD_TOOLS
   AND TARGET cyber_transport_zenoh
   AND TARGET cyber_transport_iceoryx2)
  cyber_add_dynamic_bridge(
    TARGET cyber_bridge
    HEADER examples/dynamic/scan.cyber.h
    TYPE dynexample::pod::Scan
    SCHEMA_TARGET cyber_dynamic_scan
  )
  file(RELATIVE_PATH _cyber_bridge_rel_libdir
    "${CMAKE_INSTALL_FULL_BINDIR}" "${CMAKE_INSTALL_FULL_LIBDIR}")
  set_target_properties(cyber_bridge PROPERTIES
    INSTALL_RPATH "$ORIGIN/${_cyber_bridge_rel_libdir}:$ORIGIN/${_cyber_bridge_rel_libdir}/cyber/plugins"
    INSTALL_RPATH_USE_LINK_PATH TRUE
  )
  install(TARGETS cyber_bridge
    RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}"
  )
endif()

# Dynamic POD benchmark executable (shared by tests and benchmarks when the
# generated sample schema and sources are available).
if((CYBER_BUILD_TESTS OR CYBER_BUILD_BENCHMARK)
   AND TARGET cyber_dynamic_scan)
  add_executable(dynamic_bench tests/dynamic_bench.cc)
  target_link_libraries(dynamic_bench
    PRIVATE
      ${TARGET_NAME}
      cyber_dynamic_scan
      Threads::Threads
  )
  target_include_directories(dynamic_bench PRIVATE
    "${CYBER_GENERATED_DIR}"
    "${CMAKE_CURRENT_SOURCE_DIR}"
  )
  target_compile_features(dynamic_bench PRIVATE cxx_std_20)
  if(TARGET cyber_transport_zenoh)
    add_dependencies(dynamic_bench cyber_transport_zenoh)
  endif()
  if(TARGET cyber_transport_iceoryx2)
    add_dependencies(dynamic_bench cyber_transport_iceoryx2)
  endif()
endif()

# -----------------------------------------------------------------------------
# Unit Tests (CTest)
# -----------------------------------------------------------------------------
if(CYBER_BUILD_TESTS)
  enable_testing()
  find_package(GTest REQUIRED)

  function(cyber_add_gtest TEST_NAME TEST_SRC)
    add_executable(${TEST_NAME} ${TEST_SRC})
    target_link_libraries(${TEST_NAME}
      PRIVATE
        ${TARGET_NAME}
        GTest::gtest
        GTest::gtest_main
    )
    add_test(NAME ${TEST_NAME} COMMAND ${TEST_NAME})
    set_tests_properties(${TEST_NAME} PROPERTIES ENVIRONMENT "CYBER_PATH=${CMAKE_CURRENT_SOURCE_DIR}/cyber")
  endfunction()

  if(TARGET cyber_dynamic_scan)
    cyber_add_gtest(dynamic_pod_test tests/dynamic_pod_test.cc)
    target_link_libraries(dynamic_pod_test PRIVATE cyber_dynamic_scan)
    target_include_directories(dynamic_pod_test PRIVATE
      "${CYBER_GENERATED_DIR}"
      "${CMAKE_CURRENT_SOURCE_DIR}"
    )
    add_dependencies(dynamic_pod_test cyber_dynamic_scan)
    set_tests_properties(dynamic_pod_test PROPERTIES TIMEOUT 60)
  endif()

  if(TARGET cyber_dynamic_scan)
    cyber_add_gtest(dynamic_channel_test tests/dynamic_channel_test.cc)
    target_link_libraries(dynamic_channel_test PRIVATE cyber_dynamic_scan)
    target_include_directories(dynamic_channel_test PRIVATE
      "${CYBER_GENERATED_DIR}"
      "${CMAKE_CURRENT_SOURCE_DIR}"
    )
    add_dependencies(dynamic_channel_test cyber_dynamic_scan)
    set_tests_properties(dynamic_channel_test PROPERTIES TIMEOUT 60)
  endif()

  if(CMAKE_SYSTEM_NAME STREQUAL "Linux"
     AND CMAKE_CXX_COMPILER_ID STREQUAL "GNU"
     AND NOT CMAKE_CROSSCOMPILING)
    add_test(NAME cyber_pod_reflection_compile_budget
      COMMAND bash -c "ulimit -Sv 1048576 && exec \"$@\"" bash
              "${CMAKE_CXX_COMPILER}"
              -std=c++20 -O2 -fsyntax-only
              "-I${CMAKE_CURRENT_SOURCE_DIR}"
              "${CMAKE_CURRENT_SOURCE_DIR}/tests/pod_reflection_compile_budget.cc"
    )
    set_tests_properties(cyber_pod_reflection_compile_budget PROPERTIES
      TIMEOUT 120
      LABELS "compile_budget"
    )
  endif()

  cyber_add_gtest(cyber_base_bounded_queue_test cyber/base/bounded_queue_test.cc)
  cyber_add_gtest(cyber_base_unbounded_queue_test cyber/base/unbounded_queue_test.cc)
  cyber_add_gtest(cyber_base_atomic_hash_map_test cyber/base/atomic_hash_map_test.cc)
  cyber_add_gtest(cyber_base_atomic_rw_lock_test cyber/base/atomic_rw_lock_test.cc)
  cyber_add_gtest(cyber_common_environment_test cyber/common/environment_test.cc)
  cyber_add_gtest(cyber_common_macros_test cyber/common/macros_test.cc)
  cyber_add_gtest(cyber_time_test cyber/time/time_test.cc)
  cyber_add_gtest(cyber_time_duration_test cyber/time/duration_test.cc)
  cyber_add_gtest(cyber_blocker_test cyber/blocker/blocker_test.cc)
  cyber_add_gtest(cyber_transport_identity_test cyber/transport/common/identity_test.cc)
  cyber_add_gtest(cyber_transport_message_info_test cyber/transport/message/message_info_test.cc)
  cyber_add_gtest(cyber_statistics_metrics_test cyber/statistics/metrics_test.cc)
  cyber_add_gtest(cyber_frame_ledger_test cyber/benchmark/frame_ledger_test.cc)
  cyber_add_gtest(cyber_frame_trace_test cyber/benchmark/frame_trace_test.cc)
  target_sources(cyber_frame_trace_test PRIVATE
    cyber/benchmark/perception_workload_test.cc
    cyber/benchmark/timer_reference_test.cc
  )
  cyber_add_gtest(cyber_transport_futex_recovery_test cyber/transport/shm/futex_recovery_test.cc)
  cyber_add_gtest(cyber_transport_arena_safety_test cyber/transport/shm/arena_safety_test.cc)
  cyber_add_gtest(cyber_scheduler_rt_test cyber/scheduler/rt_scheduler_test.cc)
  cyber_add_gtest(cyber_scheduler_classic_test cyber/scheduler/scheduler_classic_test.cc)
  cyber_add_gtest(cyber_scheduler_choreo_test cyber/scheduler/scheduler_choreo_test.cc)
  cyber_add_gtest(cyber_data_dispatcher_test cyber/data/data_dispatcher_test.cc)
  cyber_add_gtest(cyber_croutine_test cyber/croutine/croutine_test.cc)
  cyber_add_gtest(cyber_async_logger_test cyber/logger/async_logger_test.cc)
  cyber_add_gtest(cyber_coro_executor_test cyber/scheduler/coro_executor_test.cc)
  cyber_add_gtest(cyber_timer_rt_test cyber/timer/rt_timer_test.cc)
  cyber_add_gtest(cyber_v11_runtime_governance_test cyber/sysmo/runtime_governance_test.cc)
  set_tests_properties(cyber_v11_runtime_governance_test PROPERTIES
    TIMEOUT 60
  )
  cyber_add_gtest(cyber_transport_backend_test cyber/transport/backend/transport_backend_test.cc)
  cyber_add_gtest(cyber_subscription_delivery_test cyber/transport/backend/subscription_delivery_test.cc)
  cyber_add_gtest(cyber_dedicated_delivery_test cyber/transport/backend/dedicated_delivery_test.cc)
  cyber_add_gtest(cyber_thread_settings_test cyber/transport/backend/thread_settings_test.cc)
  set_tests_properties(cyber_subscription_delivery_test cyber_dedicated_delivery_test
                       cyber_thread_settings_test PROPERTIES TIMEOUT 30)
  cyber_add_gtest(cyber_reader_delivery_test plugins/reader_delivery_test.cc)
  set_tests_properties(cyber_reader_delivery_test PROPERTIES
    TIMEOUT 30
    RESOURCE_LOCK cyber_plugins
  )
  add_executable(cyber_delivery_stress EXCLUDE_FROM_ALL tests/delivery_stress.cc)
  target_link_libraries(cyber_delivery_stress PRIVATE ${TARGET_NAME})
  cyber_add_gtest(cyber_transport_loaned_message_test cyber/transport/shm/loaned_message_test.cc)
  cyber_add_gtest(cyber_record_mcap_test cyber/record/mcap_writer_test.cc)
  cyber_add_gtest(cyber_ros2_jazzy_converters_test cyber/ros_bridge/jazzy_converters_test.cc)
  cyber_add_gtest(cyber_transport_plugin_dlopen_test plugins/plugin_dlopen_test.cc)
  target_sources(cyber_transport_plugin_dlopen_test PRIVATE plugins/transport_iceoryx2/rx_thread_test.cc)
  add_dependencies(cyber_transport_plugin_dlopen_test cyber_transport_zenoh cyber_transport_iceoryx2)
  target_compile_definitions(cyber_transport_plugin_dlopen_test PRIVATE
    CYBER_ZENOH_PLUGIN_PATH="$<TARGET_FILE:cyber_transport_zenoh>"
    CYBER_ICEORYX2_PLUGIN_PATH="$<TARGET_FILE:cyber_transport_iceoryx2>"
  )
  set_tests_properties(cyber_transport_plugin_dlopen_test PROPERTIES
    RESOURCE_LOCK cyber_plugins
    TIMEOUT 60
    LABELS "plugin"
  )
  cyber_add_gtest(cyber_node_hybrid_routing_test plugins/node_hybrid_routing_test.cc)
  add_dependencies(cyber_node_hybrid_routing_test cyber_transport_zenoh cyber_transport_iceoryx2)
  target_compile_definitions(cyber_node_hybrid_routing_test PRIVATE
    CYBER_ZENOH_PLUGIN_PATH="$<TARGET_FILE:cyber_transport_zenoh>"
    CYBER_ICEORYX2_PLUGIN_PATH="$<TARGET_FILE:cyber_transport_iceoryx2>"
  )
  set_tests_properties(cyber_node_hybrid_routing_test PROPERTIES
    RESOURCE_LOCK cyber_plugins
    TIMEOUT 60
    LABELS "plugin"
  )
  cyber_add_gtest(cyber_mixed_workload_isolation_test plugins/mixed_workload_isolation_test.cc)
  add_dependencies(cyber_mixed_workload_isolation_test cyber_transport_zenoh cyber_transport_iceoryx2)
  target_compile_definitions(cyber_mixed_workload_isolation_test PRIVATE
    CYBER_ZENOH_PLUGIN_PATH="$<TARGET_FILE:cyber_transport_zenoh>"
    CYBER_ICEORYX2_PLUGIN_PATH="$<TARGET_FILE:cyber_transport_iceoryx2>"
  )
  set_tests_properties(cyber_mixed_workload_isolation_test PROPERTIES
    RESOURCE_LOCK cyber_plugins
    TIMEOUT 60
    LABELS "plugin"
  )
  cyber_add_gtest(cyber_zenoh_ros2_bridge_test cyber/ros_bridge/zenoh_ros2_bridge_test.cc)
  add_dependencies(cyber_zenoh_ros2_bridge_test cyber_transport_zenoh cyber_transport_iceoryx2)
  target_compile_definitions(cyber_zenoh_ros2_bridge_test PRIVATE
    CYBER_ZENOH_PLUGIN_PATH="$<TARGET_FILE:cyber_transport_zenoh>"
    CYBER_ICEORYX2_PLUGIN_PATH="$<TARGET_FILE:cyber_transport_iceoryx2>"
  )
  set_tests_properties(cyber_zenoh_ros2_bridge_test PROPERTIES
    RESOURCE_LOCK cyber_plugins
    TIMEOUT 60
    LABELS "plugin"
  )
  cyber_add_gtest(cyber_plugin_chaos_recovery_test plugins/plugin_chaos_recovery_test.cc)
  add_dependencies(cyber_plugin_chaos_recovery_test cyber_transport_zenoh cyber_transport_iceoryx2)
  target_compile_definitions(cyber_plugin_chaos_recovery_test PRIVATE
    CYBER_ZENOH_PLUGIN_PATH="$<TARGET_FILE:cyber_transport_zenoh>"
    CYBER_ICEORYX2_PLUGIN_PATH="$<TARGET_FILE:cyber_transport_iceoryx2>"
  )
  get_target_property(_cyber_iox_defs cyber_transport_iceoryx2 COMPILE_DEFINITIONS)
  if(_cyber_iox_defs AND _cyber_iox_defs MATCHES "(^|;)CYBER_HAS_ICEORYX2(=1)?(;|$)")
    target_compile_definitions(cyber_plugin_chaos_recovery_test PRIVATE CYBER_TEST_NATIVE_ICEORYX2=1)
  endif()
  set_tests_properties(cyber_plugin_chaos_recovery_test PROPERTIES
    RESOURCE_LOCK cyber_plugins
    TIMEOUT 120
    LABELS "plugin;chaos"
  )
  cyber_add_gtest(cyber_pod_schema_test plugins/pod_schema_test.cc)
  target_sources(cyber_pod_schema_test PRIVATE
    plugins/pod_schema_lifecycle_test.cc
    plugins/pod_decoder_regression_test.cc
    plugins/pod_large_reflection_test.cc
    plugins/pod_numeric_test.cc
  )
  add_dependencies(cyber_pod_schema_test cyber_transport_zenoh)
  target_compile_definitions(cyber_pod_schema_test PRIVATE
    CYBER_ZENOH_PLUGIN_PATH="$<TARGET_FILE:cyber_transport_zenoh>"
  )
  get_target_property(_cyber_pod_schema_zenoh_defs cyber_transport_zenoh COMPILE_DEFINITIONS)
  if(_cyber_pod_schema_zenoh_defs AND _cyber_pod_schema_zenoh_defs MATCHES "(^|;)CYBER_HAS_ZENOHC(=1)?(;|$)")
    target_compile_definitions(cyber_pod_schema_test PRIVATE CYBER_TEST_NATIVE_ZENOH=1)
  endif()
  set_tests_properties(cyber_pod_schema_test PROPERTIES
    RESOURCE_LOCK cyber_plugins
    TIMEOUT 180
    LABELS "plugin"
  )
  cyber_add_gtest(cyber_pod_zero_deserialize_test plugins/pod_zero_deserialize_test.cc)
  add_dependencies(cyber_pod_zero_deserialize_test cyber_transport_zenoh cyber_transport_iceoryx2)
  target_compile_definitions(cyber_pod_zero_deserialize_test PRIVATE
    CYBER_ZENOH_PLUGIN_PATH="$<TARGET_FILE:cyber_transport_zenoh>"
    CYBER_ICEORYX2_PLUGIN_PATH="$<TARGET_FILE:cyber_transport_iceoryx2>"
  )
  get_target_property(_cyber_pod_iox_defs cyber_transport_iceoryx2 COMPILE_DEFINITIONS)
  if(_cyber_pod_iox_defs AND _cyber_pod_iox_defs MATCHES "(^|;)CYBER_HAS_ICEORYX2(=1)?(;|$)")
    target_compile_definitions(cyber_pod_zero_deserialize_test PRIVATE CYBER_TEST_NATIVE_ICEORYX2=1)
  endif()
  set_tests_properties(cyber_pod_zero_deserialize_test PROPERTIES
    RESOURCE_LOCK cyber_plugins
    TIMEOUT 60
    LABELS "plugin"
  )
  cyber_add_gtest(cyber_zenoh_rpc_service_test plugins/zenoh_rpc_service_test.cc)
  add_dependencies(cyber_zenoh_rpc_service_test cyber_transport_zenoh)
  target_compile_definitions(cyber_zenoh_rpc_service_test PRIVATE
    CYBER_ZENOH_PLUGIN_PATH="$<TARGET_FILE:cyber_transport_zenoh>"
  )
  get_target_property(_cyber_rpc_zenoh_defs cyber_transport_zenoh COMPILE_DEFINITIONS)
  if(_cyber_rpc_zenoh_defs AND _cyber_rpc_zenoh_defs MATCHES "(^|;)CYBER_HAS_ZENOHC(=1)?(;|$)")
    target_compile_definitions(cyber_zenoh_rpc_service_test PRIVATE CYBER_TEST_NATIVE_ZENOH=1)
  endif()
  set_tests_properties(cyber_zenoh_rpc_service_test PROPERTIES
    RESOURCE_LOCK cyber_plugins
    TIMEOUT 60
    LABELS "plugin"
  )
  cyber_add_gtest(cyber_zenoh_parameter_topology_test plugins/zenoh_parameter_topology_test.cc)
  add_dependencies(cyber_zenoh_parameter_topology_test cyber_transport_zenoh)
  target_compile_definitions(cyber_zenoh_parameter_topology_test PRIVATE
    CYBER_ZENOH_PLUGIN_PATH="$<TARGET_FILE:cyber_transport_zenoh>"
  )
  get_target_property(_cyber_param_zenoh_defs cyber_transport_zenoh COMPILE_DEFINITIONS)
  if(_cyber_param_zenoh_defs AND _cyber_param_zenoh_defs MATCHES "(^|;)CYBER_HAS_ZENOHC(=1)?(;|$)")
    target_compile_definitions(cyber_zenoh_parameter_topology_test PRIVATE CYBER_TEST_NATIVE_ZENOH=1)
  endif()
  set_tests_properties(cyber_zenoh_parameter_topology_test PROPERTIES
    RESOURCE_LOCK cyber_plugins
    TIMEOUT 60
    LABELS "plugin"
  )
  cyber_add_gtest(cyber_external_memory_dmabuf_test plugins/external_memory_dmabuf_test.cc)
  add_dependencies(cyber_external_memory_dmabuf_test cyber_transport_iceoryx2)
  target_compile_definitions(cyber_external_memory_dmabuf_test PRIVATE
    CYBER_ICEORYX2_PLUGIN_PATH="$<TARGET_FILE:cyber_transport_iceoryx2>"
  )
  get_target_property(_cyber_extmem_iox_defs cyber_transport_iceoryx2 COMPILE_DEFINITIONS)
  if(_cyber_extmem_iox_defs AND _cyber_extmem_iox_defs MATCHES "(^|;)CYBER_HAS_ICEORYX2(=1)?(;|$)")
    target_compile_definitions(cyber_external_memory_dmabuf_test PRIVATE CYBER_TEST_NATIVE_ICEORYX2=1)
  endif()
  set_tests_properties(cyber_external_memory_dmabuf_test PROPERTIES
    RESOURCE_LOCK cyber_plugins
    TIMEOUT 60
    LABELS "plugin"
  )
  cyber_add_gtest(cyber_v11_ctl_test plugins/cyber_v11_ctl_test.cc)
  add_dependencies(cyber_v11_ctl_test cyber_v11_ctl cyber_transport_zenoh)
  target_compile_definitions(cyber_v11_ctl_test PRIVATE
    CYBER_V11_CTL_BIN="$<TARGET_FILE:cyber_v11_ctl>"
    CYBER_ZENOH_PLUGIN_PATH="$<TARGET_FILE:cyber_transport_zenoh>"
  )
  get_target_property(_cyber_ctl_zenoh_defs cyber_transport_zenoh COMPILE_DEFINITIONS)
  if(_cyber_ctl_zenoh_defs AND _cyber_ctl_zenoh_defs MATCHES "(^|;)CYBER_HAS_ZENOHC(=1)?(;|$)")
    target_compile_definitions(cyber_v11_ctl_test PRIVATE CYBER_TEST_NATIVE_ZENOH=1)
  endif()
  set_tests_properties(cyber_v11_ctl_test PROPERTIES
    RESOURCE_LOCK cyber_plugins
    TIMEOUT 60
    LABELS "plugin"
  )
  cyber_add_gtest(cyber_v11_monitor_test plugins/cyber_v11_monitor_test.cc)
  target_sources(cyber_v11_monitor_test PRIVATE
    plugins/pod_monitor_trend_test.cc
    plugins/pod_trend_render_test.cc
  )
  add_dependencies(cyber_v11_monitor_test cyber_transport_zenoh)
  target_compile_definitions(cyber_v11_monitor_test PRIVATE
    CYBER_ZENOH_PLUGIN_PATH="$<TARGET_FILE:cyber_transport_zenoh>"
  )
  get_target_property(_cyber_mon_zenoh_defs cyber_transport_zenoh COMPILE_DEFINITIONS)
  if(_cyber_mon_zenoh_defs AND _cyber_mon_zenoh_defs MATCHES "(^|;)CYBER_HAS_ZENOHC(=1)?(;|$)")
    target_compile_definitions(cyber_v11_monitor_test PRIVATE CYBER_TEST_NATIVE_ZENOH=1)
  endif()
  set_tests_properties(cyber_v11_monitor_test PROPERTIES
    RESOURCE_LOCK cyber_plugins
    TIMEOUT 60
    LABELS "plugin"
  )
  cyber_add_gtest(cyber_v11_mcap_recorder_test plugins/cyber_v11_mcap_recorder_test.cc)
  target_sources(cyber_v11_mcap_recorder_test PRIVATE
    plugins/pod_mcap_test.cc
    plugins/pod_offline_test.cc
    plugins/pod_roundtrip_test.cc
  )
  add_dependencies(cyber_v11_mcap_recorder_test cyber_transport_zenoh)
  target_compile_definitions(cyber_v11_mcap_recorder_test PRIVATE
    CYBER_ZENOH_PLUGIN_PATH="$<TARGET_FILE:cyber_transport_zenoh>"
  )
  if(TARGET cyber_recorder)
    add_dependencies(cyber_v11_mcap_recorder_test cyber_recorder)
    target_compile_definitions(cyber_v11_mcap_recorder_test PRIVATE
      CYBER_RECORDER_BIN="$<TARGET_FILE:cyber_recorder>"
    )
  endif()
  get_target_property(_cyber_mcap_zenoh_defs cyber_transport_zenoh COMPILE_DEFINITIONS)
  if(_cyber_mcap_zenoh_defs AND _cyber_mcap_zenoh_defs MATCHES "(^|;)CYBER_HAS_ZENOHC(=1)?(;|$)")
    target_compile_definitions(cyber_v11_mcap_recorder_test PRIVATE CYBER_TEST_NATIVE_ZENOH=1)
  endif()
  set_tests_properties(cyber_v11_mcap_recorder_test PROPERTIES
    RESOURCE_LOCK cyber_plugins
    TIMEOUT 60
    LABELS "plugin"
  )
  cyber_add_gtest(cyber_v11_qos_test plugins/cyber_v11_qos_test.cc)
  add_dependencies(cyber_v11_qos_test cyber_transport_zenoh cyber_transport_iceoryx2)
  target_compile_definitions(cyber_v11_qos_test PRIVATE
    CYBER_ZENOH_PLUGIN_PATH="$<TARGET_FILE:cyber_transport_zenoh>"
    CYBER_ICEORYX2_PLUGIN_PATH="$<TARGET_FILE:cyber_transport_iceoryx2>"
  )
  get_target_property(_cyber_qos_zenoh_defs cyber_transport_zenoh COMPILE_DEFINITIONS)
  if(_cyber_qos_zenoh_defs AND _cyber_qos_zenoh_defs MATCHES "(^|;)CYBER_HAS_ZENOHC(=1)?(;|$)")
    target_compile_definitions(cyber_v11_qos_test PRIVATE CYBER_TEST_NATIVE_ZENOH=1)
  endif()
  get_target_property(_cyber_qos_iox2_defs cyber_transport_iceoryx2 COMPILE_DEFINITIONS)
  if(_cyber_qos_iox2_defs AND _cyber_qos_iox2_defs MATCHES "(^|;)CYBER_HAS_ICEORYX2(=1)?(;|$)")
    target_compile_definitions(cyber_v11_qos_test PRIVATE CYBER_TEST_NATIVE_ICEORYX2=1)
  endif()
  set_tests_properties(cyber_v11_qos_test PROPERTIES
    RESOURCE_LOCK cyber_plugins
    TIMEOUT 60
    LABELS "plugin"
  )
  cyber_add_gtest(cyber_v11_lifecycle_watchdog_test plugins/cyber_v11_lifecycle_watchdog_test.cc)
  add_dependencies(cyber_v11_lifecycle_watchdog_test cyber_transport_zenoh)
  target_compile_definitions(cyber_v11_lifecycle_watchdog_test PRIVATE
    CYBER_ZENOH_PLUGIN_PATH="$<TARGET_FILE:cyber_transport_zenoh>"
  )
  set_tests_properties(cyber_v11_lifecycle_watchdog_test PROPERTIES
    RESOURCE_LOCK cyber_plugins
    TIMEOUT 60
    LABELS "plugin"
  )
  cyber_add_gtest(cyber_v11_security_test plugins/cyber_v11_security_test.cc)
  add_dependencies(cyber_v11_security_test cyber_transport_zenoh)
  target_compile_definitions(cyber_v11_security_test PRIVATE
    CYBER_ZENOH_PLUGIN_PATH="$<TARGET_FILE:cyber_transport_zenoh>"
  )
  set_tests_properties(cyber_v11_security_test PROPERTIES
    RESOURCE_LOCK cyber_plugins
    TIMEOUT 60
    LABELS "plugin"
  )
  cyber_add_gtest(cyber_v11_clock_sync_test plugins/cyber_v11_clock_sync_test.cc)
  add_dependencies(cyber_v11_clock_sync_test cyber_transport_zenoh)
  target_compile_definitions(cyber_v11_clock_sync_test PRIVATE
    CYBER_ZENOH_PLUGIN_PATH="$<TARGET_FILE:cyber_transport_zenoh>"
  )
  set_tests_properties(cyber_v11_clock_sync_test PROPERTIES
    RESOURCE_LOCK cyber_plugins
    TIMEOUT 60
    LABELS "plugin"
  )
  cyber_add_gtest(cyber_v11_metrics_exporter_test plugins/cyber_v11_metrics_exporter_test.cc)
  set_tests_properties(cyber_v11_metrics_exporter_test PROPERTIES
    RESOURCE_LOCK cyber_plugins
    TIMEOUT 60
    LABELS "plugin"
  )
  cyber_add_gtest(cyber_v11_synchronizer_test plugins/cyber_v11_synchronizer_test.cc)
  set_tests_properties(cyber_v11_synchronizer_test PROPERTIES
    RESOURCE_LOCK cyber_plugins
    TIMEOUT 60
    LABELS "plugin"
  )
  cyber_add_gtest(cyber_v11_e2e_system_test plugins/cyber_v11_e2e_system_test.cc)
  add_dependencies(cyber_v11_e2e_system_test cyber_transport_zenoh)
  target_compile_definitions(cyber_v11_e2e_system_test PRIVATE
    CYBER_ZENOH_PLUGIN_PATH="$<TARGET_FILE:cyber_transport_zenoh>"
  )
  get_target_property(_cyber_e2e_zenoh_defs cyber_transport_zenoh COMPILE_DEFINITIONS)
  if(_cyber_e2e_zenoh_defs AND _cyber_e2e_zenoh_defs MATCHES "(^|;)CYBER_HAS_ZENOHC(=1)?(;|$)")
    target_compile_definitions(cyber_v11_e2e_system_test PRIVATE CYBER_TEST_NATIVE_ZENOH=1)
  endif()
  set_tests_properties(cyber_v11_e2e_system_test PROPERTIES
    RESOURCE_LOCK cyber_plugins
    TIMEOUT 120
    LABELS "plugin;e2e"
  )
  find_package(zenohc QUIET)
  find_package(iceoryx2-cxx QUIET)
  if(NOT CMAKE_CROSSCOMPILING)
    find_package(Python3 COMPONENTS Interpreter QUIET)
    if(Python3_Interpreter_FOUND)
      add_test(NAME cyber_reader_timing_test
        COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tests/reader_timing_test.py")
      add_test(NAME cyber_mixed_benchmark_timeout_test
        COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tests/mixed_benchmark_timeout_test.py")
      set_tests_properties(cyber_mixed_benchmark_timeout_test PROPERTIES TIMEOUT 30)
      add_test(NAME cyber_shm_preflight
        COMMAND "${Python3_EXECUTABLE}" -B
                "${CMAKE_CURRENT_SOURCE_DIR}/tests/shm_preflight.py"
                $<TARGET_FILE:cyber_v11_ctl>)
      if(TARGET cyber_v11_bench)
        add_test(NAME cyber_benchmark_gate
          COMMAND "${Python3_EXECUTABLE}" -B
                  "${CMAKE_CURRENT_SOURCE_DIR}/tests/benchmark_gate.py"
                  $<TARGET_FILE:cyber_v11_bench>)
      endif()
      if(TARGET cyber_mixed_isolation_bench AND zenohc_FOUND AND iceoryx2-cxx_FOUND
         AND TARGET cyber_transport_iceoryx2 AND TARGET cyber_transport_zenoh)
        add_test(NAME cyber_mixed_benchmark_gate
          COMMAND "${Python3_EXECUTABLE}" -B
                  "${CMAKE_CURRENT_SOURCE_DIR}/tests/mixed_benchmark.py"
                  --exe $<TARGET_FILE:cyber_mixed_isolation_bench>
                  --iox $<TARGET_FILE:cyber_transport_iceoryx2>
                  --zenoh $<TARGET_FILE:cyber_transport_zenoh>
                  --smoke)
        add_test(NAME cyber_reader_timing_integration
          COMMAND "${Python3_EXECUTABLE}" -B
                  "${CMAKE_CURRENT_SOURCE_DIR}/tests/reader_timing_integration.py"
                  --exe $<TARGET_FILE:cyber_mixed_isolation_bench>
                  --iox $<TARGET_FILE:cyber_transport_iceoryx2>
                  --zenoh $<TARGET_FILE:cyber_transport_zenoh>)
        set_tests_properties(cyber_mixed_benchmark_gate cyber_reader_timing_integration PROPERTIES
          TIMEOUT 100 RESOURCE_LOCK cyber_plugins LABELS "plugin;integration;benchmark"
          ENVIRONMENT "CYBER_PATH=${CMAKE_CURRENT_SOURCE_DIR}/cyber")
      endif()
    endif()
  endif()
  if(TARGET dynamic_bench
     AND TARGET cyber_transport_iceoryx2
     AND TARGET cyber_transport_zenoh
     AND zenohc_FOUND
     AND iceoryx2-cxx_FOUND
     AND NOT CMAKE_CROSSCOMPILING)
    if(Python3_Interpreter_FOUND)
      set(_cyber_dynamic_python "${Python3_EXECUTABLE}")
    else()
      find_program(_cyber_dynamic_python NAMES python3 python QUIET)
    endif()
    if(_cyber_dynamic_python)
      add_test(NAME dynamic_ipc
        COMMAND "${_cyber_dynamic_python}"
                "${CMAKE_CURRENT_SOURCE_DIR}/tests/dynamic_ipc.py"
                --exe $<TARGET_FILE:dynamic_bench>
                --iox $<TARGET_FILE:cyber_transport_iceoryx2>
                --zenoh $<TARGET_FILE:cyber_transport_zenoh>
                --quick .
      )
      set_tests_properties(dynamic_ipc PROPERTIES
        TIMEOUT 180
        RESOURCE_LOCK cyber_plugins
        LABELS "dynamic;plugin;integration"
      )
    endif()
  endif()
endif()

# -----------------------------------------------------------------------------
# Packaging & Install
# -----------------------------------------------------------------------------
include(InstallRequiredSystemLibraries)
set(CPACK_GENERATOR DEB)
set(CPACK_SOURCE_GENERATOR TGZ ZIP)
set(CPACK_PACKAGE_NAME "${TARGET_NAME}")
set(CPACK_PACKAGE_CONTACT "CyberRT maintainers <33680273+horizain@users.noreply.github.com>"
    CACHE STRING "Maintainer contact for CyberRT binary packages")
if(CYBER_BUILD_TOOLS)
  # cyber_launch and cyber_timesync use only the Python standard library.
  list(APPEND CPACK_DEBIAN_PACKAGE_DEPENDS "python3")
endif()
set(CPACK_PACKAGE_VERSION "${PROJECT_VERSION}")
set(CYBER_PACKAGE_PRERELEASE "" CACHE STRING
    "Binary package prerelease label, empty for a final release")
if(CYBER_PACKAGE_PRERELEASE)
  set(CPACK_PACKAGE_VERSION "${PROJECT_VERSION}-${CYBER_PACKAGE_PRERELEASE}")
  # Debian sorts 11.0.0~rcN before 11.0.0. Keep the ELF and CMake versions numeric.
  set(CPACK_DEBIAN_PACKAGE_VERSION "${PROJECT_VERSION}~${CYBER_PACKAGE_PRERELEASE}")
else()
  set(CPACK_DEBIAN_PACKAGE_VERSION "${PROJECT_VERSION}")
endif()
set(CPACK_PACKAGE_VERSION_MAJOR "${PROJECT_VERSION_MAJOR}")
set(CPACK_PACKAGE_VERSION_MINOR "${PROJECT_VERSION_MINOR}")
set(CPACK_PACKAGE_VERSION_PATCH "${PROJECT_VERSION_PATCH}")
set(CPACK_PACKAGE_DESCRIPTION_SUMMARY "CyberRT V11 High-Performance Real-Time Robotics Middleware")
set(CPACK_OUTPUT_FILE_PREFIX "packages")
set(CPACK_PACKAGE_RELOCATABLE TRUE)
set(CPACK_MONOLITHIC_INSTALL TRUE)
set(CPACK_PACKAGE_FILE_NAME "lib${CPACK_PACKAGE_NAME}_${CPACK_PACKAGE_VERSION}_${CMAKE_SYSTEM_PROCESSOR}")
set(CPACK_DEBIAN_PACKAGE_SHLIBDEPS ON)
include(CPack)

file(RELATIVE_PATH CYBER_PC_PREFIX_REL "/${CMAKE_INSTALL_LIBDIR}/pkgconfig" "/")
string(REGEX REPLACE "/$" "" CYBER_PC_PREFIX_REL "${CYBER_PC_PREFIX_REL}")
if(CYBER_GLOG_WRITE_USES_SIZE_T)
  set(CYBER_GLOG_WRITE_LEN_TYPE_VAL "size_t")
else()
  set(CYBER_GLOG_WRITE_LEN_TYPE_VAL "int")
endif()
set(CYBER_PC_EXTRA_CFLAGS "")
set(CYBER_PC_EXTRA_LIBS "")
if(CYBER_ENABLE_DDS)
  set(CYBER_PC_EXTRA_CFLAGS "-DCYBER_ENABLE_DDS=1")
  set(CYBER_PC_EXTRA_LIBS "-lfastrtps -lfastcdr")
endif()
configure_file("cmake/${TARGET_NAME}.pc.in"
  "${PROJECT_BINARY_DIR}/pkgconfig/${TARGET_NAME}.pc" @ONLY)

configure_package_config_file(
  "${CMAKE_CURRENT_SOURCE_DIR}/cmake/${TARGET_NAME}-config.cmake.in"
  "${CMAKE_CURRENT_BINARY_DIR}/cmake/${TARGET_NAME}-config.cmake"
  INSTALL_DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/${TARGET_NAME}"
  PATH_VARS CMAKE_INSTALL_INCLUDEDIR CMAKE_INSTALL_LIBDIR
)

write_basic_package_version_file(
  "${CMAKE_CURRENT_BINARY_DIR}/cmake/${TARGET_NAME}-config-version.cmake"
  VERSION ${PROJECT_VERSION}
  COMPATIBILITY SameMajorVersion
)

configure_package_config_file(
  "${CMAKE_CURRENT_SOURCE_DIR}/cmake/CyberRTConfig.cmake.in"
  "${CMAKE_CURRENT_BINARY_DIR}/cmake/CyberRTConfig.cmake"
  INSTALL_DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/CyberRT"
)

write_basic_package_version_file(
  "${CMAKE_CURRENT_BINARY_DIR}/cmake/CyberRTConfigVersion.cmake"
  VERSION ${PROJECT_VERSION}
  COMPATIBILITY SameMajorVersion
)

install(FILES
  "${PROJECT_BINARY_DIR}/pkgconfig/${TARGET_NAME}.pc"
  DESTINATION "${CMAKE_INSTALL_LIBDIR}/pkgconfig"
)
install(FILES
  "${CMAKE_CURRENT_BINARY_DIR}/cmake/${TARGET_NAME}-config.cmake"
  "${CMAKE_CURRENT_BINARY_DIR}/cmake/${TARGET_NAME}-config-version.cmake"
  DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/${TARGET_NAME}"
)
install(FILES
  "${CMAKE_CURRENT_BINARY_DIR}/cmake/CyberRTConfig.cmake"
  "${CMAKE_CURRENT_BINARY_DIR}/cmake/CyberRTConfigVersion.cmake"
  DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/CyberRT"
)
install(TARGETS ${TARGET_NAME} cyber_proto
  EXPORT ${TARGET_NAME}-targets
  ARCHIVE DESTINATION "${CMAKE_INSTALL_LIBDIR}"
  LIBRARY DESTINATION "${CMAKE_INSTALL_LIBDIR}"
  RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}"
)
if(TARGET cyber_v11_ctl)
  install(TARGETS cyber_v11_ctl
    RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}"
  )
endif()
if(TARGET cyber_transport_zenoh)
  install(TARGETS cyber_transport_zenoh
    LIBRARY DESTINATION "${CMAKE_INSTALL_LIBDIR}/cyber/plugins"
  )
endif()
if(TARGET cyber_transport_iceoryx2)
  install(TARGETS cyber_transport_iceoryx2
    LIBRARY DESTINATION "${CMAKE_INSTALL_LIBDIR}/cyber/plugins"
  )
endif()
install(EXPORT ${TARGET_NAME}-targets
  NAMESPACE cyber::
  DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/${TARGET_NAME}"
)
install(DIRECTORY cyber/
  DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}/cyber"
  FILES_MATCHING PATTERN "*.h"
)
install(DIRECTORY "${CYBER_GENERATED_DIR}/"
  DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}"
  FILES_MATCHING PATTERN "*.pb.h" PATTERN "*.cyber.h"
)

file(COPY cyber/conf/ DESTINATION "${CMAKE_BINARY_DIR}/share/conf/")
install(DIRECTORY "${CMAKE_BINARY_DIR}/share/conf/" DESTINATION share/conf)

if(DEFINED Python3_VERSION_MAJOR AND DEFINED Python3_VERSION_MINOR)
  set(CYBER_PYTHON_SITE_VER "${Python3_VERSION_MAJOR}.${Python3_VERSION_MINOR}")
else()
  set(CYBER_PYTHON_SITE_VER "3")
endif()
configure_file("setup.bash.in" "${CMAKE_BINARY_DIR}/setup.bash" @ONLY)
configure_file("setup.zsh.in" "${CMAKE_BINARY_DIR}/setup.zsh" @ONLY)
install(FILES "${CMAKE_BINARY_DIR}/setup.zsh" "${CMAKE_BINARY_DIR}/setup.bash" DESTINATION .)
