# Reusable CMake support for standalone dynamic POD -> Zenoh protobuf bridge
# executables.
#
# Typical usage:
#
#   include(CyberBridge) # or include("${CyberRT_DIR}/CyberBridge.cmake")
#   cyber_add_dynamic_bridge(
#     TARGET cyber_bridge
#     HEADER examples/dynamic/scan.cyber.h
#     TYPE dynexample::pod::Scan
#     SCHEMA_TARGET cyber_dynamic_scan
#   )
#
# If TARGET does not exist, an executable target is created and the bridge
# main.cc (located next to this module when installed, or in the source tree
# when used from a build tree) is added. If TARGET already exists as an
# executable target, main.cc is appended to it. SCHEMA_TARGET must be a target
# (for example the library produced by cyber_generate_dynamic()) that provides
# the generated .cyber.h include directories and Protobuf linkage.

function(cyber_add_dynamic_bridge)
  cmake_parse_arguments(CYBER_BRIDGE "" "TARGET;HEADER;TYPE;SCHEMA_TARGET" ""
    ${ARGN}
  )

  if(CYBER_BRIDGE_UNPARSED_ARGUMENTS)
    message(FATAL_ERROR
      "cyber_add_dynamic_bridge: unknown arguments: ${CYBER_BRIDGE_UNPARSED_ARGUMENTS}")
  endif()
  if(NOT CYBER_BRIDGE_TARGET)
    message(FATAL_ERROR "cyber_add_dynamic_bridge: TARGET is required")
  endif()
  if(NOT CYBER_BRIDGE_HEADER)
    message(FATAL_ERROR "cyber_add_dynamic_bridge: HEADER is required")
  endif()
  if(NOT CYBER_BRIDGE_TYPE)
    message(FATAL_ERROR "cyber_add_dynamic_bridge: TYPE is required")
  endif()
  if(NOT CYBER_BRIDGE_SCHEMA_TARGET)
    message(FATAL_ERROR
      "cyber_add_dynamic_bridge: SCHEMA_TARGET is required")
  endif()
  if(NOT TARGET "${CYBER_BRIDGE_SCHEMA_TARGET}")
    message(FATAL_ERROR
      "cyber_add_dynamic_bridge: SCHEMA_TARGET is not a target: "
      "${CYBER_BRIDGE_SCHEMA_TARGET}")
  endif()
  if(CYBER_BRIDGE_HEADER MATCHES "[\r\n;]")
    message(FATAL_ERROR
      "cyber_add_dynamic_bridge: HEADER must be a single path")
  endif()
  if(CYBER_BRIDGE_TYPE MATCHES "[\r\n;]")
    message(FATAL_ERROR
      "cyber_add_dynamic_bridge: TYPE must be a single C++ type")
  endif()

  if(CMAKE_CURRENT_FUNCTION_LIST_DIR)
    set(_module_dir "${CMAKE_CURRENT_FUNCTION_LIST_DIR}")
  else()
    set(_module_dir "${CMAKE_CURRENT_LIST_DIR}")
  endif()

  set(_main_source "")
  foreach(_candidate
      "${_module_dir}/main.cc"
      "${_module_dir}/../cyber/tools/cyber_bridge/main.cc"
      "${CMAKE_CURRENT_LIST_DIR}/cyber/tools/cyber_bridge/main.cc"
  )
    if(EXISTS "${_candidate}")
      get_filename_component(_main_source "${_candidate}" ABSOLUTE)
      break()
    endif()
  endforeach()
  if(NOT _main_source)
    message(FATAL_ERROR
      "cyber_add_dynamic_bridge: main.cc not found next to "
      "'${_module_dir}/CyberBridge.cmake' or in the CyberRT source tree")
  endif()

  if(TARGET "${CYBER_BRIDGE_TARGET}")
    get_target_property(_target_type "${CYBER_BRIDGE_TARGET}" TYPE)
    if(NOT _target_type STREQUAL "EXECUTABLE")
      message(FATAL_ERROR
        "cyber_add_dynamic_bridge: existing TARGET is not an executable: "
        "${CYBER_BRIDGE_TARGET} (${_target_type})")
    endif()
    target_sources("${CYBER_BRIDGE_TARGET}" PRIVATE "${_main_source}")
  else()
    add_executable("${CYBER_BRIDGE_TARGET}" "${_main_source}")
  endif()

  set(_cyber_link_target "")
  foreach(_candidate IN ITEMS
      cyber::core
      CyberRT::core
      cyber::cyber
      CyberRT::cyber
      cyber
      CyberRT
  )
    if(TARGET "${_candidate}")
      set(_cyber_link_target "${_candidate}")
      break()
    endif()
  endforeach()
  if(NOT _cyber_link_target)
    if(DEFINED cyber_LIBRARIES AND cyber_LIBRARIES)
      list(GET cyber_LIBRARIES 0 _cyber_link_target)
    elseif(DEFINED CYBER_LIBRARIES AND CYBER_LIBRARIES)
      list(GET CYBER_LIBRARIES 0 _cyber_link_target)
    endif()
  endif()
  if(NOT _cyber_link_target)
    message(FATAL_ERROR
      "cyber_add_dynamic_bridge: no CyberRT core target found "
      "(expected one of cyber::core, CyberRT::core, cyber::cyber, CyberRT::cyber)")
  endif()

  target_compile_features("${CYBER_BRIDGE_TARGET}" PRIVATE cxx_std_20)
  target_compile_definitions("${CYBER_BRIDGE_TARGET}" PRIVATE
    "CYBER_BRIDGE_HEADER=\"${CYBER_BRIDGE_HEADER}\""
    "CYBER_BRIDGE_TYPE=${CYBER_BRIDGE_TYPE}"
  )
  target_link_libraries("${CYBER_BRIDGE_TARGET}" PRIVATE
    "${CYBER_BRIDGE_SCHEMA_TARGET}"
    "${_cyber_link_target}"
  )
endfunction()
