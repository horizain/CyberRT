# Reusable CMake support for opt-in PROTO -> dynamic POD code generation.
#
# A schema opts in by being passed to cyber_generate_dynamic(). The function
# runs the host protoc-gen-cyber plugin together with protoc's built-in C++
# generator, producing <relativeStem>.pb.cc, <relativeStem>.pb.h, and
# <relativeStem>.cyber.h under OUTPUT_DIR while preserving the proto's
# relative path.
#
# Typical downstream usage:
#
#   include(CyberDynamic) # or include("${CyberRT_DIR}/CyberDynamic.cmake")
#   cyber_generate_dynamic(
#     TARGET my_app              # existing target, or a new STATIC library
#     PROTO_ROOT "${CMAKE_CURRENT_SOURCE_DIR}"
#     PROTO "${CMAKE_CURRENT_SOURCE_DIR}/schemas/foo.proto"
#       # List every imported .proto here too; imports are never generated
#       # implicitly, including imports from external libraries.
#     OUTPUT_DIR "${CMAKE_CURRENT_BINARY_DIR}/generated"
#     # OPTIONAL: PLUGIN <protoc-gen-cyber path or target>
#     # OPTIONAL: PROTOC <protoc path or target expression>
#     # OPTIONAL: INCLUDE_DIRS <extra proto import roots>...
#     # OPTIONAL: DEPENDS <extra inputs>...
#     # OPTIONAL: OUT_VAR <variable to receive generated file list>
#   )
#
# Plugin resolution order when PLUGIN is omitted:
#   1. CMake target "protoc-gen-cyber" (in-tree host build)
#   2. CYBER_PROTOC_GEN_CYBER_EXECUTABLE cache/regular variable
#   3. protoc-gen-cyber installed next to CMAKE_INSTALL_PREFIX or on PATH

function(cyber_generate_dynamic)
  cmake_parse_arguments(CYBER_DYN
    ""
    "TARGET;TARGET_TYPE;PROTO_ROOT;OUTPUT_DIR;PROTOC;PLUGIN;OUT_VAR"
    "PROTO;INCLUDE_DIRS;DEPENDS"
    ${ARGN}
  )

  if(CYBER_DYN_UNPARSED_ARGUMENTS)
    message(FATAL_ERROR
      "cyber_generate_dynamic: unknown arguments: ${CYBER_DYN_UNPARSED_ARGUMENTS}")
  endif()
  if(NOT CYBER_DYN_PROTO)
    message(FATAL_ERROR "cyber_generate_dynamic: PROTO is required")
  endif()
  if(NOT CYBER_DYN_TARGET AND NOT CYBER_DYN_OUT_VAR)
    message(FATAL_ERROR
      "cyber_generate_dynamic: provide TARGET or OUT_VAR")
  endif()

  if(CYBER_DYN_PROTO_ROOT)
    get_filename_component(_proto_root "${CYBER_DYN_PROTO_ROOT}" ABSOLUTE)
  else()
    get_filename_component(_proto_root "${CMAKE_CURRENT_SOURCE_DIR}" ABSOLUTE)
  endif()

  if(CYBER_DYN_OUTPUT_DIR)
    get_filename_component(_output_dir "${CYBER_DYN_OUTPUT_DIR}" ABSOLUTE)
  else()
    get_filename_component(_output_dir
      "${CMAKE_CURRENT_BINARY_DIR}/cyber_dynamic_generated" ABSOLUTE)
  endif()

  get_filename_component(_module_prefix
    "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/../../.." ABSOLUTE)

  set(_protoc_cmd "")
  if(CYBER_DYN_PROTOC)
    set(_protoc_cmd "${CYBER_DYN_PROTOC}")
  elseif(DEFINED CYBER_PROTOC_EXECUTABLE AND NOT "${CYBER_PROTOC_EXECUTABLE}" STREQUAL "")
    set(_protoc_cmd "${CYBER_PROTOC_EXECUTABLE}")
  elseif(TARGET protobuf::protoc)
    set(_protoc_cmd "$<TARGET_FILE:protobuf::protoc>")
  else()
    find_program(_cyber_dynamic_protoc NAMES protoc
      HINTS "${_module_prefix}/bin" "${CMAKE_INSTALL_PREFIX}/bin")
    if(NOT _cyber_dynamic_protoc)
      find_program(_cyber_dynamic_protoc NAMES protoc REQUIRED)
    endif()
    set(_protoc_cmd "${_cyber_dynamic_protoc}")
  endif()

  set(_plugin_cmd "")
  set(_plugin_deps "")
  if(CYBER_DYN_PLUGIN)
    if(TARGET "${CYBER_DYN_PLUGIN}")
      set(_plugin_cmd "$<TARGET_FILE:${CYBER_DYN_PLUGIN}>")
      list(APPEND _plugin_deps "${CYBER_DYN_PLUGIN}")
    else()
      set(_plugin_cmd "${CYBER_DYN_PLUGIN}")
    endif()
  elseif(TARGET protoc-gen-cyber)
    set(_plugin_cmd "$<TARGET_FILE:protoc-gen-cyber>")
    list(APPEND _plugin_deps protoc-gen-cyber)
  elseif(DEFINED CYBER_PROTOC_GEN_CYBER_EXECUTABLE
         AND NOT "${CYBER_PROTOC_GEN_CYBER_EXECUTABLE}" STREQUAL "")
    set(_plugin_cmd "${CYBER_PROTOC_GEN_CYBER_EXECUTABLE}")
  else()
    find_program(_cyber_dynamic_plugin NAMES protoc-gen-cyber
      HINTS "${_module_prefix}/bin" "${CMAKE_INSTALL_PREFIX}/bin")
    if(_cyber_dynamic_plugin)
      set(_plugin_cmd "${_cyber_dynamic_plugin}")
    else()
      message(FATAL_ERROR
        "cyber_generate_dynamic: protoc-gen-cyber is unavailable. "
        "Build the host target protoc-gen-cyber, set "
        "CYBER_PROTOC_GEN_CYBER_EXECUTABLE, or pass PLUGIN.")
    endif()
  endif()

  if(CYBER_DYN_PLUGIN
     AND NOT TARGET "${CYBER_DYN_PLUGIN}"
     AND NOT EXISTS "${CYBER_DYN_PLUGIN}"
     AND NOT "${CYBER_DYN_PLUGIN}" MATCHES "\\$<")
    message(FATAL_ERROR
      "cyber_generate_dynamic: PLUGIN executable not found: ${CYBER_DYN_PLUGIN}")
  endif()
  if(NOT _plugin_cmd MATCHES "\\$<" AND EXISTS "${_plugin_cmd}")
    list(APPEND _plugin_deps "${_plugin_cmd}")
  endif()

  set(_include_args "-I" "${_proto_root}")
  foreach(_inc IN LISTS CYBER_DYN_INCLUDE_DIRS)
    get_filename_component(_inc_abs "${_inc}" ABSOLUTE)
    list(APPEND _include_args "-I" "${_inc_abs}")
  endforeach()

  set(_generated_sources "")
  set(_generated_headers "")
  set(_all_generated "")

  foreach(_proto_arg IN LISTS CYBER_DYN_PROTO)
    if(IS_ABSOLUTE "${_proto_arg}")
      set(_proto_abs "${_proto_arg}")
    elseif(EXISTS "${_proto_root}/${_proto_arg}")
      get_filename_component(_proto_abs "${_proto_root}/${_proto_arg}" ABSOLUTE)
    else()
      get_filename_component(_proto_abs "${_proto_arg}" ABSOLUTE
        BASE_DIR "${CMAKE_CURRENT_SOURCE_DIR}")
    endif()
    if(NOT EXISTS "${_proto_abs}")
      message(FATAL_ERROR
        "cyber_generate_dynamic: proto file not found: ${_proto_arg}")
    endif()

    file(RELATIVE_PATH _rel_proto "${_proto_root}" "${_proto_abs}")
    if(_rel_proto MATCHES "^\\.\\." OR IS_ABSOLUTE "${_rel_proto}")
      message(FATAL_ERROR
        "cyber_generate_dynamic: proto '${_proto_abs}' must reside under "
        "PROTO_ROOT '${_proto_root}'")
    endif()
    if(NOT _rel_proto MATCHES "\\.proto$")
      message(FATAL_ERROR
        "cyber_generate_dynamic: expected a .proto file: ${_proto_abs}")
    endif()
    string(REGEX REPLACE "\\.proto$" "" _rel_stem "${_rel_proto}")

    set(_gen_cc "${_output_dir}/${_rel_stem}.pb.cc")
    set(_gen_h "${_output_dir}/${_rel_stem}.pb.h")
    set(_gen_cyber_h "${_output_dir}/${_rel_stem}.cyber.h")
    set(_depfile "${_output_dir}/${_rel_stem}.cyber.d")
    get_filename_component(_out_subdir "${_gen_cc}" DIRECTORY)
    file(MAKE_DIRECTORY "${_out_subdir}")

    add_custom_command(
      OUTPUT "${_gen_cc}" "${_gen_h}" "${_gen_cyber_h}"
      COMMAND "${CMAKE_COMMAND}" -E make_directory "${_out_subdir}"
      COMMAND "${_protoc_cmd}"
              ${_include_args}
              "--cpp_out=${_output_dir}"
              "--plugin=protoc-gen-cyber=${_plugin_cmd}"
              "--cyber_out=${_output_dir}"
              "--dependency_out=${_depfile}"
              "${_proto_abs}"
      DEPENDS "${_proto_abs}" ${_plugin_deps} ${CYBER_DYN_DEPENDS}
      DEPFILE "${_depfile}"
      COMMENT "Generating dynamic POD sources for ${_rel_proto}"
      VERBATIM
    )

    list(APPEND _generated_sources "${_gen_cc}")
    list(APPEND _generated_headers "${_gen_h}" "${_gen_cyber_h}")
    list(APPEND _all_generated "${_gen_cc}" "${_gen_h}" "${_gen_cyber_h}")
  endforeach()

  if(CYBER_DYN_TARGET)
    if(TARGET "${CYBER_DYN_TARGET}")
      target_sources("${CYBER_DYN_TARGET}" PRIVATE
        ${_generated_sources} ${_generated_headers})
    else()
      if(CYBER_DYN_TARGET_TYPE)
        add_library("${CYBER_DYN_TARGET}" ${CYBER_DYN_TARGET_TYPE}
          ${_generated_sources} ${_generated_headers})
      else()
        add_library("${CYBER_DYN_TARGET}" STATIC
          ${_generated_sources} ${_generated_headers})
      endif()
    endif()

    target_include_directories("${CYBER_DYN_TARGET}" PUBLIC
      "$<BUILD_INTERFACE:${_output_dir}>"
    )
    foreach(_inc IN LISTS CYBER_DYN_INCLUDE_DIRS)
      get_filename_component(_inc_abs "${_inc}" ABSOLUTE)
      target_include_directories("${CYBER_DYN_TARGET}" PUBLIC
        "$<BUILD_INTERFACE:${_inc_abs}>"
      )
    endforeach()
    target_compile_features("${CYBER_DYN_TARGET}" PUBLIC cxx_std_20)
    if(TARGET protobuf::libprotobuf)
      target_link_libraries("${CYBER_DYN_TARGET}" PUBLIC protobuf::libprotobuf)
    elseif(DEFINED Protobuf_LIBRARIES AND Protobuf_LIBRARIES)
      target_link_libraries("${CYBER_DYN_TARGET}" PUBLIC ${Protobuf_LIBRARIES})
    endif()
  endif()

  if(CYBER_DYN_OUT_VAR)
    set(${CYBER_DYN_OUT_VAR} "${_all_generated}" PARENT_SCOPE)
  endif()
endfunction()
