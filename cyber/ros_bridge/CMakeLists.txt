project(ros_bridge VERSION 11.0.0 LANGUAGES CXX)

# Explicit ROS 2 Jazzy/Humble dependency discovery (fail-fast when
# -DCYBER_BUILD_ROS_BRIDGE=ON instead of silent empty stub).
find_package(rclcpp REQUIRED)
find_package(std_msgs REQUIRED)
find_package(geometry_msgs REQUIRED)
find_package(sensor_msgs REQUIRED)
find_package(nav_msgs REQUIRED)
find_package(tf2_msgs REQUIRED)

# Optional PROJ for legacy GNSS/UTM converters
find_package(PROJ QUIET)

if(NOT CYBER_PROTOC_EXECUTABLE)
  find_program(CYBER_PROTOC_EXECUTABLE NAMES protoc REQUIRED)
endif()

# Pure C++20 Jazzy converter header library
add_library(cyber_ros2_jazzy_converters INTERFACE)
target_include_directories(cyber_ros2_jazzy_converters INTERFACE
  ${CMAKE_CURRENT_SOURCE_DIR}
  ${CMAKE_SOURCE_DIR}
)
target_compile_definitions(cyber_ros2_jazzy_converters INTERFACE
  CYBER_HAS_ROS2_JAZZY=1
)
target_link_libraries(cyber_ros2_jazzy_converters INTERFACE
  cyber::core
  rclcpp::rclcpp
  ${std_msgs_TARGETS}
  ${geometry_msgs_TARGETS}
  ${sensor_msgs_TARGETS}
  ${nav_msgs_TARGETS}
  ${tf2_msgs_TARGETS}
)

# Generate ros_bridge proto headers if protoc is available
set(ROS_BRIDGE_PROTO_GEN_DIR "${CMAKE_CURRENT_BINARY_DIR}/generated")
file(MAKE_DIRECTORY "${ROS_BRIDGE_PROTO_GEN_DIR}")
file(GLOB ROS_BRIDGE_PROTOS "${CMAKE_CURRENT_SOURCE_DIR}/proto/*.proto")
set(ROS_BRIDGE_PROTO_SRCS)
foreach(PROTO_FILE ${ROS_BRIDGE_PROTOS})
  get_filename_component(PROTO_NAME "${PROTO_FILE}" NAME_WE)
  set(PB_CC "${ROS_BRIDGE_PROTO_GEN_DIR}/cyber/ros_bridge/proto/${PROTO_NAME}.pb.cc")
  set(PB_H  "${ROS_BRIDGE_PROTO_GEN_DIR}/cyber/ros_bridge/proto/${PROTO_NAME}.pb.h")
  add_custom_command(
    OUTPUT "${PB_CC}" "${PB_H}"
    COMMAND "${CYBER_PROTOC_EXECUTABLE}"
      "--cpp_out=${ROS_BRIDGE_PROTO_GEN_DIR}"
      "-I${CMAKE_SOURCE_DIR}"
      "${PROTO_FILE}"
    DEPENDS "${PROTO_FILE}"
    COMMENT "Generating ROS 2 bridge proto ${PROTO_NAME}"
    VERBATIM
  )
  list(APPEND ROS_BRIDGE_PROTO_SRCS "${PB_CC}" "${PB_H}")
endforeach()

add_executable(ros_bridge
  ros_bridge.cc
  common/bridge_argument.cc
  common/ros_bridge_gflags.cc
  ${ROS_BRIDGE_PROTO_SRCS}
)

target_include_directories(ros_bridge PRIVATE
  ${ROS_BRIDGE_PROTO_GEN_DIR}
  ${CMAKE_SOURCE_DIR}
)

target_link_libraries(ros_bridge PRIVATE
  cyber::core
  cyber_ros2_jazzy_converters
  PkgConfig::Gflags
  rclcpp::rclcpp
  ${std_msgs_TARGETS}
  ${geometry_msgs_TARGETS}
  ${sensor_msgs_TARGETS}
  ${nav_msgs_TARGETS}
  ${tf2_msgs_TARGETS}
  Threads::Threads
)

if(PROJ_FOUND)
  target_include_directories(ros_bridge PRIVATE ${PROJ_INCLUDE_DIRS})
  target_link_libraries(ros_bridge PRIVATE ${PROJ_LIBRARIES})
endif()

set_target_properties(ros_bridge PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin/cyber/ros_bridge
)
