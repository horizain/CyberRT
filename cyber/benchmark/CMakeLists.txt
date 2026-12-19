project(cyber_benchmark VERSION 11.0.0)

add_executable(cyber_v11_bench cyber_v11_bench.cc)
target_link_libraries(cyber_v11_bench
  PRIVATE
    ${TARGET_NAME}
    ${CYBER_JSON_TARGET}
    Threads::Threads
)
set_target_properties(cyber_v11_bench PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin/cyber/benchmark"
)

add_executable(cyber_mixed_isolation_bench mixed_isolation_bench.cc)
target_link_libraries(cyber_mixed_isolation_bench
  PRIVATE
    ${TARGET_NAME}
    ${CYBER_JSON_TARGET}
    Threads::Threads
)
set_target_properties(cyber_mixed_isolation_bench PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin/cyber/benchmark"
)

add_executable(cyber_ros2_zenoh_bridge_bench
  ros2_zenoh_bridge_bench.cc
)
target_link_libraries(cyber_ros2_zenoh_bridge_bench PRIVATE
  cyber::core
  Threads::Threads
)
set_target_properties(cyber_ros2_zenoh_bridge_bench PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin/cyber/benchmark"
)

add_executable(cyber_pod_vs_protobuf_bench
  pod_vs_protobuf_bench.cc
)
target_link_libraries(cyber_pod_vs_protobuf_bench PRIVATE
  cyber::core
  Threads::Threads
)
set_target_properties(cyber_pod_vs_protobuf_bench PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin/cyber/benchmark"
)
