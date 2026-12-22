project(examples VERSION 11.0.0)

add_executable(cyber_example_talker talker.cc)
target_link_libraries(cyber_example_talker
    ${TARGET_NAME}
    Threads::Threads
)

add_executable(cyber_example_listener listener.cc)
target_link_libraries(cyber_example_listener
    ${TARGET_NAME}
    Threads::Threads
)

add_executable(cyber_example_paramserver paramserver.cc)
target_link_libraries(cyber_example_paramserver
    ${TARGET_NAME}
)

add_executable(cyber_example_record record.cc)
target_link_libraries(cyber_example_record
    ${TARGET_NAME}
)

add_executable(cyber_example_service service.cc)
target_link_libraries(cyber_example_service
    ${TARGET_NAME}
)

add_subdirectory(common_component_example)
add_subdirectory(timer_component_example)
