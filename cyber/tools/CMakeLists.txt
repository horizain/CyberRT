project(tools VERSION 11.0.0)

find_package(Curses REQUIRED)
find_package(Threads REQUIRED)

file(RELATIVE_PATH _cyber_tools_rel_libdir "${CMAKE_INSTALL_FULL_BINDIR}" "${CMAKE_INSTALL_FULL_LIBDIR}")

# cyber monitor (V11 zero-DDS lazy-subscribing TUI)
add_executable(cyber_monitor
  cyber_monitor/monitor_tui.cc
  cyber_monitor/main.cc
)
target_include_directories(cyber_monitor PRIVATE ${CURSES_INCLUDE_DIRS})
target_link_libraries(cyber_monitor
  Threads::Threads
  ${CURSES_LIBRARIES}
  ${TARGET_NAME}
)
set_target_properties(cyber_monitor PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin/cyber/tools/cyber_monitor/"
  INSTALL_RPATH "$ORIGIN/${_cyber_tools_rel_libdir}:$ORIGIN/${_cyber_tools_rel_libdir}/cyber/plugins"
  INSTALL_RPATH_USE_LINK_PATH TRUE
)

# cyber_recorder
add_executable(cyber_recorder
  cyber_recorder/main.cc
  cyber_recorder/info.cc
  cyber_recorder/recorder.cc
  cyber_recorder/recoverer.cc
  cyber_recorder/spliter.cc
  cyber_recorder/player/play_task.cc
  cyber_recorder/player/play_task_buffer.cc
  cyber_recorder/player/play_task_consumer.cc
  cyber_recorder/player/play_task_producer.cc
  cyber_recorder/player/player.cc
)
target_link_libraries(cyber_recorder
 ${TARGET_NAME}
)
set_target_properties(cyber_recorder PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin/cyber/tools/cyber_recorder/"
  INSTALL_RPATH "$ORIGIN/${_cyber_tools_rel_libdir}:$ORIGIN/${_cyber_tools_rel_libdir}/cyber/plugins"
  INSTALL_RPATH_USE_LINK_PATH TRUE
)

# cyber_launch (pure stdlib Python)
file(COPY
  cyber_launch/cyber_launch.py
  DESTINATION ${CMAKE_BINARY_DIR}/bin/cyber/tools/cyber_launch/
)
file(RENAME ${CMAKE_BINARY_DIR}/bin/cyber/tools/cyber_launch/cyber_launch.py ${CMAKE_BINARY_DIR}/bin/cyber/tools/cyber_launch/cyber_launch)

# Legacy Python-binding tools (only staged when CYBER_BUILD_PYTHON=ON)
if(CYBER_BUILD_PYTHON)
  file(COPY
    cyber_channel/cyber_channel.py
    DESTINATION ${CMAKE_BINARY_DIR}/bin/cyber/tools/cyber_channel/
  )
  file(COPY
    cyber_node/cyber_node.py
    DESTINATION ${CMAKE_BINARY_DIR}/bin/cyber/tools/cyber_node/
  )
  file(COPY
    cyber_service/cyber_service.py
    DESTINATION ${CMAKE_BINARY_DIR}/bin/cyber/tools/cyber_service/
  )
  file(RENAME ${CMAKE_BINARY_DIR}/bin/cyber/tools/cyber_channel/cyber_channel.py ${CMAKE_BINARY_DIR}/bin/cyber/tools/cyber_channel/cyber_channel)
  file(RENAME ${CMAKE_BINARY_DIR}/bin/cyber/tools/cyber_node/cyber_node.py ${CMAKE_BINARY_DIR}/bin/cyber/tools/cyber_node/cyber_node)
  file(RENAME ${CMAKE_BINARY_DIR}/bin/cyber/tools/cyber_service/cyber_service.py ${CMAKE_BINARY_DIR}/bin/cyber/tools/cyber_service/cyber_service)
endif()

file(COPY
  cyber_tools_auto_complete.bash
  DESTINATION ${CMAKE_BINARY_DIR}
)

install(TARGETS cyber_monitor cyber_recorder
  RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
)
install(PROGRAMS cyber_launch/cyber_launch.py
        DESTINATION ${CMAKE_INSTALL_BINDIR} RENAME cyber_launch)
if(CYBER_BUILD_PYTHON)
  install(PROGRAMS
    ${CMAKE_BINARY_DIR}/bin/cyber/tools/cyber_channel/cyber_channel
    ${CMAKE_BINARY_DIR}/bin/cyber/tools/cyber_node/cyber_node
    ${CMAKE_BINARY_DIR}/bin/cyber/tools/cyber_service/cyber_service
    DESTINATION ${CMAKE_INSTALL_BINDIR}
  )
endif()
install(FILES
  ${CMAKE_BINARY_DIR}/cyber_tools_auto_complete.bash
  PERMISSIONS OWNER_READ OWNER_WRITE OWNER_EXECUTE GROUP_READ GROUP_EXECUTE WORLD_READ WORLD_EXECUTE
  DESTINATION .
)

if(CYBER_BUILD_TESTS)
  enable_testing()
endif()
add_subdirectory(cyber_timesync)
