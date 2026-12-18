option(CYBER_BUNDLE_CHRONY "Build offline Chrony and linuxptp tools for cyber_timesync" ON)
if(CYBER_BUNDLE_CHRONY)
  include(chrony.cmake)
endif()

configure_file(cyber_ptp.py ${CMAKE_BINARY_DIR}/libexec/cyber/cyber_ptp.py COPYONLY)
install(FILES cyber_ptp.py DESTINATION libexec/cyber)
configure_file(cyber_timesync.py ${CMAKE_BINARY_DIR}/bin/cyber_timesync COPYONLY)
install(PROGRAMS cyber_timesync.py DESTINATION ${CMAKE_INSTALL_BINDIR} RENAME cyber_timesync)

add_executable(cyber_time_status status.cc)
target_link_libraries(cyber_time_status PRIVATE cyber::cyber)
set_target_properties(cyber_time_status PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
  INSTALL_RPATH "$ORIGIN/${_cyber_tools_rel_libdir}")
install(TARGETS cyber_time_status RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})

if(CYBER_BUILD_TESTS)
  find_package(GTest REQUIRED)
  add_executable(cyber_time_sync_test ../../time/time_sync_test.cc)
  target_link_libraries(cyber_time_sync_test PRIVATE cyber::cyber GTest::gtest_main)
  add_test(NAME cyber_time_sync_test COMMAND cyber_time_sync_test)
  if(NOT CMAKE_CROSSCOMPILING AND CYBER_BUNDLE_CHRONY)
    find_package(Python3 COMPONENTS Interpreter REQUIRED)
    add_test(NAME cyber_chrony_test COMMAND ${Python3_EXECUTABLE} -B
      ${CMAKE_CURRENT_SOURCE_DIR}/test_chrony.py ${CMAKE_BINARY_DIR}/bin)
    set_tests_properties(cyber_chrony_test PROPERTIES TIMEOUT 60)
    add_test(NAME cyber_ptp_test COMMAND ${Python3_EXECUTABLE} -B
      ${CMAKE_CURRENT_SOURCE_DIR}/test_ptp.py ${CMAKE_BINARY_DIR}/bin)
    set_tests_properties(cyber_ptp_test PROPERTIES TIMEOUT 60)
  endif()
endif()
