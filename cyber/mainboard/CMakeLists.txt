project(mainboard VERSION 1.0.0)

add_executable(mainboard
  mainboard.cc
  module_argument.cc
  module_controller.cc
)

target_link_libraries(mainboard
    ${TARGET_NAME}
    pthread
)

file(RELATIVE_PATH _cyber_mainboard_rel_libdir "${CMAKE_INSTALL_FULL_BINDIR}" "${CMAKE_INSTALL_FULL_LIBDIR}")
set_target_properties(mainboard PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin/cyber/mainboard
    INSTALL_RPATH "$ORIGIN/${_cyber_mainboard_rel_libdir}:$ORIGIN/${_cyber_mainboard_rel_libdir}/cyber/plugins"
    INSTALL_RPATH_USE_LINK_PATH TRUE
)

install(TARGETS mainboard
  LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
  ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
  RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
)
