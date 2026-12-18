# Chrony runs in its own processes. No GPL code is linked into libcyber.
include(ExternalProject)
find_program(CHRONY_MAKE NAMES gmake make REQUIRED)
set(_archive "${CMAKE_CURRENT_LIST_DIR}/vendor/chrony-4.9.tar.gz")
set(_cc "${CMAKE_C_COMPILER}")
if(CMAKE_SYSROOT)
  string(APPEND _cc " --sysroot=${CMAKE_SYSROOT}")
endif()
if(CMAKE_C_COMPILER_TARGET)
  string(APPEND _cc " --target=${CMAKE_C_COMPILER_TARGET}")
endif()
if(POLICY CMP0135)
  cmake_policy(SET CMP0135 NEW)
endif()
ExternalProject_Add(cyber_chrony
  URL "${_archive}"
  URL_HASH SHA256=4924c6f530105bcd5b9e9e33c48a2ae1bfd889222c8480bc41601110efc864d0
  BUILD_IN_SOURCE TRUE
  CONFIGURE_COMMAND ${CMAKE_COMMAND} -E env "CC=${_cc}" "CFLAGS=${CMAKE_C_FLAGS}"
    <SOURCE_DIR>/configure --host-system=${CMAKE_SYSTEM_NAME}
    --host-machine=${CMAKE_SYSTEM_PROCESSOR} --disable-readline
    --disable-sechash --disable-nts --without-libcap --without-seccomp
    --disable-pps --disable-rtc
  BUILD_COMMAND "${CHRONY_MAKE}" chronyd chronyc
  INSTALL_COMMAND ${CMAKE_COMMAND} -E make_directory ${CMAKE_BINARY_DIR}/libexec/cyber
    COMMAND ${CMAKE_COMMAND} -E copy <SOURCE_DIR>/chronyd <SOURCE_DIR>/chronyc
            ${CMAKE_BINARY_DIR}/libexec/cyber
)
ExternalProject_Get_Property(cyber_chrony SOURCE_DIR)
install(PROGRAMS ${CMAKE_BINARY_DIR}/libexec/cyber/chronyd
                 ${CMAKE_BINARY_DIR}/libexec/cyber/chronyc DESTINATION libexec/cyber)
install(FILES "${_archive}" "${SOURCE_DIR}/COPYING" "${CMAKE_CURRENT_LIST_DIR}/chrony.cmake"
        DESTINATION share/cyber/chrony)

# Build only the hardware PTP client and read-only management client. Keep
# linuxptp in the same private prefix as Chrony. No system units are installed.
set(_ptp_archive "${CMAKE_CURRENT_LIST_DIR}/vendor/linuxptp-4.4.tar.gz")
# Probe target headers, not the build host's /usr/include or optional crypto
# libraries. linuxptp provides compatibility definitions for older kernels.
include(CheckCSourceCompiles)
set(_ptp_defs "-D_GNU_SOURCE -DHAVE_CLOCK_ADJTIME -DHAVE_POSIX_SPAWN")
foreach(_test IN ITEMS ONESTEP_SYNC ONESTEP_P2P VCLOCKS)
  set(_symbol "HWTSTAMP_TX_${_test}")
  if(_test STREQUAL "VCLOCKS")
    set(_symbol SOF_TIMESTAMPING_BIND_PHC)
  endif()
  check_c_source_compiles("#include <linux/net_tstamp.h>
    int main(void) { return ${_symbol}; }" CYBER_PTP_${_test})
  if(CYBER_PTP_${_test})
    string(APPEND _ptp_defs " -DHAVE_${_test}")
  endif()
endforeach()
ExternalProject_Add(cyber_linuxptp
  URL "${_ptp_archive}"
  URL_HASH SHA256=61757bc0a58d789b8fcbdddf56c88a0230597184a70dcb2ac05b4c6b619f7d5c
  BUILD_IN_SOURCE TRUE
  CONFIGURE_COMMAND ""
  BUILD_COMMAND "${CHRONY_MAKE}" "CC=${_cc}" "EXTRA_CFLAGS=${CMAKE_C_FLAGS}"
    "incdefs=${_ptp_defs}" ptp4l pmc
  INSTALL_COMMAND ${CMAKE_COMMAND} -E make_directory ${CMAKE_BINARY_DIR}/libexec/cyber
    COMMAND ${CMAKE_COMMAND} -E copy <SOURCE_DIR>/ptp4l <SOURCE_DIR>/pmc
            ${CMAKE_BINARY_DIR}/libexec/cyber
)
ExternalProject_Get_Property(cyber_linuxptp SOURCE_DIR)
install(PROGRAMS ${CMAKE_BINARY_DIR}/libexec/cyber/ptp4l
                 ${CMAKE_BINARY_DIR}/libexec/cyber/pmc DESTINATION libexec/cyber)
install(FILES "${_ptp_archive}" "${SOURCE_DIR}/COPYING" "${CMAKE_CURRENT_LIST_DIR}/chrony.cmake"
        DESTINATION share/cyber/linuxptp)
