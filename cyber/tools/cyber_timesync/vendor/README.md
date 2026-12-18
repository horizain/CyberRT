# Chrony 4.9

The unmodified [upstream source distribution](https://chrony-project.org/releases/chrony-4.9.tar.gz) is included for offline Linux builds. SHA-256 is checked in [chrony.cmake](../chrony.cmake).

Chrony runs as two separate executables. The archive contains the upstream notices and GNU GPL version 2 license in COPYING. The bundled installer also ships the source archive, license and build recipe. Configure with `-DCYBER_BUNDLE_CHRONY=OFF` to use the host tools instead.
