# Chrony 4.9

The unmodified [upstream source distribution](https://chrony-project.org/releases/chrony-4.9.tar.gz) is included for offline Linux builds. SHA-256 is checked in [chrony.cmake](../chrony.cmake).

Chrony runs as two separate executables. The archive contains the upstream notices and GNU GPL version 2 license in COPYING. The bundled installer also ships the source archive, license and build recipe. Configure with `-DCYBER_BUNDLE_CHRONY=OFF` to use the host tools instead.

# linuxptp 4.4

The unmodified [linuxptp 4.4 upstream tarball from the Debian archive](https://deb.debian.org/debian/pool/main/l/linuxptp/linuxptp_4.4.orig.tar.gz)
matches the SHA-256 in the [source package descriptor](https://deb.debian.org/debian/pool/main/l/linuxptp/linuxptp_4.4-1.dsc).
Only ptp4l and pmc are built. The source, GPL COPYING file and build recipe
are installed under share/cyber/linuxptp. No system service is installed.
