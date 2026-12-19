#!/usr/bin/env bash
# Exercise both a clean install and a downgrade in disposable offline containers.
# The packages, dependencies and matching benchmark must be for the same distro.
set -euo pipefail
if [ "$#" -ne 4 ]; then
  echo "usage: $0 previous.deb candidate.deb runtime-deb-dir mixed-benchmark" >&2
  exit 2
fi
tests=$(cd "$(dirname "$0")" && pwd)
old=$(realpath -e "$1")
new=$(realpath -e "$2")
deps=$(realpath -e "$3")
bench=$(realpath -e "$4")
test -d "$deps" && test -x "$bench" || exit 2
test "$(dpkg-deb -f "$old" Package)" = cyber
test "$(dpkg-deb -f "$new" Package)" = cyber
before=$(dpkg-deb -f "$old" Version)
after=$(dpkg-deb -f "$new" Version)
dpkg --compare-versions "$before" lt "$after"

for scenario in clean upgrade; do
  echo "Testing $scenario with $before and $after"
  docker run --rm --pull=never --network=none --shm-size=768m -i \
    -v "$old:/old.deb:ro" -v "$new:/new.deb:ro" -v "$deps:/cache:ro" \
    -v "$tests/verify_package.py:/verify.py:ro" \
    -v "$tests/mixed_benchmark.py:/pair.py:ro" -v "$bench:/bench:ro" \
    "${CYBER_TEST_IMAGE:-ubuntu:22.04}" bash -seu -- "$scenario" "$before" "$after" <<'CONTAINER'
export DEBIAN_FRONTEND=noninteractive
installed() {
  actual=$(dpkg-query -W -f='${Version}' cyber)
  echo "Installed $actual"
  test "$actual" = "$1"
  cyber_v11_ctl --help >/dev/null
}
check_candidate() {
  installed "$1"
  su -s /bin/sh nobody -c 'python3 -B /verify.py /usr'
  # Verify delivery and sequence accounting. Check deadlines separately.
  CYBER_PATH=/usr/share python3 -B /pair.py --exe /bench \
    --iox /usr/lib/cyber/plugins/libcyber_transport_iceoryx2.so \
    --zenoh /usr/lib/cyber/plugins/libcyber_transport_zenoh.so \
    --seconds 1 --overrun catch-up --max-ctrl-late 1000
}
if [ "$1" = clean ]; then
  apt-get --no-install-recommends -y install /cache/*.deb /new.deb
else
  apt-get --no-install-recommends -y install /cache/*.deb /old.deb
  installed "$2"
  dpkg -i /new.deb
  check_candidate "$3"
  dpkg -i /old.deb
  installed "$2"
  dpkg -i /new.deb
fi
check_candidate "$3"
test -z "$(dpkg --audit)"
echo "$1 passed"
CONTAINER
done
