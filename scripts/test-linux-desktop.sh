#!/usr/bin/env bash
# Run both desktop backends without accessing the current user's clipboard.
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ $# != 0 && $# != 2 ]]; then
  echo "Usage: $0 [peertty console.test]" >&2
  exit 2
fi
for tool in Xvfb xvfb-run xauth xclip sway wl-paste python3 ssh; do
  command -v "$tool" >/dev/null || { echo "Missing desktop test dependency: $tool" >&2; exit 1; }
done

work=$(mktemp -d)
sway_pid=
cleanup() {
  if [[ -n $sway_pid ]]; then
    kill "$sway_pid" 2>/dev/null || true
    wait "$sway_pid" 2>/dev/null || true
  fi
  rm -rf -- "$work"
}
trap cleanup EXIT
if [[ $# == 2 ]]; then
  peertty=$(realpath "$1")
  suite=$(realpath "$2")
else
  peertty="$work/peertty"
  suite="$work/console.test"
  go build -trimpath -o "$peertty" ./cmd/peertty
  go test -c -o "$suite" ./internal/console
fi
test_name=TestReceiptCopiesToIsolatedDesktopWithoutHelpers
"$suite" -test.list "^$test_name$" | grep -Fxq "$test_name"

unset DISPLAY WAYLAND_DISPLAY WAYLAND_SOCKET SWAYSOCK
export XDG_RUNTIME_DIR="$work/runtime"
mkdir -m 700 "$XDG_RUNTIME_DIR"
printf 'xwayland disable\nseat seat0 fallback true\n' > "$work/sway.conf"
WLR_BACKENDS=headless WLR_RENDERER=pixman WLR_LIBINPUT_NO_DEVICES=1 \
  sway -c "$work/sway.conf" >"$work/sway.log" 2>&1 &
sway_pid=$!
wayland=
for ((attempt=0; attempt<100; attempt++)); do
  for socket in "$XDG_RUNTIME_DIR"/wayland-*; do
    if [[ -S $socket ]]; then
      wayland=${socket##*/}
      break 2
    fi
  done
  kill -0 "$sway_pid" 2>/dev/null || break
  sleep 0.1
done
if [[ -z $wayland ]]; then
  echo "Sway did not create a private Wayland display" >&2
  cat "$work/sway.log" >&2
  exit 1
fi
export PEERTTY_REQUIRE_DESKTOP_TESTS=1 PEERTTY_TEST_WAYLAND_DISPLAY="$wayland"
xvfb-run -a -e /dev/stderr -s '-screen 0 800x600x24 -nolisten tcp' bash -eu -c '
  export PEERTTY_TEST_X11_DISPLAY="$DISPLAY"
  failed=0
  "$1" -test.v -test.count=1 -test.timeout=60s -test.run "^$2$" || failed=1
  python3 -I scripts/test-desktop-menu.py "$3" X11 || failed=1
  env -u DISPLAY WAYLAND_DISPLAY="$PEERTTY_TEST_WAYLAND_DISPLAY" python3 -I scripts/test-desktop-menu.py "$3" Wayland || failed=1
  exit "$failed"
' desktop "$suite" "$test_name" "$peertty"
