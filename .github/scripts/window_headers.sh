#!/usr/bin/env bash
#
# Installs the C headers the window needs on a Linux runner (ADR124 (f)). The
# window's program imports the toolkit's desktop driver, which compiles the GLFW
# library in C for both X11 and Wayland, and a runner with a C compiler builds
# it with cgo - go vet, the tests, the coverage gate and every analyser that
# loads the same packages. Measured in ubuntu:26.04 one package at a time: with
# the first two alone the build stops at wayland-client-core.h, with three at
# xkbcommon/xkbcommon.h.
#
# THE DOWNLOAD HAS A TIME LIMIT, and a second server when it is over. Seventeen
# megabytes take two seconds from the mirror GitHub's images name first. On
# 2026-12-24 one runner got them at 80 kB a second, and its job stood for three
# and a half minutes. apt waits for a slow server as long as it sends anything,
# so nothing but a limit of our own moves it to the next one.
#
# Downloaded under the limit and installed without one: an installation stopped
# halfway leaves packages apt refuses to go on from.
set -euo pipefail

packages=(libgl1-mesa-dev xorg-dev libwayland-dev libxkbcommon-dev)
mirrors=/etc/apt/apt-mirrors.txt

download() {
  local seconds="$1"
  sudo timeout "$seconds" apt-get update &&
    sudo timeout "$seconds" apt-get install -y --no-install-recommends --download-only "${packages[@]}"
}

if ! download 45; then
  echo "::notice::The first mirror was too slow or did not answer, so the headers come from the next one."
  if [ -f "$mirrors" ]; then
    sudo sed -i '/azure\.archive\.ubuntu\.com/d' "$mirrors"
  fi
  download 600
fi
sudo apt-get install -y --no-install-recommends "${packages[@]}"
