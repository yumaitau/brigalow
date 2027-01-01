#!/usr/bin/env bash
set -euo pipefail
mkdir -p out
browser=()
if [[ -n "${BROWSER_BIN:-}" ]]; then
  browser+=("--browser-executable=$BROWSER_BIN")
fi
remotion still index.tsx Cover out/cover.png "${browser[@]}"
remotion render index.tsx Brigalow out/picture.mp4 --codec=h264 --pixel-format=yuv420p \
  --crf=20 --image-format=png --muted --concurrency="${JOBS:-6}" "${browser[@]}"

# The finished film already contains the edited and credited 49.6-second mix. Set SOUND to use another file.
ffmpeg -loglevel error -y -i out/picture.mp4 -i "${SOUND:-../brigalow.mp4}" -map 0:v:0 -map 1:a:0 \
  -c copy -movflags +faststart -metadata title="Brigalow | Who approved it?" \
  -metadata comment="Music: The Eye Trap - Rap-Trap Instrumental Beat by Sebastián Lorca Díez (BASE RAP), edited. https://archive.org/details/THEEYETRAPRAPTRAPINSTRUMENTALBEAT — CC BY 3.0 https://creativecommons.org/licenses/by/3.0/" \
  out/brigalow.mp4
ffmpeg -loglevel error -xerror -i out/brigalow.mp4 -f null -
