#!/usr/bin/env bash
# SVG -> PNG（用 LibreOffice 渲染，3 倍像素）
set -euo pipefail
cd "$(dirname "$0")"
rm -f *.png
timeout 300 soffice -env:UserInstallation=file:///tmp/lo_profile --headless \
  --convert-to png --outdir . fig-*.svg >/tmp/fig_png.log 2>&1 || true
ls -l *.png
