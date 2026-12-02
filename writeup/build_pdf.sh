#!/usr/bin/env bash
# 生成实验报告 PDF：markdown -> LaTeX -> xelatex（两遍）
set -euo pipefail
cd "$(dirname "$0")"
OUT="${1:-../../俞乐楠_202628013229090_ex2A_report.pdf}"

command -v pandoc >/dev/null || { echo "需要 pandoc"; exit 1; }
command -v xelatex >/dev/null || { echo "需要 xelatex（MacTeX/TeX Live）"; exit 1; }

pandoc writeup.md -s -o report.tex -H preamble.tex --highlight-style=tango \
  -V CJKmainfont="PingFang SC" -V mainfont="PingFang SC" \
  -V geometry:a4paper \
  -V geometry:margin=2cm -V geometry:footskip=0.9cm \
  -V fontsize=10pt -V colorlinks=true

# pandoc 生成的是 LaTeX 原生 verbatim（不会自动折行），换成 fvextra 的 Verbatim
python3 - <<'PY'
import pathlib
p = pathlib.Path("report.tex")
s = p.read_text()
s = s.replace("\\begin{verbatim}", "\\begin{Verbatim}").replace("\\end{verbatim}", "\\end{Verbatim}")
import re
# pandoc 给图片加了 height=\textheight，会和 width 冲突导致尺寸/溢出问题，去掉
s = re.sub(r",height=\\textheight", "", s)
p.write_text(s)
PY

xelatex -interaction=nonstopmode -halt-on-error report.tex >/tmp/xelatex1.log 2>&1 || {
  echo "第一次 xelatex 失败，见 /tmp/xelatex1.log"; tail -20 /tmp/xelatex1.log; exit 1; }
xelatex -interaction=nonstopmode -halt-on-error report.tex >/tmp/xelatex2.log 2>&1 || {
  echo "第二次 xelatex 失败，见 /tmp/xelatex2.log"; tail -20 /tmp/xelatex2.log; exit 1; }

cp report.pdf "$OUT"
rm -f report.aux report.log report.out report.tex report.pdf
echo "PDF: $OUT"
python3 -c "import subprocess;print(subprocess.run(['pdfinfo','$OUT'],capture_output=True,text=True).stdout.split('Pages:')[1].split()[0] + ' 页')" 2>/dev/null || true
