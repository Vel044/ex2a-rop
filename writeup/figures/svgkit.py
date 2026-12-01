# -*- coding: utf-8 -*-
"""画图小工具：所有图都是 900 宽的 SVG，导出时用 3 倍像素保证清晰。"""
S = 3  # 导出倍率


def esc(t):
    return (str(t).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))


class Fig:
    def __init__(self, w, h):
        self.w, self.h = w, h
        self.parts = []

    def rect(self, x, y, w, h, fill="#eef3fa", stroke="#3b6ea5", rx=6, sw=1.4, dash=None):
        d = f' stroke-dasharray="{dash}"' if dash else ""
        self.parts.append(
            f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{rx}" fill="{fill}" '
            f'stroke="{stroke}" stroke-width="{sw}"{d}/>'
        )

    def text(self, x, y, s, size=14, fill="#1b1b1b", anchor="middle", mono=False, weight="normal"):
        fam = "Menlo, DejaVu Sans Mono, monospace" if mono else "PingFang SC, Helvetica, sans-serif"
        self.parts.append(
            f'<text x="{x}" y="{y}" font-family="{fam}" font-size="{size}" fill="{fill}" '
            f'text-anchor="{anchor}" font-weight="{weight}">{esc(s)}</text>'
        )

    def lines(self, x, y, rows, size=14, lh=None, fill="#1b1b1b", mono=False,
              weight="normal", anchor="start"):
        lh = lh or size + 4
        for i, s in enumerate(rows):
            self.text(x, y + i * lh, s, size=size, fill=fill, mono=mono,
                      weight=weight, anchor=anchor)

    def arrow(self, x1, y1, x2, y2, color="#c0392b", sw=1.6, dash=None, head=7):
        d = f' stroke-dasharray="{dash}"' if dash else ""
        import math

        ang = math.atan2(y2 - y1, x2 - x1)
        hx, hy = x2 - head * math.cos(ang), y2 - head * math.sin(ang)
        mk = "arwg" if color.startswith("#8") or color.startswith("#7") else "arw"
        self.parts.append(
            f'<line x1="{x1:.1f}" y1="{y1:.1f}" x2="{hx:.1f}" y2="{hy:.1f}" stroke="{color}" '
            f'stroke-width="{sw}"{d} marker-end="url(#{mk})"/>'
        )

    def line(self, x1, y1, x2, y2, color="#8a8a8a", sw=1.2, dash=None):
        d = f' stroke-dasharray="{dash}"' if dash else ""
        self.parts.append(
            f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{color}" stroke-width="{sw}"{d}/>'
        )

    def path(self, d, color="#c0392b", sw=1.6, fill="none", dash=None):
        da = f' stroke-dasharray="{dash}"' if dash else ""
        self.parts.append(f'<path d="{d}" fill="{fill}" stroke="{color}" stroke-width="{sw}"{da}/>')

    def brace(self, x1, x2, y, label, color="#3b6ea5", size=12.5, up=False):
        """方括号：span 标注"""
        mid = (x1 + x2) / 2
        if up:
            d = f"M {x1} {y-8} L {x1} {y} L {x2} {y} L {x2} {y-8}"
            self.path(d, color=color, sw=1.2)
            self.text(mid, y - 13, label, size=size, fill=color)
        else:
            d = f"M {x1} {y+8} L {x1} {y} L {x2} {y} L {x2} {y+8}"
            self.path(d, color=color, sw=1.2)
            self.text(mid, y + 24, label, size=size, fill=color)

    def svg(self):
        defs = (
            '<defs><marker id="arw" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" '
            'orient="auto-start-reverse"><path d="M 0 0 L 10 5 L 0 10 z" fill="#c0392b"/></marker>'
            '<marker id="arwg" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" '
            'orient="auto-start-reverse"><path d="M 0 0 L 10 5 L 0 10 z" fill="#8a8a8a"/></marker></defs>'
        )
        return (
            f'<svg xmlns="http://www.w3.org/2000/svg" width="{self.w*S}" height="{self.h*S}" '
            f'viewBox="0 0 {self.w} {self.h}">'
            f'<rect width="{self.w}" height="{self.h}" fill="#ffffff"/>{defs}'
            + "".join(self.parts)
            + "</svg>"
        )

    def save(self, name):
        open(name, "w").write(self.svg())
        print("wrote", name)
