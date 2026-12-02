# -*- coding: utf-8 -*-
"""生成实验报告用的插图（SVG）。运行：python3 make_figures.py"""
from svgkit import Fig

BLUE = ("#eef3fa", "#3b6ea5")
ORANGE = ("#fdece8", "#c0392b")
GREEN = ("#eaf4ea", "#4a8c5a")
GRAY = ("#f4f5f7", "#9aa0a6")
MONO = "Menlo, DejaVu Sans Mono, monospace"


def box(f, x, y, w, h, lines, style=BLUE, fs=14, mono=False, rx=7):
    f.rect(x, y, w, h, fill=style[0], stroke=style[1], rx=rx)
    rows = lines if isinstance(lines, list) else [lines]
    lh = fs + 3
    start = y + h / 2 - (len(rows) - 1) * lh / 2 + fs * 0.35
    for i, s in enumerate(rows):
        f.text(x + w / 2, start + i * lh, s, size=fs, mono=mono)


# ---------------------------------------------------------------- 图 1 栈帧
def fig_frame():
    f = Fig(900, 235)
    y, h = 50, 74
    xs = [(40, 300, "buf[100]", "buf = ebp-0x6c", BLUE),
          (345, 120, "保存的 ebp", "ebp", GRAY),
          (470, 170, "返回地址", "ebp+4", ORANGE),
          (645, 215, "调用者的参数", "ebp+8 …", GRAY)]
    for x, w, t1, t2, st in xs:
        box(f, x, y, w, h, t1, style=st)
        f.text(x + w / 2, y + h + 20, t2, size=12, mono=True, fill="#555")
    f.text(40, 30, "低地址", size=12.5, anchor="start", fill="#666")
    f.text(860, 30, "高地址", size=12.5, anchor="end", fill="#666")
    f.line(100, 24, 800, 24, color="#aaa", sw=1)
    f.arrow(100, 24, 812, 24, color="#8a8a8a", sw=1)
    f.brace(40, 640, 165, "gets() 越写覆盖的范围 = 0x70 = 112 字节", color="#c0392b")
    f.text(450, 213, "返回地址被覆盖 ⇒ ret 时 eip 落到我们指定的地址",
           size=12.5, fill="#444")
    f.save("fig-stack-frame.svg")


# ---------------------------------------------------------------- 图 2 ret2text
def fig_ret2text():
    f = Fig(900, 200)
    y, h = 46, 70
    box(f, 60, y, 300, h, "'A' * 0x6c", style=BLUE)
    box(f, 365, y, 110, h, "ebp", style=GRAY)
    box(f, 480, y, 185, h, "0x0804863a", style=ORANGE, mono=True, fs=13)
    f.text(210, y + h + 20, "buf", size=12, mono=True, fill="#555")
    f.text(630, y + h + 20, "原返回地址 → 改写", size=12, fill="#c0392b")
    f.brace(60, 665, 158, "覆盖 0x70 字节", color="#3b6ea5")
    f.text(60, 28, "payload：", size=13, anchor="start", fill="#333")
    f.text(140, 28, "b\"A\"*0x70 + p32(0x0804863a)", size=12.5, anchor="start", mono=True, fill="#333")
    f.save("fig-ret2text.svg")


# ---------------------------------------------------------------- 图 3 ret2shellcode
def fig_ret2shellcode():
    f = Fig(900, 300)
    y, h = 40, 70
    box(f, 40, y, 210, h, ["shellcode", "44 字节"], style=GREEN, fs=13)
    box(f, 255, y, 240, h, ["'A' * (0x70-44)", "填充"], style=BLUE, fs=13)
    box(f, 500, y, 175, h, "0x0804a080", style=ORANGE, mono=True, fs=13)
    f.text(587, y + h + 19, "返回地址 → buf2", size=12, fill="#c0392b")
    f.text(46, y + h + 18, "buf 起始", size=12, mono=True, fill="#555", anchor="start")
    f.brace(40, 500, 144, "前 100 字节", color="#4a8c5a")
    f.arrow(78, 140, 78, 212, color="#4a8c5a", sw=1.5, dash="4 3")
    f.text(96, 186, "strncpy(buf2, buf, 100)", size=12.5, anchor="start", mono=True, fill="#4a8c5a")
    box(f, 40, 218, 400, 62, ["buf2[100]  @ 0x0804a080", "数据段：原题 RW，补丁后 RWX"], style=GRAY, fs=12.5)
    f.text(470, 232, "shellcode 必须 ≤ 100 字节，", size=12, anchor="start", fill="#444")
    f.text(470, 252, "否则会被 strncpy 截断；", size=12, anchor="start", fill="#444")
    f.text(470, 272, "跳 buf2 要求该页可执行（见 4.2 节）", size=12, anchor="start", fill="#444")
    f.save("fig-ret2shellcode.svg")


# ---------------------------------------------------------------- 图 4 ret2syscall
def fig_ret2syscall():
    f = Fig(900, 250)
    y, h, w, gap = 44, 74, 100, 8
    items = [("pop eax;", "ret"), ("0xb", ""), ("pop ecx;", "pop ebx; ret"), ("0", ""),
             ("0x080be408", ""), ("pop edx;", "ret"), ("0", ""), ("int 0x80", "")]
    for i, (a, b) in enumerate(items):
        x = 22 + i * (w + gap)
        st = ORANGE if i == 7 else (GREEN if i in (0, 2, 5) else BLUE)
        rows = [a] if not b else [a, b]
        box(f, x, y, w, h, rows, style=st, fs=11.5 if len(a) > 9 else 13,
            mono=(i not in (7,)))
    f.brace(22 + 1 * (w + gap), 22 + 1 * (w + gap) + w, y + h + 6, "eax = 11", color="#4a8c5a", size=13)
    f.brace(22 + 2 * (w + gap), 22 + 4 * (w + gap) + w, y + h + 40, "ecx = 0, ebx = \"/bin/sh\"", color="#4a8c5a", size=13)
    f.brace(22 + 6 * (w + gap), 22 + 6 * (w + gap) + w, y + h + 6, "edx = 0", color="#4a8c5a", size=13)
    f.brace(22 + 7 * (w + gap), 22 + 7 * (w + gap) + w, y + h + 40, "execve", color="#c0392b", size=13)
    f.text(450, 232, "int 0x80 → execve(\"/bin/sh\", NULL, NULL)：成功则不返回",
           size=12.5, fill="#333")
    f.save("fig-ret2syscall.svg")


# ---------------------------------------------------------------- 图 5 ret2libc1
def fig_ret2libc1():
    f = Fig(900, 225)
    y, h = 62, 70
    box(f, 40, y, 250, h, "'A' * 0x70", style=BLUE)
    box(f, 295, y, 155, h, "system@plt", style=ORANGE, fs=13)
    box(f, 455, y, 145, h, "假返回地址", style=GRAY, fs=13)
    box(f, 605, y, 200, h, ["\"/bin/sh\"", "0x08048720"], style=GREEN, fs=12.5)
    f.text(40, y + h + 20, "buf", size=12, mono=True, fill="#555", anchor="start")
    f.text(527, 42, "[esp]", size=12, mono=True, fill="#666")
    f.text(705, 42, "[esp+4]", size=12, mono=True, fill="#4a8c5a")
    f.arrow(527, 47, 527, 58, color="#8a8a8a", sw=1.2)
    f.arrow(705, 47, 705, 58, color="#4a8c5a", sw=1.2)
    f.text(450, 200, "用 ret 进入 system：它按 cdecl 只认 [esp+4]，所以要自己补一个假返回地址",
           size=12, fill="#444")
    f.save("fig-ret2libc1.svg")


# ---------------------------------------------------------------- 图 6 ret2libc2
def fig_ret2libc2():
    f = Fig(900, 260)
    y, h = 56, 70
    box(f, 20, y, 195, h, "'A' * 0x70", style=BLUE, fs=13)
    box(f, 220, y, 110, h, "gets@plt", style=ORANGE, fs=12)
    box(f, 335, y, 120, h, ["pop ebx;", "ret"], style=GREEN, fs=12)
    box(f, 460, y, 95, h, "buf2", style=BLUE, fs=13)
    box(f, 560, y, 125, h, "system@plt", style=ORANGE, fs=12)
    box(f, 690, y, 95, h, "假返回", style=GRAY, fs=12.5)
    box(f, 790, y, 95, h, "buf2", style=BLUE, fs=13)
    f.brace(460, 555, y + h + 4, "gets 的参数", color="#3b6ea5")
    f.brace(790, 885, y + h + 4, "system 的参数", color="#4a8c5a")
    f.text(450, 212, "同一个 buf2 (0x0804a080)：先用 gets 写入 \"/bin/sh\"，再作为 system 的参数",
           size=12.2, fill="#333")
    f.text(450, 236, "中间的 pop ebx; ret 把 gets 的参数弹掉，让 esp 重新对上 system 的参数位置",
           size=12.2, fill="#444")
    f.save("fig-ret2libc2.svg")


# ---------------------------------------------------------------- 图 7 ret2libc3
def fig_ret2libc3():
    f = Fig(800, 330)
    f.text(30, 30, "① 泄露 libc 基址（偏移 0x70）", size=13, anchor="start", weight="bold", fill="#333")
    y, h = 44, 62
    box(f, 16, y, 165, h, "'A' * 0x70", style=BLUE, fs=13)
    box(f, 186, y, 100, h, "puts@plt", style=ORANGE, fs=12.5)
    box(f, 291, y, 76, h, "main", style=GREEN, fs=12.5)
    box(f, 372, y, 160, h, ["__libc_start_main", "@got"], style=GRAY, fs=11.5, mono=True)
    f.text(30, 30 + 0, "", size=1)

    f.text(30, 160, "② 第二次溢出（偏移 0x68）", size=13, anchor="start", weight="bold", fill="#333")
    y2 = 174
    box(f, 16, y2, 140, h, "'A' * 0x68", style=BLUE, fs=13)
    box(f, 161, y2, 110, h, "system", style=ORANGE, fs=12.5)
    box(f, 276, y2, 110, h, "0xdeadbeef", style=GRAY, fs=12, mono=True)
    box(f, 391, y2, 145, h, ["\"/bin/sh\"", "libc 里的字符串"], style=GREEN, fs=12)

    f.arrow(329, y + h + 4, 329, y2 - 10, color="#c0392b", sw=1.4, dash="5 3")
    f.text(410, 136, "leak → 算基址 → 重新溢出", size=12, anchor="start", fill="#c0392b")

    box(f, 552, 44, 236, 158, [], style=GRAY)
    f.lines(566, 74, ["libc_base = leak - 0x21560",
                      "system    = base + 0x48180",
                      "binsh     = base + 0x1bd0d5",
                      "",
                      "偏移依 libc 版本而定，",
                      "必须用“跑程序的那一份”。"], size=11, mono=False, fill="#333", anchor="start")
    f.text(400, 300, "为什么第二阶段少 8 字节：main 第一次被 call 进来（ebp%16=8），"
                     "第二次被 ret 进来（ebp%16=0）", size=12, fill="#555")
    f.save("fig-ret2libc3.svg")


# ---------------------------------------------------------------- 图 8 延迟绑定
def fig_delay_binding():
    f = Fig(800, 470)
    steps = [
        "调用 puts@plt（第一次调用）",
        "jmp *GOT[puts]：GOT 里还是“PLT 桩的下一条指令”",
        "push reloc_index    ; 重定位下标",
        "jmp PLT0 → push link_map; jmp *GOT[2]",
        "_dl_runtime_resolve → _dl_fixup",
        "取 Elf32_Rel → 按 r_info 找 Elf32_Sym → 按 st_name 查字符串",
        "真实地址写回 GOT[puts]，然后跳到 puts",
    ]
    y = 26
    for i, s in enumerate(steps):
        st = ORANGE if i in (2, 4) else (GREEN if i == 6 else BLUE)
        f.rect(16, y, 500, 38, fill=st[0], stroke=st[1], rx=6)
        f.text(266, y + 25, s, size=13)
        if i < len(steps) - 1:
            f.arrow(266, y + 39, 266, y + 56, color="#8a8a8a", sw=1.4)
        y += 56
    box(f, 536, 40, 250, 120, ["链接器只信 .rel.plt", "里的“数据”", "——不检查它是不是", "程序自带的"],
        style=ORANGE, fs=12.5)
    f.text(400, 452, "第一次调用之后，GOT 里就是真实地址，后续调用不再走解析",
           size=11.5, fill="#555")
    f.save("fig-delay-binding.svg")


# ---------------------------------------------------------------- 图 9 伪造结构
def fig_fake_reloc():
    f = Fig(820, 300)
    box(f, 16, 60, 210, 110, ["PLT0", "+ reloc_index"], style=ORANGE, fs=13.5)
    f.text(121, 190, "reloc_index", size=11, mono=True, fill="#555")
    f.text(121, 208, "= fake_rel - JMPREL", size=11, mono=True, fill="#555")
    f.text(121, 226, "= 0x2af8（本题）", size=11, mono=True, fill="#555")

    box(f, 262, 40, 300, 52, ["fake Elf32_Rel", "r_offset | r_info = (sym<<8)|7"], style=GREEN, fs=12)
    box(f, 262, 122, 300, 52, ["fake Elf32_Sym", "st_name = 到 \"system\" 的偏移"], style=GREEN, fs=12)
    box(f, 262, 204, 300, 46, "strtab:  \"system\\0\"", style=GREEN, fs=12.5, mono=True)
    f.arrow(228, 100, 256, 78, color="#c0392b", sw=1.4)
    f.arrow(300, 96, 300, 118, color="#8a8a8a", sw=1.2, dash="4 3")
    f.text(314, 114, "r_info → 下标", size=11, anchor="start", fill="#666")
    f.arrow(300, 178, 300, 200, color="#8a8a8a", sw=1.2, dash="4 3")
    f.text(314, 196, "st_name → 字符串", size=11, anchor="start", fill="#666")
    box(f, 600, 112, 205, 66, ["_dl_fixup 解析出", "system 并直接调用"], style=BLUE, fs=12.5)
    f.arrow(564, 66, 596, 122, color="#c0392b", sw=1.4)
    f.save("fig-fake-reloc.svg")


# ---------------------------------------------------------------- 图 10 ROP 阶梯
def fig_ladder():
    f = Fig(800, 210)
    items = [("ret2text", "复用现成调用"), ("ret2shellcode", "自己提供代码"),
             ("ret2syscall", "自己发系统调用"), ("ret2libc1", "复用 libc 函数"),
             ("ret2libc2", "自己补字符串"), ("ret2libc3", "自己泄露基址"),
             ("ret2dlresolve", "骗动态链接器")]
    w, gap = 103, 6
    for i, (t1, t2) in enumerate(items):
        x = 8 + i * (w + gap)
        st = ORANGE if i == 6 else (GREEN if i == 5 else BLUE)
        f.rect(x, 60, w, 80, fill=st[0], stroke=st[1], rx=8)
        f.text(x + w / 2, 92, t1, size=11, mono=True)
        f.text(x + w / 2, 118, t2, size=10.5, fill="#444")
        if i < len(items) - 1:
            f.arrow(x + w + 1, 100, x + w + gap - 1, 100, color="#8a8a8a", sw=1.2, head=5)
    f.text(400, 40, "难度递增：复用 → 自造 → 泄露 → 骗链接器", size=13, fill="#333")
    f.text(400, 172, "每一级都在补上一级缺的“要素”：代码、系统调用、参数、字符串、地址、重定位",
           size=11.5, fill="#555")
    f.save("fig-ladder.svg")



def fig_frame_layout():
    """main 的栈帧：从 esp 到 ebp，标出 16+12+100=0x80 与 0x70"""
    from svgkit import esc

    def vtext(x, y, t, size=17, fill="#3b6ea5"):
        f.parts.append(
            f'<text x="{x}" y="{y}" transform="rotate(-90 {x} {y})" '
            f'font-family="PingFang SC, Helvetica, sans-serif" font-size="{size}" '
            f'fill="{fill}" text-anchor="middle">{esc(t)}</text>'
        )

    def vbracket(x, y1, y2, color):
        f.path(f"M {x+12} {y1} L {x} {y1} L {x} {y2} L {x+12} {y2}", color=color, sw=1.4)

    f = Fig(900, 600)
    L, R, W = 300, 600, 300
    rows = [
        (70, 44, "返回地址", "", "4 B", "#fdecea", "#c0392b", "ebp+4"),
        (114, 44, "保存的 ebp", "", "4 B", "#eef0f3", "#9aa0a6", "ebp"),
        (158, 56, "对齐空隙", "", "8 B", "#fbfbfb", "#bbbbbb", "ebp-8"),
        (214, 210, "buf[100]", "0x64 = 100 字节，gets 从这里开始写", "", "#eef3fa", "#3b6ea5", "ebp-0x6c"),
        (424, 50, "填充", "", "12 B", "#fbfbfb", "#bbbbbb", "ebp-0x78"),
        (474, 70, "出参区", "", "16 B", "#eaf4ea", "#4a8f4a", "esp = ebp-0x88"),
    ]
    for y, h, title, sub, right, fill, stroke, off in rows:
        f.rect(L, y, W, h, fill=fill, stroke=stroke)
        if sub:
            f.text(L + W / 2, y + h / 2 - 8, title, size=24, weight="bold")
            f.text(L + W / 2, y + h / 2 + 22, sub, size=17)
        else:
            f.text(L + W / 2, y + h / 2 + 8, title, size=22, weight="bold")
        f.text(L - 16, y + 28, off, size=18, anchor="end", mono=True)
        if right:
            f.text(R + 16, y + h / 2 + 7, right, size=18, anchor="start")

    f.text(L - 16, 52, "高地址", size=16, anchor="end", fill="#8a8a8a")
    f.text(L - 16, 566, "低地址", size=16, anchor="end", fill="#8a8a8a")

    # 0x70：buf 起点 → 返回地址起点
    vbracket(170, 114, 424, "#c0392b")
    vtext(153, 269, "0x70 = 0x6c + 4", 17, "#c0392b")
    # 0x80：esp → buf 末尾
    vbracket(105, 214, 544, "#3b6ea5")
    vtext(88, 379, "0x80 = 16 + 12 + 100", 17, "#3b6ea5")

    f.save("fig-frame-layout.svg")

if __name__ == "__main__":
    fig_frame(); fig_ret2text(); fig_ret2shellcode(); fig_ret2syscall()
    fig_ret2libc1(); fig_ret2libc2(); fig_ret2libc3()
    fig_delay_binding(); fig_fake_reloc(); fig_ladder(); fig_frame_layout()
