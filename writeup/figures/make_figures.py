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


# ---------------------------------------------------------------- 图：ret 之后 esp / eip 怎么走
def fig_ret_walk():
    """链的前三步：每次 ret 把 [esp] 装进 eip、esp 加 4。"""
    f = Fig(900, 620)

    LX, LW, CH = 100, 270, 52
    top = 70
    cells = [
        ("0x90909090", "更后面的填充", GRAY),
        ("0x08049421", "int 0x80", ORANGE),
        ("0x00000000", "edx = 0（envp）", GREEN),
        ("0x0806eb6a", "gadget 3", BLUE),
        ("0x080be408", 'ebx = "/bin/sh"', GREEN),
        ("0x00000000", "ecx = 0（argv）", GREEN),
        ("0x0806eb91", "gadget 2", BLUE),
        ("0x0000000b", "eax = 11 = execve 调用号", GREEN),
        ("0x080bb196", "gadget 1", BLUE),
        ("0x41414141", "'A'（垃圾）", ORANGE),
    ]
    ys = {}
    for i, (val, note, st) in enumerate(cells):
        y = top + i * CH
        f.rect(LX, y, LW, CH, fill=st[0], stroke=st[1])
        f.text(LX + 12, y + CH / 2 + 5, val, size=15, mono=True, anchor="start")
        f.text(LX + LW + 10, y + CH / 2 + 5, note, size=11.5, anchor="start", fill="#666")
        ys.setdefault(val, y)
    f.text(LX, top - 14, "栈上（低地址 ↑）", size=13, anchor="start", fill="#555")

    RX, RW, RH = 560, 320, 126
    steps = [
        ("① main 的 ret 执行后", [
            "eip = 0x080bb196 (pop eax)",
            "esp = ebp+8  → [esp] = 0xb",
            "eax = ?",
        ]),
        ("② pop eax", [
            "eax = [esp] = 0xb  esp += 4",
            "esp = ebp+12 → [esp] = 0x0806eb91",
            "eip = 0x080bb197 (ret)",
        ]),
        ("③ ret", [
            "eip = [esp] = 0x0806eb91",
            "esp = ebp+16 → [esp] = 0",
            "跳到 pop ecx ; pop ebx ; ret",
        ]),
    ]
    for k, (title, rows) in enumerate(steps):
        y = 52 + k * (RH + 12)
        f.rect(RX, y, RW, RH, fill="#fbfcfe", stroke="#cccccc", rx=10)
        f.text(RX + RW / 2, y + 26, title, size=15, weight="bold")
        f.lines(RX + 16, y + 56, rows, size=11.5, lh=23, anchor="start", mono=True)

    gy = 52 + 3 * (RH + 12)
    f.rect(RX, gy, RW, 92, fill="#eaf4ea", stroke="#4a8c5a", rx=10)
    f.text(RX + RW / 2, gy + 24, "ret 只做两件事", size=14, weight="bold")
    f.lines(RX + 16, gy + 50,
            ["eip = *(uint32_t *)esp;  esp += 4;",
             "下一步去哪，全看栈上那一格写了什么"],
            size=11.5, lh=22, anchor="start")

    for k, key in enumerate(["0x080bb196", "0x0000000b", "0x0806eb91"]):
        y = ys[key] + CH / 2
        x = LX - 10 - k * 24
        f.arrow(x, y, LX + 4, y, color="#c0392b", sw=1.5)
        f.text(x - 4, y - 8, "①②③"[k], size=13, anchor="end", fill="#c0392b")

    f.save("fig-ret-walk.svg")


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


# ---------------------------------------------------------------- 图 8 ret2dlresolve 的栈
def fig_dl_read():
    rows = [
        ("0x90", "0x0804ae24", 'system 的参数："/bin/sh" 的地址', GREEN),
        ("0x8c", "'haaa'", "system 的返回地址（随便填）", GRAY),
        ("0x88", "0x00002af8", "reloc_index：JMPREL + 0x2af8 落在 bss", ORANGE),
        ("0x84", "0x08048370", "PLT0：进入 _dl_runtime_resolve", BLUE),
        ("0x80", "0x0000002c", "read 的长度 = 44", GREEN),
        ("0x7c", "0x0804ae00", ["read 的缓冲区：bss 里放伪造结构",
                                "bss 是 NOBITS 段，存放未初始化的全局/静态变量"], GREEN),
        ("0x78", "0x00000000", "read 的 fd = 0（stdin）", GREEN),
        ("0x74", "0x0804836a", ["read 的返回地址：add esp,8; pop ebx; ret",
                                "弹掉 read 的三个参数后，ret 落到 0x84 的 PLT0"], BLUE),
        ("0x70", "0x08048390", "read@plt —— vuln 的 ret 第一跳落在这里", ORANGE),
        ("", "'A' * 0x70", "填到返回地址，112 字节", GRAY),
    ]
    CH, GAP = 48, 12
    f = Fig(900, 60 + len(rows) * (CH + GAP) + 56)
    LX, LW = 152, 300

    ys = []
    for i, (off, val, note, st) in enumerate(rows):
        y = 56 + i * (CH + GAP)
        ys.append(y)
        f.rect(LX, y, LW, CH, fill=st[0], stroke=st[1])
        f.text(LX + 12, y + CH / 2 + 5, val, size=14, mono=True, anchor="start")
        if isinstance(note, list):
            f.lines(LX + LW + 12, y + CH / 2 - 6, note, size=11.5, lh=17, anchor="start", fill="#555")
        else:
            f.text(LX + LW + 12, y + CH / 2 + 5, note, size=12, anchor="start", fill="#555")
        if off:
            f.text(LX - 14, y + CH / 2 + 5, off, size=12.5, mono=True, anchor="end", fill="#333")

    def group(first, last, label, color):
        y1, y2 = ys[first], ys[last] + CH
        x = 70
        f.path(f"M {x+8} {y1} L {x} {y1} L {x} {y2} L {x+8} {y2}", color=color, sw=1.4)
        f.text(x - 6, (y1 + y2) / 2 + 5, label, size=13, anchor="end", fill=color)

    group(4, 8, "第一段", "#3b6ea5")
    group(0, 3, "第二段", "#4a8c5a")

    f.text(LX, 40, "栈上（低地址在下）", size=12.5, anchor="start", fill="#555")
    f.text(20, f.h - 18, "第一段：先把 44 字节伪造结构写进 bss；第二段：让 PLT0 按 0x2af8 解析 system 并调用",
           size=12, anchor="start", fill="#444")
    f.save("fig-dl-read.svg")


# ---------------------------------------------------------------- 图：44 字节结构
def fig_dl_payload():
    f = Fig(900, 380)
    BP = 12
    X0, Y, H = 150, 190, 96

    segs = [
        ("+0x00", 8, "strtab", ['"system\\0"'], GREEN),
        ("+0x08", 4, "填充", ["caaa"], GRAY),
        ("+0x0c", 16, "Elf32_Sym", ["st_name", "st_value", "st_size", "info"], BLUE),
        ("+0x1c", 8, "Elf32_Rel", ["r_offset", "r_info"], ORANGE),
        ("+0x24", 8, "参数", ['"/bin/sh\\0"'], GREEN),
    ]

    def x_of(off):
        return X0 + off * BP

    for off, n, title, cells, st in segs:
        x = x_of(int(off, 16))
        w = n * BP
        f.rect(x, Y, w, H, fill=st[0], stroke=st[1], rx=4)
        f.text(x + w / 2, Y + 20, title, size=12, weight="bold")
        f.text(x + w / 2, Y + H + 22, off, size=12, mono=True, fill="#333")
        for k, c in enumerate(cells):
            cw = w / len(cells)
            if len(cells) > 1:
                f.line(x + k * cw, Y + 30, x + k * cw, Y + H, color="#ffffff", sw=1.2)
            f.text(x + k * cw + cw / 2, Y + H / 2 + 22, c, size=11, mono=len(cells) == 1)

    # 两条水平箭头，各占一行，互不交叉
    f.arrow(x_of(0x0e) - 6, Y - 14, x_of(0x06), Y - 14, color="#3b6ea5", sw=1.3)
    f.text(x_of(0x0a), Y - 24, "st_name = 0x2b94", size=11.5, fill="#3b6ea5")

    f.arrow(x_of(0x22) - 6, Y - 40, x_of(0x16), Y - 40, color="#c0392b", sw=1.3)
    f.text(x_of(0x1a), Y - 50, "r_info = 0x0002c407（sym_index = 0x2c4）", size=11.5, fill="#c0392b")

    f.lines(X0, Y + H + 52,
            ["r_offset = 0x0804ae00：链接器把解析出的 system 地址写到这里",
             "第二段用 +0x24 处的字符串当 system 的参数（地址 0x0804ae24）"],
            size=11.5, lh=20, anchor="start", fill="#555")

    f.text(X0, 36, "read 写进 0x0804ae00 的 44 字节", size=13, anchor="start", fill="#333")
    f.save("fig-dl-payload.svg")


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
    fig_dl_read(); fig_dl_payload(); fig_fake_reloc(); fig_frame_layout()
    fig_ret_walk()
