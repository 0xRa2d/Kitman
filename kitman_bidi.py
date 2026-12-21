"""Right-to-left display for Kitman's text boxes.

Tk on Windows draws a line as a row of pieces from left to right. Arabic letters
come from a fallback font, so every Arabic word is its own piece: each word is
shaped correctly, but the words of a sentence end up in left-to-right order and
the sentence reads backwards. (took me a while to figure that one out)

This module fixes that on screen only. Each line that holds Arabic is put in
visual order (the order the pieces must be drawn in) before it goes into a text
box, and the box remembers the original line. Everything that reads a box back,
copies from it or colours it goes through here, so the real text never changes:
masking, Copy and the clipboard always see the line as it was written.

The reordering is a small version of the Unicode bidi algorithm, done per piece
(a run of Arabic letters, a run of Latin letters or digits, or one other
character) because Tk already draws each Arabic piece right to left.
"""
import bisect
import os
import re
import sys

ACTIVE = sys.platform == "win32" or os.environ.get("KITMAN_BIDI") == "1"

_AR = "\u0600-\u06FF\u0750-\u077F\u08A0-\u08FF\uFB50-\uFDFF\uFE70-\uFEFF"
_HAS_AR = re.compile(f"[{_AR}]")
_PIECE = re.compile(f"[{_AR}]+|[^\\W_]+|.", re.S)   # Arabic run | letters/digits | any one char


def _kind(p):
    if _HAS_AR.match(p):
        return "R"
    if p[0].isdigit():
        return "EN"
    if p[0].isalpha() or p[0] == "_":
        return "L"
    return "N"


def visual_line(s, rtl=None):
    """(line in draw order, list mapping each original index to its index on screen),
    or (s, None) when the line needs nothing."""
    if not ACTIVE or not _HAS_AR.search(s):
        return s, None
    pieces = [(m.start(), m.group()) for m in _PIECE.finditer(s)]
    kinds = [_kind(p) for _o, p in pieces]
    if rtl is None:
        strong = [k for k in kinds if k in ("R", "L")]
        rtl = bool(strong) and strong[0] == "R"
    base = 1 if rtl else 0
    n = len(kinds)
    para = "R" if rtl else "L"
    # numbers after Latin text count as Latin; after Arabic they stay numbers (W7)
    last = para
    side = []
    for k in kinds:
        if k in ("R", "L"):
            last = k
        side.append("L" if (k == "EN" and last == "L") else k)
    # a neutral takes the side of its neighbours when both agree (numbers count as
    # Arabic here), otherwise the line's own direction (N1, N2)
    strong_of = ["R" if sd == "EN" else sd for sd in side]
    prev, nxt = [None] * n, [None] * n
    last = para
    for i in range(n):
        prev[i] = last
        if strong_of[i] != "N":
            last = strong_of[i]
    last = para
    for i in range(n - 1, -1, -1):
        nxt[i] = last
        if strong_of[i] != "N":
            last = strong_of[i]
    levels = []
    for i, sd in enumerate(side):
        if sd == "N":
            sd = prev[i] if prev[i] == nxt[i] else para
        if rtl:
            levels.append(1 if sd == "R" else 2)          # I2
        else:
            levels.append({"L": 0, "R": 1}.get(sd, 2))    # I1: numbers after Arabic go to 2
    order = list(range(n))
    top = max(levels)
    lowest_odd = 1
    for lev in range(top, lowest_odd - 1, -1):
        i = 0
        while i < n:
            if levels[order[i]] >= lev:
                j = i
                while j < n and levels[order[j]] >= lev:
                    j += 1
                order[i:j] = order[i:j][::-1]
                i = j
            else:
                i += 1
    fmap = [0] * (len(s) + 1)
    out, pos = [], 0
    for k in order:
        start, text = pieces[k]
        for c in range(len(text)):
            fmap[start + c] = pos + c
        out.append(text)
        pos += len(text)
    fmap[len(s)] = len(s)
    return "".join(out), fmap


def is_rtl(s):
    m = re.search(f"[{_AR}]|[^\\W\\d_]", s)
    return bool(m) and bool(_HAS_AR.match(m.group()))


# ---- per text box ---------------------------------------------------------
def _reg(t):
    r = getattr(t, "_kitman_bidi", None)
    if r is None:
        r = t._kitman_bidi = {}
    return r


def show(t, text):
    """Text as it should be put into box t. Lines that change are remembered."""
    if not ACTIVE or not _HAS_AR.search(text):
        return text
    reg = _reg(t)
    out = []
    for line in text.split("\n"):
        vis, fmap = visual_line(line)
        if fmap is not None and vis != line:
            reg[vis] = (line, fmap)
        out.append(vis)
    return "\n".join(out)


def real(t, text):
    """The original text behind what box t shows."""
    reg = getattr(t, "_kitman_bidi", None)
    if not reg:
        return text
    return "\n".join(reg[ln][0] if ln in reg else ln for ln in text.split("\n"))


def _entry(t, lineno):
    reg = getattr(t, "_kitman_bidi", None)
    if not reg:
        return None
    return reg.get(t.get(f"{lineno}.0", f"{lineno}.end"))


_AR_FONTS = []          # one bolder Arabic font per window, sized with the text


def _ar_font(t):
    import tkinter.font as tkfont
    root = t.winfo_toplevel()
    for f in _AR_FONTS:
        if getattr(f, "_kitman_root", None) is root:
            return f
    try:
        size = tkfont.nametofont(str(t.cget("font"))).cget("size")
    except Exception:
        size = 11
    fams = set(tkfont.families(root))
    if "Segoe UI Semibold" in fams:
        f = tkfont.Font(root=root, family="Segoe UI Semibold", size=size)
    else:
        f = tkfont.Font(root=root, family="Segoe UI" if "Segoe UI" in fams else "Tahoma",
                        size=size, weight="bold")
    f._kitman_root = root
    _AR_FONTS.append(f)
    return f


def resize(size):
    """Follow the text size when the user zooms."""
    for f in _AR_FONTS:
        try:
            f.configure(size=size)
        except Exception:
            pass


def tag_arabic(t):
    """Draw Arabic in a clearer, heavier font than the code font's fallback."""
    if not ACTIVE:
        return
    t.tag_configure("ar", font=_ar_font(t))
    t.tag_remove("ar", "1.0", "end")
    for i, line in enumerate(t.get("1.0", "end-1c").split("\n"), 1):
        for m in re.finditer(f"[{_AR}]+", line):
            t.tag_add("ar", f"{i}.{m.start()}", f"{i}.{m.end()}")


def _tag_rtl_lines(t):
    t.tag_configure("rtl", justify="right")
    t.tag_remove("rtl", "1.0", "end")
    reg = getattr(t, "_kitman_bidi", None)
    if not reg:
        return
    last = int(t.index("end-1c").split(".")[0])
    for i in range(1, last + 1):
        e = reg.get(t.get(f"{i}.0", f"{i}.end"))
        if e and is_rtl(e[0]):
            t.tag_add("rtl", f"{i}.0", f"{i}.end")


def tag_rtl(t):
    """Right-align right-to-left lines, use the Arabic font, and fit long lines to the
    box's width (done once the box has its size)."""
    if not ACTIVE:
        return
    tag_arabic(t)
    _tag_rtl_lines(t)
    if not getattr(t, "_kitman_relayout", None):
        t._kitman_relayout = t.after_idle(lambda: (setattr(t, "_kitman_relayout", None), relayout(t)))


def tag_spans(t, text, spans):
    """Add (start, end, tag) spans, given as offsets into the original text, to box t."""
    starts, off = [], 0
    lines = text.split("\n")
    for ln in lines:
        starts.append(off)
        off += len(ln) + 1
    reg = getattr(t, "_kitman_bidi", None) or {}
    maps = {}
    if reg:
        shown = t.get("1.0", "end-1c").split("\n")
        for i, vis in enumerate(shown):
            e = reg.get(vis)
            if e:
                maps[i] = e[1]

    def idx(o):
        i = bisect.bisect_right(starts, o) - 1
        return i, o - starts[i]
    for sp, ep, tag in spans:
        li, ci = idx(sp)
        lj, cj = idx(ep)
        fmap = maps.get(li)
        if fmap is None or li != lj:
            t.tag_add(tag, f"{li + 1}.{ci}", f"{lj + 1}.{cj}")
            continue
        cols = sorted(fmap[c] for c in range(ci, cj))
        run_start = prev = None
        for c in cols:                                   # one tag range per unbroken stretch
            if run_start is None:
                run_start = prev = c
            elif c == prev + 1:
                prev = c
            else:
                t.tag_add(tag, f"{li + 1}.{run_start}", f"{li + 1}.{prev + 1}")
                run_start = prev = c
        if run_start is not None:
            t.tag_add(tag, f"{li + 1}.{run_start}", f"{li + 1}.{prev + 1}")


def _logical_chars(t, first, last):
    """The selected characters of box t, back in their original order."""
    l1, c1 = map(int, t.index(first).split("."))
    l2, c2 = map(int, t.index(last).split("."))
    parts = []
    for ln in range(l1, l2 + 1):
        shown = t.get(f"{ln}.0", f"{ln}.end")
        a = c1 if ln == l1 else 0
        b = c2 if ln == l2 else len(shown)
        e = _entry(t, ln)
        if e is None:
            parts.append(shown[a:b])
        else:
            orig, fmap = e
            parts.append("".join(ch for i, ch in enumerate(orig) if a <= fmap[i] < b))
    return "\n".join(parts)


def selected(t):
    """Selected text of box t in its original order, or None."""
    if not t.tag_ranges("sel"):
        return None
    return _logical_chars(t, "sel.first", "sel.last")


def _unshow_line(t, ln, cursor_col=None):
    """Put line ln of box t back in its original order (for editing).
    Returns the cursor column in the original line, if one was given."""
    e = _entry(t, ln)
    if e is None:
        return cursor_col
    orig, fmap = e
    new_col = None
    if cursor_col is not None:
        inv = {v: k for k, v in enumerate(fmap[:-1])}
        new_col = inv.get(cursor_col, len(orig)) if cursor_col < len(orig) else len(orig)
    t.delete(f"{ln}.0", f"{ln}.end")
    t.insert(f"{ln}.0", orig)
    t.tag_remove("rtl", f"{ln}.0", f"{ln}.end")
    return new_col


def detach_for_edit(t):
    """Before the user changes box t: the lines being edited go back to their original
    order, so typing lands where it should. A selection on such lines is removed here,
    in original order. Returns True when a selection was removed."""
    if not ACTIVE or not getattr(t, "_kitman_bidi", None):
        return False
    if t.tag_ranges("sel"):
        l1 = int(t.index("sel.first").split(".")[0])
        l2 = int(t.index("sel.last").split(".")[0])
        if not any(_entry(t, ln) for ln in range(l1, l2 + 1)):
            return False
        c1 = int(t.index("sel.first").split(".")[1])
        c2 = int(t.index("sel.last").split(".")[1])
        rems, cur_col = [], 0
        for ln in range(l1, l2 + 1):
            shown = t.get(f"{ln}.0", f"{ln}.end")
            a = c1 if ln == l1 else 0
            b = c2 if ln == l2 else len(shown)
            e = _entry(t, ln)
            if e is None:
                rem = shown[:a] + shown[b:]
                col = a
            else:
                orig, fmap = e
                inside = [a <= fmap[i] < b for i in range(len(orig))]
                rem = "".join(ch for i, ch in enumerate(orig) if not inside[i])
                first = next((i for i, x in enumerate(inside) if x), len(orig))
                col = sum(1 for i in range(first) if not inside[i])
            if ln == l1:
                cur_col = col
            rems.append(rem)
        merged = rems[0] if l1 == l2 else rems[0] + rems[-1]
        t.delete(f"{l1}.0", f"{l2}.end")
        t.insert(f"{l1}.0", merged)
        t.tag_remove("rtl", f"{l1}.0", f"{l1}.end")
        t.mark_set("insert", f"{l1}.{cur_col}")
        return True
    ln, col = map(int, t.index("insert").split("."))
    if _entry(t, ln):
        new_col = _unshow_line(t, ln, col)
        t.mark_set("insert", f"{ln}.{new_col}")
    return False


def refresh(t):
    """Put any Arabic line of box t that is still in original order into display order."""
    if not ACTIVE:
        return
    reg = _reg(t)
    last = int(t.index("end-1c").split(".")[0])
    ins = t.index("insert")
    changed = False
    for i in range(1, last + 1):
        line = t.get(f"{i}.0", f"{i}.end")
        if line in reg or not _HAS_AR.search(line):
            continue
        vis, fmap = visual_line(line)
        if fmap is None or vis == line:
            continue
        reg[vis] = (line, fmap)
        t.delete(f"{i}.0", f"{i}.end")
        t.insert(f"{i}.0", vis)
        changed = True
    if changed:
        t.mark_set("insert", ins)
        tag_rtl(t)


_KEEP_TAGS = ("sel", "rtl", "ar")


def measure_form(s):
    """The line as it is measured for wrapping (the README screenshots, made on Linux,
    swap in pre-shaped letters here; on Windows it is the line itself)."""
    return s


def _layout_line(t, ln, orig):
    """Show line ln of box t in display order, one wrapped row at a time.

    Tk wraps the text it is given. Reordering the whole line first would put the end
    of a long Arabic sentence on the top row, so the line is put in in its original
    order, Tk's own row breaks are read back, and each row is reordered on its own.
    Colours on the line are kept."""
    shown = t.get(f"{ln}.0", f"{ln}.end")
    old = getattr(t, "_kitman_bidi", {}).get(shown)
    saved = []
    if old:
        inv = {v: k for k, v in enumerate(old[1][:-1])}
        for tag in t.tag_names():
            if tag in _KEEP_TAGS:
                continue
            r = t.tag_ranges(tag)
            for a, b in zip(r[::2], r[1::2]):
                la, ca = map(int, str(a).split("."))
                lb, cb = map(int, str(b).split("."))
                if la <= ln <= lb:
                    c1 = ca if la == ln else 0
                    c2 = cb if lb == ln else len(shown)
                    saved.append((tag, [inv[c] for c in range(c1, c2) if c in inv]))
    rtl = is_rtl(orig)
    t.delete(f"{ln}.0", f"{ln}.end")
    t.insert(f"{ln}.0", measure_form(orig))
    for tag, idxs in saved:                       # same fonts as on screen, so the rows match
        for c in idxs:
            t.tag_add(tag, f"{ln}.{c}")
    if ACTIVE and "ar" in t.tag_names():
        for m in re.finditer(f"[{_AR}]+", orig):
            t.tag_add("ar", f"{ln}.{m.start()}", f"{ln}.{m.end()}")
    breaks, k = [0], 1
    while True:                                   # where Tk starts each wrapped row
        col = t.index(f"{ln}.0 + {k} display lines display linestart")
        l2, c2 = map(int, col.split("."))
        if l2 != ln or c2 <= breaks[-1]:
            break
        breaks.append(c2)
        k += 1
    breaks.append(len(orig))
    out, fmap = [], [0] * (len(orig) + 1)
    pos = 0
    for a, b in zip(breaks, breaks[1:]):
        seg = orig[a:b]
        body = seg.rstrip(" ")
        vis, m = visual_line(body, rtl=rtl)
        for i in range(len(body)):
            fmap[a + i] = pos + (m[i] if m else i)
        for i in range(len(body), len(seg)):     # a row's trailing spaces stay at its end
            fmap[a + i] = pos + i
        out.append(vis + seg[len(body):])
        pos += len(seg)
    fmap[len(orig)] = len(orig)
    vis = "".join(out)
    t.delete(f"{ln}.0", f"{ln}.end")
    t.insert(f"{ln}.0", vis)
    _reg(t)[vis] = (orig, fmap)
    for tag, idxs in saved:
        for c in idxs:
            t.tag_add(tag, f"{ln}.{fmap[c]}")
    return vis != shown


def relayout(t):
    """Redo the display order of every Arabic line, e.g. after the box was resized."""
    if not ACTIVE:
        return
    reg = getattr(t, "_kitman_bidi", None)
    if not reg:
        return
    state = str(t.cget("state"))
    if state == "disabled":
        t.configure(state="normal")
    try:
        ins = t.index("insert")
        top = t.yview()[0]
        modified = t.edit_modified()
        last = int(t.index("end-1c").split(".")[0])
        for ln in range(1, last + 1):
            e = reg.get(t.get(f"{ln}.0", f"{ln}.end"))
            if e:
                _layout_line(t, ln, e[0])
        t.mark_set("insert", ins)
        t.yview_moveto(top)
        t.edit_modified(modified)               # only the display changed, not the text
        tag_arabic(t)
        _tag_rtl_lines(t)
    finally:
        if state == "disabled":
            t.configure(state="disabled")


_EDIT_KEYS = {"BackSpace", "Delete", "Return", "KP_Enter", "Tab"}


def wire(t, after_change=None):
    """Make box t keep the original text while showing Arabic right to left."""
    if not ACTIVE:
        return

    def on_key(e):
        if e.keysym in _EDIT_KEYS or (e.char and e.char.isprintable() and not (e.state & 0x4)):
            removed = detach_for_edit(t)
            if removed and e.keysym in ("BackSpace", "Delete"):
                if after_change:
                    after_change()
                return "break"
        return None

    def on_copy(_e=None):
        txt = selected(t)
        if txt is None:
            return None
        t.clipboard_clear()
        t.clipboard_append(txt)
        return "break"

    def on_cut(_e=None):
        if on_copy() != "break":
            return None
        if str(t.cget("state")) != "disabled":
            detach_for_edit(t)
            if after_change:
                after_change()
        return "break"

    def on_paste(_e=None):
        detach_for_edit(t)
        t.after_idle(lambda: refresh(t))
        return None

    t.bind("<KeyPress>", on_key, add="+")
    t.bind("<<Copy>>", on_copy)
    t.bind("<<Cut>>", on_cut)
    t.bind("<<Paste>>", on_paste)
    t.bind("<FocusOut>", lambda _e: refresh(t), add="+")

    def on_resize(e):
        if getattr(t, "_kitman_w", None) != e.width:
            t._kitman_w = e.width
            tag_rtl(t)
    t.bind("<Configure>", on_resize, add="+")
