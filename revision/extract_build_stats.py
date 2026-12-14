# -*- coding: utf-8 -*-
"""Extract the small top-level audit blocks from the frozen VulDS build.

The build is a single ~660 MB JSON object whose bulk is the `splits` array, so we
only decode the lightweight blocks that precede/follow it.
"""
import json

P = r"d:\my_datavul\output\vulds_dataset_repaired.json"
WANT = ("pipeline_stats", "split_stats", "weak_signal_stats", "data_quality")


def top_level_spans(path):
    """Return {key: (start, end)} byte spans for depth-1 keys of the root object."""
    spans = {}
    depth = 0
    in_str = esc = False
    key = None
    kstart = None
    vstart = None
    with open(path, "rb") as f:
        i = 0
        buf = f.read(1 << 20)
        pos = 0
        while buf:
            if pos >= len(buf):
                buf = f.read(1 << 20)
                pos = 0
                if not buf:
                    break
            ch = buf[pos:pos + 1]
            i += 1
            pos += 1
            c = ch
            if in_str:
                if esc:
                    esc = False
                elif c == b"\\":
                    esc = True
                elif c == b'"':
                    in_str = False
                continue
            if c == b'"':
                in_str = True
                kstart = i - 1
            elif c in (b"{", b"["):
                depth += 1
                if depth == 1:
                    vstart = i
            elif c in (b"}", b"]"):
                depth -= 1
                if depth == 1 and key is not None and vstart is not None:
                    spans[key] = (vstart, i)
                    key = None
                elif depth == 0:
                    break
            elif c == b":" and depth == 1 and kstart is not None:
                key = None  # filled below by the caller-provided fast path
    return spans


def prefix_blocks(path):
    """Decode everything before the bulky `splits` key."""
    decoder = json.JSONDecoder()
    out = {}
    with open(path, "rb") as f:
        head = f.read(1 << 22)  # 4 MB is plenty for the stats blocks
    text = head.decode("utf-8", "ignore")
    # locate the depth-1 key "splits"
    marker = '"splits":'
    cut = text.find(marker)
    while cut != -1:
        # confirm depth 1 by counting braces/brackets outside strings
        frag = text[:cut]
        depth = 0
        in_str = esc = False
        for ch in frag:
            if in_str:
                if esc:
                    esc = False
                elif ch == "\\":
                    esc = True
                elif ch == '"':
                    in_str = False
                continue
            if ch == '"':
                in_str = True
            elif ch in "{[":
                depth += 1
            elif ch in "}]":
                depth -= 1
        if depth == 1:
            break
        cut = text.find(marker, cut + 1)
    body = text[text.find("{") + 1:cut].rstrip().rstrip(",")
    # decode each `"key": value` pair
    i = 0
    n = len(body)
    while i < n:
        while i < n and body[i] in " \t\r\n,":
            i += 1
        if i >= n:
            break
        k, i = json.JSONDecoder().raw_decode(body, i)
        while i < n and body[i] in " \t\r\n:":
            i += 1
        v, i = json.JSONDecoder().raw_decode(body, i)
        out[k] = v
    return out


def tail_blocks(path):
    with open(path, "rb") as f:
        f.seek(max(0, len(open(path, "rb").read(0))))
    size = __import__("os").path.getsize(path)
    with open(path, "rb") as f:
        f.seek(max(0, size - (1 << 20)))
        text = f.read().decode("utf-8", "ignore")
    out = {}
    for key in ("version", "label_policy"):
        idx = text.rfind('"%s":' % key)
        if idx == -1:
            continue
        j = text.find("{", idx)
        if j == -1:
            continue
        try:
            val, _ = json.JSONDecoder().raw_decode(text, j)
            out[key] = val
        except Exception as e:  # pragma: no cover
            out[key] = "decode error: %s" % e
    return out


if __name__ == "__main__":
    blocks = prefix_blocks(P)
    blocks.update(tail_blocks(P))
    keep = {k: v for k, v in blocks.items() if k in WANT + ("version", "label_policy")}
    print(json.dumps(keep, indent=1, ensure_ascii=False))
    with open(r"d:\my_datavul\revision\build_stats.json", "w", encoding="utf-8") as f:
        json.dump(keep, f, indent=1, ensure_ascii=False)
