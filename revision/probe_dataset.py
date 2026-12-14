# -*- coding: utf-8 -*-
"""Probe the frozen dataset build to learn its schema before full stats."""
import json
import os
import re

P = r"d:\my_datavul\output\vulds_dataset_repaired.json"
print("size GB", round(os.path.getsize(P) / 1e9, 3))

try:
    import ijson  # noqa
    print("ijson: yes")
except Exception as e:  # pragma: no cover
    print("ijson: no", e)

with open(P, encoding="utf-8") as f:
    head = f.read(3000)
keys = re.findall(r'"([A-Za-z_][A-Za-z0-9_]*)":', head)
print("head keys:", keys[:30])

# top-level keys only (cheap scan of the first level)
with open(P, encoding="utf-8") as f:
    depth = 0
    in_str = False
    esc = False
    top = []
    buf = ""
    for chunk in iter(lambda: f.read(1 << 20), ""):
        for ch in chunk:
            if in_str:
                if esc:
                    esc = False
                elif ch == "\\":
                    esc = True
                elif ch == '"':
                    in_str = False
                elif depth == 1:
                    buf += ch
                continue
            if ch == '"':
                in_str = True
                buf = ""
            elif ch in "{[":
                depth += 1
            elif ch in "}]":
                depth -= 1
                if depth == 0:
                    print("top keys:", top)
                    raise SystemExit
            elif ch == ":" and depth == 1:
                top.append(buf)
    print("top keys:", top)
