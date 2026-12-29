#!/usr/bin/env python3
"""Tiny ADB UI automation helper (uiautomator dump + input tap/swipe/text).

Usage:
    ADB_SERIAL=... python3 ui.py show
    ADB_SERIAL=... python3 ui.py tap "<text substring>" [index]
    ADB_SERIAL=... python3 ui.py text <ascii>
    ADB_SERIAL=... python3 ui.py key KEYCODE_HOME
    ADB_SERIAL=... python3 ui.py swipe 360 1200 360 200 250
"""
import os
import re
import subprocess
import sys
import xml.etree.ElementTree as ET

SERIAL = os.environ.get("ADB_SERIAL", "")
ADB = ["adb"] + (["-s", SERIAL] if SERIAL else []) + ["shell"]
UI_XML = os.environ.get("UI_XML", "/tmp/ui.xml")


def sh(cmd):
    return subprocess.run(ADB + [cmd], capture_output=True, text=True, timeout=30).stdout


def dump():
    sh(f"uiautomator dump /sdcard/ui.xml >/dev/null 2>&1")
    subprocess.run(["adb"] + (["-s", SERIAL] if SERIAL else []) +
                   ["pull", "/sdcard/ui.xml", UI_XML],
                   capture_output=True, timeout=30)
    try:
        root = ET.parse(UI_XML).getroot()
    except Exception as exc:
        print("parse err", exc)
        return []
    out = []
    for n in root.iter("node"):
        t = n.get("text", "")
        d = n.get("content-desc", "")
        b = n.get("bounds", "")
        m = re.match(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", b)
        if not m:
            continue
        x1, y1, x2, y2 = map(int, m.groups())
        out.append((t, d, x1, y1, x2, y2, n.get("class", "").split(".")[-1],
                    n.get("checked"), n.get("clickable")))
    return out


def show():
    for t, d, x1, y1, x2, y2, c, chk, clk in dump():
        if t or d:
            print(f"{t!r} desc={d!r} [{x1},{y1}][{x2},{y2}] {c} chk={chk} clk={clk}")


def tap(sub, idx=0):
    hits = [n for n in dump() if sub.lower() in (n[0] + " " + n[1]).lower()]
    if not hits:
        print("NOT FOUND", sub)
        return 1
    if idx >= len(hits):
        idx = 0
    t, d, x1, y1, x2, y2, c, chk, clk = hits[idx]
    x = (x1 + x2) // 2
    y = (y1 + y2) // 2
    print(f"TAP {t!r} {d!r} at {x},{y}")
    sh(f"input tap {x} {y}")
    return 0


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(__doc__)
        raise SystemExit(2)
    cmd = sys.argv[1]
    if cmd == "show":
        show()
    elif cmd == "tap":
        raise SystemExit(tap(sys.argv[2], int(sys.argv[3]) if len(sys.argv) > 3 else 0))
    elif cmd == "text":
        sh("input text " + sys.argv[2])
    elif cmd == "key":
        sh("input keyevent " + sys.argv[2])
    elif cmd == "swipe":
        sh("input swipe " + " ".join(sys.argv[2:]))
    else:
        print(__doc__)
        raise SystemExit(2)
