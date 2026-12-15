#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import csv
import re
import sys

def main(path):
    miso_bytes = []

    with open(path, newline="") as f:
        reader = csv.reader(f)
        header = next(reader) 
        for row in reader:
            if len(row) < 5 or not row[4].strip():
                continue
            miso = row[4].strip()
            m = re.fullmatch(r"0x([0-9A-Fa-f]{2})", miso)
            if m:
                miso_bytes.append(int(m.group(1), 16))

    raw = bytes(miso_bytes)

    candidates = re.findall(rb"[\x20-\x7E]{8,}", raw)
    flag = None
    for c in candidates:
        m = re.search(rb"HTB\{[^}]*\}", c)
        if m:
            flag = m.group(0).decode()
            break

    if flag:
        print("[+] FLAG :", flag)
    else:
        print("[-] No FLAG :")
        for c in candidates:
            try:
                print("   ", c.decode())
            except Exception:
                pass

if __name__ == "__main__":
    path = sys.argv[1] if len(sys.argv) > 1 else "capture.csv"
    main(path)