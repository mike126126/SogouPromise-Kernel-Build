#!/usr/bin/env python3
"""Bounded link-address diagnostics from the public candidate only."""
import argparse
import base64
import bisect
import hashlib
import json
import re
import struct
import subprocess
import zlib
from pathlib import Path

import usb_audio_report as usb
import uac_member_report as member

NAMES = usb.FUNCTIONS + member.EXTRA_FUNCTIONS
SYMBOL = re.compile(r"^[A-Za-z0-9_.$]+$")


def signed(value, bits):
    return (value ^ (1 << (bits - 1))) - (1 << (bits - 1))


def branch_target(w, pc):
    if w & 0x7c000000 == 0x14000000:
        return pc + signed(w & 0x03ffffff, 26) * 4


def adrp_page(w, pc):
    if w & 0x9f000000 == 0x90000000:
        imm = ((w >> 5) & 0x7ffff) << 2 | ((w >> 29) & 3)
        return (pc & ~4095) + signed(imm, 21) * 4096


def parse_nm(lines):
    table = {}
    for line in lines:
        cols = line.split()
        if len(cols) not in (3, 4):
            continue
        addr, *middle, kind, name = cols
        if not SYMBOL.fullmatch(name) or len(kind) != 1:
            continue
        try:
            addr = int(addr, 16)
            size = int(middle[0], 16) if middle else 0
        except ValueError:
            continue
        table.setdefault(addr, set()).add((kind, name, size))
    return {addr: sorted(rows) for addr, rows in table.items()}


def collect(path, table):
    by_name = {}
    for addr, rows in table.items():
        for kind, name, size in rows:
            if kind in ("T", "t") and name in NAMES and size:
                by_name.setdefault(name, set()).add((addr, size))
    functions = {}
    pages = set()
    targets = set()
    loads = usb.elf_loads(path)
    with path.open("rb") as file:
        for name in NAMES:
            found = by_name.get(name, set())
            if len(found) != 1:
                raise ValueError("missing or ambiguous function " + name)
            addr, size = next(iter(found))
            maps = [(va, off) for va, off, length in loads if va <= addr and addr+size <= va+length]
            if len(maps) != 1 or not 0 < size <= 8192 or size % 4:
                raise ValueError("invalid function mapping " + name)
            va, off = maps[0]
            file.seek(off + addr - va)
            code = file.read(size)
            if len(code) != size:
                raise ValueError("short function read")
            functions[name] = [addr, size, hashlib.sha256(code).hexdigest()]
            for offset, (w,) in enumerate(struct.iter_unpack("<I", code)):
                pc = addr + offset*4
                target = branch_target(w, pc)
                if target is not None:
                    targets.add(target)
                page = adrp_page(w, pc)
                if page is not None:
                    pages.add(page)
    # Only candidate symbols on referenced pages or exact direct branch targets;
    # additionally include a preceding symbol when its explicit size covers the page.
    addresses = sorted(table)
    selected = set(targets)
    for page in pages:
        start = bisect.bisect_left(addresses, page)
        stop = bisect.bisect_left(addresses, page + 4096)
        selected.update(addresses[start:stop])
        if start:
            prior = addresses[start-1]
            if any(prior + size > page for _, _, size in table[prior]):
                selected.add(prior)
    if len(selected) > 20000:
        raise ValueError("candidate symbol report exceeds bound")
    return {"functions": functions, "pages": sorted(pages), "branch_targets": sorted(targets),
            "symbols": {str(addr): table.get(addr, []) for addr in sorted(selected)}}


def emit(obj):
    data = json.dumps(obj, separators=(",", ":"), sort_keys=True).encode()
    if len(data) > 2*1024*1024:
        raise ValueError("link report too large")
    enc = base64.b64encode(zlib.compress(data, 9)).decode()
    chunks = [enc[i:i+1800] for i in range(0,len(enc),1800)]
    if len(chunks) > 128:
        raise ValueError("link report too many chunks")
    print("UAC_LINK_META_V1", len(data), hashlib.sha256(data).hexdigest(), len(chunks))
    for i, chunk in enumerate(chunks, 1):
        print("UAC_LINK_DATA_V1", f"{i}/{len(chunks)}", chunk)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("kernel", type=Path)
    p.add_argument("--nm", required=True)
    a = p.parse_args()
    path = a.kernel / "vmlinux"
    table = parse_nm(subprocess.check_output([a.nm, "-n", "-S", "--defined-only", str(path)], text=True).splitlines())
    emit(collect(path, table))


if __name__ == "__main__":
    main()
