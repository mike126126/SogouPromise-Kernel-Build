#!/usr/bin/env python3
"""Public build-only UAC2 diagnostics: imports, exports and selected AArch64 function bytes.
No original firmware is consumed; no module is loaded and no binary is published.
"""
import argparse
import base64
import hashlib
import re
import struct
import subprocess
from pathlib import Path

FUNCTIONS = (
    "usb_function_register", "usb_function_unregister", "usb_get_function_instance",
    "usb_put_function_instance", "usb_add_function", "usb_remove_function",
    "usb_interface_id", "usb_string_ids_tab", "usb_ep_autoconfig",
    "usb_assign_descriptors", "usb_free_all_descriptors", "config_ep_by_speed",
    "usb_ep_alloc_request", "usb_ep_free_request", "usb_ep_enable",
    "usb_ep_disable", "usb_ep_queue", "usb_ep_dequeue",
    "config_group_init_type_name", "configfs_composite_bind",
    "gadget_dev_desc_UDC_store", "ffs_alloc_inst", "mtp_alloc_inst",
    "ptp_alloc_inst", "android_setup", "android_disconnect",
    "snd_card_new", "snd_card_register", "snd_card_free", "snd_pcm_new",
    "snd_pcm_set_ops", "snd_pcm_period_elapsed", "snd_pcm_lib_ioctl",
    "snd_pcm_lib_malloc_pages", "snd_pcm_lib_free_pages",
    "snd_pcm_lib_preallocate_pages_for_all",
)


def exports(path):
    records = {}
    for line in path.read_text().splitlines():
        cols = line.split()
        if len(cols) >= 4:
            records[cols[1]] = (cols[2], cols[3])
    return records


def module_imports(path):
    result = set()
    elf = subprocess.check_output(["readelf", "-h", str(path)], text=True)
    if not ("ELF64" in elf and "little endian" in elf and "AArch64" in elf
            and re.search(r"Type:\s+REL\b", elf)):
        raise ValueError(f"incorrect ELF identity for {path.name}")
    info = subprocess.check_output(["readelf", "-p", ".modinfo", str(path)], text=True)
    for line in info.splitlines():
        if "vermagic=" in line or "depends=" in line:
            print("UAC_MODULE_META_V1", path.name, line.split("]", 1)[-1].strip())
    if "vermagic=4.4.143 SMP preempt mod_unload aarch64" not in info:
        raise ValueError(f"unexpected module vermagic: {path.name}")
    section = subprocess.check_output(["readelf", "-SW", str(path)], text=True)
    m = re.search(r"\]\s+\.gnu\.linkonce\.this_module\s+\S+\s+\S+\s+\S+\s+(\w+)", section)
    if not m or int(m[1], 16) != 768 or re.search(r"\]\s+__versions\s", section):
        raise ValueError(f"unexpected module section layout: {path.name}")
    print("UAC_MODULE_SECTION_V1", path.name, "768")
    sym = subprocess.check_output(["readelf", "-Ws", str(path)], text=True)
    for row in sym.splitlines():
        cols = row.split()
        if len(cols) >= 8 and cols[6] == "UND":
            result.add(cols[7])
    return result


def elf_loads(path):
    """Read file-backed PT_LOAD mappings from a little-endian ELF64."""
    with path.open("rb") as f:
        hdr = f.read(64)
        if hdr[:6] != b"\x7fELF\x02\x01" or struct.unpack_from("<H", hdr, 18)[0] != 183:
            raise ValueError("candidate vmlinux is not AArch64 ELF64")
        phoff = struct.unpack_from("<Q", hdr, 32)[0]
        entsize, count = struct.unpack_from("<HH", hdr, 54)
        if entsize != 56 or not 0 < count < 1000:
            raise ValueError("unexpected program header table")
        f.seek(phoff)
        loads = []
        for _ in range(count):
            typ, flg, off, va, pa, filesz, memsz, align = struct.unpack("<IIQQQQQQ", f.read(56))
            if typ == 1 and flg & 1 and filesz <= memsz:
                loads.append((va, off, filesz))
    return loads


def report_functions(path, nm):
    table = {}
    out = subprocess.check_output([nm, "-S", "--defined-only", str(path)], text=True)
    for line in out.splitlines():
        cols = line.split()
        if len(cols) == 4 and cols[2] in ("T", "t") and cols[3] in FUNCTIONS:
            table.setdefault(cols[3], []).append((int(cols[0], 16), int(cols[1], 16)))
    loads = elf_loads(path)
    with path.open("rb") as f:
        for name in FUNCTIONS:
            found = table.get(name, [])
            if len(set(found)) != 1:
                print("UAC_FUNC_MISSING_V1", name)
                continue
            addr, size = found[0]
            maps = [(va, off) for va, off, fs in loads if va <= addr and addr + size <= va + fs]
            if len(maps) != 1 or size <= 0 or size > 8192 or size % 4:
                print("UAC_FUNC_MISSING_V1", name)
                continue
            va, off = maps[0]
            f.seek(off + addr - va)
            code = f.read(size)
            if len(code) != size:
                raise ValueError("short read")
            b64 = base64.b64encode(code).decode()
            chunks = [b64[i:i+2000] for i in range(0, len(b64), 2000)]
            print("UAC_FUNC_META_V1", name, size, hashlib.sha256(code).hexdigest(), len(chunks))
            for i, chunk in enumerate(chunks):
                print("UAC_FUNC_BYTES_V1", name, f"{i+1}/{len(chunks)}", chunk)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("kernel", type=Path)
    p.add_argument("bundle", type=Path)
    p.add_argument("--nm", required=True)
    a = p.parse_args()
    kernel_exp = exports(a.kernel / "Module.symvers")
    bundle_exp = exports(a.bundle / "Module.symvers")
    bad = []
    for filename in ("u_audio.ko", "usb_f_uac2.ko"):
        path = a.bundle / filename
        print("UAC_MODULE_SHA256_V1", filename, hashlib.sha256(path.read_bytes()).hexdigest())
        for sym in sorted(module_imports(path)):
            if sym in bundle_exp:
                provider, kind = bundle_exp[sym]
                provider = Path(provider).name
                print("UAC_IMPORT_V1", filename, sym, "bundle", provider, kind)
            elif sym in kernel_exp:
                provider, kind = kernel_exp[sym]
                print("UAC_IMPORT_V1", filename, sym, "kernel", provider, kind)
            else:
                print("UAC_IMPORT_V1", filename, sym, "unresolved", "-", "-")
                bad.append(sym)
    report_functions(a.kernel / "vmlinux", a.nm)
    if bad:
        raise SystemExit("Missing candidate exports: " + ", ".join(bad))
    print("Candidate module linkage diagnostics complete. Not a device compatibility claim.")


if __name__ == "__main__":
    main()
