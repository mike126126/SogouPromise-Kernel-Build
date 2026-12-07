#!/usr/bin/env python3
"""Report selected Linux aggregate type layouts from a public build.

The report omits source paths, addresses, and binary data; it is
not proof of complete ABI compatibility.
"""
import argparse
import base64
import zlib
import hashlib
import json
import re
import subprocess
from pathlib import Path

HEADERS = {
    "module": "include/linux/module.h",
    "module_layout": "include/linux/module.h",
    "task_struct": "include/linux/sched.h",
    "device": "include/linux/device.h",
    "timer_list": "include/linux/timer.h",
    "work_struct": "include/linux/workqueue.h",
    "mutex": "include/linux/mutex.h",
    "sk_buff": "include/linux/skbuff.h",
    "file": "include/linux/fs.h",
    "inode": "include/linux/fs.h",
}
DIE = re.compile(r"^\s*<(\d+)><([0-9a-f]+)>: Abbrev Number: \d+(?: \((DW_TAG_\w+)\))?")
ATTR = re.compile(r"^\s*<[0-9a-f]+>\s+DW_AT_(\w+)\s*:\s*(.*?)\s*$")
LAYOUT_ATTRS = ("data_member_location", "bit_size", "bit_offset", "data_bit_offset", "byte_size")


def scalar(raw):
    if raw is None:
        return None
    if re.fullmatch(r"(?:0x[0-9a-f]+|[0-9]+)", raw):
        return int(raw, 16 if raw.startswith("0x") else 10)
    # Old GCC emits constant DW_AT_data_member_location; reject expressions
    # rather than quietly regarding unknown encodings as byte offsets.
    raise ValueError("nonconstant DWARF layout attribute: " + raw)


def name(raw):
    if raw is None:
        return None
    return re.sub(r"^\(indirect string, offset: [^)]+\):\s*", "", raw)


def read_dies(output):
    roots, stack, by_offset = [], [], {}
    for line in output.splitlines():
        m = DIE.match(line)
        if m:
            depth, off, tag = int(m[1]), int(m[2], 16), m[3]
            stack = stack[:depth]
            if not tag:
                continue
            if depth != len(stack):
                raise ValueError("malformed DWARF nesting")
            node = {"tag": tag, "a": {}, "children": []}
            (stack[-1]["children"] if stack else roots).append(node)
            by_offset[off] = node
            stack.append(node)
            continue
        m = ATTR.match(line)
        if m and stack:
            stack[-1]["a"][m[1]] = m[2]
    return roots, by_offset


def walk(nodes):
    for n in nodes:
        yield n
        yield from walk(n["children"])


def refer(raw, by_offset):
    if raw is None:
        return None
    m = re.fullmatch(r"<0x([0-9a-f]+)>", raw)
    if not m or int(m[1], 16) not in by_offset:
        raise ValueError("unresolved DWARF type")
    return by_offset[int(m[1], 16)]


def type_shape(n, refs, seen):
    """Compare embedded type shapes, array bounds and pointer target names.

    Do not recursively expand pointer targets (cycles, irrelevant kernel types).
    Function pointer signatures are not fully audited by this check.
    """
    if n is None:
        return ["void"]
    if id(n) in seen:
        raise ValueError("recursive embedded DWARF type")
    a, tag = n["a"], n["tag"]
    nm = name(a.get("name"))
    sz = scalar(a.get("byte_size"))
    if tag == "DW_TAG_pointer_type":
        target = refer(a.get("type"), refs)
        return [tag, sz, name(target["a"].get("name")) if target else None,
                target["tag"] if target else None]
    if tag in ("DW_TAG_structure_type", "DW_TAG_union_type", "DW_TAG_class_type"):
        return [tag, nm, sz, fields(n, refs, seen | {id(n)})]
    if tag == "DW_TAG_array_type":
        bounds = [
            [scalar(c["a"].get(k)) for k in ("lower_bound", "upper_bound", "count")]
            for c in n["children"] if c["tag"] == "DW_TAG_subrange_type"
        ]
        return [tag, bounds, type_shape(refer(a.get("type"), refs), refs, seen | {id(n)})]
    if tag in ("DW_TAG_typedef", "DW_TAG_const_type", "DW_TAG_volatile_type", "DW_TAG_restrict_type"):
        return [tag, nm, type_shape(refer(a.get("type"), refs), refs, seen | {id(n)})]
    if tag == "DW_TAG_base_type":
        return [tag, nm, sz, a.get("encoding")]
    if tag == "DW_TAG_enumeration_type":
        return [tag, nm, sz, [[name(c["a"].get("name")), c["a"].get("const_value")]
                               for c in n["children"] if c["tag"] == "DW_TAG_enumerator"]]
    raise ValueError("unsupported embedded DWARF type: " + tag)


def fields(n, refs, seen):
    result = []
    for m in n["children"]:
        if m["tag"] != "DW_TAG_member":
            continue
        a = m["a"]
        offset = scalar(a.get("data_member_location"))
        if offset is None and n["tag"] != "DW_TAG_union_type":
            raise ValueError("missing member offset")
        result.append([name(a.get("name")), 0 if offset is None else offset,
                       *[scalar(a.get(k)) for k in LAYOUT_ATTRS[1:]],
                       type_shape(refer(a.get("type"), refs), refs, seen)])
    return result


def extract(path, targets):
    output = subprocess.check_output(["readelf", "--debug-dump=info", str(path)], text=True)
    roots, refs = read_dies(output)
    records = {}
    for n in walk(roots):
        a = n["a"]
        nm = name(a.get("name"))
        if n["tag"] != "DW_TAG_structure_type" or nm not in targets or "byte_size" not in a:
            continue  # skip declarations
        fs = fields(n, refs, {id(n)})
        anchors = [[name(c["a"].get("name")), scalar(c["a"].get("decl_line"))]
                   for c in n["children"] if c["tag"] == "DW_TAG_member"
                   and c["a"].get("name") and c["a"].get("decl_line")]
        invariant = {"size": scalar(a["byte_size"]), "fields": fs}
        if nm in records:
            if records[nm]["layout"] != invariant or records[nm]["anchors"] != anchors:
                raise ValueError("conflicting complete definitions for struct " + nm)
            records[nm]["definitions"] += 1
        else:
            records[nm] = {"layout": invariant, "anchors": anchors, "definitions": 1}
    missing = set(targets) - records.keys()
    if missing:
        raise ValueError("missing complete DWARF types: " + ", ".join(sorted(missing)))
    return records



def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("module", type=Path)
    a = p.parse_args()
    # Read once: reject incomplete/conflicting layouts for each type separately.
    roots, refs = read_dies(subprocess.check_output(
        ["readelf", "--debug-dump=info", str(a.module)], text=True))
    nodes = {nm: [] for nm in HEADERS}
    for n in walk(roots):
        attrs = n["a"]
        nm = name(attrs.get("name"))
        if n["tag"] == "DW_TAG_structure_type" and nm in nodes and "byte_size" in attrs:
            nodes[nm].append(n)
    rejected = []
    for nm, entries in nodes.items():
        try:
            if not entries:
                raise ValueError("missing complete definitions")
            layouts = [{"size": scalar(n["a"]["byte_size"]),
                        "fields": fields(n, refs, {id(n)})} for n in entries]
            if any(layout != layouts[0] for layout in layouts[1:]):
                raise ValueError("conflicting complete definitions")
            blob = json.dumps(layouts[0], sort_keys=True, separators=(",", ":")).encode()
            digest = hashlib.sha256(blob).hexdigest()
            payload = base64.b64encode(zlib.compress(blob, 9)).decode()
            # Fixed small chunks keep each diagnostic line below log line limits.
            chunks = [payload[i:i + 2000] for i in range(0, len(payload), 2000)]
            print(f"ABI_META_V1 {nm} {layouts[0]['size']} {len(entries)} {digest} {len(chunks)}")
            for i, chunk in enumerate(chunks):
                print(f"ABI_LAYOUT_V1 {nm} {i+1}/{len(chunks)} {chunk}")
        except ValueError as e:
            rejected.append(nm)
            print(f"ABI_REJECT_V1 {nm} {e}")
    if rejected:
        raise SystemExit("Incomplete ABI diagnostic: " + ", ".join(rejected))
    print("All selected candidate layouts extracted; no compatibility claim.")


if __name__ == "__main__":
    main()
