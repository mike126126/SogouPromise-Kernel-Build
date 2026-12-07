#!/usr/bin/env python3
"""Report public candidate UAC2 aggregate fields and selected integration code.
No vendor firmware, module or device is accessed by this diagnostic.
"""
import argparse
import base64
import hashlib
import json
import subprocess
import zlib
from pathlib import Path

import dwarf_layout as dw
import usb_audio_report as usb

# Direct kernel types used by the unchanged UAC implementation or its inline APIs.
TYPES = (
    "usb_function", "usb_function_instance", "usb_configuration",
    "usb_composite_dev", "usb_gadget", "usb_ep", "usb_request",
    "usb_ep_ops", "config_group", "config_item", "config_item_type",
    "configfs_attribute", "snd_card", "snd_pcm", "snd_pcm_substream",
    "snd_pcm_runtime", "snd_pcm_hardware", "snd_pcm_ops", "snd_dma_buffer",
)
# Additional integration paths likely to expose access offsets and config differences.
EXTRA_FUNCTIONS = (
    "snd_register_device", "snd_unregister_device",
    "usb_gstrings_attach", "composite_dev_prepare", "composite_dev_cleanup",
    "composite_os_desc_req_prepare", "configfs_composite_unbind",
    "config_item_init_type_name", "snd_pcm_hw_constraint_integer",
    "_snd_pcm_stream_lock_irqsave", "snd_pcm_stream_unlock_irqrestore",
    "snd_pcm_hw_params", "snd_pcm_open", "snd_pcm_release",
    "dwc2_hsotg_ep_alloc_request", "dwc2_hsotg_ep_free_request",
    "dwc2_hsotg_ep_enable", "dwc2_hsotg_ep_disable",
    "dwc2_hsotg_ep_dequeue", "dwc2_hsotg_complete_request",
)

def type_report(modules, targets=TYPES):
    groups = {n: [] for n in targets}
    for module in modules:
        roots, refs = dw.read_dies(subprocess.check_output(
            ["readelf", "--debug-dump=info", str(module)], text=True))
        for n in dw.walk(roots):
            attrs = n["a"]
            name = dw.name(attrs.get("name"))
            if n["tag"] != "DW_TAG_structure_type" or name not in groups or "byte_size" not in attrs:
                continue
            # Keep explicit failure for unknown offset encodings; do not infer.
            try:
                layout = {"size": dw.scalar(attrs["byte_size"]),
                          "fields": dw.fields(n, refs, {id(n)})}
                groups[name].append((module.name, layout, None))
            except ValueError as e:
                groups[name].append((module.name, None, str(e)))
    for name, entries in groups.items():
        if not entries:
            print("UAC_TYPE_REJECT_V1", name, "missing complete definition")
            continue
        if any(e[2] is not None for e in entries):
            print("UAC_TYPE_REJECT_V1", name, "unsupported field encoding")
            continue
        layout = entries[0][1]
        if any(e[1] != layout for e in entries[1:]):
            print("UAC_TYPE_REJECT_V1", name, "conflicting complete definitions")
            continue
        payload = json.dumps(layout, sort_keys=True, separators=(",", ":")).encode()
        if len(payload) > 2 * 1024 * 1024:
            print("UAC_TYPE_REJECT_V1", name, "record exceeds limit")
            continue
        encoded = base64.b64encode(zlib.compress(payload, 9)).decode()
        pieces = [encoded[i:i+2000] for i in range(0,len(encoded),2000)]
        if not (1 <= len(pieces) <= 128):
            print("UAC_TYPE_REJECT_V1", name, "too many chunks")
            continue
        print("UAC_TYPE_META_V1", name, layout["size"], len(entries),
              hashlib.sha256(payload).hexdigest(), len(pieces))
        for i, piece in enumerate(pieces,1):
            print("UAC_TYPE_LAYOUT_V1", name, f"{i}/{len(pieces)}", piece)
    print("Candidate-only DWARF records; missing/unsupported types require manual review.")

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("kernel", type=Path)
    p.add_argument("bundle", type=Path)
    p.add_argument("--nm", required=True)
    a = p.parse_args()
    type_report([a.bundle / "u_audio.ko", a.bundle / "usb_f_uac2.ko"])
    # Preserve the original diagnostic's report format, using disjoint names.
    assert not set(EXTRA_FUNCTIONS) & set(usb.FUNCTIONS)
    usb.FUNCTIONS = EXTRA_FUNCTIONS
    usb.report_functions(a.kernel / "vmlinux", a.nm)
    print("Extended public diagnostic complete; no claim of device compatibility.")

if __name__ == "__main__":
    main()
