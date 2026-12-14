"""Compare macOS USB registry entries without opening the scanner."""
import json
import plistlib
import re
import subprocess
from pathlib import Path


def devices():
    raw = subprocess.check_output(["ioreg", "-a", "-r", "-c", "IOUSBHostDevice", "-l", "-w0"])
    # Some STM32 serial descriptors contain control bytes illegal in XML 1.0.
    raw = re.sub(rb"[\x00-\x08\x0b\x0c\x0e-\x1f]", b"_", raw)
    found = {}

    def walk(node, device=None):
        if node.get("IOObjectClass") == "IOUSBHostDevice":
            key = f"{node['idVendor']:04x}:{node['idProduct']:04x}@{node.get('locationID', 0):08x}"
            device = found.setdefault(key, dict(product=node.get("USB Product Name", ""),
                                                interfaces=[], ports=[], disks=[]))
        if device is not None:
            if "bInterfaceClass" in node and "bInterfaceNumber" in node:
                fields = ("bInterfaceNumber", "bInterfaceClass", "bInterfaceSubClass", "bInterfaceProtocol")
                device["interfaces"].append({k:node.get(k) for k in fields})
            for prop, field in (("IOCalloutDevice", "ports"), ("BSD Name", "disks")):
                if prop in node:
                    device[field].append(node[prop])
        for child in node.get("IORegistryEntryChildren", []):
            walk(child, device)

    for root in plistlib.loads(raw):
        walk(root)
    return found


if __name__ == "__main__":
    input("Disconnect the TS401, then press Return: ")
    baseline = devices()
    result = {}
    for mode, prompt in (("normal", "Connect the TS401 normally"),
                         ("update", "Disconnect, power off, hold N and reconnect USB for Update Mode")):
        input(prompt + ". Wait for detection, then press Return: ")
        result[mode] = {k:v for k,v in devices().items() if k not in baseline}
        print(json.dumps(result[mode], indent=2) if result[mode] else "No new USB device detected.")
    path = Path("inspect/ts401-usb.json")
    path.parent.mkdir(exist_ok=True)
    path.write_text(json.dumps(result, indent=2)+"\n")
    print(path)
