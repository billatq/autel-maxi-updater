"""Offline TS401 GL V5.61 inspection. Run beside the original ZIP files."""

import csv
import hashlib
import re
import struct
from pathlib import Path
from zipfile import ZipFile


OUT = Path("inspect")
BASE = 0x08004000
TAG = bytes(c ^ 255 for c in b"TS401")


def payload(archive, name):
    data = archive.read(name)
    if not data.startswith(TAG):
        raise ValueError(f"Missing TS401 identifier in {name}")
    return data[len(TAG):]


# Encoded all-zero block at the reserved Cortex-M vectors 8 and 9.
APP_MASK = bytes.fromhex("9976f7e7e8bf1475")


def app_bytes(data):
    if len(data) % 8 or data[32:40] != APP_MASK:
        raise ValueError("Unexpected block encoding")
    app = bytearray()
    for i in range(0, len(data), 8):
        block = bytes(a ^ b for a, b in zip(data[i:i+8], APP_MASK))
        for shift in (0, 4):
            for lo, hi in zip(block[:4], block[4:]):
                app.append(((lo >> shift) & 15) | (((hi >> shift) & 15) << 4))
    sp, reset = struct.unpack_from("<II", app)
    if (sp, reset) != (0x20006660, 0x08040A79) or b"V5.61" not in app:
        raise ValueError("Unexpected application vectors or version")
    if struct.pack("<II", BASE, 0xE000ED08) not in app:
        raise ValueError("Missing expected vector table relocation")
    return bytes(app)


def decode_app(data):
    app = app_bytes(data)
    sp, reset = struct.unpack_from("<II", app)
    print(f"App: {len(app)} bytes, SP={sp:#010x}, reset={reset:#010x}")
    (OUT / "app.raw").write_bytes(app)
    with (OUT / "strings.txt").open("w") as f:
        for m in re.finditer(rb"[ -~]{5,}", app):
            print(f"{BASE + m.start():08x}", m.group().decode("ascii"), file=f)


def radio_profiles(app):
    """Interpret the V5.61 presets using TI CC110x registers and a 26 MHz crystal."""
    with (OUT / "radio.csv").open("w", newline="") as f:
        rows = csv.writer(f)
        rows.writerow(["flash_address", "freq_word", "base_MHz", "modulation",
                       "nominal_baud", "raw_profile"])
        for pos in range(0x3a910, 0x3ad90, 48):
            reg = app[pos:pos+48]
            freq = int.from_bytes(reg[13:16], "big")
            mode = {0: "2-FSK", 3: "ASK/OOK"}[(reg[18] >> 4) & 7]
            baud = 26_000_000 * (256 + reg[17]) * 2**(reg[16] & 15) / 2**28
            rows.writerow([hex(BASE + pos), f"{freq:06X}", f"{freq * 26 / 65536:.6f}",
                           mode, f"{baud:.2f}", reg.hex()])


def resource_index(data):
    if not data.endswith(b"\xaa\xaa\x55\x55"):
        raise ValueError("Unexpected AUT trailer")
    entry = struct.Struct("<32s6I8x")
    dirs = {0: Path()}
    end = len(data) - 4
    files = {}
    for pos in range(0, end, entry.size):
        if data[pos] == 255:
            break
        name, parent, child, sibling, start, size, is_dir = entry.unpack_from(data, pos)
        name = name.split(b"\0")[0].decode("ascii")
        if pos == 0 and name == "/":
            continue
        if not re.fullmatch(r"[\w.-]+", name) or name in (".", ".."):
            raise ValueError("Invalid resource path")
        path = dirs[parent] / name
        if is_dir:
            dirs[pos] = path
        else:
            # In V5.61 the data grows backwards from the trailer.
            if start + size != end or path in files:
                raise ValueError(f"Unexpected resource extent for {path}")
            files[path] = (start, size, pos)
            end = start
    if pos > end or data[pos:end] != b"\xff" * (end - pos):
        raise ValueError("Invalid directory boundary")
    return files


def extract_resources(data):
    files = resource_index(data)
    with (OUT / "manifest.csv").open("w", newline="") as f:
        csvout = csv.writer(f)
        csvout.writerow(["path", "aut_offset", "bytes", "sha256"])
        for path, (start, size, _) in files.items():
            blob = data[start:start+size]
            dest = OUT / "resources" / path
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(blob)
            csvout.writerow([path, start + len(TAG), size, hashlib.sha256(blob).hexdigest()])
    print(f"AUT: {len(files)} files")


if __name__ == "__main__":
    OUT.mkdir(exist_ok=True)
    with ZipFile("TS401_Update_GL_V5.61.zip") as archive:
        decode_app(payload(archive, "TS401_GL_V5.61.bin"))
        radio_profiles((OUT / "app.raw").read_bytes())
        extract_resources(payload(archive, "TS401_V5.61.aut"))
