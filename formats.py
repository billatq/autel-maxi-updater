"""TS401 image tag, database validation and AUT resource directory."""

from hashlib import sha256
import re
import struct
from pathlib import Path

from tables import Table

TAG = bytes(c ^ 255 for c in b"TS401")
PAYLOAD_HASHES = {
    "stock": "b73faa8f6bf1d3c93b5b4c269bbbbf3759d4c341c1d3036c6a2f9e0ce78cc9a6",
    "programming": "2a93ec231c93be2f23cd47a38c124f70a1df636ef8e0eab9b439e1a1fbaf82ec",
    "programming-sorted": "1070788ea23106df0c7fea9f655f994777e780bcc3f784ed949a4c4adb93455f",
}


def load_aut(path, edition):
    data = path.read_bytes()
    if not data.startswith(TAG):
        raise ValueError("Missing TS401 tag")
    payload = data[len(TAG):]
    if sha256(payload).hexdigest() != PAYLOAD_HASHES[edition]:
        raise ValueError(f"Expected the verified {edition} V5.61 payload")
    tables = {}
    for resource, (offset, size, _) in resource_index(payload).items():
        if resource.suffix != ".tab":
            continue
        blob = payload[offset:offset+size]
        table = Table(blob)
        if table.encode() != blob:
            raise ValueError(f"Invalid table: {resource}")
        tables[resource.stem] = table
    if not {"us_menu", "eu_menu", "Active", "Express"} <= tables.keys():
        raise ValueError("Missing required TS401 database tables")
    return payload, tables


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
