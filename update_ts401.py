"""Offline TS401 Update DTC rehearsal. No serial port is opened."""
import argparse
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from struct import pack

from tables import Table
from unpack import TAG, resource_index


@dataclass(frozen=True)
class Step:
    name: str
    data: bytes
    timeout_ms: int
    ack: int | None = None

    def check(self, reply):
        if self.name == "finish":
            # One observed 0x85 reply does not establish flash verification.
            raise ValueError("Final device status is not yet defined")
        if self.name == "identify":
            valid = reply == b"TS401"
        else:
            valid = len(reply) == 6 and reply[:3] == bytes((0xb4, 0x96, self.ack))
        if not valid:
            raise ValueError(f"{self.name}: unexpected reply {reply.hex(' ') or '(empty)'}")


IDENTIFY = Step("identify", bytes.fromhex("aa55c9"), 2000)


def load_aut(path):
    data = path.read_bytes()
    if not data.startswith(TAG):
        raise ValueError("Missing TS401 tag")
    payload = data[len(TAG):]
    files = resource_index(payload)
    tables = {p.stem: payload[o:o+n] for p,(o,n,_) in files.items() if p.suffix == ".tab"}
    if not {"us_menu", "eu_menu", "Active", "Express"} <= tables.keys():
        raise ValueError("Missing required TS401 database tables")
    for name, blob in tables.items():
        if Table(blob).encode() != blob:
            raise ValueError(f"Invalid table: {name}")
    return payload


def steps(payload):
    if not payload:
        raise ValueError("Empty payload")
    yield IDENTIFY
    yield Step("select database", bytes.fromhex("aa55c00504030201ff"), 2000, 0x81)
    yield Step("erase", bytes.fromhex("aa55c20000000000ff"), 300000, 0x83)
    yield from blocks(payload, 0)
    yield Step("finish", bytes.fromhex("aa55c3ff"), 2000)


def blocks(payload, base):
    # The Windows code reuses a stack buffer, leaving trailer byte 4
    # untouched. Model a zero-filled initial stack, then preserve it.
    buf = bytearray(2048+6)
    for i, offset in enumerate(range(0, len(payload), 2048)):
        chunk = payload[offset:offset+2048]
        n = len(chunk)
        header = pack("<3sIHB", b"\xaa\x55\xc1", base+offset, n+6, 0xff)
        yield Step(f"header {i}", header, 2000, 0x82)
        buf[:n] = chunk
        buf[n:n+4] = pack("<I", sum(chunk))
        buf[n+5] = i & 255
        yield Step(f"data {i}", bytes(buf[:n+6]), 10000, 0x84)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dry-run", required=True, type=Path, metavar="FILE.aut")
    args = parser.parse_args()
    payload = load_aut(args.dry_run)
    digest = sha256()
    total = 0
    for count, step in enumerate(steps(payload), 1):
        total += len(step.data)
        digest.update(step.data)
    print(f"Offline only: {len(payload):,} payload bytes, {(count-4)//2:,} blocks, "
          f"{count:,} sends, {total:,} wire bytes")
    print("Simulated TX SHA256:", digest.hexdigest())
