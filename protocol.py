"""TS401 command framing, acknowledgments and transfer sequencing."""
from dataclasses import dataclass
from struct import pack
from time import sleep

from firmware import BASE


@dataclass(frozen=True)
class Step:
    name: str
    data: bytes
    timeout_ms: int
    ack: int | None = None


IDENTIFY = Step("identify", bytes.fromhex("aa55c9"), 2000)


def steps(payload, *, firmware=False):
    if not payload:
        raise ValueError("Empty payload")
    yield IDENTIFY
    if firmware:
        yield Step("select program", bytes.fromhex("aa55c00102030405ff"), 2000, 0x81)
        yield Step("erase program", bytes.fromhex("aa55c200400008f2ff"), 30000, 0x83)
    else:
        yield Step("select database", bytes.fromhex("aa55c00504030201ff"), 2000, 0x81)
        yield Step("erase database", bytes.fromhex("aa55c20000000000ff"), 300000, 0x83)

    base = BASE if firmware else 0
    buf = bytearray(2048 + 6)
    for i, offset in enumerate(range(0, len(payload), 2048)):
        chunk = payload[offset:offset+2048]
        n = len(chunk)
        header = pack("<3sIHB", b"\xaa\x55\xc1", base+offset, n+6, 0xff)
        yield Step(f"header {i}", header, 2000, 0x82)
        buf[:n] = chunk
        buf[n:n+4] = pack("<I", sum(chunk))
        # A short final block inherits byte n+4 from the preceding buffer.
        if n == 2048:
            buf[n+4] = 0xc7 if i == 0 else 0x20
        buf[n+5] = i & 255
        yield Step(f"data {i}", bytes(buf[:n+6]), 10000, 0x84)
    yield Step("finish", bytes.fromhex("aa55c3ff"), 2000, 0x85)


def exchange(port, step, echo=None):
    if port.in_waiting:
        raise ValueError(f"Unexpected input before {step.name}")
    port.timeout = step.timeout_ms / 1000
    if port.write(step.data) != len(step.data):
        raise OSError(f"Short write at {step.name}")
    if step == IDENTIFY:
        if port.read(5) != b"TS401":
            raise ValueError("identify: expected TS401")
        return True
    reply = port.read(6)
    if len(reply) != 6 or reply[:2] != b"\xb4\x96" or reply[-1] != 0x23:
        raise ValueError(f"{step.name}: incomplete or invalid ACK {reply.hex(' ')}")
    if step.ack == 0x84 and reply[2] == 0xe1:
        return False
    if reply[2] != step.ack:
        raise ValueError(f"{step.name}: unexpected ACK {reply.hex(' ')}")
    if echo is not None and reply[3:5] != echo:
        raise ValueError(f"{step.name}: wrong trailer echo {reply.hex(' ')}")
    return True


def transfer(port, plan, pause=sleep, report=print):
    identify, select, erase = plan[:3]
    exchange(port, identify)
    report(f"TS401 identified; {select.name}")
    pause(0.1)
    exchange(port, select)
    pause(0.1)
    report(f"Starting {erase.name}; keep USB connected")
    exchange(port, erase)
    pause(0.5)
    total = (len(plan)-4)//2
    retries = 0
    for block in range(total):
        header, body = plan[3+2*block:5+2*block]
        echo = body.data[-2:]
        for attempt in range(3):
            exchange(port, header)
            if exchange(port, body, echo):
                break
            if attempt == 2:
                raise ValueError(f"Repeated E1 at block {block}")
            retries += 1
            pause(0.05)
        if (block+1) % (16 if total < 128 else 128) == 0 or block+1 == total:
            report(f"{block+1}/{total} blocks acknowledged; {retries} retries")
    exchange(port, plan[-1], echo)
    report("Finish acknowledged. Check the TS401 display for completion.")
