"""Compare a USBPcap classic PCAP from the TS401 with an offline AUT rehearsal."""
import argparse
import re
from collections import Counter
from pathlib import Path
from struct import Struct

from update_ts401 import load_aut, steps


def transfers(path, bus, device):
    packet = Struct("<IIII")
    usb = Struct("<HQIHBHHBBI")
    with path.open("rb") as f:
        head = f.read(24)
        if head[:4] != bytes.fromhex("d4c3b2a1") or int.from_bytes(head[20:], "little") != 249:
            raise ValueError("Expected little-endian classic USBPcap")
        while record := f.read(packet.size):
            sec, usec, size, original = packet.unpack(record)
            if size != original or size > 1024*1024:
                raise ValueError("Truncated or oversized packet")
            data = f.read(size)
            if len(data) != size:
                raise ValueError("Incomplete capture")
            h, _, status, _, info, b, d, ep, kind, length = usb.unpack_from(data)
            if (b, d, kind) != (bus, device, 3) or ep not in (3, 0x81):
                continue
            if status and length:
                raise ValueError(f"USB status {status:#x} on endpoint {ep:#x}")
            if not length or bool(info & 1) != bool(ep & 128):
                continue
            if h < usb.size or h + length != size:
                raise ValueError("USB data length mismatch")
            yield sec*1_000_000+usec, ep, data[h:]


def messages(packets):
    """Combine adjacent transfers in one direction, including split replies."""
    previous = None
    buf = bytearray()
    for timestamp, endpoint, data in packets:
        if previous != endpoint:
            if buf:
                yield start, previous, bytes(buf)
            start = timestamp
            previous = endpoint
            buf.clear()
        buf.extend(data)
        if len(buf) > 65536:
            raise ValueError("No direction change within 64 KiB")
    if buf:
        yield start, previous, bytes(buf)


def normalize_blocks(packets, planned):
    """Verify repeated attempts before keeping the last acknowledged pair per block."""
    result = []
    patterns = Counter()
    pattern = ""
    i = 3
    for pos, event in enumerate(packets):
        _, ep, data = event
        if i == len(planned)-1:
            print("Block sequences:", patterns)
            return result + packets[pos:]
        header, body = planned[i:i+2]
        if ep == 3:
            if data == header.data:
                pattern += "H"
            elif data[:-2] == body.data[:-2] and data[-1:] == body.data[-1:]:
                pattern += "D"
            else:
                raise ValueError(f"Unexpected TX during {header.name}: {data[:12].hex()}")
        elif len(data) == 6 and data[:2] == b"\xb4\x96" and data[-1] == 0x23:
            pattern += f"{data[2]:02x}"
            if data[2] == 0x84:
                if not re.fullmatch(r"(H+82H+De1)*H+82D84", pattern):
                    raise ValueError(f"Unexpected sequence at {header.name}: {pattern}")
                if data[3:5] != packets[pos-1][2][-2:]:
                    raise ValueError(f"Bad trailer echo at {body.name}")
                patterns[pattern] += 1
                result.extend(packets[pos-3:pos+1])
                pattern = ""
                i += 2
        else:
            raise ValueError(f"Unexpected RX during {header.name}: {data.hex()}")
    raise ValueError("Capture ended before finish")


def compare(path, archive, bus, device, firmware=None):
    packets = list(transfers(path, bus, device))
    events = list(messages(packets))
    print("Bulk messages:", len(events))
    for t, ep, data in events[:6]:
        print(f"{t/1e6:.6f} {'TX' if ep == 3 else 'RX'} {len(data)} bytes: {data[:16].hex(' ')}")
    if firmware:
        from validate_firmware import firmware_steps, validate
        planned = list(firmware_steps(validate(firmware.read_bytes())))
        # The captured Windows firmware run contains duplicate erase TXs
        # before one ACK. Preserve the first timestamp for latency analysis.
        erase = planned[2].data
        for i, (t, ep, data) in enumerate(events):
            if ep == 3 and data == erase * 2:
                print("Repeated firmware erase before ACK")
                events[i] = (t, ep, erase)
    else:
        planned = list(steps(load_aut(archive)))
    # Consecutive unacknowledged retries are separate requests, not one
    # fragmented command. Preserve their boundaries for pre-erase failures.
    if not any(ep == 3 and data == planned[2].data for _, ep, data in events):
        selects = [t for t, ep, data in packets if ep == 3 and data == planned[1].data]
        if selects:
            print("Selection requests:", len(selects), "at ms from first:",
                  [round((t-selects[0])/1000, 2) for t in selects])
            print("Subsequent RX:", Counter(data.hex(" ") for t, ep, data in packets
                                            if t >= selects[0] and ep == 0x81))
            print("No erase frame observed; incomplete transfer.")
            return
    selects = [i for i, (_, ep, data) in enumerate(events) if ep == 3 and data == planned[1].data]
    if not selects:
        print("No matching selection observed")
        return
    if len(selects) != 1 or selects[0] < 2:
        raise ValueError("Expected one update session preceded by identity")
    pos = selects[0]-2
    # In the Windows 7 trace each frame fits in one USB transfer. Grouping
    # adjacent OUT transfers would merge repeated headers with data.
    if pos+6 < len(events) and any(ep == 3 and len(data) > 2054 for _, ep, data in events):
        start = next(i for i, event in enumerate(packets) if event == events[pos+6])
        events = events[:pos+6] + normalize_blocks(packets[start:], planned)
    replies = Counter()
    spare = Counter()
    for step in planned:
        if pos >= len(events):
            raise ValueError(f"Capture ended before {step.name}")
        t, ep, data = events[pos]
        if ep != 3:
            raise ValueError(f"Expected TX at {step.name}")
        if data != step.data:
            if (step.name.startswith("data ") and len(data) == len(step.data)
                    and data[:-2] == step.data[:-2] and data[-1] == step.data[-1]):
                spare[(step.data[-2], data[-2])] += 1
            else:
                diff = next((i for i,(a,b) in enumerate(zip(data, step.data)) if a != b),
                            min(len(data), len(step.data)))
                raise ValueError(f"{step.name} differs at byte {diff}: "
                                 f"captured {data[diff:diff+12].hex()}, expected {step.data[diff:diff+12].hex()}")
        pos += 1
        if step.name == "finish":
            print("Post-finish messages:", [(hex(e), x[:32].hex()) for _,e,x in events[pos:pos+4]])
            if (pos >= len(events) or events[pos][1] != 0x81 or
                    events[pos][2] != b"\xb4\x96\x85" + reply[3:]):
                raise ValueError("Missing or unexpected finish response")
            break
        if pos >= len(events) or events[pos][1] != 0x81:
            raise ValueError(f"Missing response to {step.name}")
        rt, _, reply = events[pos]
        step.check(reply)
        if step == planned[2]:
            print(f"Erase response after {(rt-t)/1e6:.3f} seconds")
        replies[reply.hex(" ")] += 1
        pos += 1
    print("Host frames compared:", len(planned), "spare-byte differences (expected, actual):", spare)
    print("Distinct replies:", len(replies), "most frequent:", replies.most_common(10))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pcap", type=Path)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--archive", type=Path, default=Path("inspect/stock/TS401-stock.aut"))
    group.add_argument("--firmware", type=Path, metavar="FILE.bin")
    parser.add_argument("--bus", type=int, default=3)
    parser.add_argument("--device", type=int, default=1)
    args = parser.parse_args()
    compare(args.pcap, args.archive, args.bus, args.device, args.firmware)
