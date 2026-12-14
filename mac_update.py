"""Native TS401 V5.61 database or stock application update over macOS CDC ACM."""
import argparse
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from time import sleep

from ts401_identify import open_scanner
from update_ts401 import load_aut, steps


PAYLOAD_HASHES = {
    "stock": "b73faa8f6bf1d3c93b5b4c269bbbbf3759d4c341c1d3036c6a2f9e0ce78cc9a6",
    "programming": "2a93ec231c93be2f23cd47a38c124f70a1df636ef8e0eab9b439e1a1fbaf82ec",
    "programming-sorted": "1070788ea23106df0c7fea9f655f994777e780bcc3f784ed949a4c4adb93455f",
}


def live_plan(path, edition):
    if edition == "firmware":
        from validate_firmware import firmware_steps, validate
        plan = list(firmware_steps(validate(path.read_bytes())))
        # Windows repeated erase at 5.125 s; its one ACK arrived at 5.313 s.
        plan[2] = replace(plan[2], timeout_ms=30000)
    else:
        payload = load_aut(path)
        if sha256(payload).hexdigest() != PAYLOAD_HASHES[edition]:
            raise ValueError(f"Expected the verified {edition} V5.61 payload")
        plan = list(steps(payload))
    # Match the observed Windows stack bytes on full blocks, including
    # their echo in ACKs. The short block already inherits the right byte.
    for i in range(4, len(plan)-1, 2):
        data = plan[i].data
        if len(data) == 2054:
            spare = b"\xc7" if i == 4 else b"\x20"
            plan[i] = replace(plan[i], data=data[:-2] + spare + data[-1:])
    return plan


def exchange(port, step, echo=None):
    if port.in_waiting:
        raise ValueError(f"Unexpected input before {step.name}")
    port.timeout = step.timeout_ms / 1000
    if port.write(step.data) != len(step.data):
        raise OSError(f"Short write at {step.name}")
    # pyserial accumulates partial reads up to the requested size or deadline.
    reply = port.read(5 if step.name == "identify" else 6)
    if step.name == "identify":
        step.check(reply)
        return True
    if len(reply) != 6 or reply[-1] != 0x23:
        raise ValueError(f"{step.name}: incomplete or invalid ACK {reply.hex(' ')}")
    if step.name.startswith("data ") and reply[:3] == b"\xb4\x96\xe1":
        return False
    if step.name == "finish":
        if reply[:3] != b"\xb4\x96\x85":
            raise ValueError(f"Unexpected finish response {reply.hex(' ')}")
    else:
        step.check(reply)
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


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    for edition in PAYLOAD_HASHES:
        group.add_argument(f"--write-{edition}", type=Path, metavar="FILE.aut", dest=edition)
    group.add_argument("--write-firmware", type=Path, metavar="FILE.bin", dest="firmware",
                       help="Erase and replace application with pinned stock GL V5.61")
    args = parser.parse_args()
    try:
        edition, path = next((key, path) for key, path in vars(args).items() if path)
        plan = live_plan(path, edition)
        print(f"Verified {edition} image: {(len(plan)-4)//2} blocks", flush=True)
        with open_scanner() as port:
            transfer(port, plan, report=lambda msg: print(msg, flush=True))
    except (ValueError, OSError) as exc:
        raise SystemExit(f"Update stopped: {exc}") from exc
