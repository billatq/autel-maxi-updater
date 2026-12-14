"""Identify or update an Autel TS401 over a USB serial port."""
import argparse
import os
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from time import sleep

from update_ts401 import IDENTIFY, load_aut, steps


PAYLOAD_HASHES = {
    "stock": "b73faa8f6bf1d3c93b5b4c269bbbbf3759d4c341c1d3036c6a2f9e0ce78cc9a6",
    "programming": "2a93ec231c93be2f23cd47a38c124f70a1df636ef8e0eab9b439e1a1fbaf82ec",
    "programming-sorted": "1070788ea23106df0c7fea9f655f994777e780bcc3f784ed949a4c4adb93455f",
}


USB_ID = (0x0483, 0x5740)


def select_port(ports):
    matches = sorted({p.device for p in ports if (p.vid, p.pid) == USB_ID})
    if not matches:
        raise ValueError("No STM32 update port (0483:5740). Check Update Mode or use --list-ports and --port.")
    if len(matches) > 1:
        raise ValueError(f"Multiple STM32 ports: {', '.join(matches)}. Select one with --port.")
    return matches[0]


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


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--port", help="Serial port (e.g. COM8 or /dev/ttyACM0); default: auto-detect")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--list-ports", action="store_true", help="List serial ports without opening them")
    group.add_argument("--identify", action="store_true", help="Check TS401 identity without updating")
    for edition in PAYLOAD_HASHES:
        group.add_argument(f"--write-{edition}", type=Path, metavar="FILE.aut", dest=edition)
    group.add_argument("--write-firmware", type=Path, metavar="FILE.bin", dest="firmware",
                       help="Erase and replace application with pinned stock GL V5.61")
    args = parser.parse_args(argv)
    if args.list_ports and args.port:
        parser.error("--port cannot be combined with --list-ports")
    try:
        import serial
        from serial.tools.list_ports import comports
    except ImportError:
        raise SystemExit("Install pyserial with: python -m pip install -r requirements.txt") from None
    try:
        if args.list_ports:
            ports = sorted(comports(), key=lambda p: p.device)
            if not ports:
                print("No serial ports found.")
            for p in ports:
                usb = f"{p.vid:04X}:{p.pid:04X}" if None not in (p.vid, p.pid) else "unknown"
                marker = " [STM32 candidate]" if (p.vid, p.pid) == USB_ID else ""
                print(f"{p.device}  {usb}  {p.description}{marker}")
            return
        if not args.identify:
            edition, path = next((k, v) for k, v in vars(args).items() if isinstance(v, Path))
            plan = live_plan(path, edition)
            print(f"Verified {edition} image: {(len(plan)-4)//2} blocks", flush=True)
        name = args.port or select_port(comports())
        print(f"Using {name}", flush=True)
        # Windows opens COM ports exclusively by default.
        options = {"exclusive": True} if os.name == "posix" else {}
        with serial.Serial(name, 115200, timeout=2, write_timeout=2, **options) as port:
            if args.identify:
                exchange(port, IDENTIFY)
                print("TS401 identified")
            else:
                transfer(port, plan, report=lambda msg: print(msg, flush=True))
    except (ValueError, OSError) as exc:
        raise SystemExit(str(exc)) from exc


if __name__ == "__main__":
    main()
