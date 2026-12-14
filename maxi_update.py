"""Identify or update an Autel TS401 over a USB serial port."""
import argparse
import os
from pathlib import Path

import firmware
from formats import PAYLOAD_HASHES, load_aut
from protocol import IDENTIFY, exchange, steps, transfer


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
        return list(steps(firmware.validate(path.read_bytes()), firmware=True))
    payload, _ = load_aut(path, edition)
    return list(steps(payload))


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
