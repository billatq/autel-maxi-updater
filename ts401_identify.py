"""Mac TS401 update-mode identity check. Requires pyserial. No update commands."""
from mac_usb import devices


def open_scanner():
    import serial

    ports = [port for key, device in devices().items()
             if key.startswith("0483:5740@") and device["product"] == "STM32 Virtual COM Port"
             for port in device["ports"]]
    if len(ports) != 1:
        raise SystemExit(f"Expected one STM32 update port, found {len(ports)}")
    return serial.Serial(ports[0], 115200, timeout=2, write_timeout=2, exclusive=True)


def identify():
    with open_scanner() as port:
        if port.in_waiting:
            raise SystemExit("Unexpected input on port; no query sent")
        request = bytes.fromhex("aa 55 c9")
        port.write(request)
        reply = port.read(5)
        print(f"TX {request.hex(' ')}  RX {reply.hex(' ')}  {reply!r}")
        if reply != b"TS401":
            raise SystemExit("TS401 identity not confirmed")


if __name__ == "__main__":
    identify()
