# autel-maxi-updater

Independent USB updater for the **Autel MaxiTPMS TS401 GL V5.61** on
macOS, Linux and Windows. Requires Python 3.10+ and pyserial.

Tested on one TS401 using macOS: stock application firmware, the stock
database, and two experimental US database builds. Native Python writes
on Linux and Windows still need hardware testing. Live writes require an exact match
to a known image hash. Other Autel models and firmware versions are untested.

## Getting started

Run these commands from the project directory in a Python environment.
Use `python3` or `py` instead of `python` if needed.

```sh
python -m pip install -r requirements.txt
```

Supply your own
`TS401_Update_GL_V5.61.zip` in the project directory. Firmware, databases,
Windows installers and USB captures are not distributed here.

Extract `TS401_GL_V5.61.bin` and `TS401_V5.61.aut` beside the ZIP using
your system's archive tool, then validate them offline:

```sh
python validate_firmware.py TS401_GL_V5.61.bin
python update_ts401.py --dry-run TS401_V5.61.aut
```

Power off the scanner, hold **N**, and connect USB to the computer or VM
running the updater. Close MaxiLink and other serial applications.

```sh
python maxi_update.py --list-ports
python maxi_update.py --identify
```

Look for `TS401 identified`. Listing opens no ports. Automatic discovery
requires exactly one port with USB ID `0483:5740`. If several match or a
driver hides the USB ID, select the scanner's port explicitly. The same
`--port` option works with all write commands. Even with a manual port,
the scanner must reply `TS401` before any update command is sent.

| OS | Example | If the port is unavailable |
| --- | --- | --- |
| Windows | `python maxi_update.py --port COM8 --identify` | Check Ports in Device Manager and the USB serial driver. |
| Linux | `python maxi_update.py --port /dev/ttyACM0 --identify` | Check device permissions and membership in the serial group (often `dialout`). |
| macOS | `python maxi_update.py --port /dev/cu.usbmodem123 --identify` | Use the callout port shown by `--list-ports`. |

## Install a stock update

Each command **erases and replaces** the indicated component. Keep the
computer awake and USB connected through the scanner's completion message.
On macOS you can prefix the command with `caffeinate -i`. For a full update,
Autel's guide specifies Program first, then DTC. Run each separately in
Update Mode and check completion before proceeding.

**Program (application firmware):**

```sh
python maxi_update.py --write-firmware TS401_GL_V5.61.bin
```

**DTC (vehicle database):**

```sh
python maxi_update.py --write-stock TS401_V5.61.aut
```

The application image requires a working bootloader. It cannot initialize
a blank chip. `--write-programming` and `--write-programming-sorted` are
for two specific experimental databases; they do not accept arbitrary AUTs.

## Protocol and tests

- [USB database protocol](TS401-USB.md): framing, acknowledgments, retries and captured behavior.
- [Firmware validation](TS401-FIRMWARE.md): image layout, reset emulation and Update Program.

Run `python -m unittest -v` for offline tests. Tests requiring local
captures or update images skip when those files are absent. Paths under
`inspect/` and `installer/` in the research notes refer to local fixtures.
The optional Windows emulator requires `pefile`, `unicorn` and the
specific `installer/pctoolkit2.exe` identified in the protocol notes.
