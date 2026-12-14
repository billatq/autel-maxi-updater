# autel-maxi-updater

Independent macOS USB updater for the **Autel MaxiTPMS TS401 GL V5.61**.
It uses the built-in macOS serial driver. No Windows VM is required.

Tested on one TS401: stock application firmware, the stock database, and
two experimental US database builds. Live writes require an exact match
to a known image hash. Other Autel models and firmware versions are untested.

## Getting started

Use Python 3.10+ and [uv](https://docs.astral.sh/uv/). Supply your own
`TS401_Update_GL_V5.61.zip` in the project directory. Firmware, databases,
Windows installers and USB captures are not distributed here.

Extract the two files and validate them offline:

```sh
unzip -n TS401_Update_GL_V5.61.zip TS401_GL_V5.61.bin TS401_V5.61.aut
python3 validate_firmware.py TS401_GL_V5.61.bin
python3 update_ts401.py --dry-run TS401_V5.61.aut
```

Power off the scanner, hold **N**, and connect USB. Release the device
from any VM. Connect only one STM32 virtual COM device. Check identity:

```sh
uv run --with pyserial python ts401_identify.py
```

Look for `b'TS401'`. The identity check sends no erase or write commands.

## Install a stock update

Each command **erases and replaces** the indicated component. Keep USB
connected through the scanner's completion message. For a full update,
Autel's guide specifies Program first, then DTC. Run each separately in
Update Mode and check completion before proceeding.

**Program (application firmware):**

```sh
caffeinate -i uv run --with pyserial python mac_update.py --write-firmware TS401_GL_V5.61.bin
```

**DTC (vehicle database):**

```sh
caffeinate -i uv run --with pyserial python mac_update.py --write-stock TS401_V5.61.aut
```

The application image requires a working bootloader. It cannot initialize
a blank chip. `--write-programming` and `--write-programming-sorted` are
for two specific experimental databases; they do not accept arbitrary AUTs.

## Protocol and tests

- [USB database protocol](TS401-USB.md): framing, acknowledgments, retries and captured behavior.
- [Firmware validation](TS401-FIRMWARE.md): image layout, reset emulation and Update Program.

Run `python3 -m unittest -v` for offline tests. Tests requiring local
captures or update images skip when those files are absent. Paths under
`inspect/` and `installer/` in the research notes refer to local fixtures.
The optional Windows emulator requires `pefile`, `unicorn` and the
specific `installer/pctoolkit2.exe` identified in the protocol notes.
