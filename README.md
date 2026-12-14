# autel-maxi-updater

Independent USB updater for the **Autel MaxiTPMS TS401** on
macOS, Linux and Windows. Requires Python 3.10+ and pyserial.

## Getting started

Run these commands from the project directory in a Python environment.
Use `python3` or `py` instead of `python` if needed.

```sh
python -m pip install -r requirements.txt
```

Extract the GL V5.61 update files into the project directory. You need
only `TS401_V5.61.aut` to build the expanded database or restore stock.
`TS401_GL_V5.61.bin` is for firmware updates. The updater validates the
selected file before opening the serial port.

## Build the expanded US database

```sh
python build_database.py TS401_V5.61.aut
```

This creates `TS401-programming-sorted.aut` with 2,492 stock selections
and 205 additions from [database.csv](database.csv). The builder sorts
US makes and models, updates all four languages and verifies the donor
profile, OEM part, supplier and frequency against the stock database.

Each CSV row supplies a target make, model and display label. `donor` is
the hexadecimal ID of the stock selection to reuse. Preserve leading
zeros and row order to reproduce the pinned image. A `?` marks an
experimental selection. `source`, `page` and `ts508_relearn` are reference
fields, not instructions for the scanner.

Use `--csv FILE.csv -o OUTPUT.aut` to build a different file offline.
Live writes accept only known payload hashes.

## Enter Update Mode

1. Connect the TS401 to the computer by USB and power it on.
2. Select **Update Mode** on the scanner and press **Y** twice.
3. Close any other program using the serial port, then check the connection:

```sh
python maxi_update.py --list-ports
python maxi_update.py --identify
```

**Quick entry:** With the scanner powered off and USB disconnected,
hold **N** while plugging in the USB cable. This enters the same Update
Mode directly, even if you can't reach the menu.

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

## Install an update

Each command **erases and replaces** the indicated component. Keep the
computer awake and USB connected through the scanner's completion message.
On macOS you can prefix the command with `caffeinate -i`. For a full update,
Autel's guide specifies Program first, then DTC. Run each separately in
Update Mode and check completion before proceeding.

**Program (application firmware):**

```sh
python maxi_update.py --write-firmware TS401_GL_V5.61.bin
```

**DTC (expanded US database):**

```sh
python maxi_update.py --write-programming-sorted TS401-programming-sorted.aut
```

**DTC (restore the stock database):**

```sh
python maxi_update.py --write-stock TS401_V5.61.aut
```

The application image requires a working bootloader. It cannot initialize
a blank chip.

## Protocol and tests

- [Database format](DATABASE.md): AUT directory, AT table codec, menu
  links, donor fields and a worked decoder example.
- [USB protocol](PROTOCOL.md): serial settings, command bytes, block
  layout, retry rules and test vectors.

Run `python -m unittest -v` for offline tests. The database build test
requires `TS401_V5.61.aut` in the working directory.
