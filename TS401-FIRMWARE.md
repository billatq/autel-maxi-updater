# TS401 GL V5.61 application firmware

**Stock Windows and native macOS transfers acknowledged by the TS401.**
A factory TS401 that has never been updated
can already have a bootloader. The application starts at `0x08004000`;
the first 16 KiB of internal flash are absent from this package.
The BIN cannot provision a blank chip or replace a missing bootloader.
An older scanner's hardware and bootloader compatibility are untested.

## Reproduce

```sh
python3 validate_firmware.py
uv run --with pefile --with unicorn python validate_firmware.py --emulate inspect/TS401_GL_V5.61.bin
```

The first command checks the ZIP member in `TS401_Update_GL_V5.61.zip`.
An optional BIN argument must match it exactly. The hashes identify the
local reference, not an independently verified vendor signature.

| Artifact | Bytes | SHA-256 |
| --- | ---: | --- |
| Tagged BIN | 252,725 | `9f307493769cc8bf509504d5410226232f86e6fa7c17972b73c29e3d63bdcb84` |
| Decoded application | 252,720 | `0a8d034eccbc5821d32fb96dcf0fdc0b134967d376ec92fb88d0fd922ddbc7eb` |
| Simulated TX | 254,729 | `23fbc898e7bee2d09476707b081d9c7aeb21fd442eebfbb840e8452e8a1c2160` |

`unpack.app_bytes` unmasks and rearranges nibbles in eight-byte groups;
`validate_firmware.encode_app` inverts it. Reattaching the five-byte
model tag reproduces the entire BIN. The validator checks 76 vector
slots including initial SP `0x20006660`, reset `0x08040A79`, reserved
zeros and in-image Thumb handlers. The decoded end is `0x08041B30`
exclusive. Unicorn executed reset through `0x0803DD2C`, observed VTOR
set to `0x08004000`, and reached runtime entry `0x08041010`. Peripheral
registers are backed by memory; this does not exercise a full boot.

## Windows host behavior

For the [same MaxiLink build](TS401-USB.md), the GUI sets mode 0 at
`0x4163A7`, copied to the device at `0x40D822`. The loader checks the
tag, subtracts five bytes and reads the remaining **encoded** bytes
(`0x40E079`). The emulator starts with this payload already loaded.
Never use `app.raw` as the wire payload.

| Stage | Host bytes or layout | Read timeout |
| --- | --- | ---: |
| Identify | `AA 55 C9` | 2 s |
| Select application | `AA 55 C0 01 02 03 04 05 FF` | 2 s |
| Erase application | `AA 55 C2 00 40 00 08 F2 FF` | 5 s |
| Header | `AA 55 C1`, LE32 absolute address, LE16 body size, `FF` | 2 s |
| Body | Up to 2,048 encoded bytes plus the [six-byte trailer](TS401-USB.md#4-block-encoding) | 10 s |
| Finish | `AA 55 C3 FF` | 2 s |

All 252 sends and read timeouts matched the emulated Windows loop.
The first header is `AA 55 C1 00 40 00 08 06 08 FF`. Block 123 sends
816 payload bytes with header `AA 55 C1 00 18 04 08 36 03 FF`.
Replies were synthetic. The fixed `F2` erase parameter is not derived
from the image length; its meaning and actual erase scope are unknown.

## Windows 7 hardware capture

MaxiLink reported completion and the owner saw “Program Update has been
done!” on the TS401. After restarting, the owner confirmed the custom
database was still accessible without another DTC update.
The local scanner-only capture `inspect/ts401-firmware.pcap`
has SHA-256 `d74e99a3f4454a71a74928b1feb04409698c6c85b22d426c1eb71f3fe3a93758`.

```sh
python3 compare_pcap.py inspect/ts401-firmware.pcap --firmware inspect/TS401_GL_V5.61.bin
python -m unittest -v test_maxi_update
```

The first identity request to finish ACK took 18.53 seconds. The 124
acknowledged bodies reconstruct the exact 252,720 encoded bytes. All
addresses, sizes, sums and indices matched. The spare byte was `C7`
on block 0, `20` on blocks 1–122 and `EA` on block 123. There were 51
`E1` responses followed by successful retries. Finish returned
`B4 96 85 EA 7B 23`.

MaxiLink repeated erase after 5.125 s. The only `B4 96 83 00 00 23`
arrived 5.3125 s after the first request. The trace cannot attribute it
to either request. `maxi_update.py --write-firmware` validates the pinned
stock BIN, sends erase once and waits up to 30 s. Replay omits the GUI
identity, second erase and redundant headers, retaining all E1 retries.

## Native macOS hardware transfer

The scanner re-entered Update Mode after the Windows update and replied
`TS401`. With both VMs stopped, the original macOS updater wrote stock
V5.61. The equivalent command with the cross-platform CLI is:

```sh
python maxi_update.py --write-firmware inspect/TS401_GL_V5.61.bin
```

The scanner acknowledged one erase, all 124 blocks with zero retries,
and finish (`B4 96 85 EA 7B 23`). The owner confirmed the scanner
displayed completion and booted normally after the native Mac update.

## Remaining checks

Confirm the displayed version and custom menu access after the Mac update.
Autel's guide specifies Program before DTC.
Before testing edited firmware, establish independent recovery and
check for bootloader integrity checks. Codec round-trip alone cannot
establish that a modified image will be accepted or recoverable.
