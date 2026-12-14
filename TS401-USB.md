# TS401 USB database update protocol

Scope: **MaxiLink II → TS401, Update DTC (`.aut`)**, GL V5.61. This is a
reverse-engineered description of the Windows host, not a specification
from Autel. See [Update Program](TS401-FIRMWARE.md) for the separate
`.bin` rehearsal. This document does not cover the radio link
between the TS401 and a tire sensor.

| Evidence | What it establishes |
| --- | --- |
| Observed on the TS401 | USB descriptors, serial port, complete stock V5.61 database transfer through finish |
| Windows code and offline emulation | Host command order, data frames, receive timeouts, checks and retry behavior |
| Still unknown | Flash capacity, erase scope, recovery after interruption, sensor programming with added selections |

**Windows 7 MaxiLink completed a stock database-only update on a subsequent attempt.** The database
sequence includes an erase before data transfer. `update_ts401.py` is
offline only; `mac_update.py --write-stock` performs a live update.

## 1. Connection and identification

The [TS401 quick guide](https://www.auteltechshop.com/upload/info/ts401-quick-guide_2017082970585233.pdf) describes forced
Update Mode: power off the scanner, hold **N**, and connect USB. The guide
describes updating the program first, then the database. Independent
database-only transfer was observed on this scanner (section 7).

In Update Mode the observed device is
`0483:5740`, **STM32 Virtual COM Port**. USB interface 0 is CDC ACM
control (`02/02/01` class/subclass/protocol), interface 1 is CDC data
(`0A/00/00`). macOS supplies the driver and a `/dev/cu.usbmodem…` port.
The `0483:5720` mass-storage descriptor in the application image is not
the interface observed in Update Mode.

Use **115200 baud, 8 data bits, no parity, 1 stop bit**, binary bytes,
no line terminator. The ID is shared by other STM32 devices. With the
TS401 as the only matching serial device, run:

```sh
uv run --with pyserial python ts401_identify.py
```

Actual exchange, hex:

```text
Host → TS401   AA 55 C9
TS401 → Host   54 53 34 30 31     ASCII "TS401"
```

The same exchange succeeded twice using Windows 11 ARM64's `SerialPort`
on COM5 through UTM USB passthrough. Windows reported `VID_0483&PID_5740`.
The installed MaxiLink II 1.10 executable had SHA-256
`22a79c54f38dca45fe2ad813c6fce3d641e7960fe3df3b7117b77ab8b9d361dd`,
different from the emulated build below. The Windows queries were sent
directly by PowerShell, not by MaxiLink.

[ts401_identify.py](ts401_identify.py) sends only this request and
requires the exact five-byte reply within two seconds.

## 2. File preparation

The `.aut` starts with `AB AC CB CF CE`, the bitwise complement of ASCII
`TS401`. Validate and remove those **five bytes only**. Transmit the rest
of the file unchanged, including the archive trailer. Do not complement
the data, send the ZIP, or use a firmware flash address. Offset zero is
file byte 5. See [unpack.py](unpack.py) for the container structure.

## 3. Host sequence

All byte strings below are hexadecimal. TX is host to scanner. Each row
is a separate logical send followed by a read; USB transfers can split
or combine bytes. Repeat the header/body pair for each block in order.
Timeouts are host read limits, not elapsed times or delays to insert.

| Stage | TX | Expected RX | Timeout |
| --- | --- | --- | ---: |
| Identify | `AA 55 C9` | `54 53 34 30 31` | 2 s |
| Select database | `AA 55 C0 05 04 03 02 01 FF` | `B4 96 81 ?? ?? ??` | 2 s |
| Erase | `AA 55 C2 00 00 00 00 00 FF` | `B4 96 83 ?? ?? ??` | 300 s |
| Block header | `AA 55 C1` plus fields below | `B4 96 82 ?? ?? ??` | 2 s |
| Block body | Data and six-byte trailer | `B4 96 84 ?? ?? ??` | 10 s |
| Finish | `AA 55 C3 FF` | Read attempted; result ignored | 2 s |

For the four ACKs, MaxiLink checks **length exactly 6** and the first
three bytes. `??` means unchecked, not necessarily zero. The emulator
supplies zeros there. The hardware returned `B4 96 85 68 7F 23` at
finish; the emulator's synthetic response shares the prefix.

## 4. Block encoding

For payload length `L > 0`, send `ceil(L / 2048)` blocks, numbered from
`i = 0`. Set `offset = i * 2048`, `n = min(2048, L - offset)`. All
multi-byte integers are unsigned little-endian. There is no padding or
extra empty block when `L` is a multiple of 2048.

**Header (10 bytes):**

| Byte offset | Size | Value |
| ---: | ---: | --- |
| 0 | 3 | `AA 55 C1` |
| 3 | 4 | Payload byte offset |
| 7 | 2 | Body length `n + 6` (full block: `06 08`) |
| 9 | 1 | `FF` |

**Body (`n + 6` bytes), sent only after the header ACK:**

| Byte offset | Size | Value |
| ---: | ---: | --- |
| 0 | `n` | Payload slice `[offset : offset + n]` |
| `n` | 4 | Sum of the `n` unsigned data bytes, excluding header and trailer |
| `n + 4` | 1 | Uninitialized buffer byte, discussed below |
| `n + 5` | 1 | `i & 0xFF`, wrapping every 256 blocks |

The Windows routine writes the high index byte at `n + 6`, just beyond
the transmitted body. It does **not** send a two-byte index. It leaves
`n + 4` untouched. With a zero-initialized emulated stack, this byte is
zero for full blocks. On the final short block of both reference files,
the reused buffer retains `68` from the preceding block at offset
`n + 4`. Neither value is a protocol constant. The bootloader's treatment
of this byte is unknown.

## 5. Reference vectors

These are emulator outputs, not captured USB traffic. The last column
shows only the final six bytes of each body.

| Archive | Block | `n` | Header | Trailer |
| --- | ---: | ---: | --- | --- |
| Stock | 0 | 2048 | `AA 55 C1 00 00 00 00 06 08 FF` | `A9 B8 00 00 00 00` |
| Stock | 256 | 2048 | `AA 55 C1 00 00 08 00 06 08 FF` | `FE 47 03 00 00 00` |
| Stock | 3455 | 1584 | `AA 55 C1 00 F8 6B 00 36 06 FF` | `8D 1B 03 00 68 7F` |
| Programming | 3512 | 1960 | `AA 55 C1 00 C0 6D 00 AE 07 FF` | `4A D5 03 00 68 B8` |

For `B` blocks with no retries, expect `2B + 4` host sends totaling
`L + 16B + 25` bytes. This excludes replies and USB transport overhead.

| Archive | Payload bytes | Blocks | Sends | TX bytes |
| --- | ---: | ---: | ---: | ---: |
| V5.61 stock | 7,077,424 | 3,456 | 6,916 | 7,132,745 |
| Programming (205 additions) | 7,194,536 | 3,513 | 7,030 | 7,250,769 |

SHA-256 of concatenated TX bytes, in send order, including identify and
finish. Rebuilding with different menu data changes the expected digest.

```text
stock        860127c6a1f5a8c64971a1b600287c054422ca309cdbcafab08673b894ca7f83
programming  07fd6941c04a871b677694ddfc15aced336d59f387188cbb17b04a67accc075e
```

## 6. Windows 7 capture: communication failure

The Windows 7 x64 VM used the same executable hash as the emulator. COM8
mapped to USBPcap3 device 1, bulk OUT `03`, bulk IN `81`. In the
local capture `inspect/ts401-retry.pcap`, three model queries received
`TS401`. MaxiLink sent `AA 55 C0 05 04 03 02 01 FF` and received
`B4 96 81 00 00 23` about 16 ms later. This satisfies the host's length
and prefix checks at the USB layer. The final three bytes are one
observation, not a known constant.

MaxiLink repeated selection about 172 ms and 2297 ms after the first
request. Neither retry nor the next 12 identity requests received a
bulk reply. No erase or data frames were captured. `0x424680` reads
the available serial queue once, and `0x425A30` returns on the first
positive read. A short read could cause a retry, but USBPcap cannot
establish what Windows delivered to the process.

```sh
python3 compare_pcap.py inspect/ts401-retry.pcap
```

## 7. Completed stock transfer

Windows 7 run 3 (`inspect/ts401-run3.pcap`) on the same USB endpoints
ended with MaxiLink reporting “Update done” after about 163 seconds.
The owner also saw “DTC Update has been done!” on the TS401 and confirmed
normal startup and vehicle menus after power-cycling the scanner.
The capture SHA-256 is `190b59cd04eebeba4fc6200dc158c3d54aaced229c79d8d2004885aa8f793b3b`.

```sh
python3 compare_pcap.py inspect/ts401-run3.pcap
```

Selection returned `B4 96 81 00 00 23`; erase returned `B4 96 83 00 00 23`
after 13.438 seconds. All 3,456 acknowledged bodies in order reconstruct
the exact 7,077,424 bytes after the original AUT tag. The 6,916 planned
frames match after excluding the extra identity exchange and retries
and allowing the untouched trailer byte: `C7` on block 0, `20` on the
remaining full blocks, and `68` on the last short block.

Each `B4 96 84 xx yy 23` echoed the last two transmitted body bytes
(`xx` spare, `yy` low index). The final body ACK was `B4 96 84 68 7F 23`;
`AA 55 C3 FF` then received `B4 96 85 68 7F 23`. This is one observed
finish pattern, not a flash readback.

Of 3,456 blocks, 2,807 followed the simple header/ACK/body/ACK sequence.
The other 649 included repeated headers. All 476 `B4 96 E1 …` responses
followed an extra header before a body and were followed by another
attempt at the same offset. The cause and exact error meaning are unknown.
The comparator checks these sequences using individual USB transfers;
this capture has one complete frame per bulk transfer.

## 8. Failure behavior and verification

The emulator stopped before erase on a model mismatch or repeated bad
selection ACKs. It stopped before transferring blocks on repeated bad
erase ACKs. A simulated body timeout stopped the transfer after three
attempts. Repeated malformed block ACKs, however, could cause the Windows
routine to return zero after three attempts, which the outer loop treated
as success. The host could reach finish even with **no block bodies sent**.
Reaching finish is therefore not proof that flash contents are valid.

The Python `Step.check()` rejects wrong model, length or ACK prefix and
does not declare success for an unknown finish response. The dry run
generates frames only; the emulator exercises the response checks.

From the project root, with the existing archives and extracted updater:

```sh
python3 update_ts401.py --dry-run inspect/stock/TS401-stock.aut
python3 update_ts401.py --dry-run inspect/programming/TS401-programming.aut
uv run --with pefile --with unicorn python check_frames.py
uv run --with pefile --with unicorn python replay_maxilink.py
```

- [update_ts401.py](update_ts401.py): validates the archive, generates
  host frames and prints the digest. No serial backend.
- [check_frames.py](check_frames.py): runs the original block builder
  with two stack fills to identify the untouched trailer byte.
- [replay_maxilink.py](replay_maxilink.py): runs the Windows transfer
  loop with a preloaded payload, simulated replies and substituted OS,
  GUI and serial functions. Compares every TX frame and read timeout.

The analyzed `installer/pctoolkit2.exe` SHA-256 is
`b565162140dfc11e06c4ce2b688381c98e8495632ae486526f33c789652e709e`.
For this build, `DevType=8`, `USBType=0`, DTC mode `1`. Relevant x86
virtual addresses: dispatcher `0x40D0C0`, transfer `0x40CB50`, identity
`0x425AB0`, select `0x425E40`, erase `0x425FD0`, block `0x426170`,
finish `0x426440`.

The stock transfer does not establish space for the larger
experimental database.

Capture preflight: in the Windows 11 ARM64 VM, UCX `FullDataBusTrace`
(`0x100`) and a second UCX + USBXHCI trace (`0x1c1`, level `0xff`)
recorded bulk transfer events 26/27 but no payload events 28/29. Neither
ETL contained the known request or reply. Verify both byte strings in a
short identity capture before relying on a recorder for a stock update.

## 9. Native macOS transfer

**Hardware result:** The first native macOS stock V5.61 run received
all 3,456 body ACKs with zero retries and the expected finish response
`B4 96 85 68 7F 23`. The owner confirmed the scanner displayed
“DTC Update has been done!” This verifies the serial exchange for the stock
archive, not flash readback or capacity for an enlarged archive.

[mac_update.py](mac_update.py) validates the AUT and pins the untagged
payload to SHA-256 `b73faa8f6bf1d3c93b5b4c269bbbbf3759d4c341c1d3036c6a2f9e0ce78cc9a6`
for `--write-stock` before opening the port. `--write-programming` instead
requires `2a93ec231c93be2f23cd47a38c124f70a1df636ef8e0eab9b439e1a1fbaf82ec`
(3,513 blocks; observed finish `B4 96 85 68 B8 23`).
The first live expanded transfer acknowledged all 3,513 blocks with
zero retries, including the 57 blocks beyond the stock block count.
The owner confirmed the TS401 displayed “DTC Update has been done!”
The owner also saw Hummer EV, a model present under GMC only in the
expanded US menu. This confirms the scanner loads at least one new model.
The owner confirmed Citroen, DFSK, Fengon, FREIGHTLINER and Lucid
at the end of the US make list. The exporter appends new branches after
VPG (position 60). Menu visibility does not establish sensor programming.
It uses the spare bytes from section 7, so its
TX stream differs from the zero-stack emulator digest in section 5.
It waits 100 ms after identity and selection, and 500 ms after erase.

The later `--write-programming-sorted` transfer (payload SHA-256
`1070788ea23106df0c7fea9f655f994777e780bcc3f784ed949a4c4adb93455f`)
also received all 3,513 block ACKs and the finish ACK with zero retries.
The owner confirmed the new makes appeared in alphabetical order on the scanner.

Reads accumulate until the requested length or the step deadline.
All six-byte ACKs must end in `23`. A body ACK must echo both trailer
bytes, and finish must return `B4 96 85` with the last echo and `23`.
Only an explicit `E1` body response triggers a repeat of the header and
body, up to three total attempts. A timeout or mismatched ACK stops
the transfer. No command automatically restarts an interrupted erase.

`python3 -m unittest -v test_mac_update` replays the successful Windows
capture, omitting the extra identity and redundant headers without
intervening replies. It checks the actual outbound bytes against the
recording, including retries, and injects invalid replies at each stage.
