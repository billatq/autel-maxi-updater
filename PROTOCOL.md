# TS401 USB update protocol

The TS401 uses one binary serial protocol for two targets: **Program**
replaces the application firmware, and **DTC** replaces the vehicle
database. Each target requires its own session. This reference covers
GL V5.61 and describes the checks used by [the updater](maxi_update.py).
Byte strings are hexadecimal. Multi-byte frame fields are unsigned
little-endian integers.

## Connect and identify

Connect USB, power on the scanner, select **Update Mode**, and press
**Y** twice. For direct entry, power off, disconnect USB, then hold
**N** while connecting USB. Both paths use the same serial interface.

1. Enumerate USB CDC ACM serial ports with VID:PID `0483:5740`. If the
   driver hides these IDs or several ports match, require an explicit port.
2. Open at **115200 baud, 8 data bits, no parity, 1 stop bit**, no flow
   control. Send raw bytes without a line terminator.
3. Send `AA 55 C9`. Require exactly `54 53 34 30 31` (ASCII `TS401`)
   within 2 seconds. Stop here for an identity-only query.

Other STM32 devices share this USB ID. Require the model reply even
when the caller supplies the port. For USB capture analysis, the bulk
endpoints are OUT `03` and IN `81`. Serial implementations should read
by length rather than assume one USB transfer per message.

## Prepare the image

Validate the entire file before erasing. Both formats start with
`AB AC CB CF CE`, the bitwise complement of ASCII `TS401`. The tag
identifies the model, **not the target**. Check the selected format and
hash, then strip only these five bytes. Call the remaining bytes `payload`.

| Target | Payload | Address of payload byte 0 | Stock length |
| --- | --- | --- | ---: |
| Program (`.bin`) | Encoded application | `0x08004000` | 252,720 |
| DTC (`.aut`) | Archive including final `AA AA 55 55` | `0x00000000` | 7,077,424 |

**Program:** Send the encoded payload, never the decoded instructions.
For validation, XOR each eight-byte group with `99 76 F7 E7 E8 BF 14 75`.
For `i = 0..3`, combine the low nibbles of bytes `i` and `i+4` into
decoded byte `i` (first nibble low, second high). Combine their high
nibbles the same way into decoded byte `i+4`. Read the initial stack
pointer `0x20006660` and reset vector `0x08040A79` as little-endian
words. The image ends at `0x08041B30` exclusive. It omits the first
16 KiB of flash and requires a working bootloader. See
[firmware.py](firmware.py) for vector checks, inverse
encoding and the SHA-256 values for the tagged and decoded images.

**DTC:** See the [database format](DATABASE.md) for the AUT directory,
AT table codec and menu records. Treat addresses as archive offsets without adding the firmware
base. [formats.py](formats.py) checks the resource directory and trailer.
It requires `us_menu`, `eu_menu`, `Active`
and `Express` and round-trips every `.tab` through [tables.py](tables.py).
The live updater checks the SHA-256 of the **untagged** payload against
`PAYLOAD_HASHES` for the selected edition.

## Transfer sequence

After identification, wait 100 ms. Select **one** column and use it for
the entire session. Wait for the indicated acknowledgment (ACK) after
each send. The timeouts are read deadlines, not delays.

| Stage | Program TX | DTC TX | ACK code | Read timeout |
| --- | --- | --- | --- | --- |
| Select | `AA 55 C0 01 02 03 04 05 FF` | `AA 55 C0 05 04 03 02 01 FF` | `81` | 2 s |
| Erase | `AA 55 C2 00 40 00 08 F2 FF` | `AA 55 C2 00 00 00 00 00 FF` | `83` | Program 30 s; DTC 300 s |
| Header | Absolute flash address | Archive offset | `82` | 2 s |
| Body | Encoded bytes + trailer | Archive bytes + trailer | `84` | 10 s |
| Finish | `AA 55 C3 FF` | `AA 55 C3 FF` | `85` | 2 s |

Wait 100 ms after the select ACK and 500 ms after the erase ACK. Send
erase **once**. The Program erase field `F2` is fixed for this target;
do not derive it from the file length. A firmware erase can take more
than five seconds. See [protocol.py](protocol.py) for the transfer loop.

Repeat header and body for each block. Send a body only after its header
ACK. Advance only after its body ACK. Send finish once all blocks pass.

## Block layout

For zero-based block `i`, let `offset = 2048 * i` and
`n = min(2048, len(payload) - offset)`. Send exactly
`ceil(len(payload) / 2048)` blocks. Do not pad the last block or send
an extra empty block.

| Header byte offset | Size | Value |
| ---: | ---: | --- |
| 0 | 3 | `AA 55 C1` |
| 3 | 4 | Target base + `offset` |
| 7 | 2 | `n + 6` (`06 08` for a full block) |
| 9 | 1 | `FF` |

| Body byte offset | Size | Value |
| ---: | ---: | --- |
| 0 | `n` | `payload[offset : offset + n]` |
| `n` | 4 | Sum of the `n` unsigned payload bytes only |
| `n + 4` | 1 | Spare byte |
| `n + 5` | 1 | `i & 0xFF` |

The last two bytes are **not** a 16-bit index. The low index wraps at
block 256; the address continues increasing. The spare byte is left
untouched in MaxiLink's reused body buffer. To reproduce the live updater,
use `C7` for the first full block and `20` for subsequent full blocks.
For a short final block, retain the previous buffer byte at `n + 4`.
These values reproduce compatible frames, not a known bootloader
requirement.

## ACKs and errors

After identity, read exactly six bytes: `B4 96 code x y 23`. Accumulate
partial reads within one deadline. For select, erase and header, ignore
`x y`. For body and finish, require `x y` to echo the last body’s spare
byte and low index, respectively.

- On `B4 96 E1 xx yy 23` **in response to a body**, wait 50 ms and
  resend the same header and body. Allow three attempts total per block.
- Stop on a short write, timeout, unexpected queued input, malformed ACK,
  wrong echo or exhausted retries. Do not advance or send finish on failure.
- Require the finish ACK and check the scanner's completion message
  before disconnecting. An ACK does not provide a flash readback.

## Test vectors

The trailer column contains the last six bytes of the body. For example,
the final firmware block has 816 data bytes, so the header advertises
822 bytes (`36 03`) and the final ACK is `B4 96 85 EA 7B 23`.

| Image | Block | Header | Live trailer |
| --- | ---: | --- | --- |
| Stock DTC | 0 | `AA 55 C1 00 00 00 00 06 08 FF` | `A9 B8 00 00 C7 00` |
| Stock DTC | 256 | `AA 55 C1 00 00 08 00 06 08 FF` | `FE 47 03 00 20 00` |
| Stock DTC | 3455 | `AA 55 C1 00 F8 6B 00 36 06 FF` | `8D 1B 03 00 68 7F` |
| Stock Program | 0 | `AA 55 C1 00 40 00 08 06 08 FF` | `03 52 04 00 C7 00` |
| Stock Program | 123 | `AA 55 C1 00 18 04 08 36 03 FF` | `AA 9E 01 00 EA 7B` |

Without retries, `B` blocks require `2B + 4` sends and
`len(payload) + 16B + 25` host bytes, including identity and finish.
Stock Program uses 124 blocks and 252 sends; stock DTC uses 3,456
blocks and 6,916 sends.
