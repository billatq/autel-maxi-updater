# TS401 GL V5.61 database format

An `.aut` file contains a model tag, a resource directory, file contents
and an end marker. The vehicle menus and associated strings are resources
in the **AT table** format. Keep these three offset conventions separate:

| Value | Origin | Byte order |
| --- | --- | --- |
| AUT directory links and file offsets | First byte **after** the five-byte tag | Little-endian |
| AT index keys, row offsets and field lengths | Row offsets start at the table's `A` byte | Big-endian after decoding |
| AT trailer length | Counts backward from the last two bytes | Little-endian, unencoded |

All offsets below are zero-based. A length counts bytes, not characters.

## AUT container

Require `AB AC CB CF CE` (bitwise-complemented ASCII `TS401`), then
use `payload = file[5:]`. The final four payload bytes are `AA AA 55 55`.
Read 64-byte directory entries starting at payload offset zero, stopping
when the first byte of the next entry is `FF`.

| Offset | Bytes | Meaning |
| ---: | ---: | --- |
| 0 | 32 | NUL-padded ASCII name; `/` at the root |
| 32 | 4 | Parent directory entry offset |
| 36 | 4 | First child entry offset |
| 40 | 4 | Next sibling entry offset |
| 44 | 4 | File content offset |
| 48 | 4 | File content length |
| 52 | 4 | `1` for directory, `0` for file |
| 56 | 8 | Reserved; preserve |

The stock directory contains 539 entries, including 532 files, followed
by nine `FF` bytes. File contents are contiguous in **reverse directory
order**. To repack, preserve the directory and padding, append each file
in that order, and update offsets 44 and 48 in its directory entry.
Append the end marker and restore the tag. See [formats.py](formats.py)
and `repack()` in [build_database.py](build_database.py).

## AT table layout

Each `.tab` under `scanner/eobd/` has this layout:

```text
16-byte header | encoded index | encoded rows | trailer | trailer length (2 bytes)
```

The header and trailer are unencoded. Preserve the header's first 12 bytes
and the entire trailer including its length when rewriting the table.

| Header offset | Bytes | Meaning |
| ---: | ---: | --- |
| 0 | 4 | Magic and version: `41 54 00 02` |
| 4 | 2 | Preserve |
| 6 | 1 | Index key width `W`, either 4 or 6 bytes |
| 7 | 5 | Preserve |
| 12 | 4 | Row count `N`, big-endian |

Read `T = uint16_le(table[-2:])`. The trailer begins at
`len(table) - 2 - T`. Its **first 255 bytes** supply the XOR key.
The remaining trailer bytes vary by table. Do not assume a fixed trailer size.

### Encoding and decoding

Apply the transform to each component independently. **Reset the key
position to zero** for each index key, each row offset, each field count,
each field length, and each field's contents. For components longer than
255 bytes, wrap the key within that component.

```python
def decode(component, key):
    out = bytearray()
    for i, stored in enumerate(component):
        x = (stored - 1) & 0xff
        rotated = (x >> 3) | ((x & 7) << 5)
        out.append(rotated ^ key[i % 255])
    return bytes(out)

def encode(component, key):
    out = bytearray()
    for i, plain in enumerate(component):
        x = plain ^ key[i % 255]
        out.append((((x << 3) | (x >> 5)) + 1) & 0xff)
    return bytes(out)
```

### Index and rows

The index starts at byte 16. Each of its `N` entries contains a `W`-byte
key and a four-byte absolute offset to the row's field count. The first
physical row begins at `16 + N * (W + 4)`. A row consists of:

```text
field count (u8)
repeat field count times:
    field length (u16 big-endian)
    field contents (exactly field length bytes)
```

Zero counts and zero-length fields are valid. Lengths include any trailing
NUL. Treat fields as binary unless the table defines them as text.

**Index order, physical row order and menu display order are independent.**
Read rows by increasing offset. Reject duplicate keys, gaps, overlaps and
rows extending into the trailer. When writing, serialize rows in physical
order, record their new offsets, and emit the index in ascending key order.
Recalculate every offset when the index grows. See [tables.py](tables.py).

### Stock example: `us_menu.tab`

The table starts at payload offset `0x172ABE` and is 238,788 bytes long.
These values provide a decoder test without sending anything to the scanner:

```text
Header:            41 54 00 02 00 00 06 00 00 01 10 00 00 00 0D 56
Last two bytes:    3E 01                 T = 318
XOR key prefix:    3C CD 9B BD 36 E9
First index entry: EA 6F DD EE B2 48 | E2 6F E1 CC
Decoded entry:     01 00 00 00 00 01 | 00 00 87 C4
```

`W = 6`, `N = 3,414`. The first **physical** row starts at `0x856C`.
The first **indexed** key, `010000000001`, points to `0x87C4`.
At that offset `C2` decodes to four fields. The first length `E2 5F`
decodes to `00 06`; the following six bytes decode to `01 FF 00 01 00 03`,
the text key for `Acura`. The third field is `00 0B`, so the fourth
contains 11 child IDs (66 bytes).

## Table roles and menu links

| Stock table | Key bytes | Rows per table | Fields per row |
| --- | ---: | ---: | --- |
| `us_menu.tab`, `eu_menu.tab` | 6 | 3,414 / 3,734 | 4 |
| `en`, `de`, `es`, `fr` + `_text.tab` | 6 | 14,512 | 1 |
| Same languages + `_help.tab` | 6 | 13,783 | 1 |
| `Active.tab` | 4 | 495 | 3–5 |
| `Express.tab` | 4 | 140 | 0–2 |
| `setting_eu.tab` | 6 | 3 | 1 |

Start at menu key `01FE00000001`. Each menu row has four fields:

1. Six-byte text key. Resolve it in the selected language's text table.
2. Four bytes of flags or metadata. Preserve them when copying a selection.
3. Two-byte big-endian child count `C`.
4. If `C > 0`, exactly `C` six-byte menu keys in display order.
   If `C == 0`, a 45-byte vehicle record.

For a vehicle record `d`, use these offsets **within field 4**, not the
row. Read multi-byte values as big-endian. Preserve all other bytes.

| Bytes, end exclusive | Lookup |
| --- | --- |
| `d[4]` | Supplier text key `0x01FF01010000 + value` |
| `d[5]` | Frequency text key `0x01FF01020000 + value` |
| `d[6:8]` | OEM part text key `0x01FF01030000 + value` |
| `d[9:11]` | Sensor text key `0x01FF01040000 + value` |
| `d[11:13]` | Numeric key in `Active.tab`; reject a missing profile for new entries |

For example, CSV donor `010000012ca5` has `01 50` at `d[11:13]`.
That selects `Active` key `00000150`, decimal profile `336`.

## Adding a selection

Use a fresh menu key and a fresh text key. Copy fields 2–4 from the
stock donor and put the new label's key in field 1. Add that key to all
eight language text/help tables with one NUL-terminated ASCII field.
Append the new menu key to its parent's child list and increment `C`.
The `?` prefix is part of the label, not a flag in the vehicle record.

For a new make or model, create a branch with zeroed flags and link it
to its parent. Make text keys use `01 FF 00 01 00 MM`; model text keys
use `01 FF MM 02 II II`; selection text keys use `01 FF 00 03 II II`.
`MM` is the make index and `II II` is a big-endian identifier. Check for
collisions before inserting. Sort the root and make child lists by
display name, leaving year/part choices in their existing order.

Reopen the output and check that every original selection still resolves,
new labels exist in every language, and the copied fields match each
donor. Preserve `Active`, `Express`, the EU menu and non-table resources
byte-for-byte. The builder reuses existing profiles; the internal
expression language of `Active` and `Express` is outside this format.
