"""TS401 GL V5.61 AT tables. Offsets in the index are absolute within the table."""
import csv
import json
from pathlib import Path

ROOT = Path("inspect/resources/scanner/eobd")
ROR = bytes((x % 256 >> 3) | (x % 8 << 5) for x in range(-1, 255))
ROL = bytes(1 + ((x << 3 | x >> 5) & 255) & 255 for x in range(256))


def num(data):
    return int.from_bytes(data, "big")


class Table:
    def __init__(self, path):
        raw = path if isinstance(path, bytes) else path.read_bytes()
        if isinstance(path, bytes):
            path = "in-memory table"
        self.header = raw[:16]
        self.width = raw[6]
        if raw[:4] != b"AT\0\2" or self.width not in (4, 6):
            raise ValueError(f"Unsupported table: {path}")
        self.tail = raw[-2-int.from_bytes(raw[-2:], "little"):]
        self.key = self.tail[:255]
        count = num(raw[12:16])
        pos = 16
        decoded = raw.translate(ROR)

        def read(length):
            nonlocal pos
            start = pos
            pos += length
            if pos > len(raw) - len(self.tail):
                raise ValueError(f"Field beyond payload in {path}")
            return self.xor(decoded[start:pos])

        self.rows = {}
        index = [(num(read(self.width)), num(read(4))) for _ in range(count)]
        self.order = [key for key, offset in index]
        for key, offset in sorted(index, key=lambda pair: pair[1]):
            if pos != offset or key in self.rows:
                raise ValueError(f"Unexpected index in {path} at {pos}")
            self.rows[key] = [read(num(read(2))) for _ in range(num(read(1)))]
        if pos != len(raw) - len(self.tail):
            raise ValueError(f"Unaccounted data in {path}: {len(raw)-len(self.tail)-pos}")

    def xor(self, block):
        return bytes(x ^ self.key[i % 255] for i, x in enumerate(block))

    def encode(self):
        def pack(n, size):
            return self.xor(n.to_bytes(size, "big")).translate(ROL)

        start = 16 + len(self.rows) * (self.width + 4)
        offsets = {}
        payload = bytearray()
        for key, fields in self.rows.items():
            offsets[key] = start + len(payload)
            payload.extend(pack(len(fields), 1))
            for field in fields:
                payload.extend(pack(len(field), 2))
                payload.extend(self.xor(field).translate(ROL))
        if set(self.order) != self.rows.keys() or len(self.order) != len(self.rows):
            raise ValueError("Index does not match rows")
        index = b"".join(pack(k, self.width) + pack(offsets[k], 4) for k in self.order)
        return self.header[:12] + len(self.rows).to_bytes(4, "big") + index + payload + self.tail


def coverage(menu, texts):
    def label(key):
        return texts[key][0].rstrip(b"\0").decode("latin1")

    def walk(key, path):
        text, flags, count, data = menu[key]
        if num(count):
            if len(data) != 6 * num(count):
                raise ValueError(f"Invalid children for {key:x}")
            for i in range(0, len(data), 6):
                yield from walk(num(data[i:i+6]), path + [label(num(text))])
        else:
            if len(data) != 45:
                raise ValueError(f"Unknown vehicle record for {key:x}")
            yield dict(make=path[1], model=" / ".join(path[2:]), period=label(num(text)),
                       manufacturer=label(0x01ff01010000 + data[4]),
                       frequency=label(0x01ff01020000 + data[5]),
                       oem=label(0x01ff01030000 + num(data[6:8])),
                       sensor=label(0x01ff01040000 + num(data[9:11])),
                       active_id=num(data[11:13]), menu_id=f"{key:012x}", text_id=text.hex())

    yield from walk(0x01fe00000001, [])


def write_csv(name, records):
    with Path("inspect", name).open("w", newline="", encoding="utf-8") as out:
        columns = dict.fromkeys(k for row in records for k in row)
        writer = csv.DictWriter(out, fieldnames=list(columns))
        writer.writeheader()
        writer.writerows(records)


def export_table(name, rows, width):
    folder = Path("inspect/decoded")
    folder.mkdir(exist_ok=True)
    with (folder / f"{name}.json").open("w", encoding="utf-8") as out:
        out.write("{\n")
        for i, (key, fields) in enumerate(rows.items()):
            record = {"hex": [f.hex() for f in fields]}
            if name.endswith("_menu"):
                text, flags, count, data = fields
                record.update(text_id=text.hex(), flags=flags.hex())
                if num(count):
                    record["children"] = [data[p:p+6].hex() for p in range(0, len(data), 6)]
                else:
                    record["active_id"] = num(data[11:13])
            else:
                record["text"] = [f.rstrip(b"\0").decode("latin1") for f in fields]
            if i:
                out.write(",\n")
            out.write(f'  "{key:0{width*2}x}": ' + json.dumps(record, ensure_ascii=False))
        out.write("\n}\n")


if __name__ == "__main__":
    tables = {}
    for path in sorted(ROOT.glob("*.tab")):
        table = Table(path)
        if table.encode() != path.read_bytes():
            raise ValueError(f"Round trip failed: {path}")
        tables[path.stem] = table.rows
        export_table(path.stem, table.rows, table.width)
    print(f"{len(tables)} tables rebuilt byte-for-byte")
    for region in ("us", "eu"):
        rows = list(coverage(tables[region+"_menu"], tables["en_text"]))
        write_csv(f"{region}_coverage.csv", rows)
        print(region, len(rows), "vehicle entries")
    for name in ("Active", "Express"):
        write_csv(name + ".csv", [
            {"id": key, **{f"field_{i}": v.rstrip(b"\0").decode("latin1")
                           for i, v in enumerate(fields, 1)}}
            for key, fields in tables[name].items()
        ])
