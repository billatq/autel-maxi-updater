"""Build an alphabetized TS401 US database from stock V5.61 and a CSV."""
import argparse
import csv
from hashlib import sha256
from pathlib import Path
import re
import struct

from formats import PAYLOAD_HASHES, TAG, load_aut, resource_index
from tables import Table, coverage, num


def norm(value):
    return re.sub("[^A-Z0-9]", "", value.upper())


def read_entries(path, menu, original):
    parents = {num(data[i:i+6]): key for key, (_, _, count, data) in menu.items()
               if num(count) for i in range(0, len(data), 6)}
    makes, models = {}, {}
    for row in original.values():
        parent = parents[int(row["menu_id"], 16)]
        make = norm(row["make"])
        identity = make, norm(row["model"])
        if (makes.setdefault(make, parents[parent]) != parents[parent]
                or models.setdefault(identity, parent) != parent):
            raise ValueError(f"Ambiguous stock target: {identity}")

    entries = []
    seen = set()
    with path.open(encoding="utf-8-sig", newline="") as f:
        for line, row in enumerate(csv.DictReader(f), 2):
            make, model = norm(row["make"]), norm(row["model"])
            key = make, model, row["label"]
            if not make or not model or not row["label"].startswith("?") or key in seen:
                raise ValueError(f"Invalid or duplicate selection on CSV line {line}")
            seen.add(key)
            donor = original.get(row["donor"])
            if not donor or (donor["make"], donor["model"]) != (row["donor_make"], row["donor_model"]):
                raise ValueError(f"Unknown donor or donor name mismatch on CSV line {line}")
            parent = models.get((make, model))
            row.update(profile=int(row["profile"]), new_make=make not in makes,
                       new_model=parent is None, make_id=f"{makes.get(make, 0):012x}",
                       parent=f"{parent:012x}" if parent is not None else "")
            entries.append(row)
    if not entries:
        raise ValueError("No selections in CSV")
    return entries


def link(parent, key):
    parent[2] = (num(parent[2])+1).to_bytes(2, "big")
    parent[3] += key.to_bytes(6, "big")


def add_makes(tables, entries, texts):
    menu = tables["us_menu"].rows
    root = menu[0x01fe00000001]
    used = set(menu) | set(tables["eu_menu"].rows)
    available = (k for k in range(0x010000000001, 0x010000010000) if k not in used)
    index = max(k & 65535 for t in texts for k in t.rows if k >> 16 == 0x01ff0001)
    created = {}
    for entry in entries:
        if not entry.get("new_make"):
            continue
        name = entry["make"]
        if norm(name) not in created:
            index += 1
            if index > 255:
                raise ValueError("Make text namespace exhausted")
            key = next(available)
            text = 0x01ff00010000 | index
            for table in texts:
                if any(k >> 16 == 0x01ff0002 | (index << 8) for k in table.rows):
                    raise ValueError("Make already has model texts")
                table.rows[text] = [name.encode("ascii")+b"\0"]
            menu[key] = [text.to_bytes(6, "big"), bytes(4), bytes(2), b""]
            link(root, key)
            created[norm(name)] = key
        entry["make_id"] = f"{created[norm(name)]:012x}"


def append_entries(tables, entries, region):
    menu = tables[region]
    texts = [t for name, t in tables.items() if name.endswith(("_text", "_help"))]
    if len(texts) != 8:
        raise ValueError("Expected all four V5.61 languages")
    if any(e.get("new_make") for e in entries):
        add_makes(tables, entries, texts)
    menu_key = max(k for name in ("us_menu", "eu_menu") for k in tables[name].rows
                   if k >> 16 == 0x01000001)
    text_key = max(k for t in texts for k in t.rows if k >> 16 == 0x01ff0003)
    # Model text keys are 01 FF <make index> 02 <two-byte model index>.
    model_index = max(k & 65535 for t in texts for k in t.rows if (k >> 16) & 255 == 2)
    created = {}
    for entry in entries:
        if entry["new_model"]:
            make_id = int(entry["make_id"], 16)
            identity = make_id, norm(entry["model"])
            if identity not in created:
                make = menu.rows[make_id]
                make_text = num(make[0])
                if make_text >> 8 != 0x01ff000100 or (not num(make[2]) and not entry.get("new_make")):
                    raise ValueError("Unexpected make text key")
                menu_key += 1
                model_index += 1
                model_text = 0x01ff00020000 | ((make_text & 255) << 24) | model_index
                if (model_index > 65535 or menu_key in menu.rows
                        or any(model_text in t.rows for t in texts)):
                    raise ValueError("Model key collision")
                link(make, menu_key)
                menu.rows[menu_key] = [model_text.to_bytes(6, "big"), bytes(4), bytes(2), b""]
                for text in texts:
                    text.rows[model_text] = [entry["model"].encode("ascii")+b"\0"]
                created[identity] = menu_key
            entry["parent"] = f"{created[identity]:012x}"
        menu_key += 1
        text_key += 1
        if (menu_key >> 16 != 0x01000001 or text_key >> 16 != 0x01ff0003
                or menu_key in menu.rows or any(text_key in t.rows for t in texts)):
            raise ValueError("Menu or text key space exhausted")
        parent = menu.rows[int(entry["parent"], 16)]
        donor = menu.rows[int(entry["donor"], 16)]
        if (num(donor[2]) or num(donor[3][11:13]) != entry["profile"]
                or (not num(parent[2]) and not entry["new_model"])):
            raise ValueError("Invalid donor or target")
        menu.rows[menu_key] = [text_key.to_bytes(6, "big"), *donor[1:]]
        link(parent, menu_key)
        for text in texts:
            text.rows[text_key] = [entry["label"].encode("ascii") + b"\0"]
        entry.update(menu_id=f"{menu_key:012x}", text_id=f"{text_key:012x}")
    for table in [menu, *texts]:
        table.order = sorted(table.rows)


def alphabetize_us(tables):
    menu = tables["us_menu"].rows
    texts = tables["en_text"].rows

    def sort_children(parent):
        data = menu[parent][3]
        children = [data[i:i+6] for i in range(0, len(data), 6)]
        def label(child):
            return texts[num(menu[num(child)][0])][0].rstrip(b"\0").decode("latin1").casefold()
        menu[parent][3] = b"".join(sorted(children, key=label))
        return children

    # Reorder only the root and make lists, not the year/part selections.
    for make in sort_children(0x01fe00000001):
        sort_children(num(make))


def repack(raw, tables):
    files = resource_index(raw)
    prefix = bytearray(raw[:min(start for start, _, _ in files.values())])
    body = bytearray()
    for path, (start, size, pos) in reversed(files.items()):
        blob = raw[start:start+size]
        if path.suffix == ".tab":
            blob = tables[path.stem].encode()
        struct.pack_into("<II", prefix, pos+44, len(prefix)+len(body), len(blob))
        body.extend(blob)
    return bytes(prefix + body + raw[-4:])


def verify(raw, rebuilt, tables, original, entries, region):
    if not entries and raw != rebuilt:
        raise ValueError("Stock rebuild differs from original")
    before = resource_index(raw)
    after = resource_index(rebuilt)
    if before.keys() != after.keys():
        raise ValueError("Resource set changed")
    decoded = {}
    for path, (offset, length, _) in after.items():
        blob = rebuilt[offset:offset+length]
        start, size, _ = before[path]
        if path.stem != region and not path.stem.endswith(("_text", "_help")):
            if blob != raw[start:start+size]:
                raise ValueError(f"Unexpected change: {path}")
        if path.suffix == ".tab":
            t = Table(blob)
            if t.rows != tables[path.stem].rows or t.order != sorted(t.rows):
                raise ValueError(f"Table round trip failed: {path}")
            decoded[path.stem] = t.rows
    actual = {r["menu_id"]: r for r in coverage(decoded[region], decoded["en_text"])}
    if len(actual) != len(original) + len(entries) or any(actual.get(k) != r for k, r in original.items()):
        raise ValueError("Existing vehicle altered or missing")
    for e in entries:
        row = actual[e["menu_id"]]
        for name, rows in decoded.items():
            if name.endswith(("_text", "_help")):
                if rows[int(e["text_id"], 16)] != [e["label"].encode("ascii")+b"\0"]:
                    raise ValueError(f"Missing selection in {name}")
                if e["new_model"]:
                    model_text = num(decoded[region][int(e["parent"], 16)][0])
                    if rows[model_text] != [e["model"].encode("ascii")+b"\0"]:
                        raise ValueError(f"Missing model in {name}")
                if e.get("new_make"):
                    make_text = num(decoded[region][int(e["make_id"], 16)][0])
                    if rows[make_text] != [e["make"].encode("ascii")+b"\0"]:
                        raise ValueError(f"Missing make in {name}")
        if (row["period"] != e["label"] or row["active_id"] != e["profile"]
                or norm(row["make"]) != norm(e["make"]) or norm(row["model"]) != norm(e["model"])
                or norm(row["oem"]) != e["part"] or row["active_id"] not in decoded["Active"]
                or row["frequency"] != e["frequency"] or row["manufacturer"] != e["supplier"]
                or decoded[region][int(e["menu_id"], 16)][1:] != decoded[region][int(e["donor"], 16)][1:]):
            raise ValueError(f"Incorrect menu linkage: {e}")


def build(stock, csv_path):
    raw, tables = load_aut(stock, "stock")
    menu = tables["us_menu"].rows
    original = {r["menu_id"]: r for r in coverage(menu, tables["en_text"].rows)}
    entries = read_entries(csv_path, menu, original)
    append_entries(tables, entries, "us_menu")
    alphabetize_us(tables)
    rebuilt = repack(raw, tables)
    verify(raw, rebuilt, tables, original, entries, "us_menu")
    return TAG + rebuilt, len(entries)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stock", type=Path, metavar="STOCK.aut")
    parser.add_argument("--csv", type=Path, default=Path(__file__).with_name("database.csv"))
    parser.add_argument("-o", "--output", type=Path, default=Path("TS401-programming-sorted.aut"))
    args = parser.parse_args()
    try:
        if args.output.resolve() in (args.stock.resolve(), args.csv.resolve()):
            raise ValueError("Choose a different output file from the input files")
        blob, count = build(args.stock, args.csv)
        args.output.write_bytes(blob)
    except (OSError, ValueError, KeyError, csv.Error) as exc:
        parser.error(str(exc))
    print(f"{args.output}: {count} additions; SHA256 {sha256(blob).hexdigest()}")
    if sha256(blob[len(TAG):]).hexdigest() != PAYLOAD_HASHES["programming-sorted"]:
        print("Custom output: this payload is not enabled for live updates.")
