"""TS401 GL V5.61 application codec and validation."""
from hashlib import sha256
from struct import pack, unpack_from

from formats import TAG

BASE = 0x08004000
APP_MASK = bytes.fromhex("9976f7e7e8bf1475")
STOCK_BIN = "9f307493769cc8bf509504d5410226232f86e6fa7c17972b73c29e3d63bdcb84"
STOCK_RAW = "0a8d034eccbc5821d32fb96dcf0fdc0b134967d376ec92fb88d0fd922ddbc7eb"


def decode_app(data):
    if len(data) % 8 or data[32:40] != APP_MASK:
        raise ValueError("Unexpected block encoding")
    app = bytearray()
    for i in range(0, len(data), 8):
        block = bytes(a ^ b for a, b in zip(data[i:i+8], APP_MASK))
        for shift in (0, 4):
            for lo, hi in zip(block[:4], block[4:]):
                app.append(((lo >> shift) & 15) | (((hi >> shift) & 15) << 4))
    sp, reset = unpack_from("<II", app)
    if (sp, reset) != (0x20006660, 0x08040A79) or b"V5.61" not in app:
        raise ValueError("Unexpected application vectors or version")
    if pack("<II", BASE, 0xE000ED08) not in app:
        raise ValueError("Missing expected vector table relocation")
    return bytes(app)


def encode_app(raw):
    if len(raw) % 8:
        raise ValueError("Application must contain whole eight-byte groups")
    encoded = bytearray()
    for pos in range(0, len(raw), 8):
        for shift in (0, 4):
            for i in range(4):
                low = (raw[pos+i] >> shift) & 15
                high = (raw[pos+i+4] >> shift) & 15
                encoded.append((low | high << 4) ^ APP_MASK[shift+i])
    return bytes(encoded)


def validate(blob):
    if len(blob) != 252720 + len(TAG) or not blob.startswith(TAG):
        raise ValueError("Expected tagged TS401 GL V5.61 application")
    payload = blob[len(TAG):]
    raw = decode_app(payload)
    vectors = unpack_from("<76I", raw)
    for index, addr in enumerate(vectors[1:], 1):
        if index in (7, 8, 9, 10, 13):
            if addr:
                raise ValueError(f"Nonzero reserved vector {index}")
        elif not (addr & 1 and BASE+304 <= (addr & ~1) < BASE+len(raw)):
            raise ValueError(f"Invalid Thumb vector {index}: {addr:#x}")
    if TAG + encode_app(raw) != blob:
        raise ValueError("Firmware encoding did not round-trip")
    if sha256(blob).hexdigest() != STOCK_BIN or sha256(raw).hexdigest() != STOCK_RAW:
        raise ValueError("Not the pinned stock V5.61 image")
    return payload
