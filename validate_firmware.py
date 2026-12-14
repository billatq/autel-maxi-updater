"""Offline TS401 GL V5.61 application validation. No serial access."""
import argparse
from hashlib import sha256
from pathlib import Path
from struct import unpack_from
from zipfile import ZipFile

from unpack import APP_MASK, BASE, TAG, app_bytes
from update_ts401 import Step, blocks

NAME = "TS401_GL_V5.61.bin"
STOCK_BIN = "9f307493769cc8bf509504d5410226232f86e6fa7c17972b73c29e3d63bdcb84"
STOCK_RAW = "0a8d034eccbc5821d32fb96dcf0fdc0b134967d376ec92fb88d0fd922ddbc7eb"
STOCK_TX = "23fbc898e7bee2d09476707b081d9c7aeb21fd442eebfbb840e8452e8a1c2160"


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
    raw = app_bytes(payload)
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


def verify_reset(raw):
    """Execute reset through SystemInit, with RAM-backed peripheral registers."""
    from unicorn import Uc, UC_ARCH_ARM, UC_MODE_MCLASS, UC_MODE_THUMB
    from unicorn.arm_const import UC_ARM_REG_PC, UC_ARM_REG_SP

    cpu = Uc(UC_ARCH_ARM, UC_MODE_MCLASS | UC_MODE_THUMB)
    cpu.mem_map(BASE, (len(raw)+4095) & ~4095)
    cpu.mem_write(BASE, raw)
    cpu.mem_map(0x20000000, 0x10000)
    cpu.mem_map(0x40021000, 4096)  # RCC
    cpu.mem_map(0xe000e000, 4096)  # system control space
    sp, reset = unpack_from("<II", raw)
    cpu.reg_write(UC_ARM_REG_SP, sp)
    runtime = 0x08041010
    cpu.emu_start(reset, runtime, count=256)
    vtor = int.from_bytes(cpu.mem_read(0xe000ed08, 4), "little")
    if cpu.reg_read(UC_ARM_REG_PC) != runtime or vtor != BASE:
        raise ValueError("Unexpected startup path or vector relocation")
    print(f"Reset reached {runtime:#010x}; VTOR={vtor:#010x}")


def firmware_steps(payload):
    yield Step("identify", bytes.fromhex("aa55c9"), 2000)
    yield Step("select program", bytes.fromhex("aa55c00102030405ff"), 2000, 0x81)
    yield Step("erase program", bytes.fromhex("aa55c200400008f2ff"), 5000, 0x83)
    yield from blocks(payload, BASE)
    yield Step("finish", bytes.fromhex("aa55c3ff"), 2000)


def verify_transfer(payload, emulate):
    plan = list(firmware_steps(payload))
    digest = sha256(b"".join(step.data for step in plan)).hexdigest()
    if digest != STOCK_TX:
        raise ValueError("Unexpected simulated firmware transfer")
    print(f"{len(plan)} sends, {sum(len(s.data) for s in plan):,} bytes; TX SHA256 {digest}")
    if emulate:
        from replay_maxilink import maxilink_image, replay
        verify_reset(app_bytes(payload))
        tx, waits, count, finished = replay(maxilink_image(), payload, firmware=True)
        if not finished or count != 124:
            raise ValueError("Incomplete Windows firmware rehearsal")
        for step, data, ms in zip(plan, tx, waits, strict=True):
            if (step.data, step.timeout_ms) != (data, ms):
                raise ValueError(f"MaxiLink mismatch at {step.name}")
        print("MaxiLink Update Program: all 124 blocks, commands and timeouts matched")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bin", nargs="?", type=Path, help="Compare a .bin to the pinned ZIP member")
    parser.add_argument("--emulate", action="store_true", help="Also run the original Windows loop")
    args = parser.parse_args()
    with ZipFile("TS401_Update_GL_V5.61.zip") as archive:
        blob = archive.read(NAME)
    if args.bin and args.bin.read_bytes() != blob:
        raise SystemExit("Input differs from the V5.61 ZIP member")
    payload = validate(blob)
    print(f"Stock image and codec verified: {len(payload):,} bytes at [{BASE:#010x}, {BASE+len(payload):#010x})")
    verify_transfer(payload, args.emulate)
