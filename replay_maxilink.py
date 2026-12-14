"""Run the TS401 transfer loop offline with simulated serial replies."""
from collections import Counter
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack

import pefile
from unicorn import Uc, UcError, UC_ARCH_X86, UC_MODE_32, UC_HOOK_CODE
from unicorn.x86_const import UC_X86_REG_ESP, UC_X86_REG_ECX, UC_X86_REG_EIP, UC_X86_REG_EAX

from update_ts401 import load_aut, steps


def replay(image, payload, fault=None, *, firmware=False):
    cpu = Uc(UC_ARCH_X86, UC_MODE_32)
    cpu.mem_map(0, 4096)  # FS:[0] exception chain
    cpu.mem_map(0x400000, 0x90000)
    cpu.mem_write(0x400000, image[:0x90000])
    dialog, dev, stack, buf = 0x100000, 0x101000, 0x120000, 0x2000000
    cpu.mem_map(dialog, 0x21000)
    cpu.mem_map(buf, (len(payload)+4095) & ~4095)
    cpu.mem_write(buf, payload)

    def put(ptr, value):
        cpu.mem_write(ptr, pack("<I", value))

    put(dialog+0x154, dev)
    put(dialog+0x88, 8)  # TS401
    put(dialog+0x118, 0)  # USBType 0
    put(dialog+0x74, buf)
    put(dialog+0x7c, len(payload))
    cpu.mem_write(dialog+0xc8, b"TS401")
    put(dialog+0xd8, 5)
    put(dialog+0xdc, 15)
    put(dev, 0x46f31c)
    put(dev+12, 0 if firmware else 1)  # Update Program / Update DTC
    put(dev+20, 8)
    put(stack, 0x120080)
    cpu.reg_write(UC_X86_REG_ESP, stack)
    cpu.reg_write(UC_X86_REG_ECX, dialog)

    # Substitute GUI, event, sleep and CRT dependencies. No native code or
    # host serial backend is loaded. Keep the actual dispatch and packet loops.
    def stub(addr, args=0, result=0):
        cpu.mem_write(addr, b"\xb8"+pack("<I", result)+b"\xc2"+pack("<H", 4*args))

    for ptr, args in ((0x46b21c, 1), (0x46b5e8, 4), (0x46b23c, 1)):
        put(ptr, ptr+0x10000)
        stub(ptr+0x10000, args)
    for addr, args in ((0x42cc27,1), (0x42cb85,1), (0x42cc69,1), (0x424770,1),
                       (0x40b9e0,0), (0x401310,0), (0x401d20,0)):
        stub(addr, args)
    cpu.mem_write(0x44f664, b"\xc3")  # stack cookie check preserves EAX
    stub(0x42ca45, 1, dialog)
    # Skip progress-bar formatting and stop before CString teardown.
    cpu.mem_write(0x40ce21, b"\xe9"+pack("<i", 0x40ce8c-0x40ce26))
    trace, timeouts = [], []
    pending = b""
    bodies = 0

    def hook(uc, addr, size, nargs):
        nonlocal pending, bodies
        sp = uc.reg_read(UC_X86_REG_ESP)
        ret, *args = unpack("<"+"I"*(nargs+1), uc.mem_read(sp, 4*(nargs+1)))
        result = 1
        if addr == 0x44f740:
            dst, src, length = args
            uc.mem_write(dst, bytes(uc.mem_read(src, length)))
            result = dst
            nargs = 0  # cdecl
        elif addr == 0x401480:
            src, length = args
            dst = uc.reg_read(UC_X86_REG_ECX)
            uc.mem_write(dst+4, bytes(uc.mem_read(src, length))+b"\0")
            put(dst+20, length)
        elif addr == 0x402b00:
            start, length, other, n = args
            dst = uc.reg_read(UC_X86_REG_ECX)
            result = int(uc.mem_read(dst+4+start, length) != uc.mem_read(other, n))
        elif addr == 0x4259b0:
            src, length = args
            frame = bytes(uc.mem_read(src, length))
            trace.append(frame)
            if ret == 0x426383:
                bodies += 1
                code = 0x84
            elif frame == b"\xaa\x55\xc9":
                code = None
            else:
                code = {0xc0:0x81, 0xc1:0x82, 0xc2:0x83, 0xc3:0x85}[frame[2]]
            if code is None:
                pending = b"OTHER" if fault == "model" else b"TS401"
            elif fault == code:
                pending = bytes(6)
            elif fault == "timeout" and code == 0x84:
                pending = b""
            else:
                pending = bytes([0xb4, 0x96, code, 0, 0, 0])
        elif addr == 0x425a30:
            dst, limit, timeout = args
            timeouts.append(timeout)
            if len(pending) > limit:
                raise ValueError("Reply exceeds receive buffer")
            if pending:
                uc.mem_write(dst, pending)
            result = len(pending) or 0xffffffff
            pending = b""
        uc.reg_write(UC_X86_REG_EAX, result)
        uc.reg_write(UC_X86_REG_ESP, sp+4*(1+nargs))
        uc.reg_write(UC_X86_REG_EIP, ret)

    for addr, n in ((0x44f740,3), (0x401480,2), (0x402b00,4), (0x4259b0,2), (0x425a30,3)):
        cpu.hook_add(UC_HOOK_CODE, hook, n, begin=addr, end=addr)
    cpu.hook_add(UC_HOOK_CODE, lambda uc, *_: uc.emu_stop(), begin=0x120080, end=0x120080)
    try:
        cpu.emu_start(0x40d0c0, 0x40cfad, timeout=30_000_000)
    except UcError as exc:
        raise RuntimeError(f"Stopped at {cpu.reg_read(UC_X86_REG_EIP):x}") from exc
    end = cpu.reg_read(UC_X86_REG_EIP)
    if end not in (0x40cfad, 0x120080):
        raise RuntimeError(f"Unexpected stop at {end:x}")
    return trace, timeouts, bodies, end == 0x40cfad


def maxilink_image():
    exe = Path("installer/pctoolkit2.exe").read_bytes()
    if sha256(exe).hexdigest() != "b565162140dfc11e06c4ce2b688381c98e8495632ae486526f33c789652e709e":
        raise SystemExit("Unexpected MaxiLink build")
    return pefile.PE(data=exe, fast_load=True).get_memory_mapped_image()


def main():
    image = maxilink_image()
    for fault, expected in (("model",False), (0x81,False), (0x83,False), (0x82,True),
                            (0x84,True), ("timeout",False), (0x85,True)):
        tx, _, bodies, finished = replay(image, bytes(4096), fault)
        if finished != expected:
            raise ValueError(f"Unexpected MaxiLink failure behavior: {fault}")
        target = {0x81:1, 0x83:2, 0x82:3, 0x84:4, "timeout":4, 0x85:7, "model":0}[fault]
        try:
            list(steps(bytes(4096)))[target].check(b"" if fault == "timeout" else bytes(6))
        except ValueError:
            print(f"Fault {fault!r}: MaxiLink reached end: {finished}; Python rejected")
        else:
            raise ValueError("Invalid response accepted")
    for name in ("stock", "programming"):
        payload = load_aut(Path(f"inspect/{name}/TS401-{name}.aut"))
        tx, waits, bodies, finished = replay(image, payload)
        if not finished or bodies != (len(payload)+2047)//2048:
            raise ValueError("Incomplete transfer")
        fills = Counter()
        digest = sha256()
        for step, actual, ms in zip(steps(payload), tx, waits, strict=True):
            if actual != step.data or ms != step.timeout_ms:
                raise ValueError(f"Mismatch at {step.name}")
            digest.update(actual)
            if step.name.startswith("data "):
                fills[actual[-2]] += 1
            if step.name != "finish":
                step.check(b"TS401" if step.ack is None else bytes([0xb4,0x96,step.ack,0,0,0]))
        print(f"{name}: {bodies} blocks, {len(tx)} frames and timeouts matched; trailer: {fills}")
        print("Emulated TX SHA256:", digest.hexdigest())


if __name__ == "__main__":
    main()
