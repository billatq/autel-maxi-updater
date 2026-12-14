"""Offline comparison with MaxiLink II's x86 block builder. No device I/O."""
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack

import pefile
from unicorn import Uc, UC_ARCH_X86, UC_MODE_32
from unicorn.x86_const import UC_X86_REG_ESP, UC_X86_REG_ECX, UC_X86_REG_EIP

from unpack import TAG


def emulate(image, data, index, fill):
    cpu = Uc(UC_ARCH_X86, UC_MODE_32)
    cpu.mem_map(0x400000, 0x90000)
    cpu.mem_write(0x400000, image[:0x90000])
    stack, obj, buf = 0x120000, 0x100000, 0x2000000
    cpu.mem_map(obj, 0x21000)
    cpu.mem_write(stack-4096, bytes([fill])*4096)
    cpu.mem_write(obj+12, pack("<I", 1))  # non-firmware branch
    offset = index*2048
    cpu.mem_map(buf+offset//4096*4096, 4096)
    cpu.mem_write(buf+offset, data)
    cpu.mem_write(stack, pack("<5I", 0, buf, len(data), offset, index))
    cpu.reg_write(UC_X86_REG_ESP, stack)
    cpu.reg_write(UC_X86_REG_ECX, obj)
    # Run only the packet builder; substitute memcpy, stop before serial calls.
    def run(start, end):
        cpu.emu_start(start, end, count=30000)
        if cpu.reg_read(UC_X86_REG_EIP) != end:
            raise ValueError("Unexpected execution path")

    def args(n):
        return unpack(f"<{n}I", cpu.mem_read(cpu.reg_read(UC_X86_REG_ESP), 4*n))

    run(0x426170, 0x42627f)
    dst, src, size = args(3)
    cpu.mem_write(dst, bytes(cpu.mem_read(src, size)))
    run(0x426284, 0x4262d9)
    ptr, length = args(2)
    header = bytes(cpu.mem_read(ptr, length))
    # The skipped thiscall consumes its two stack arguments.
    cpu.reg_write(UC_X86_REG_ESP, cpu.reg_read(UC_X86_REG_ESP)+8)
    run(0x426372, 0x42637e)
    ptr, length = args(2)
    return header, bytes(cpu.mem_read(ptr, length))


def check(path, image):
    blob = path.read_bytes()
    if not blob.startswith(TAG):
        raise ValueError("Wrong device tag")
    raw = blob[len(TAG):]
    blocks = (len(raw)+2047)//2048
    for i in sorted({0, 1, blocks//2, blocks-1}):
        chunk = raw[i*2048:(i+1)*2048]
        for fill in (0, 0xa5):
            header, body = emulate(image, chunk, i, fill)
            expected = pack("<3sIHB", b"\xaa\x55\xc1", i*2048, len(chunk)+6, 255)
            if header != expected or body != chunk+pack("<IBB", sum(chunk), fill, i & 255):
                raise ValueError(f"Block {i}: {header.hex()} {body[-6:].hex()}")
    print(f"{path}: {blocks} blocks; final data length {len(chunk)}; "
          "sample frames match, trailer byte 4 depends on prior stack contents")


if __name__ == "__main__":
    exe = Path("installer/pctoolkit2.exe").read_bytes()
    if sha256(exe).hexdigest() != "b565162140dfc11e06c4ce2b688381c98e8495632ae486526f33c789652e709e":
        raise SystemExit("Unexpected MaxiLink build")
    image = pefile.PE(data=exe, fast_load=True).get_memory_mapped_image()
    for name in ("stock", "programming"):
        check(Path(f"inspect/{name}/TS401-{name}.aut"), image)
