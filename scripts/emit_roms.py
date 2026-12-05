#!/usr/bin/env python3
"""Emit byte-identical RV64GC baseline & superoptimized ROM binaries + minimal ELF64 images
matching LeanOS/BootProof.lean word-for-word for QEMU `virt` and browser Wasm execution.
"""
from __future__ import annotations

import json
import pathlib
import struct

RESET_PC = 0x80000000


def enc_lui(rd: int, imm20: int) -> int:
    return ((imm20 & 0xFFFFF) << 12) | ((rd & 0x1F) << 7) | 0b0110111


def enc_addi(rd: int, rs1: int, imm12: int) -> int:
    return ((imm12 & 0xFFF) << 20) | ((rs1 & 0x1F) << 15) | (0b000 << 12) | ((rd & 0x1F) << 7) | 0b0010011


def enc_ori(rd: int, rs1: int, imm12: int) -> int:
    return ((imm12 & 0xFFF) << 20) | ((rs1 & 0x1F) << 15) | (0b110 << 12) | ((rd & 0x1F) << 7) | 0b0010011


def enc_srli(rd: int, rs1: int, shamt: int) -> int:
    return ((shamt & 0x3F) << 20) | ((rs1 & 0x1F) << 15) | (0b101 << 12) | ((rd & 0x1F) << 7) | 0b0010011


def enc_sb(rs1: int, rs2: int, imm12: int) -> int:
    hi = (imm12 >> 5) & 0x7F
    lo = imm12 & 0x1F
    return (hi << 25) | ((rs2 & 0x1F) << 20) | ((rs1 & 0x1F) << 15) | (0b000 << 12) | (lo << 7) | 0b0100011


def enc_csrrw(rd: int, rs1: int, csr: int) -> int:
    return ((csr & 0xFFF) << 20) | ((rs1 & 0x1F) << 15) | (0b001 << 12) | ((rd & 0x1F) << 7) | 0b1110011


def enc_csrrwi(rd: int, zimm: int, csr: int) -> int:
    return ((csr & 0xFFF) << 20) | ((zimm & 0x1F) << 15) | (0b101 << 12) | ((rd & 0x1F) << 7) | 0b1110011


ENC_WFI = 0x10500073
ENC_JAL_BACK4 = 0xFFDFF06F

X0, T0, T1, A0, A1 = 0, 5, 6, 10, 11
CSR_PMPCFG0, CSR_PMPADDR0 = 0x3A0, 0x3B0

BASELINE_WORDS = [
    enc_addi(T0, X0, 0xFFF),
    enc_srli(T0, T0, 10),
    enc_csrrw(X0, T0, CSR_PMPADDR0),
    enc_addi(T1, X0, 0x001),
    enc_ori(T1, T1, 0x002),
    enc_ori(T1, T1, 0x004),
    enc_ori(T1, T1, 0x018),
    enc_csrrw(X0, T1, CSR_PMPCFG0),
    enc_lui(A0, 0x10000),
    enc_addi(A1, X0, 0x04F),
    enc_sb(A0, A1, 0),
    enc_addi(A1, X0, 0x04B),
    enc_sb(A0, A1, 0),
    enc_addi(A1, X0, 0x00A),
    enc_sb(A0, A1, 0),
    ENC_WFI,
    ENC_JAL_BACK4,
]

SUPEROPT_WORDS = [
    enc_addi(T0, X0, 0xFFF),
    enc_csrrw(X0, T0, CSR_PMPADDR0),
    enc_csrrwi(X0, 0x1F, CSR_PMPCFG0),
    enc_lui(A0, 0x10000),
    enc_addi(A1, X0, 0x04F),
    enc_sb(A0, A1, 0),
    enc_addi(A1, X0, 0x04B),
    enc_sb(A0, A1, 0),
    enc_addi(A1, X0, 0x00A),
    enc_sb(A0, A1, 0),
    ENC_WFI,
    ENC_JAL_BACK4,
]


def words_to_bin(words: list[int]) -> bytes:
    return b"".join(struct.pack("<I", w) for w in words)


def wrap_elf64_riscv(code: bytes, entry: int = RESET_PC) -> bytes:
    """Minimal static ELF64 little-endian RISC-V image with 1 PT_LOAD segment at 0x80000000."""
    ehdr_size = 64
    phdr_size = 56
    code_off = 0x1000
    e_ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        e_ident,
        2,          # ET_EXEC
        243,        # EM_RISCV
        1,          # EV_CURRENT
        entry,      # e_entry
        ehdr_size,  # e_phoff
        0,          # e_shoff
        0x00000005, # EF_RISCV_RVC | EF_RISCV_FLOAT_ABI_DOUBLE
        ehdr_size,
        phdr_size,
        1,          # e_phnum
        0, 0, 0,
    )
    phdr = struct.pack(
        "<IIQQQQQQ",
        1,          # PT_LOAD
        5,          # PF_R | PF_X
        code_off,   # p_offset
        entry,      # p_vaddr
        entry,      # p_paddr
        len(code),  # p_filesz
        len(code),  # p_memsz
        0x1000,     # p_align
    )
    pad = b"\x00" * (code_off - len(ehdr) - len(phdr))
    return ehdr + phdr + pad + code


def main() -> None:
    root = pathlib.Path(__file__).resolve().parent.parent
    out = root / "build"
    out.mkdir(parents=True, exist_ok=True)
    for name, words in (("boot_baseline", BASELINE_WORDS), ("boot_superopt", SUPEROPT_WORDS)):
        raw = words_to_bin(words)
        (out / f"{name}.bin").write_bytes(raw)
        (out / f"{name}.elf").write_bytes(wrap_elf64_riscv(raw))
        print(f"Wrote {name}.bin ({len(raw)} B, {len(words)} insns) + {name}.elf")
    manifest = {
        "reset_pc": hex(RESET_PC),
        "uart0_base": "0x10000000",
        "baseline": {"insns": len(BASELINE_WORDS), "bytes": len(BASELINE_WORDS) * 4, "cycles_to_wfi": 16, "words": [f"0x{w:08x}" for w in BASELINE_WORDS]},
        "superopt": {"insns": len(SUPEROPT_WORDS), "bytes": len(SUPEROPT_WORDS) * 4, "cycles_to_wfi": 11, "words": [f"0x{w:08x}" for w in SUPEROPT_WORDS]},
    }
    (out / "roms.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
