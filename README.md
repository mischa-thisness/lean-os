# lean-os

Formally verified RISC-V `rv64gc` bare-metal reset-vector firmware and OS micro-slice built with **Lean 4 (`v4.36.0`) + `bv_decide`**, **`#![no_std]` Rust extracted via Charon & Aeneas**, and **QEMU `virt`** — running byte-identically in the browser at [`https://physproof.thisness.us/#riscv`](https://physproof.thisness.us/#riscv).

## Architecture & Honest Trust Boundary

1. **Firmware Logic (`firmware/src/lib.rs` -> `LeanOS/Extracted.lean` via Charon + Aeneas):**
   - Pure `#![no_std]` Rust implementing RISC-V Physical Memory Protection (`pmpcfg0` / `pmpaddr0` NAPOT encoding), NS16550A UART TX readiness (`LSR.THRE`), and a terminating 3-step `"OK\n"` boot controller.
   - Extracted directly to pure Lean 4 via upstream **Charon** + **Aeneas (`nightly-2026.12.05-7d2dc39`)** and proved functionally sound (`LeanOS/FirmwareProofs.lean`, `0 sorry`, `0` custom axioms).
2. **Formal RV64GC ISA & Machine-Code `bv_decide` Proofs (`LeanOS/Rv64Isa.lean`, `LeanOS/BootProof.lean`):**
   - Compact `BitVec 64` small-step semantics of RV64I + Zicsr (`LUI`, `ADDI`, `ORI`, `SRLI`, `SB`, `CSRRW`, `CSRRWI`, `WFI`, `JAL`), hardwired `x0 = 0`, PMP CSRs (`0x3A0`/`0x3B0`), Sv39 `satp`, and NS16550A UART0 MMIO (`0x10000000`).
   - Proves directly over the **exact 32-bit machine words** of both `boot_baseline.bin` (17 instructions, 68 B, 16 cycles) and `boot_superopt.bin` (12 instructions, 48 B, 11 cycles — **-29.4% size / -31.25% cycles** via Zicsr `CSRRWI` fusion + 54-bit WARL NAPOT write) that starting at `pc = 0x80000000`, the CPU configures `pmpcfg0 = 0x1F`, `pmpaddr0 = 0x003FFFFFFFFFFFFF`, writes `"OK\n"` (`[0x4F, 0x4B, 0x0A]`) to UART0, and halts cleanly (`0 sorry`, `0` custom axioms).
3. **Byte-Identical Execution (`scripts/emit_roms.py` + `scripts/lean_os_superopt.py`):**
   - Emits exact binary ROMs and ELF64 images booted in real **`qemu-system-riscv64 -machine virt -bios none -nographic`** AND executed live in Chrome via `physproof-live`'s bare-metal `#![no_std]` Rust→Wasm `rv64gc` emulator (`8.7 KB` raw / `2.5 KB` Brotli).
   - **Honest Trust Boundary:** The Rust firmware logic is verified via Charon + Aeneas, and the final assembled RV64GC reset-vector machine words are verified directly via Lean 4 `bv_decide` against our formal RV64GC model and tested live in QEMU `virt`. An unverified Python ELF64 header wrapper (`emit_roms.py`) packages the verified machine words for QEMU `-kernel` loading; no CompCert4Lean compiler-pass proof is claimed or stubbed.

## Reproduce & Verify

```bash
# 1. Verify formal RV64GC ISA, bv_decide equivalences, and Aeneas proofs
lake build

# 2. Emit byte-identical baseline & superoptimized ROMs + ELF64 images
python3 scripts/emit_roms.py

# 3. Boot both verified ROMs in QEMU virt (prints "OK")
timeout 2 qemu-system-riscv64 -machine virt -bios none -nographic -monitor none -serial stdio -kernel build/boot_superopt.elf
```

## AI Authorship & Provenance

This repository was designed, formalized, and verified by **Mischa** (`mischa-thisness`) in direct collaboration with AI research and coding agents (Google Antigravity / Gemini). Every Lean 4 `bv_decide` proof, Charon/Aeneas extraction, axiom check (`#print axioms`), and QEMU `virt` serial boot is mechanically checked with zero `sorry` and zero custom axioms.

## Changelog & License

- Release history: [CHANGELOG.md](CHANGELOG.md)
- License: [MIT](LICENSE)
