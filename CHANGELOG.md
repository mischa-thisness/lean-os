# Changelog

All notable changes to `lean-os` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-05

### Added
- Minimal `#![no_std]` Rust RISC-V reset-vector firmware crate (`firmware/src/lib.rs`) implementing PMP NAPOT configuration and NS16550A UART boot state machine.
- Automated Rust -> Lean 4 extraction via upstream **Charon** + **Aeneas** (`LeanOS/Extracted.lean`) with functional proofs (`LeanOS/FirmwareProofs.lean`).
- Formal **RISC-V `rv64gc`** ISA subset (`LeanOS/Rv64Isa.lean`) and machine-code `bv_decide` verification (`LeanOS/BootProof.lean`) proving baseline (17-insn / 68 B) and superoptimized (12-insn / 48 B, `CSRRWI` fusion, -29.4% size / -31.25% cycles) ROMs configure PMP, emit `"OK\n"` over UART0 (`0x10000000`), and halt cleanly with `0 sorry` and `0` custom axioms.
- Byte-identical ROM & ELF64 emitter (`scripts/emit_roms.py`) verified live on **QEMU `virt`** (`qemu-system-riscv64`) and embedded in `https://physproof.thisness.us/#riscv`.
- Autonomous `Aeneas` + `bv_decide` superoptimization verification loop (`scripts/lean_os_superopt.py`).
