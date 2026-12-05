# Changelog

All notable changes to `lean-os` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.2] - 2026-12-05

### Added
- **Live Streaming & Automatic `physproof.thisness.us` Sync (`scripts/lean_os_superopt.py`, `.github/workflows/ci.yml`):** Added `--stream` (streams real-time Lean 4 `bv_decide` candidate verdicts and QEMU `virt` boot results into `physproof.thisness.us/?room=lean-os` with zero-PII path scrubbing) and `--publish` (uploads verified `build/lean-os.json` to R2 `riscv/lean-os.json`, triggering live hot-reload in the `#riscv` cockpit). CI on `main` now runs the autonomous superopt verification loop and automatically streams & publishes when secrets are configured.

## [0.1.1] - 2026-12-05

### Changed
- **CI Hardening (`.github/workflows/ci.yml`):** Upgraded zero-sorry check to a real Lean 4 kernel `#print axioms` `sorryAx` gate across all 9 theorems and switched Ubuntu 24.04/QEMU 10.x runner setup to `qemu-system-riscv`.
- **Documentation Alignment (`README.md`, `CHANGELOG.md`, `AGENTS.md`):** Aligned file paths (`LeanOS/Firmware.lean`, `lakefile.toml`, `lakefile-aeneas.toml`), verified metrics, and honest trust-boundary documentation to exact on-disk artifacts.

## [0.1.0] - 2026-12-05

### Added
- Minimal `#![no_std]` Rust RISC-V reset-vector firmware crate (`firmware/src/lib.rs`) implementing PMP NAPOT configuration and NS16550A UART boot state machine.
- Automated Rust → Lean 4 extraction via matched upstream **Charon v0.1.336** + **Aeneas `nightly-2026.12.05-7d2dc39`** (`LeanOS/Firmware.lean`, built cleanly against Aeneas Lean `v4.36.0` via `lakefile-aeneas.toml`).
- Formal **RISC-V `rv64gc`** ISA subset (`LeanOS/Rv64Isa.lean`) and machine-code `bv_decide` verification (`LeanOS/BootProof.lean`) proving baseline (`17` insns / `68 B` / `16` cyc) and superoptimized (`12` insns / `48 B` / `11` cyc, Zicsr `CSRRWI` 5→1 fusion + 54-bit WARL NAPOT write, `-29.4%` size / `-31.25%` cycles) ROMs configure PMP, emit `"OK\n"` over UART0 (`0x10000000`), and halt cleanly with `0 sorryAx` and `[propext, Classical.choice, Quot.sound]`.
- Byte-identical ROM & ELF64 emitter (`scripts/emit_roms.py`) verified live on **QEMU `virt`** (`qemu-system-riscv64`) and embedded in `https://physproof.thisness.us/#riscv`.
- Autonomous `Aeneas` + `bv_decide` superoptimization verification loop (`scripts/lean_os_superopt.py`).
