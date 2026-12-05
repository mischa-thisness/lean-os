# Changelog

All notable changes to `lean-os` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.0] - 2026-12-05

### Added
- **Stage-1 RV64GC Locked-PMP & Privilege Isolation ISA Model (`LeanOS/Rv64Isa.lean`):** Added `SecureState`, `stepSecure`, `runSecure`, and `runUmode` alongside backward-compatible Phase-1 `MachineState`, implementing full RV64I + Zicsr + `mret`/`ecall`/`wfi`, unified 64 KB byte-addressable DRAM, M/S/U privilege modes, real `mtvec`/`mepc`/`mcause`/`mtval` synchronous trap vectoring, and 4-entry priority NAPOT/TOR/NA4 PMP with hardware `L=1` lock immutability (`pmpcfg0 = 0x0000_0000_9B9D_1818`, `pmpaddr0..3 = 0x2000_01FF..0x2000_0DFF`). Pure kernel-checked `stage1_napot0_iff..stage1_napot3_iff` proofs with zero `ofReduceBool`.
- **`P = NP`- & `P = BQP`-Invariant Hardware Isolation Proofs (`LeanOS/SecurityProof.lean`):** 35 public theorems (0 `sorryAx`, 0 `ofReduceBool`, `⊆ [propext, Classical.choice, Quot.sound]`) universally quantified over arbitrary U-mode binaries/memory and arbitrary step counts `n : Nat`, including `locked_pmp_immutable`, `umode_cannot_escalate_or_touch_csrs`, `wx_enforced_umode`, `umode_vault_integrity`, `umode_secret_noninterference`, and concrete distinct-secret attack witness `nonvacuous_stage1_noninterference_witness`.
- **Zero-Computational-Assumption Cryptography (`LeanOS/ItsCrypto.lean`):** 15 public theorems (0 Mathlib, 0 `sorryAx`, 0 `ofReduceBool`) proving One-Time Pad involutivity/bijection/key-uniqueness (`otp_involutive`, `otp_bijective`, `otp_unique_key`, `otpXorList_*`), a self-contained kernel Pocklington primality proof for the Mersenne prime `P61 = 2^61 - 1` (`p61_prime`), and exact Wegman–Carter strongly universal₂ key-pair uniqueness (`wcMac_universal_unique_key`, `wcMac61_universal_unique_key`, `wcPolyMac_single_eq_wcMac`, `wcPolyMac_single_uniform`).
- **Stage-1 Locked-PMP Isolation & Superoptimized ROMs (`LeanOS/BootProof.lean`, `scripts/emit_roms.py`, `scripts/lean_os_superopt.py`):** Verified `bootIsolationRom` (`58` insns / `232 B` / `59` cyc) and `bootIsolationSuperoptRom` (`44` insns / `176 B` / `45` cyc — `-24.1%` size, `-23.7%` cycles), proving pre-`mret` 32-GPR scrubbing, adversarial U-mode vault-read trap (`mcause = 5`, `mtval = 0x8000_1000`), vault canary preservation (`0xA5`), and `"PMP_OK\n"` UART output, plus 3 new Stage-1 security-mutant rejections (`cand3_drop_pmp_lock`, `cand4_leak_vault_to_umode`, `cand5_skip_reg_scrub`).
- **Stage-1 `#![no_std]` Rust Firmware & ITS Crypto (`firmware/src/lib.rs`):** Added `encode_pmp_napot_4k`, `stage1_pmpcfg0`, `stage1_pmpaddrs`, `is_wx_safe`, `stage1_pmpcfg0_is_wx_locked`, `otp_xor_slice_zeroize`, and `wc_mod_p`/`wc_mac_block`/`wc_mac_poly`/`wc_verify_poly` over `2^61 - 1` with unit tests (`cargo test`).

### Changed
- **Build & CI Hardening (`lakefile.toml`, `.github/workflows/ci.yml`):** Added `LeanOS.SecurityProof` and `LeanOS.ItsCrypto` to default `lake build` targets, enforced strict kernel axiom allowlist (`⊆ {propext, Classical.choice, Quot.sound}` — rejecting `sorryAx`, `Lean.ofReduceBool`, and custom axioms across all 4 modules), added `cargo test` in `firmware/`, and added QEMU `virt` boot verification for all 4 `.elf` images (`"OK"` and `"PMP_OK"`).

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
