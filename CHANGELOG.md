# Changelog

All notable changes to `lean-os` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.3.0] - 2026-12-05

### Added
- **Stage-2 Capability `ECALL` Microkernel & Round-Trip Noninterference (`LeanOS/Microkernel.lean`):** 14 public theorems (`0 sorryAx`, `0 ofReduceBool`, `⊆ [propext, Classical.choice, Quot.sound]`):
  - Universal proofs over arbitrary U-mode binaries/memory and arbitrary step counts `n : Nat`: `ecall_entry_preserves_pmp_and_vault`, `cap_uart_enforcement`, `otp_seal_zeroizes_and_preserves_other_vault`, **`roundtrip_ecall_noninterference`** (end-to-end `U → ecall → M → mret → U` information-theoretic noninterference), `ctxSwitchScrub_allRegsZero`, and **`two_domain_ipc_isolation`** (2-domain capability-gated IPC + full 32-GPR scrubbing).
  - Executable Stage-2 RV64GC ROMs (`bootMicrokernelRom`: `96` insns / `384 B` / `155` cyc vs `bootMicrokernelSuperoptRom`: `72` insns / `288 B` / `128` cyc — **`-25.0%` size / `-17.4%` cycles**) + 12-insn U-mode syscall/attack payload executing `SYS_OTP_SEAL` (`0x09 ^ 0x5A = 'S'` with immediate Vault OTP key zeroization to `0x00`), 3× capability-gated `SYS_UART_PUTC` (`"SYS"`), 5/5 scrubbed `M → U` returns (`t0 = t1 = t2 = 0`), and adversarial direct Vault read fault (`mcause = 5`, `mtval = 0x8000_1000`, emitting `"_OK\n"` for total UART `"SYS_OK\n"`).
- **Stage-2B Formal RISC-V Sv39 3-Level MMU & PMP Defense-in-Depth (`LeanOS/Sv39Mmu.lean`):** 41 public theorems (`0 sorryAx`, `0 ofReduceBool`, `⊆ [propext, Classical.choice, Quot.sound]`) formalizing Sv39 3-level walks (4 KB / 2 MB / 1 GB), canonical VA checks, reserved `W=1, R=0` rejection (`sv39_reserved_rw_faults`), hardware W^X (`sv39_wx_enforced`), hardware SMEP/SMAP (`sv39_smode_user_exec_denied`, `sv39_smode_user_data_denied_without_sum`), **PMP defense-in-depth over arbitrary adversarial S-mode page tables** (`sv39_vault_unmapped_pmp_layered`, `sv39_vault_unmapped_stage2b_pmp_layered`), disjoint ASID/page-table isolation (`sv39_disjoint_pt_isolation`), `SFENCE.VMA` TLB coherence (`tlb_coherent_after_sfence_all`), and concrete 3-level walk witnesses (`sv39_concrete_walk_witness`, `sv39_stage1_nonvacuous_witness`).
- **Multi-Block Wegman–Carter Polynomial Forgery Bound over $\mathbb{F}_{2^{61}-1}$ (`LeanOS/ItsCrypto.lean` Part 5):** 15 new zero-Mathlib kernel theorems (`0 sorryAx`, `0 ofReduceBool`) proving prime-field integral domain (`fpMul_eq_zero_iff`), synthetic division/factor theorem (`evalPoly_factor_of_root`), Lagrange / 1D Schwartz–Zippel root-count bound (`poly_roots_nodup_le`), multi-block forgery key bound (`wcPolyMac_forgery_keys_le`, `wcPolyMac61_forgery_keys_le`: `kps.length ≤ d` $\implies$ forgery probability $\le d / (2^{61}-1)$), and variable-length domain-separated `wcPolyMacLen` bound (`wcPolyMacLen61_forgery_keys_le`: `≤ (max d1 d2 + 1) / (2^{61}-1)`).
- **Zero-Axiom Charon + Aeneas Stage-2 Re-Extraction & Rust → Lean Functional Refinement (`firmware/src/lib.rs`, `LeanOS/Firmware.lean`, `LeanOS/FirmwareRefinement.lean`):** Added Stage-2 capabilities, `syscall_authorized`, `vault_otp_seal_byte`, and Sv39 PTE guards to `firmware/src/lib.rs` (4/4 `cargo test` in default and `--features aeneas` modes), re-extracted 100% of `firmware/src/lib.rs` (26 globals, 53 transparent functions, 0 external axioms) to `LeanOS/Firmware.lean`, and proved 13 functional refinement theorems in `LeanOS/FirmwareRefinement.lean` directly tying extracted Rust functions (`stage1_pmpcfg0`, `stage1_pmpaddrs`, `stage1_pmpcfg0_is_wx_locked`, `WC_PRIME`, `vault_otp_seal_byte`, `wc_mac_block`, `syscall_authorized`, `sv39_pte_is_valid_leaf`, `sv39_pte_allows`) to `Rv64Isa` and `ItsCrypto`.
- **In-Browser `nanoda_lib` Wasm Kernel Verification (`lean4export v3.1.0`):** Exported and independently verified 8 headline `lean-os` theorems (`p61_prime`, `wcMac61_universal_unique_key`, `wcPolyMac61_forgery_keys_le`, `umode_secret_noninterference`, `sv39_vault_unmapped_pmp_layered`, `isolation_superopt_traps_and_boots_ok`, `microkernel_superopt_boots_ok`, `roundtrip_ecall_noninterference`) in upstream Rust `nanoda_lib 0.4.33` WebAssembly (`<1s` each, `0` errors, strictly `[Classical.choice, Quot.sound, propext]`), published live on `https://physproof.thisness.us/`.

### Changed
- **Superopt Loop, ROM Emitter & CI Hardening (`scripts/emit_roms.py`, `scripts/lean_os_superopt.py`, `lakefile.toml`, `.github/workflows/ci.yml`):** Expanded to 6 byte-identical ROMs (`boot_baseline`, `boot_superopt`, `boot_isolation`, `boot_isolation_superopt`, `boot_microkernel`, `boot_microkernel_superopt` booted live on QEMU `virt` `"OK"` / `"PMP_OK"` / `"SYS_OK"` and `riscv.wasm`), 14-candidate autonomous Lean 4 superopt loop (6 proved, 8 security/correctness mutants rejected including Stage-2 `cand6_skip_ecall_scrub`, `cand7_skip_otp_zeroize`, `cand8_drop_stage2_pmp_lock`), and strict **96-theorem** kernel `#print axioms` CI allowlist gate.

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
