# lean-os

Formally verified RISC-V `rv64gc` bare-metal firmware, **Stage-3 live Sv39 two-domain authenticated-IPC microkernel**, **bare-metal RV64M $\mathbb{F}_{2^{61}-1}$ Wegman–Carter MAC**, **real `rustc` RV64GC machine-code translation validation**, **P=NP- and P=BQP-invariant hardware isolation & multi-block information-theoretic cryptography**, and autonomous superoptimization loop built with **Lean 4 (`v4.36.0`)**, **`#![no_std]` Rust extracted & refined via Charon & Aeneas**, and **QEMU `virt`** — running byte-identically (with interactive Adversarial Fault Playground and 12 in-browser **`nanoda_lib` Wasm** verifiable proofs) at [**https://physproof.thisness.us/#riscv**](https://physproof.thisness.us/#riscv).

## Stage-1 → Stage-3 Architecture: Hardware-Enforced `P = NP`-Invariant Microkernel

Physical 64 KB DRAM starts at `0x8000_0000` and is partitioned via standard RISC-V Privileged Spec v1.12 NAPOT PMP (Stage-1/2 4-entry `pmpcfg0 = 0x0000_0000_9B9D_1818`; Stage-3 7-entry `pmpcfg0 = 0x0099_9B9D_9B9D_1818` adding Domain B + hardware-locked read-only Sv39 page-table arena):

| PMP Entry | Physical Window | `pmpaddr` | `cfg` Byte | Policy |
|---|---|---|---|---|
| **PMP0** | `0x8000_0000..0x8000_0FFF` (4 KB) | `0x2000_01FF` | `0x18` (`NAPOT`) | M-mode Firmware ROM + `ECALL`/Trap Handler (U-mode denied) |
| **PMP1** | `0x8000_1000..0x8000_1FFF` (4 KB) | `0x2000_05FF` | `0x18` (`NAPOT`) | M-mode Secret/Key Vault, Wegman–Carter Keys & IPC Mailbox (`0x8000_1000` canary `0xA5`, `0x8000_1008` OTP slot, `0x8000_1010` caps, `0x8000_1020..1048` `k1`/`k2`/IPC; U-mode denied) |
| **PMP2** | `0x8000_2000..0x8000_2FFF` (4 KB) | `0x2000_09FF` | `0x9D` (`L \| NAPOT \| R \| X`) | Domain A U-mode Code Sandbox (hardware-locked **W^X**) |
| **PMP3** | `0x8000_3000..0x8000_3FFF` (4 KB) | `0x2000_0DFF` | `0x9B` (`L \| NAPOT \| R \| W`) | Domain A U-mode Data Sandbox (hardware-locked **W^X**) |
| **PMP4** *(Stage 3)* | `0x8000_4000..0x8000_4FFF` (4 KB) | `0x2000_11FF` | `0x9D` (`L \| NAPOT \| R \| X`) | Domain B U-mode Code Sandbox (hardware-locked **W^X**) |
| **PMP5** *(Stage 3)* | `0x8000_5000..0x8000_5FFF` (4 KB) | `0x2000_15FF` | `0x9B` (`L \| NAPOT \| R \| W`) | Domain B U-mode Data Sandbox (hardware-locked **W^X**) |
| **PMP6** *(Stage 3)* | `0x8000_8000..0x8000_FFFF` (32 KB) | `0x2000_2FFF` | `0x99` (`L \| NAPOT \| R`) | Hardware-locked Read-Only 3-Level Sv39 Page-Table Arena (immutable even in M-mode after boot) |
| Unmatched | `0x1000_0000` (UART0) & rest | — | default deny in U | M-mode allowed; S/U-mode strictly denied |

Stage 3 brings live **3-level RISC-V Sv39 virtual memory** (`satp` mode 8, 23 live walks, `sfence.vma`, `ASID 1 → ASID 2` context switch), **two isolated U-mode domains** communicating through a bare-metal **RV64M `mul`/`mulhu` $\mathbb{F}_{2^{61}-1}$ Wegman–Carter authenticated IPC channel** (proving authentic tag verification + unconditional 1-bit tamper rejection), live **cross-domain Sv39 Load Page Fault (`mcause = 13`)** + **hardware PMP defense-in-depth (`mcause = 5`)** blocking an adversarial Vault PTE (`VA 0x1000 → PA 0x8000_1000`), and **real `rustc 1.100.0` RV64GC machine-code translation validation** across 10 compiled firmware functions (`90` instructions / `360 B`). Because every isolation and cryptographic guarantee is unconditional and information-theoretic, security holds with **zero computational hardness assumptions** — even against an unbounded `P = NP` or `P = BQP` adversary.

## Verified Modules & Artifacts

| Layer | Files | Verification Method | Status |
|---|---|---|---|
| `#![no_std]` Rust Firmware & Aeneas Refinement | `firmware/src/lib.rs` → `LeanOS/Firmware.lean` → `LeanOS/FirmwareRefinement.lean` | Stage-1/2 PMP, W^X, OTP zeroize, Wegman–Carter over $2^{61}-1$, capabilities, Sv39 PTE guards (`cargo test`: 4/4 default + `--features aeneas`); zero-axiom Charon + Aeneas extraction (26 globals, 53 fns) + 13 functional refinement theorems **CI-gated on every push** (`lakefile-aeneas.toml`) | Green (`0` axioms, `0 sorry`) |
| Real `rustc` RV64GC Translation Validation | `firmware/rv64-bin/`, `scripts/extract_rustc_rv64.py`, `LeanOS/RustcValidation.lean` | Compiles `firmware/src/lib.rs` with `rustc 1.100.0 --target riscv64gc-unknown-none-elf -C target-feature=-c,-zca`, extracts all 10 ELF64 symbols (`90` insns / `360 B`, `0` relocs), and universally proves machine-code equivalence over all inputs (`11` theorems, CI byte-for-byte parity checked) | `0 sorryAx`, `0 ofReduceBool`, `⊆ [propext, Classical.choice, Quot.sound]` |
| Formal RV64GC ISA & Stage-3 Sv39/8-PMP Model | `LeanOS/Rv64Isa.lean`, `LeanOS/Stage3Isa.lean` | `BitVec 64` small-step semantics: RV64I + RV64M (`mul`/`mulhu`/`divu`/`remu`) + RV64W + Zicsr + `mret`/`ecall`/`wfi`/`sfence.vma` + 4/8-entry hardware-locked PMP + live 3-level Sv39 (`mcause 12/13/15` Page Fault vs `1/5/7` Access Fault) + 64 KB DRAM + UART0 | `0 sorryAx`, `0 ofReduceBool`, `⊆ [propext, Classical.choice, Quot.sound]` |
| Stage-3 Live Sv39 + 2-Domain Auth-IPC ROMs | `LeanOS/Stage3Sv39Ipc.lean` | 11 theorems (`stage3_baseline_boots_ok`, `stage3_superopt_boots_ok`, `stage3_booted_cross_domain_page_fault`, `stage3_booted_pmp_blocks_adversarial_vault_pte`, `rv64m_mersenne61_mac_exact`): **`bootStage3BaselineRom`** (`275` insns / `1,100 B` / `328` cyc) vs **`bootStage3SuperoptRom`** (`193` insns / `772 B` / `302` cyc, **`-29.8%` size / `-7.9%` cycles**) → 23 Sv39 walks, `"IPC_MAC_REJ_MMU_OK\n"` | `0 sorryAx`, `0 ofReduceBool`, `⊆ [propext, Classical.choice, Quot.sound]` |
| Bare-Metal Constant-Time $P_{61}$ MAC | `LeanOS/P61Rv64Mac.lean` | 22 theorems: branchless 16-insn $\mathbb{F}_{2^{61}-1}$ multiply, 21-insn Wegman–Carter MAC, 23-insn verifier (`wcMac61Routine_universal_unique_key`, `wcVerify61Routine_rejects_any_tamper`, `wcVerify61Routine_rejects_single_bit_flip`, `routines_are_pure_constant_time_alu`) | `0 sorryAx`, `0 ofReduceBool`, `⊆ [propext, Classical.choice, Quot.sound]` |
| Stage-2 `ECALL` Microkernel & Sv39 Model | `LeanOS/Microkernel.lean`, `LeanOS/Sv39Mmu.lean` | 55 theorems: `roundtrip_ecall_noninterference`, `two_domain_ipc_isolation`, `sv39_vault_unmapped_pmp_layered`, `sv39_wx_enforced`, `tlb_coherent_after_sfence_all`; **`bootMicrokernelRom`** (`96` insns / `155` cyc) vs **`bootMicrokernelSuperoptRom`** (`72` insns / `128` cyc, `-25.0%` size) → `"SYS_OK\n"` | `0 sorryAx`, `0 ofReduceBool`, `⊆ [propext, Classical.choice, Quot.sound]` |
| Stage-1 Isolation, ITS Crypto & Boot ROMs | `LeanOS/SecurityProof.lean`, `LeanOS/ItsCrypto.lean`, `LeanOS/BootProof.lean` | `umode_secret_noninterference`, `locked_pmp_immutable`, `wx_enforced_umode`, `p61_prime`, `wcPolyMac61_forgery_keys_le` ($\le d/P_{61}$); Phase-1 (`17`→`12` insns, `"OK\n"`) & Stage-1 (`58`→`44` insns, `"PMP_OK\n"`) | `0 sorryAx`, `0 ofReduceBool`, `⊆ [propext, Classical.choice, Quot.sound]` |
| Autonomous Superopt Loop & In-Browser Kernel | `scripts/lean_os_superopt.py`, `lean4export v3.1.0` | Evaluates 19 candidate ROMs across Phase 1 + Stage 1 + Stage 2 + Stage 3 (8 proved, 11 security/correctness mutants rejected); **12 headline theorems** independently verified in **`nanoda_lib 0.4.33` Wasm** (`<1.2s` each) | Verified live & in CI (`build/lean-os.json`) |
| Byte-Identical 8-ROM Execution | `scripts/emit_roms.py`, `build/boot_*.bin` | All **8 ROMs** boot byte-identically on **`qemu-system-riscv64 -machine virt -bios none`** (`"OK"`, `"PMP_OK"`, `"SYS_OK"`, `"IPC_MAC_REJ_MMU_OK"`) AND in Chrome via `physproof-live`'s `#![no_std]` Rust→Wasm `rv64gc` emulator | Verified live & in CI |

### Honest Trust Boundary
- The `#![no_std]` Rust firmware & crypto crate (`firmware/src/lib.rs`) is verified on BOTH ends: (1) zero-axiom Charon + Aeneas extraction (`LeanOS/Firmware.lean`) functionally refined in `LeanOS/FirmwareRefinement.lean` (CI-gated on every push), AND (2) real `rustc 1.100.0` (`riscv64gc-unknown-none-elf`) machine-code extraction (`firmware/rv64-bin/`) universally translation-validated in `LeanOS/RustcValidation.lean` (CI byte-for-byte parity checked).
- All 8 assembled RV64GC machine-word ROMs are verified directly in Lean 4 (`BootProof`, `Microkernel`, `Stage3Sv39Ipc`) against our formal RV64GC operational models (`Rv64Isa`, `Stage3Isa`), while universal isolation, round-trip `ECALL` noninterference, 3-level Sv39 defense-in-depth, constant-time RV64M $\mathbb{F}_{2^{61}-1}$ MACs, and multi-block ITS cryptography are enforced by a **148-theorem** (`135` standalone + `13` Aeneas) CI kernel `#print axioms` gate (`0 sorryAx`, `0 Lean.ofReduceBool`, `0` custom axioms) — with 12 headline theorems independently re-checked in WebAssembly by upstream Rust `nanoda_lib 0.4.33`.
- `scripts/emit_roms.py` wraps the exact verified machine words in minimal static ELF64 headers for QEMU `-kernel` loading; `rustc` translation validation covers the 10 exported pure firmware helpers (not full-kernel LLVM codegen of the trap vector).
- Noninterference holds at the architectural ISA level (`SecureState` / `Stage3State`); physical microarchitectural side channels (cache/power/EM on real silicon) lie outside the ISA model, though `LeanOS/P61Rv64Mac.lean` additionally proves zero secret-dependent branches or memory accesses (`routines_are_pure_constant_time_alu`).

## Reproduce & Verify

```bash
# 1. Standalone verification of all 10 LeanOS modules (0 sorryAx, 0 ofReduceBool)
lake build

# 2. Test #![no_std] Rust firmware & verify live rustc 1.100.0 RV64GC binary parity
(cd firmware && cargo test && cargo test --features aeneas)
python3 scripts/extract_rustc_rv64.py --verify-against LeanOS/RustcValidation.lean

# 3. Full Aeneas-backed verification including LeanOS/Firmware.lean & LeanOS/FirmwareRefinement.lean
lake -f lakefile-aeneas.toml build LeanOS.Firmware LeanOS.FirmwareRefinement

# 4. Emit byte-identical Phase-1, Stage-1, Stage-2 & Stage-3 ROMs + ELF64 images (8 ROMs)
python3 scripts/emit_roms.py

# 5. Boot all 8 verified ROMs in QEMU virt ("OK" / "PMP_OK" / "SYS_OK" / "IPC_MAC_REJ_MMU_OK")
timeout 2 qemu-system-riscv64 -machine virt -bios none -nographic -monitor none -serial stdio -kernel build/boot_baseline.elf
timeout 2 qemu-system-riscv64 -machine virt -bios none -nographic -monitor none -serial stdio -kernel build/boot_superopt.elf
timeout 2 qemu-system-riscv64 -machine virt -bios none -nographic -monitor none -serial stdio -kernel build/boot_isolation.elf
timeout 2 qemu-system-riscv64 -machine virt -bios none -nographic -monitor none -serial stdio -kernel build/boot_isolation_superopt.elf
timeout 2 qemu-system-riscv64 -machine virt -bios none -nographic -monitor none -serial stdio -kernel build/boot_microkernel.elf
timeout 2 qemu-system-riscv64 -machine virt -bios none -nographic -monitor none -serial stdio -kernel build/boot_microkernel_superopt.elf
timeout 2 qemu-system-riscv64 -machine virt -bios none -nographic -monitor none -serial stdio -kernel build/boot_stage3.elf
timeout 2 qemu-system-riscv64 -machine virt -bios none -nographic -monitor none -serial stdio -kernel build/boot_stage3_superopt.elf

# 6. Run the 19-candidate autonomous superopt verification loop (add --stream --publish to live-sync physproof.thisness.us)
python3 scripts/lean_os_superopt.py --out build/lean-os.json
```

## Sibling Repositories

- [**mischa-thisness/physproof-live**](https://github.com/mischa-thisness/physproof-live) — Live bare-metal WebAssembly observatory embedding `lean-os` in an interactive `rv64gc` Wasm cockpit at `https://physproof.thisness.us/#riscv` and `nanoda_lib` Wasm kernel verifier.
- [**mischa-thisness/PhysProof**](https://github.com/mischa-thisness/PhysProof) — Lean 4 + Mathlib mathematical physics & computational metatheory library.

## AI Authorship & Provenance

This repository was designed, formalized, and verified by **Mischa** (`mischa-thisness`) in direct collaboration with AI research and coding agents (Google Antigravity / Gemini). Every Lean 4 proof, kernel `#print axioms` gate, Aeneas Rust→Lean refinement, `nanoda_lib` Wasm kernel check, autonomous superoptimization candidate check, and QEMU `virt` serial boot is mechanically verified with zero `sorry`, zero `ofReduceBool`, and zero custom axioms.

## Changelog & License

- Release history: [CHANGELOG.md](CHANGELOG.md)
- License: [MIT](LICENSE)
