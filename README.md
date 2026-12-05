# lean-os

Formally verified RISC-V `rv64gc` bare-metal firmware, **Stage-2 capability `ECALL` microkernel**, **3-level Sv39 MMU + PMP defense-in-depth**, **P=NP- and P=BQP-invariant hardware isolation & multi-block information-theoretic cryptography**, and autonomous superoptimization loop built with **Lean 4 (`v4.36.0`)**, **`#![no_std]` Rust extracted & refined via Charon & Aeneas**, and **QEMU `virt`** — running byte-identically (and independently typecheckable in-browser via **`nanoda_lib` Wasm**) at [**https://physproof.thisness.us/#riscv**](https://physproof.thisness.us/#riscv).

## Stage-1 & Stage-2 Architecture: Hardware-Enforced `P = NP`-Invariant Microkernel

Physical 64 KB DRAM starts at `0x8000_0000` and is partitioned via standard RISC-V Privileged Spec v1.12 4-entry NAPOT PMP (`pmpcfg0 = 0x0000_0000_9B9D_1818`, `pmpaddr0..pmpaddr3`):

| PMP Entry | Physical Window | `pmpaddr` | `cfg` Byte | Policy |
|---|---|---|---|---|
| **PMP0** | `0x8000_0000..0x8000_0FFF` (4 KB) | `0x2000_01FF` | `0x18` (`NAPOT`) | M-mode Firmware ROM + `ECALL`/Trap Handler (U-mode denied) |
| **PMP1** | `0x8000_1000..0x8000_1FFF` (4 KB) | `0x2000_05FF` | `0x18` (`NAPOT`) | M-mode Secret/Key Vault & Capability Table (`0x8000_1000` canary, `0x8000_1008` OTP slot, `0x8000_1010` caps; U-mode denied) |
| **PMP2** | `0x8000_2000..0x8000_2FFF` (4 KB) | `0x2000_09FF` | `0x9D` (`L \| NAPOT \| R \| X`) | Untrusted U-mode Code Sandbox (hardware-locked **W^X**) |
| **PMP3** | `0x8000_3000..0x8000_3FFF` (4 KB) | `0x2000_0DFF` | `0x9B` (`L \| NAPOT \| R \| W`) | Untrusted U-mode Data Sandbox (hardware-locked **W^X**) |
| Unmatched | `0x1000_0000` (UART0) & rest | — | default deny in U | M-mode allowed; S/U-mode strictly denied |

Stage 2 adds a verified **M-mode `ECALL` syscall boundary** (`SYS_UART_PUTC`, `SYS_OTP_SEAL` with unconditional Vault key zeroization, `SYS_IPC_SEND`), **end-to-end round-trip `U → ecall → M → mret → U` noninterference** (`roundtrip_ecall_noninterference`), **2-domain capability-gated IPC** (`two_domain_ipc_isolation`), **3-level RISC-V Sv39 MMU + PMP defense-in-depth** (`sv39_vault_unmapped_pmp_layered`), and **multi-block Wegman–Carter polynomial MAC forgery bounds** ($\le d / (2^{61}-1)$ and variable-length $\le (\max(d_1, d_2)+1)/(2^{61}-1)$) over the kernel-certified Mersenne prime $\mathbb{F}_{2^{61}-1}$ (`ItsCrypto.lean`). Because every isolation and cryptographic guarantee is unconditional and information-theoretic, security holds with **zero computational hardness assumptions** — even against an unbounded `P = NP` or `P = BQP` adversary.

## Verified Modules & Artifacts

| Layer | Files | Verification Method | Status |
|---|---|---|---|
| `#![no_std]` Rust Firmware & Refinement | `firmware/src/lib.rs` → `LeanOS/Firmware.lean` → `LeanOS/FirmwareRefinement.lean` | Stage-1/2 PMP, W^X, OTP zeroize, Wegman–Carter over $2^{61}-1$, Stage-2 capability checks, Sv39 PTE guards (`cargo test`: 4/4 default + `--features aeneas`); zero-axiom Charon + Aeneas extraction (26 globals, 53 fns) + 13 functional refinement theorems (`lakefile-aeneas.toml`) | Green (`0` axioms, `0 sorry`) |
| Formal RV64GC ISA & Machine Model | `LeanOS/Rv64Isa.lean` | `BitVec 64` small-step semantics: RV64I + Zicsr + `mret`/`ecall`/`wfi` + 4-entry priority PMP with `L=1` lock immutability + `mtvec`/`mepc`/`mcause`/`mtval` + unified 64 KB DRAM + UART0 (`0x1000_0000`) | `0 sorryAx`, `0 ofReduceBool`, `⊆ [propext, Classical.choice, Quot.sound]` |
| Stage-1 Isolation & Noninterference | `LeanOS/SecurityProof.lean` | Universal quantification over arbitrary U-mode binaries/memory and any `n : Nat`: `locked_pmp_immutable`, `umode_cannot_escalate_or_touch_csrs`, `wx_enforced_umode`, `umode_vault_integrity`, `umode_secret_noninterference` | `0 sorryAx`, `0 ofReduceBool`, `⊆ [propext, Classical.choice, Quot.sound]` |
| Stage-2 `ECALL` Microkernel & ROMs | `LeanOS/Microkernel.lean` | 14 theorems: `roundtrip_ecall_noninterference`, `two_domain_ipc_isolation`, `cap_uart_enforcement`, `otp_seal_zeroizes_and_preserves_other_vault`; **`bootMicrokernelRom`** (`96` insns / `384 B` / `155` cyc) vs **`bootMicrokernelSuperoptRom`** (`72` insns / `288 B` / `128` cyc, **`-25.0%` size / `-17.4%` cycles**): `SYS_OTP_SEAL` + zeroize + 3× `SYS_UART_PUTC` + 5/5 scrubbed `M → U` returns + Vault trap (`mcause = 5`) → `"SYS_OK\n"` | `0 sorryAx`, `0 ofReduceBool`, `⊆ [propext, Classical.choice, Quot.sound]` |
| Stage-2B Sv39 3-Level MMU & TLB | `LeanOS/Sv39Mmu.lean` | 41 theorems: 3-level Sv39 walks (4 KB / 2 MB / 1 GB), reserved `W=1, R=0` fault, W^X, hardware SMEP/SMAP, **PMP defense-in-depth over adversarial S-mode page tables** (`sv39_vault_unmapped_pmp_layered`), disjoint ASID isolation, `SFENCE.VMA` TLB coherence, concrete 3-level walk witnesses | `0 sorryAx`, `0 ofReduceBool`, `⊆ [propext, Classical.choice, Quot.sound]` |
| Multi-Block ITS Cryptography | `LeanOS/ItsCrypto.lean` | 30 zero-Mathlib kernel theorems: OTP perfect secrecy, Pocklington primality for `P61 = 2^61 - 1` (`p61_prime`), single-block `wcMac61_universal_unique_key`, Lagrange root-count bound (`poly_roots_nodup_le`), multi-block `wcPolyMac61_forgery_keys_le` ($\le d / P_{61}$), variable-length `wcPolyMacLen61_forgery_keys_le` | `0 sorryAx`, `0 ofReduceBool`, `⊆ [propext, Classical.choice, Quot.sound]` |
| Phase-1 & Stage-1 Machine-Code ROMs | `LeanOS/BootProof.lean` | **Phase 1:** `17`→`12` insns (`68`→`48 B`, `16`→`11` cyc, **`-29.4%` size**, `"OK\n"`). **Stage 1:** `58`→`44` insns (`232`→`176 B`, `59`→`45` cyc, **`-24.1%` size**, `"PMP_OK\n"`) | `0 sorryAx`, `0 ofReduceBool`, `⊆ [propext, Classical.choice, Quot.sound]` |
| Autonomous Superopt Loop & In-Browser Kernel | `scripts/lean_os_superopt.py`, `lean4export v3.1.0` | Evaluates 14 candidate ROMs (Phase 1 + Stage 1 + Stage 2) in Lean 4 (6 proved, 8 security mutants rejected including `cand6_skip_ecall_scrub`, `cand7_skip_otp_zeroize`, `cand8_drop_stage2_pmp_lock`); 8 headline theorems independently verified in **`nanoda_lib` Wasm** (`<1s` each) | Verified live & in CI (`build/lean-os.json`) |
| Byte-Identical Execution | `scripts/emit_roms.py`, `build/boot_*.bin` | All 6 ROMs (`boot_baseline`, `boot_superopt`, `boot_isolation`, `boot_isolation_superopt`, `boot_microkernel`, `boot_microkernel_superopt`) boot byte-identically on **`qemu-system-riscv64 -machine virt -bios none`** AND in Chrome via `physproof-live`'s `13.1 KB` `#![no_std]` Rust→Wasm `rv64gc` emulator | Verified live & in CI |

### Honest Trust Boundary
- The `#![no_std]` Rust firmware & crypto crate (`firmware/src/lib.rs`) is extracted cleanly via Charon + Aeneas (`LeanOS/Firmware.lean`, zero external axioms) and functionally refined against `LeanOS/Rv64Isa.lean` and `LeanOS/ItsCrypto.lean` in `LeanOS/FirmwareRefinement.lean` (plus 4/4 `cargo test` in default and `--features aeneas` modes).
- All 6 assembled RV64GC machine-word ROMs are verified directly in Lean 4 (`LeanOS/BootProof.lean`, `LeanOS/Microkernel.lean`) against our formal RV64GC operational model (`LeanOS/Rv64Isa.lean`), while universal hardware isolation, round-trip `ECALL` noninterference, 3-level Sv39 MMU defense-in-depth, and multi-block ITS cryptography are proved with `0 sorryAx`, `0 Lean.ofReduceBool`, and `0` custom axioms — and 8 headline theorems are independently re-checked in WebAssembly by upstream Rust `nanoda_lib 0.4.33`.
- `scripts/emit_roms.py` wraps those exact verified machine words in minimal static ELF64 headers for QEMU `-kernel` loading; no CompCert4Lean compiler-pass proof is claimed or stubbed.
- Noninterference holds at the architectural ISA level (`SecureState`); physical microarchitectural side channels (e.g. cache/power/EM leakage on real silicon) lie outside the ISA model.

## Reproduce & Verify

```bash
# 1. Standalone verification of all 6 LeanOS modules (0 sorryAx, 0 ofReduceBool, ~15s)
lake build

# 2. Test #![no_std] Rust firmware & ITS crypto primitives
(cd firmware && cargo test && cargo test --features aeneas)

# 3. Full Aeneas-backed verification including LeanOS/Firmware.lean & LeanOS/FirmwareRefinement.lean
lake -f lakefile-aeneas.toml build LeanOS.Firmware LeanOS.FirmwareRefinement

# 4. Emit byte-identical Phase-1, Stage-1 & Stage-2 ROMs + ELF64 images
python3 scripts/emit_roms.py

# 5. Boot all 6 verified ROMs in QEMU virt ("OK" / "PMP_OK" / "SYS_OK")
timeout 2 qemu-system-riscv64 -machine virt -bios none -nographic -monitor none -serial stdio -kernel build/boot_baseline.elf
timeout 2 qemu-system-riscv64 -machine virt -bios none -nographic -monitor none -serial stdio -kernel build/boot_superopt.elf
timeout 2 qemu-system-riscv64 -machine virt -bios none -nographic -monitor none -serial stdio -kernel build/boot_isolation.elf
timeout 2 qemu-system-riscv64 -machine virt -bios none -nographic -monitor none -serial stdio -kernel build/boot_isolation_superopt.elf
timeout 2 qemu-system-riscv64 -machine virt -bios none -nographic -monitor none -serial stdio -kernel build/boot_microkernel.elf
timeout 2 qemu-system-riscv64 -machine virt -bios none -nographic -monitor none -serial stdio -kernel build/boot_microkernel_superopt.elf

# 6. Run the 14-candidate autonomous superopt verification loop (add --stream --publish to live-sync physproof.thisness.us)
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
