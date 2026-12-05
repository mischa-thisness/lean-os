# lean-os

Formally verified RISC-V `rv64gc` bare-metal firmware, **P=NP- and P=BQP-invariant hardware isolation & information-theoretic cryptography**, and autonomous superoptimization loop built with **Lean 4 (`v4.36.0`)**, **`#![no_std]` Rust extracted via Charon & Aeneas**, and **QEMU `virt`** — running byte-identically in the browser at [**https://physproof.thisness.us/#riscv**](https://physproof.thisness.us/#riscv).

## Stage-1 Architecture: Hardware-Enforced `P = NP`-Invariant Isolation

Physical 64 KB DRAM starts at `0x8000_0000` and is partitioned via standard RISC-V Privileged Spec v1.12 4-entry NAPOT PMP (`pmpcfg0 = 0x0000_0000_9B9D_1818`, `pmpaddr0..pmpaddr3`):

| PMP Entry | Physical Window | `pmpaddr` | `cfg` Byte | Policy |
|---|---|---|---|---|
| **PMP0** | `0x8000_0000..0x8000_0FFF` (4 KB) | `0x2000_01FF` | `0x18` (`NAPOT`) | M-mode Firmware ROM + Trap Handler (U-mode denied) |
| **PMP1** | `0x8000_1000..0x8000_1FFF` (4 KB) | `0x2000_05FF` | `0x18` (`NAPOT`) | M-mode Secret/Key Vault RAM (U-mode denied) |
| **PMP2** | `0x8000_2000..0x8000_2FFF` (4 KB) | `0x2000_09FF` | `0x9D` (`L \| NAPOT \| R \| X`) | Untrusted U-mode Code Sandbox (hardware-locked **W^X**) |
| **PMP3** | `0x8000_3000..0x8000_3FFF` (4 KB) | `0x2000_0DFF` | `0x9B` (`L \| NAPOT \| R \| W`) | Untrusted U-mode Data Sandbox (hardware-locked **W^X**) |
| Unmatched | `0x1000_0000` (UART0) & rest | — | default deny in U | M-mode allowed; S/U-mode strictly denied |

Because isolation is enforced by hardware PMP permissions and proven as unconditional **information-theoretic noninterference** (`umode_secret_noninterference`), and cryptographic confidentiality/authentication rely exclusively on **One-Time Pad** and **Wegman–Carter universal hashing** over the machine-certified Mersenne prime field $\mathbb{F}_{2^{61}-1}$ (`ItsCrypto.lean`), security holds with **zero computational hardness assumptions** — even against an unbounded `P = NP` or `P = BQP` adversary.

## Verified Modules & Artifacts

| Layer | Files | Verification Method | Status |
|---|---|---|---|
| `#![no_std]` Rust Firmware | `firmware/src/lib.rs` -> `LeanOS/Firmware.lean` | Stage-1 multi-region PMP builder, W^X checker, OTP XOR+zeroize, Wegman–Carter MAC over $2^{61}-1$ (`cargo test`: 3/3) + Charon v0.1.336 / Aeneas extraction (`lakefile-aeneas.toml`) | Green |
| Formal RV64GC ISA & Stage-1 Machine | `LeanOS/Rv64Isa.lean` | `BitVec 64` small-step semantics: RV64I + Zicsr + `mret`/`ecall`/`wfi` + 4-entry priority PMP with `L=1` lock immutability + `mtvec`/`mepc`/`mcause`/`mtval` + unified 64 KB DRAM + UART0 (`0x1000_0000`) | `0 sorryAx`, `0 ofReduceBool`, `⊆ [propext, Classical.choice, Quot.sound]` |
| Hardware Isolation & Noninterference Proofs | `LeanOS/SecurityProof.lean` | Universal quantification over arbitrary U-mode binaries/memory and any step count `n : Nat`: `locked_pmp_immutable`, `umode_cannot_escalate_or_touch_csrs`, `wx_enforced_umode`, `umode_vault_integrity`, `umode_secret_noninterference`, `nonvacuous_stage1_noninterference_witness` | `0 sorryAx`, `0 ofReduceBool`, `⊆ [propext, Classical.choice, Quot.sound]` |
| Information-Theoretic Crypto Proofs | `LeanOS/ItsCrypto.lean` | Zero-Mathlib kernel proofs: OTP involutivity/bijection/key-uniqueness (`otp_involutive`, `otp_bijective`, `otp_unique_key`), self-contained Pocklington primality proof for `P61 = 2^61 - 1` (`p61_prime`), Wegman–Carter strongly universal₂ uniqueness (`wcMac_universal_unique_key`, `wcMac61_universal_unique_key`, `wcPolyMac_single_eq_wcMac`) | `0 sorryAx`, `0 ofReduceBool`, `⊆ [propext, Classical.choice, Quot.sound]` |
| Machine-Code & Superopt Proofs | `LeanOS/BootProof.lean` | **Phase 1:** `bootBaselineRom` (`17` insns / `68 B` / `16` cyc) vs `bootSuperoptRom` (`12` insns / `48 B` / `11` cyc, **`-29.4%` size / `-31.25%` cycles**, `"OK\n"`). **Stage 1:** `bootIsolationRom` (`58` insns / `232 B` / `59` cyc) vs `bootIsolationSuperoptRom` (`44` insns / `176 B` / `45` cyc, **`-24.1%` size / `-23.7%` cycles**): GPR scrubbing before `mret`, adversarial U-mode vault read trap (`mcause = 5`, `mtval = 0x8000_1000`), vault intact (`0xA5`), emits `"PMP_OK\n"` | `0 sorryAx`, `0 ofReduceBool`, `⊆ [propext, Classical.choice, Quot.sound]` |
| Autonomous Superopt Loop | `scripts/lean_os_superopt.py` | Evaluates 9 candidate ROMs (Phase 1 + Stage 1) directly against the Lean 4 kernel — rejecting `cand1_drop_pmp_cfg`, `cand2_wrong_uart_char`, `cand3_drop_pmp_lock`, `cand4_leak_vault_to_umode`, `cand5_skip_reg_scrub` with real kernel counterexamples | Verified (`build/lean-os.json`) |
| Byte-Identical Execution | `scripts/emit_roms.py`, `build/boot_*.bin` | All 4 ROMs (`boot_baseline`, `boot_superopt`, `boot_isolation`, `boot_isolation_superopt`) boot byte-identically on **`qemu-system-riscv64 -machine virt -bios none`** AND in Chrome via `physproof-live`'s `13.1 KB` `#![no_std]` Rust→Wasm `rv64gc` emulator | Verified live & in CI |

### Honest Trust Boundary
- The `#![no_std]` Rust PMP/UART firmware logic is extracted via Charon + Aeneas (`LeanOS/Firmware.lean`) and unit-tested (`cargo test`).
- All 4 assembled RV64GC machine-word ROMs (`boot_baseline.bin`, `boot_superopt.bin`, `boot_isolation.bin`, `boot_isolation_superopt.bin`) are verified directly in Lean 4 (`LeanOS/BootProof.lean`) against our formal RV64GC operational model (`LeanOS/Rv64Isa.lean`), while universal hardware isolation and information-theoretic crypto properties are proved in `LeanOS/SecurityProof.lean` and `LeanOS/ItsCrypto.lean` with `0 sorryAx`, `0 Lean.ofReduceBool`, and `0` custom axioms.
- `scripts/emit_roms.py` wraps those exact verified machine words in minimal static ELF64 headers for QEMU `-kernel` loading; no CompCert4Lean compiler-pass proof is claimed or stubbed.
- Noninterference holds at the architectural ISA level (`SecureState`); physical microarchitectural side channels (e.g. cache/power/EM leakage on real silicon) lie outside the ISA model.

## Reproduce & Verify

```bash
# 1. Standalone verification of all 4 LeanOS modules (0 sorryAx, 0 ofReduceBool, ~10s)
lake build

# 2. Test #![no_std] Rust firmware & ITS crypto primitives
(cd firmware && cargo test)

# 3. Full Aeneas-backed verification including LeanOS/Firmware.lean (requires Aeneas Lean 4.36.0 stdlib)
lake -f lakefile-aeneas.toml build LeanOS.Firmware

# 4. Emit byte-identical Phase-1 & Stage-1 ROMs + ELF64 images
python3 scripts/emit_roms.py

# 5. Boot all 4 verified ROMs in QEMU virt ("OK" / "PMP_OK")
timeout 2 qemu-system-riscv64 -machine virt -bios none -nographic -monitor none -serial stdio -kernel build/boot_baseline.elf
timeout 2 qemu-system-riscv64 -machine virt -bios none -nographic -monitor none -serial stdio -kernel build/boot_superopt.elf
timeout 2 qemu-system-riscv64 -machine virt -bios none -nographic -monitor none -serial stdio -kernel build/boot_isolation.elf
timeout 2 qemu-system-riscv64 -machine virt -bios none -nographic -monitor none -serial stdio -kernel build/boot_isolation_superopt.elf

# 6. Run the autonomous superoptimization verification loop (add --stream --publish to live-sync physproof.thisness.us)
python3 scripts/lean_os_superopt.py --out build/lean-os.json
```

## Sibling Repositories

- [**mischa-thisness/physproof-live**](https://github.com/mischa-thisness/physproof-live) — Live bare-metal WebAssembly observatory embedding `lean-os` in an interactive `rv64gc` Wasm cockpit at `https://physproof.thisness.us/#riscv`.
- [**mischa-thisness/PhysProof**](https://github.com/mischa-thisness/PhysProof) — Lean 4 + Mathlib mathematical physics & computational metatheory library.

## AI Authorship & Provenance

This repository was designed, formalized, and verified by **Mischa** (`mischa-thisness`) in direct collaboration with AI research and coding agents (Google Antigravity / Gemini). Every Lean 4 proof, kernel `#print axioms` gate, Rust firmware test, autonomous superoptimization candidate check, and QEMU `virt` serial boot is mechanically verified in CI with zero `sorry`, zero `ofReduceBool`, and zero custom axioms.

## Changelog & License

- Release history: [CHANGELOG.md](CHANGELOG.md)
- License: [MIT](LICENSE)
