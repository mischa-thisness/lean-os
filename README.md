# lean-os

Formally verified RISC-V `rv64gc` bare-metal reset-vector firmware and autonomous superoptimization loop built with **Lean 4 (`v4.36.0`) + `bv_decide`**, **`#![no_std]` Rust extracted via Charon & Aeneas**, and **QEMU `virt`** — running byte-identically in the browser at [**https://physproof.thisness.us/#riscv**](https://physproof.thisness.us/#riscv).

## Architecture & Verified Artifacts

| Layer | Files | Verification Method | Status |
|---|---|---|---|
| `#![no_std]` Rust Firmware | `firmware/src/lib.rs` -> `LeanOS/Firmware.lean` | Matched upstream **Charon v0.1.336** + **Aeneas `nightly-2026.12.05-7d2dc39`** (`lake -f lakefile-aeneas.toml build LeanOS.Firmware`) | Compiled green (`2.0s`) |
| Formal RV64GC ISA Subset | `LeanOS/Rv64Isa.lean` | `BitVec 64` small-step semantics (RV64I + Zicsr + hardwired `x0=0` + PMP CSRs `0x3A0`/`0x3B0` + Sv39 `satp` + UART0 `0x10000000`) + `bv_decide` bit-vector lemmas | `0 sorryAx`, standard axioms only |
| Machine-Code & Superopt Proofs | `LeanOS/BootProof.lean` | Exact 32-bit machine-word proofs for `bootBaselineRom` (`17` insns / `68 B` / `16` cyc) and `bootSuperoptRom` (`12` insns / `48 B` / `11` cyc via Zicsr `CSRRWI` 5→1 PMP fusion + 54-bit WARL NAPOT write: **`-29.4%` size / `-31.25%` cycles**) + `superopt_equiv_baseline` + `bv_decide` CSR equivalences | `0 sorryAx`, `[propext, Classical.choice, Quot.sound]` |
| Autonomous Superopt Loop | `scripts/lean_os_superopt.py` | Evaluates candidate ROM mutations against Lean 4 kernel (rejecting `cand1_drop_pmp_cfg` and `cand2_wrong_uart_char` with kernel counterexamples; proving `superopt_csrrwi_warl`) | Verified (`build/lean-os.json`) |
| Byte-Identical Execution | `scripts/emit_roms.py`, `build/boot_*.bin` | Booted on real **`qemu-system-riscv64 -machine virt -bios none`** (Colab QEMU 8.2.2 & GitHub Actions QEMU 10.2.1 printing `"OK"`) AND in Chrome via `physproof-live`'s `8.7 KB` `#![no_std]` Rust→Wasm `rv64gc` emulator | Verified live & in CI |

### Honest Trust Boundary
- The `#![no_std]` Rust PMP/UART firmware logic is extracted directly via real Charon + Aeneas (`LeanOS/Firmware.lean`).
- The final assembled RV64GC reset-vector machine words (`boot_baseline.bin` and `boot_superopt.bin`) are verified directly in Lean 4 (`LeanOS/BootProof.lean`) against our formal RV64GC operational model (`LeanOS/Rv64Isa.lean`) with `0 sorry` and `0` custom axioms, and booted byte-identically on QEMU `virt` and in Chrome.
- `scripts/emit_roms.py` wraps those exact verified machine words in a minimal static ELF64 header for QEMU `-kernel` loading; no CompCert4Lean compiler-pass proof is claimed or stubbed.

## Reproduce & Verify

```bash
# 1. Fast standalone verification of RV64GC ISA + bv_decide BootProof (0 sorryAx, ~1s after toolchain download)
lake build LeanOS.Rv64Isa LeanOS.BootProof

# 2. Full Aeneas-backed verification including LeanOS/Firmware.lean (requires Aeneas Lean 4.36.0 stdlib)
lake -f lakefile-aeneas.toml build LeanOS.Firmware

# 3. Emit byte-identical baseline & superoptimized ROMs + ELF64 images
python3 scripts/emit_roms.py

# 4. Boot both verified ROMs in QEMU virt (prints "OK")
timeout 2 qemu-system-riscv64 -machine virt -bios none -nographic -monitor none -serial stdio -kernel build/boot_baseline.elf
timeout 2 qemu-system-riscv64 -machine virt -bios none -nographic -monitor none -serial stdio -kernel build/boot_superopt.elf

# 5. Run the autonomous superoptimization candidate verification loop (add --stream --publish to live-sync physproof.thisness.us)
python3 scripts/lean_os_superopt.py --out build/lean-os.json
```

## Sibling Repositories

- [**mischa-thisness/physproof-live**](https://github.com/mischa-thisness/physproof-live) — Live bare-metal WebAssembly observatory embedding `lean-os` in an interactive `rv64gc` Wasm cockpit at `https://physproof.thisness.us/#riscv`.
- [**mischa-thisness/PhysProof**](https://github.com/mischa-thisness/PhysProof) — Lean 4 + Mathlib mathematical physics & computational metatheory library.

## AI Authorship & Provenance

This repository was designed, formalized, and verified by **Mischa** (`mischa-thisness`) in direct collaboration with AI research and coding agents (Google Antigravity / Gemini). Every Lean 4 `bv_decide` proof, Charon/Aeneas extraction, kernel `#print axioms` gate, autonomous superoptimization candidate check, and QEMU `virt` serial boot is mechanically verified in CI with zero `sorry` and zero custom axioms.

## Changelog & License

- Release history: [CHANGELOG.md](CHANGELOG.md)
- License: [MIT](LICENSE)
