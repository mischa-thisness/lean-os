# lean-os — Agent Context

Read `README.md` and `CHANGELOG.md` for architecture, trust boundary, and build targets.

## Core Invariants
- **Epistemic Rigor:** Zero `sorry` (`sorryAx`), zero `Lean.ofReduceBool` / `_native.bv_decide.ax_*`, and zero custom axioms across ALL 4 Lean modules (`LeanOS/Rv64Isa.lean`, `LeanOS/BootProof.lean`, `LeanOS/SecurityProof.lean`, `LeanOS/ItsCrypto.lean`), strictly `⊆ [propext, Classical.choice, Quot.sound]` (enforced via kernel `#print axioms` allowlist in `.github/workflows/ci.yml`). Never weaken specs, introduce vacuous hypotheses, or stub unverified compiler passes.
- **Stage-1 Hardware Contract:** Preserve the exact 4-entry RV64GC PMP layout (`pmpcfg0 = 0x0000_0000_9B9D_1818`, `pmpaddr0..3 = 0x2000_01FF..0x2000_0DFF`), hardware `L=1` lock immutability on PMP2/PMP3, hardware W^X, and Mersenne prime `P61 = 2^61 - 1` parity between `LeanOS/ItsCrypto.lean` and `firmware/src/lib.rs`.
- **Byte-Identical 4-ROM Parity:** Machine words across all 4 ROMs (`boot_baseline`, `boot_superopt`, `boot_isolation`, `boot_isolation_superopt`) in `LeanOS/BootProof.lean`, `scripts/emit_roms.py`, `build/boot_*.bin`, `build/lean-os.json`, and `physproof-live`'s `public/data/lean-os.json` MUST stay strictly identical.
- **Lean Toolchain Pin:** `lean-toolchain` (`leanprover/lean4:v4.36.0`) tracks upstream `AeneasVerif/aeneas` (`lakefile-aeneas.toml`); keep `lakefile.toml` dependency-free so CI verifies all 4 Lean modules (`Rv64Isa`, `BootProof`, `SecurityProof`, `ItsCrypto`), `firmware/` `cargo test`, and QEMU `virt` `"OK"` / `"PMP_OK"` boots in ~1 minute.
- **Zero-PII Hard Stop:** First-name-only (`Mischa` / `mischa-thisness`), zero personal emails, zero local home paths, SSH-signed commits only.
