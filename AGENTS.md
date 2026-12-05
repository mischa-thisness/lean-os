# lean-os — Agent Context

Read `README.md` and `CHANGELOG.md` for architecture, trust boundary, and build targets.

## Core Invariants
- **Epistemic Rigor:** Zero `sorry` (`sorryAx`) and zero custom axioms across `LeanOS/Rv64Isa.lean` and `LeanOS/BootProof.lean` (enforced via kernel `#print axioms` in `.github/workflows/ci.yml`). Never weaken specs or stub unverified compiler passes.
- **Byte-Identical ROM Parity:** Machine words in `LeanOS/BootProof.lean`, `scripts/emit_roms.py`, `build/boot_*.bin`, `build/lean-os.json`, and `physproof-live`'s `public/data/lean-os.json` MUST stay strictly identical.
- **Lean Toolchain Pin:** `lean-toolchain` (`leanprover/lean4:v4.36.0`) tracks upstream `AeneasVerif/aeneas` (`lakefile-aeneas.toml`); keep `lakefile.toml` dependency-free so CI verifies `Rv64Isa` + `BootProof` + QEMU `virt` `"OK"` boot in ~1 minute.
- **Zero-PII Hard Stop:** First-name-only (`Mischa` / `mischa-thisness`), zero personal emails, zero local home paths, SSH-signed commits only.
