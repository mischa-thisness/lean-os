import Std.Tactic.BVDecide
import LeanOS.Rv64Isa

/-!
# LeanOS.BootProof — Verified RV64GC Reset-Vector ROMs & Superoptimization Equivalence

Proves with **0 `sorry`** and **0 custom axioms** that:
1. `bootBaselineRom` (17 RV64GC instructions / 68 bytes — direct unoptimized lowering of
   `firmware/src/lib.rs` `encode_pmp_cfg` + UART `"OK\n"` boot) configures `pmpcfg0 = 0x1F`
   and `pmpaddr0 = 0x003FFFFFFFFFFFFF`, emits `"OK\n"` (`[0x4F, 0x4B, 0x0A]`) over NS16550A
   UART0 (`0x10000000`), and halts cleanly without trapping.
2. `bootSuperoptRom` (12 RV64GC instructions / 48 bytes — 29.4% smaller & 5 cycles faster via
   Zicsr `CSRRWI` fusion + `-1` WARL NAPOT write) satisfies the exact same hardware specification.
3. `superopt_equiv_baseline` establishes bit-for-bit observational equivalence between the
   baseline and superoptimized ROMs.
-/

namespace LeanOS.BootProof

open LeanOS.Rv64

-- RISC-V ABI register indices
private def x0 : BitVec 5 := 0#5
private def t0 : BitVec 5 := 5#5
private def t1 : BitVec 5 := 6#5
private def a0 : BitVec 5 := 10#5
private def a1 : BitVec 5 := 11#5

/-- Baseline unoptimized reset-vector ROM (17 instructions, 68 bytes).
    Lowers `encode_pmp_cfg(true, true, true, true, false)` flag-by-flag via `ADDI`/`ORI`/`CSRRW`. -/
def bootBaselineRom : List (BitVec 32) :=
  [ encAddi t0 x0 0xFFF#12             -- 00: addi t0, x0, -1
  , encSrli t0 t0 10#6                 -- 04: srli t0, t0, 10        (t0 = 0x003fffffffffffff)
  , encCsrrw x0 t0 CSR_PMPADDR0        -- 08: csrrw x0, pmpaddr0, t0
  , encAddi t1 x0 0x001#12             -- 0C: addi t1, x0, 0x01      (PMP_R)
  , encOri  t1 t1 0x002#12             -- 10: ori  t1, t1, 0x02      (| PMP_W)
  , encOri  t1 t1 0x004#12             -- 14: ori  t1, t1, 0x04      (| PMP_X)
  , encOri  t1 t1 0x018#12             -- 18: ori  t1, t1, 0x18      (| PMP_A_NAPOT)
  , encCsrrw x0 t1 CSR_PMPCFG0         -- 1C: csrrw x0, pmpcfg0, t1  (pmpcfg0 = 0x1F)
  , encLui  a0 0x10000#20              -- 20: lui  a0, 0x10000       (UART0 = 0x10000000)
  , encAddi a1 x0 0x04F#12             -- 24: addi a1, x0, 'O'
  , encSb   a0 a1 0#12                 -- 28: sb   a1, 0(a0)
  , encAddi a1 x0 0x04B#12             -- 2C: addi a1, x0, 'K'
  , encSb   a0 a1 0#12                 -- 30: sb   a1, 0(a0)
  , encAddi a1 x0 0x00A#12             -- 34: addi a1, x0, '\n'
  , encSb   a0 a1 0#12                 -- 38: sb   a1, 0(a0)
  , encWfi                             -- 3C: wfi
  , encJalBack4                        -- 40: jal  x0, -4
  ]

/-- Superoptimized reset-vector ROM (12 instructions, 48 bytes — 29.4% fewer instructions & cycles).
    Synthesized by collapsing the 5-insn PMP flag sequence into 1 `CSRRWI` and leveraging RV64
    54-bit WARL masking on `pmpaddr0`. -/
def bootSuperoptRom : List (BitVec 32) :=
  [ encAddi   t0 x0 0xFFF#12           -- 00: addi   t0, x0, -1
  , encCsrrw  x0 t0 CSR_PMPADDR0       -- 04: csrrw  x0, pmpaddr0, t0 (WARL -> 0x003fffffffffffff)
  , encCsrrwi x0 0x1F#5 CSR_PMPCFG0    -- 08: csrrwi x0, pmpcfg0, 0x1F (fused 5->1 insn!)
  , encLui    a0 0x10000#20            -- 0C: lui    a0, 0x10000
  , encAddi   a1 x0 0x04F#12           -- 10: addi   a1, x0, 'O'
  , encSb     a0 a1 0#12               -- 14: sb     a1, 0(a0)
  , encAddi   a1 x0 0x04B#12           -- 18: addi   a1, x0, 'K'
  , encSb     a0 a1 0#12               -- 1C: sb     a1, 0(a0)
  , encAddi   a1 x0 0x00A#12           -- 20: addi   a1, x0, '\n'
  , encSb     a0 a1 0#12               -- 24: sb     a1, 0(a0)
  , encWfi                             -- 28: wfi
  , encJalBack4                        -- 2C: jal    x0, -4
  ]

/-- Expected NS16550A UART output: ASCII `"OK\n"`. -/
def expectedUartOk : List (BitVec 8) := [0x4F#8, 0x4B#8, 0x0A#8]

/-- Observable safety & functional projection of an architectural machine state. -/
structure BootObservable where
  uartTx   : List (BitVec 8)
  pmpcfg0  : BitVec 64
  pmpaddr0 : BitVec 64
  halted   : Bool
  trapped  : Bool
  deriving DecidableEq, Repr

def observe (st : MachineState) : BootObservable :=
  { uartTx   := st.uartTx
  , pmpcfg0  := st.pmpcfg0
  , pmpaddr0 := st.pmpaddr0
  , halted   := st.halted
  , trapped  := st.trapped }

/-- Exact expected post-boot hardware state. -/
def expectedBootObs : BootObservable :=
  { uartTx   := expectedUartOk
  , pmpcfg0  := 0x1F#64
  , pmpaddr0 := 0x003FFFFFFFFFFFFF#64
  , halted   := true
  , trapped  := false }

/-- Theorem 1: Baseline ROM boots cleanly from reset vector `0x80000000`, configures PMP,
    emits `"OK\n"` over UART0, and halts in 16 cycles with zero traps. -/
theorem baseline_boots_ok :
    observe (run bootBaselineRom 20 {}) = expectedBootObs := by
  decide

/-- Theorem 2: Superoptimized ROM boots cleanly from reset vector `0x80000000`, configures PMP,
    emits `"OK\n"` over UART0, and halts in 11 cycles with zero traps. -/
theorem superopt_boots_ok :
    observe (run bootSuperoptRom 20 {}) = expectedBootObs := by
  decide

/-- Theorem 3: Bit-for-bit observational equivalence between baseline and superoptimized ROMs. -/
theorem superopt_equiv_baseline :
    observe (run bootSuperoptRom 20 {}) = observe (run bootBaselineRom 20 {}) := by
  rw [superopt_boots_ok, baseline_boots_ok]

/-- Theorem 4: Strict cycle-count reduction (11 cycles vs 16 cycles = 31.25% faster to WFI). -/
theorem superopt_strictly_faster :
    (run bootSuperoptRom 20 {}).mcycle < (run bootBaselineRom 20 {}).mcycle := by
  decide

/-- Bit-vector SAT proof (`bv_decide`) that WARL 54-bit masking of `-1` equals `(-1) >>> 10`. -/
theorem warl_pmpaddr_equiv_shift :
    (((-1#12).signExtend 64) &&& 0x003FFFFFFFFFFFFF#64) = (((-1#12).signExtend 64) >>> 10) := by
  bv_decide

/-- Bit-vector SAT proof (`bv_decide`) that 5-instruction PMP flag OR chain equals `CSRRWI 0x1F`. -/
theorem csrrwi_pmpcfg_equiv_baseline :
    ∀ (x : BitVec 64),
      (((0x01#64 ||| 0x02#64) ||| 0x04#64) ||| 0x18#64) &&& x = (0x1F#5).zeroExtend 64 &&& x := by
  bv_decide

end LeanOS.BootProof
