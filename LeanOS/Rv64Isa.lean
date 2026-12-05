import Std.Tactic.BVDecide

/-!
# LeanOS.Rv64Isa — Formal RISC-V `rv64gc` (RV64I + Zicsr + PMP + NS16550A UART) Subset

Compact bit-precise operational semantics over `BitVec 64` registers, CSRs (`pmpcfg0`, `pmpaddr0`,
`mstatus`, `mcause`, `mcycle`, `satp`), and QEMU `virt` NS16550A UART MMIO (`0x10000000`).
Designed for `bv_decide` / kernel verification with zero `sorry` and zero custom axioms.
-/

namespace LeanOS.Rv64

/-- QEMU `virt` physical base address for reset vector ROM / DRAM. -/
def RESET_PC : BitVec 64 := 0x80000000#64

/-- QEMU `virt` NS16550A UART0 MMIO base address (THR at offset +0). -/
def UART0_BASE : BitVec 64 := 0x10000000#64

/-- Standard RISC-V CSR addresses (Privileged Spec v1.12). -/
def CSR_MSTATUS  : BitVec 12 := 0x300#12
def CSR_MISA     : BitVec 12 := 0x301#12
def CSR_MTVEC    : BitVec 12 := 0x305#12
def CSR_MCAUSE   : BitVec 12 := 0x342#12
def CSR_PMPCFG0  : BitVec 12 := 0x3A0#12
def CSR_PMPADDR0 : BitVec 12 := 0x3B0#12
def CSR_SATP     : BitVec 12 := 0x180#12
def CSR_MCYCLE   : BitVec 12 := 0xB00#12

/-- Bit-exact RV64I + Zicsr instruction word encoders (little-endian 32-bit words). -/
def encLui (rd : BitVec 5) (imm20 : BitVec 20) : BitVec 32 :=
  imm20 ++ rd ++ 0b0110111#7

def encAddi (rd rs1 : BitVec 5) (imm12 : BitVec 12) : BitVec 32 :=
  imm12 ++ rs1 ++ 0b000#3 ++ rd ++ 0b0010011#7

def encOri (rd rs1 : BitVec 5) (imm12 : BitVec 12) : BitVec 32 :=
  imm12 ++ rs1 ++ 0b110#3 ++ rd ++ 0b0010011#7

def encSrli (rd rs1 : BitVec 5) (shamt : BitVec 6) : BitVec 32 :=
  0b000000#6 ++ shamt ++ rs1 ++ 0b101#3 ++ rd ++ 0b0010011#7

def encSb (rs1 rs2 : BitVec 5) (imm12 : BitVec 12) : BitVec 32 :=
  let hi : BitVec 7 := imm12.extractLsb' 5 7
  let lo : BitVec 5 := imm12.extractLsb' 0 5
  hi ++ rs2 ++ rs1 ++ 0b000#3 ++ lo ++ 0b0100011#7

def encCsrrw (rd rs1 : BitVec 5) (csr : BitVec 12) : BitVec 32 :=
  csr ++ rs1 ++ 0b001#3 ++ rd ++ 0b1110011#7

def encCsrrwi (rd : BitVec 5) (zimm : BitVec 5) (csr : BitVec 12) : BitVec 32 :=
  csr ++ zimm ++ 0b101#3 ++ rd ++ 0b1110011#7

/-- `WFI` (Wait For Interrupt, RISC-V Privileged System Instruction). -/
def encWfi : BitVec 32 := 0x10500073#32

/-- `JAL x0, -4` (tight 1-instruction loop back to previous word). -/
def encJalBack4 : BitVec 32 := 0xFFDFF06F#32

/-- Decoded RV64GC subset instruction AST. -/
inductive Instr where
  | lui    (rd : BitVec 5) (imm20 : BitVec 20)
  | addi   (rd rs1 : BitVec 5) (imm12 : BitVec 12)
  | ori    (rd rs1 : BitVec 5) (imm12 : BitVec 12)
  | srli   (rd rs1 : BitVec 5) (shamt : BitVec 6)
  | sb     (rs1 rs2 : BitVec 5) (imm12 : BitVec 12)
  | csrrw  (rd rs1 : BitVec 5) (csr : BitVec 12)
  | csrrwi (rd zimm : BitVec 5) (csr : BitVec 12)
  | wfi
  | jal    (rd : BitVec 5) (offset : BitVec 21)
  | illegal (word : BitVec 32)
  deriving DecidableEq, Repr

/-- Exact 32-bit RV64GC instruction decoder. -/
def decode (w : BitVec 32) : Instr :=
  let opcode := w.extractLsb' 0 7
  let rd     := w.extractLsb' 7 5
  let funct3 := w.extractLsb' 12 3
  let rs1    := w.extractLsb' 15 5
  let rs2    := w.extractLsb' 20 5
  if w == encWfi then
    .wfi
  else if opcode == 0b0110111#7 then
    .lui rd (w.extractLsb' 12 20)
  else if opcode == 0b0010011#7 then
    let imm12 := w.extractLsb' 20 12
    if funct3 == 0b000#3 then .addi rd rs1 imm12
    else if funct3 == 0b110#3 then .ori rd rs1 imm12
    else if funct3 == 0b101#3 && w.extractLsb' 26 6 == 0#6 then
      .srli rd rs1 (w.extractLsb' 20 6)
    else .illegal w
  else if opcode == 0b0100011#7 && funct3 == 0b000#3 then
    let imm12 : BitVec 12 := w.extractLsb' 25 7 ++ w.extractLsb' 7 5
    .sb rs1 rs2 imm12
  else if opcode == 0b1110011#7 then
    let csr := w.extractLsb' 20 12
    if funct3 == 0b001#3 then .csrrw rd rs1 csr
    else if funct3 == 0b101#3 then .csrrwi rd rs1 csr
    else .illegal w
  else if opcode == 0b1101111#7 then
    let b20    := w.extractLsb' 31 1
    let b10_1  := w.extractLsb' 21 10
    let b11    := w.extractLsb' 20 1
    let b19_12 := w.extractLsb' 12 8
    let off : BitVec 21 := b20 ++ b19_12 ++ b11 ++ b10_1 ++ 0#1
    .jal rd off
  else
    .illegal w

/-- Architectural machine state for RV64GC M-mode boot verification. -/
structure MachineState where
  pc       : BitVec 64 := RESET_PC
  regs     : BitVec 5 → BitVec 64 := fun _ => 0#64
  pmpcfg0  : BitVec 64 := 0#64
  pmpaddr0 : BitVec 64 := 0#64
  mstatus  : BitVec 64 := 0x0000000A00001800#64 -- MPP=M (11), UXL/SXL=64
  satp     : BitVec 64 := 0#64                   -- Bare mode at reset
  mcycle   : Nat := 0
  uartTx   : List (BitVec 8) := []
  halted   : Bool := false
  trapped  : Bool := false

def readReg (st : MachineState) (r : BitVec 5) : BitVec 64 :=
  if r == 0#5 then 0#64 else st.regs r

def writeReg (st : MachineState) (r : BitVec 5) (v : BitVec 64) : MachineState :=
  if r == 0#5 then st
  else { st with regs := fun k => if k == r then v else st.regs k }

def readCsr (st : MachineState) (csr : BitVec 12) : BitVec 64 :=
  if csr == CSR_PMPCFG0 then st.pmpcfg0
  else if csr == CSR_PMPADDR0 then st.pmpaddr0
  else if csr == CSR_MSTATUS then st.mstatus
  else if csr == CSR_SATP then st.satp
  else if csr == CSR_MCYCLE then BitVec.ofNat 64 st.mcycle
  else 0#64

def writeCsr (st : MachineState) (csr : BitVec 12) (v : BitVec 64) : MachineState :=
  if csr == CSR_PMPCFG0 then { st with pmpcfg0 := v }
  else if csr == CSR_PMPADDR0 then { st with pmpaddr0 := v &&& 0x003FFFFFFFFFFFFF#64 }
  else if csr == CSR_MSTATUS then { st with mstatus := v }
  else if csr == CSR_SATP then { st with satp := v }
  else st

/-- Fetch a 32-bit instruction word from a ROM anchored at `RESET_PC`. -/
def fetchWord (rom : List (BitVec 32)) (pc : BitVec 64) : Option (BitVec 32) :=
  if pc < RESET_PC then none
  else
    let delta := (pc - RESET_PC).toNat
    if delta % 4 != 0 then none
    else rom[delta / 4]?

/-- Single-step small-step operational semantics of RV64GC boot execution. -/
def step (rom : List (BitVec 32)) (st : MachineState) : MachineState :=
  if st.halted || st.trapped then st
  else
    match fetchWord rom st.pc with
    | none => { st with trapped := true }
    | some word =>
      let st1 := { st with mcycle := st.mcycle + 1 }
      match decode word with
      | .lui rd imm20 =>
        let val : BitVec 64 := (imm20 ++ 0#12).signExtend 64
        { writeReg st1 rd val with pc := st.pc + 4#64 }
      | .addi rd rs1 imm12 =>
        let val := readReg st1 rs1 + imm12.signExtend 64
        { writeReg st1 rd val with pc := st.pc + 4#64 }
      | .ori rd rs1 imm12 =>
        let val := readReg st1 rs1 ||| imm12.signExtend 64
        { writeReg st1 rd val with pc := st.pc + 4#64 }
      | .srli rd rs1 shamt =>
        let val := readReg st1 rs1 >>> shamt.toNat
        { writeReg st1 rd val with pc := st.pc + 4#64 }
      | .sb rs1 rs2 imm12 =>
        let addr := readReg st1 rs1 + imm12.signExtend 64
        let byte : BitVec 8 := (readReg st1 rs2).extractLsb' 0 8
        let tx := if addr == UART0_BASE then st1.uartTx ++ [byte] else st1.uartTx
        { st1 with uartTx := tx, pc := st.pc + 4#64 }
      | .csrrw rd rs1 csr =>
        let old := readCsr st1 csr
        let nw  := readReg st1 rs1
        let st2 := writeCsr (writeReg st1 rd old) csr nw
        { st2 with pc := st.pc + 4#64 }
      | .csrrwi rd zimm csr =>
        let old := readCsr st1 csr
        let nw  := zimm.zeroExtend 64
        let st2 := writeCsr (writeReg st1 rd old) csr nw
        { st2 with pc := st.pc + 4#64 }
      | .wfi =>
        { st1 with halted := true, pc := st.pc + 4#64 }
      | .jal rd off =>
        let st2 := writeReg st1 rd (st.pc + 4#64)
        { st2 with pc := st.pc + off.signExtend 64 }
      | .illegal _ =>
        { st1 with trapped := true }

/-- Bounded deterministic execution of `n` clock cycles. -/
def run (rom : List (BitVec 32)) : Nat → MachineState → MachineState
  | 0, st => st
  | n + 1, st => run rom n (step rom st)

/-- Architectural invariant: `x0` is hardwired to zero after every write. -/
theorem readReg_x0_zero (st : MachineState) : readReg st 0#5 = 0#64 := by
  rfl

/-- Bit-vector proof via `bv_decide`: `LUI` shifts 20-bit upper immediate cleanly to bits `[31:12]`. -/
theorem lui_uart_base_bv :
    ((0x10000#20 ++ 0#12).signExtend 64) = UART0_BASE := by
  unfold UART0_BASE
  bv_decide

/-- Bit-vector proof via `bv_decide`: `(-1 : BitVec 64) >>> 10` equals full 54-bit NAPOT `pmpaddr0`. -/
theorem pmp_napot_shift_bv :
    (((-1#12).signExtend 64) >>> 10) = 0x003FFFFFFFFFFFFF#64 := by
  bv_decide

/-- Bit-vector proof via `bv_decide`: bit-by-bit PMP flag OR assembly equals single constant `0x1F`. -/
theorem pmp_cfg_fusion_bv :
    ((((0x01#64 ||| 0x02#64) ||| 0x04#64) ||| 0x18#64)) = (0x1F#5).zeroExtend 64 := by
  bv_decide

end LeanOS.Rv64
