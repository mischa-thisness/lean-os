#![no_std]

//! Minimal verified RISC-V RV64GC reset-vector firmware logic.
//!
//! Extracted directly to Lean 4 via Charon + Aeneas (`LeanOS/Extracted.lean`)
//! and paired with exact RV64GC machine-word `bv_decide` proofs (`LeanOS/BootProof.lean`)
//! booting byte-identically on QEMU `virt` and in-browser Rust->Wasm RV64GC emulator.

/// NS16550A UART Line Status Register (LSR) Transmitter Holding Register Empty bit.
pub const UART_LSR_THRE: u8 = 0x20;

/// RISC-V PMP configuration bitfield constants (Privileged Spec v1.12).
pub const PMP_R: u8 = 0x01;
pub const PMP_W: u8 = 0x02;
pub const PMP_X: u8 = 0x04;
pub const PMP_A_NAPOT: u8 = 0x18;
pub const PMP_L: u8 = 0x80;

/// Encode a single RISC-V `pmpcfg0` entry byte.
pub fn encode_pmp_cfg(r: bool, w: bool, x: bool, napot: bool, lock: bool) -> u8 {
    let mut cfg: u8 = 0;
    if r {
        cfg |= PMP_R;
    }
    if w {
        cfg |= PMP_W;
    }
    if x {
        cfg |= PMP_X;
    }
    if napot {
        cfg |= PMP_A_NAPOT;
    }
    if lock {
        cfg |= PMP_L;
    }
    cfg
}

/// Default firmware PMP entry: full RWX NAPOT region (`0x1F`) covering DRAM + UART MMIO.
pub fn default_boot_pmp_cfg() -> u8 {
    encode_pmp_cfg(true, true, true, true, false)
}

/// Compute NAPOT `pmpaddr0` encoding for all-memory 56-bit physical window (`0x3fffffffffffff`).
pub fn pmp_full_napot_addr() -> u64 {
    0x003f_ffff_ffff_ffffu64
}

/// Returns true iff the NS16550A UART transmitter holding register can accept a byte.
pub fn uart_tx_ready(lsr: u8) -> bool {
    (lsr & UART_LSR_THRE) != 0
}

/// Deterministic boot banner byte stream: `"OK\n"` (0x4F, 0x4B, 0x0A), then 0 (halt).
pub fn boot_banner_byte(idx: u8) -> u8 {
    if idx == 0 {
        b'O'
    } else if idx == 1 {
        b'K'
    } else if idx == 2 {
        b'\n'
    } else {
        0
    }
}

/// Minimal state machine for verified UART boot sequence.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct BootState {
    pub pmp_configured: bool,
    pub tx_index: u8,
    pub halted: bool,
}

pub fn boot_init() -> BootState {
    BootState {
        pmp_configured: false,
        tx_index: 0,
        halted: false,
    }
}

/// Single deterministic boot controller transition.
/// Returns `(next_state, emitted_uart_byte)` where `0` means no TX byte emitted.
pub fn boot_step(st: BootState, uart_lsr: u8) -> (BootState, u8) {
    if st.halted {
        return (st, 0);
    }
    if !st.pmp_configured {
        return (
            BootState {
                pmp_configured: true,
                tx_index: 0,
                halted: false,
            },
            0,
        );
    }
    if !uart_tx_ready(uart_lsr) {
        return (st, 0);
    }
    let ch = boot_banner_byte(st.tx_index);
    if ch == 0 {
        (
            BootState {
                pmp_configured: true,
                tx_index: st.tx_index,
                halted: true,
            },
            0,
        )
    } else {
        let next_idx = st.tx_index + 1;
        let done = next_idx >= 3;
        (
            BootState {
                pmp_configured: true,
                tx_index: next_idx,
                halted: done,
            },
            ch,
        )
    }
}
