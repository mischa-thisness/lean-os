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

// ============================================================================
// Stage-1 Locked-PMP Multi-Region Layout (RV64GC Priv Spec v1.12)
// ============================================================================

/// Stage-1 physical memory map constants (QEMU `virt` & `riscv.wasm`).
pub const STAGE1_MMIO_UART0: u64 = 0x1000_0000;
pub const STAGE1_ROM_BASE: u64 = 0x8000_0000;
pub const STAGE1_VAULT_BASE: u64 = 0x8000_1000;
pub const STAGE1_UCODE_BASE: u64 = 0x8000_2000;
pub const STAGE1_UDATA_BASE: u64 = 0x8000_3000;

/// 54-bit WARL mask for `pmpaddr` CSRs (physical bits `[55:2]`).
pub const PMP_ADDR_MASK_54: u64 = 0x003F_FFFF_FFFF_FFFF;

/// NAPOT suffix for a 4 KB (`2^12` byte) region: 9 trailing ones (`0x1FF`).
pub const PMP_NAPOT_4K_MASK: u64 = 0x01FF;

/// Encode a 4 KB-aligned physical base address as a RISC-V NAPOT `pmpaddr` value.
///
/// For a 4 KB window `[base, base + 0x1000)`:
/// `pmpaddr = ((base & !0xFFF) >> 2) | 0x1FF` (clamped to 54-bit WARL width).
pub fn encode_pmp_napot_4k(base_addr: u64) -> u64 {
    (((base_addr & !0x0FFF) >> 2) | PMP_NAPOT_4K_MASK) & PMP_ADDR_MASK_54
}

/// Returns `true` iff a PMP configuration byte enforces W^X (never both Write and Execute).
pub fn is_wx_safe(cfg: u8) -> bool {
    (cfg & (PMP_W | PMP_X)) != (PMP_W | PMP_X)
}

/// Build the Stage-1 `pmpcfg0` CSR word (`0x0000_0000_9B9D_1818`):
/// - PMP0 (`0x8000_0000..0x8000_0FFF`): `0x18` — M-mode Firmware + Trap Handler (U-mode denied)
/// - PMP1 (`0x8000_1000..0x8000_1FFF`): `0x18` — M-mode Secret Vault RAM (U-mode denied)
/// - PMP2 (`0x8000_2000..0x8000_2FFF`): `0x9D` — U-mode Code Sandbox (`L=1 | NAPOT | R | X`, W^X)
/// - PMP3 (`0x8000_3000..0x8000_3FFF`): `0x9B` — U-mode Data Sandbox (`L=1 | NAPOT | R | W`, W^X)
pub fn stage1_pmpcfg0() -> u64 {
    let cfg0 = encode_pmp_cfg(false, false, false, true, false);
    let cfg1 = encode_pmp_cfg(false, false, false, true, false);
    let cfg2 = encode_pmp_cfg(true, false, true, true, true);
    let cfg3 = encode_pmp_cfg(true, true, false, true, true);
    (cfg0 as u64)
        | ((cfg1 as u64) << 8)
        | ((cfg2 as u64) << 16)
        | ((cfg3 as u64) << 24)
}

/// Build the Stage-1 `pmpaddr0..pmpaddr3` array:
/// `[0x2000_01FF, 0x2000_05FF, 0x2000_09FF, 0x2000_0DFF]`.
pub fn stage1_pmpaddrs() -> [u64; 4] {
    [
        encode_pmp_napot_4k(STAGE1_ROM_BASE),
        encode_pmp_napot_4k(STAGE1_VAULT_BASE),
        encode_pmp_napot_4k(STAGE1_UCODE_BASE),
        encode_pmp_napot_4k(STAGE1_UDATA_BASE),
    ]
}

/// Verify that a packed 4-entry `pmpcfg0` satisfies W^X on all 4 regions, denies U-mode
/// access to M-mode regions 0..1, and hardware-locks (`L=1`) U-mode sandboxes 2..3.
pub fn stage1_pmpcfg0_is_wx_locked(pmpcfg0: u64) -> bool {
    let cfg0 = (pmpcfg0 & 0xFF) as u8;
    let cfg1 = ((pmpcfg0 >> 8) & 0xFF) as u8;
    let cfg2 = ((pmpcfg0 >> 16) & 0xFF) as u8;
    let cfg3 = ((pmpcfg0 >> 24) & 0xFF) as u8;
    is_wx_safe(cfg0)
        && is_wx_safe(cfg1)
        && is_wx_safe(cfg2)
        && is_wx_safe(cfg3)
        && (cfg0 & (PMP_R | PMP_W | PMP_X)) == 0
        && (cfg1 & (PMP_R | PMP_W | PMP_X)) == 0
        && (cfg2 & PMP_L) != 0
        && (cfg3 & PMP_L) != 0
}

// ============================================================================
// Information-Theoretic (P=NP & P=BQP Invariant) Cryptography Primitives
// ============================================================================

/// Mersenne prime modulus `p = 2^61 - 1 = 2_305_843_009_213_693_951`
/// for Wegman-Carter polynomial MACs matching `LeanOS/ItsCrypto.lean`.
pub const WC_PRIME: u64 = (1u64 << 61) - 1;

/// One-Time Pad (Vernam cipher) XOR in place with immediate key zeroization.
///
/// XORs `msg[i] ^= key[i]` for `i < min(msg.len(), key.len())` and unconditionally
/// wipes each consumed `key[i]` byte to `0` so one-time pad material cannot be reused.
pub fn otp_xor_slice_zeroize(msg: &mut [u8], key: &mut [u8]) -> usize {
    let n = if msg.len() < key.len() {
        msg.len()
    } else {
        key.len()
    };
    let mut i = 0;
    while i < n {
        msg[i] ^= key[i];
        key[i] = 0;
        core::hint::black_box(key[i]);
        i += 1;
    }
    n
}

/// Exact reduction modulo Mersenne prime `p = 2^61 - 1`.
pub fn wc_mod_p(x: u128) -> u64 {
    (x % (WC_PRIME as u128)) as u64
}

/// Single-block Wegman-Carter universal affine MAC over `F_{2^61 - 1}`:
/// `tag = (k1 * (msg mod p) + k2) mod p`.
pub fn wc_mac_block(k1: u64, k2: u64, msg: u64) -> u64 {
    let p = WC_PRIME as u128;
    let a = (k1 as u128) % p;
    let b = (k2 as u128) % p;
    let m = (msg as u128) % p;
    ((a * m + b) % p) as u64
}

/// Multi-block Wegman-Carter polynomial universal MAC over `F_{2^61 - 1}`.
///
/// Evaluates `H_{k1}(m_0, ..., m_{n-1}) = sum_{i=0}^{n-1} m_i * k1^{n - i} (mod p)`
/// via Horner's rule and masks with one-time pad `k2`: `tag = (H_{k1}(blocks) + k2) mod p`.
/// For a single block `[m]`, this reduces identically to `wc_mac_block(k1, k2, m)`.
pub fn wc_mac_poly(k1: u64, k2: u64, blocks: &[u64]) -> u64 {
    let p = WC_PRIME as u128;
    let r = (k1 as u128) % p;
    let mut acc: u128 = 0;
    let mut i = 0;
    while i < blocks.len() {
        let m = (blocks[i] as u128) % p;
        acc = (((acc + m) % p) * r) % p;
        i += 1;
    }
    ((acc + ((k2 as u128) % p)) % p) as u64
}

/// Verify a Wegman-Carter polynomial MAC tag over `F_{2^61 - 1}`.
pub fn wc_verify_poly(k1: u64, k2: u64, blocks: &[u64], expected_tag: u64) -> bool {
    wc_mac_poly(k1, k2, blocks) == expected_tag
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stage1_pmp_contract_matches_exact_constants() {
        assert_eq!(stage1_pmpcfg0(), 0x0000_0000_9B9D_1818);
        assert_eq!(
            stage1_pmpaddrs(),
            [0x2000_01FF, 0x2000_05FF, 0x2000_09FF, 0x2000_0DFF]
        );
        assert!(stage1_pmpcfg0_is_wx_locked(stage1_pmpcfg0()));
        assert!(is_wx_safe(0x18));
        assert!(is_wx_safe(0x9D));
        assert!(is_wx_safe(0x9B));
        assert!(!is_wx_safe(0x1F));
    }

    #[test]
    fn otp_involutivity_and_key_zeroize() {
        let orig = *b"PMP_OK\n";
        let pad = [0xA5, 0x5A, 0x3C, 0xC3, 0xF0, 0x0F, 0x99];
        let mut buf = orig;
        let mut k_enc = pad;
        let n = otp_xor_slice_zeroize(&mut buf, &mut k_enc);
        assert_eq!(n, orig.len());
        assert_eq!(k_enc, [0u8; 7]);
        assert_ne!(buf, orig);
        let mut k_dec = pad;
        otp_xor_slice_zeroize(&mut buf, &mut k_dec);
        assert_eq!(k_dec, [0u8; 7]);
        assert_eq!(buf, orig);
    }

    #[test]
    fn wegman_carter_poly_matches_block_and_verifies() {
        let k1 = 0x1234_5678_9ABC_DEF0u64;
        let k2 = 0x0FED_CBA9_8765_4321u64;
        let m = 0x5EED_CAFE_0000_0001u64;
        let t_block = wc_mac_block(k1, k2, m);
        let t_poly = wc_mac_poly(k1, k2, &[m]);
        assert_eq!(t_block, t_poly);
        assert!(wc_verify_poly(k1, k2, &[m], t_poly));
        assert!(!wc_verify_poly(k1, k2, &[m ^ 1], t_poly));
        let multi = [0x0123_4567_89AB_CDEFu64, 0x0000_0000_5EED_CAFEu64];
        let t_multi = wc_mac_poly(k1, k2, &multi);
        assert!(t_multi < WC_PRIME);
        assert!(wc_verify_poly(k1, k2, &multi, t_multi));
    }
}
