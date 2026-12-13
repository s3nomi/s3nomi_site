//! Pure-Rust zero-network ISO/IEC 18004 QR Code encoder (ECC Level `M`, Versions `1..=20`,
//! Byte `0b0100` & Alphanumeric `0b0010` modes) and WCAG 2.1 AAA (`21:1` `#000000` on `#ffffff`)
//! single-`<path>` SVG renderer (`6.7`).
//!
//! Uses `Zeroizing` / `ZeroizeOnDrop` buffers for secret bitstreams, Reed-Solomon blocks, QR
//! modules, compound SVG path runs, and rendered SVG markup.

use super::VaultKitError;
use std::fmt::Write as _;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Standard ISO/IEC 18004 45-character Alphanumeric QR alphabet (`0-9A-Z $%*+-./:`).
pub const QR_ALPHANUMERIC_ALPHABET: &[u8; 45] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";

/// Mandatory ISO/IEC 18004 quiet-zone width (`>= 4` modules on every side).
pub const QR_QUIET_ZONE_MODULES: usize = 4;

/// QR Reed-Solomon GF(2^8) irreducible reduction byte (`0x1D` for `0x11D`).
const QR_RS_POLY_0X11D: u8 = 0x1D;

#[derive(Clone, Copy, Debug)]
struct QrVersionEccMSpec {
    version: u8,
    total_codewords: usize,
    ecc_per_block: usize,
    g1_blocks: usize,
    g1_data_cw: usize,
    g2_blocks: usize,
    g2_data_cw: usize,
    alignment_centers: &'static [usize],
}

impl QrVersionEccMSpec {
    const fn total_data_codewords(self) -> usize {
        self.g1_blocks * self.g1_data_cw + self.g2_blocks * self.g2_data_cw
    }

    const fn total_blocks(self) -> usize {
        self.g1_blocks + self.g2_blocks
    }

    const fn char_count_bits(self) -> usize {
        if self.version <= 9 { 9 } else { 11 }
    }

    const fn byte_count_bits(self) -> usize {
        if self.version <= 9 { 8 } else { 16 }
    }
}

const ALIGN_V1: &[usize] = &[];
const ALIGN_V2: &[usize] = &[6, 18];
const ALIGN_V3: &[usize] = &[6, 22];
const ALIGN_V4: &[usize] = &[6, 26];
const ALIGN_V5: &[usize] = &[6, 30];
const ALIGN_V6: &[usize] = &[6, 34];
const ALIGN_V7: &[usize] = &[6, 22, 38];
const ALIGN_V8: &[usize] = &[6, 24, 42];
const ALIGN_V9: &[usize] = &[6, 26, 46];
const ALIGN_V10: &[usize] = &[6, 28, 50];
const ALIGN_V11: &[usize] = &[6, 30, 54];
const ALIGN_V12: &[usize] = &[6, 32, 58];
const ALIGN_V13: &[usize] = &[6, 34, 62];
const ALIGN_V14: &[usize] = &[6, 26, 46, 66];
const ALIGN_V15: &[usize] = &[6, 26, 48, 70];
const ALIGN_V16: &[usize] = &[6, 26, 50, 74];
const ALIGN_V17: &[usize] = &[6, 30, 54, 78];
const ALIGN_V18: &[usize] = &[6, 30, 56, 82];
const ALIGN_V19: &[usize] = &[6, 30, 58, 86];
const ALIGN_V20: &[usize] = &[6, 34, 62, 90];

const QR_ECC_M_SPECS: [QrVersionEccMSpec; 20] = [
    QrVersionEccMSpec {
        version: 1,
        total_codewords: 26,
        ecc_per_block: 10,
        g1_blocks: 1,
        g1_data_cw: 16,
        g2_blocks: 0,
        g2_data_cw: 0,
        alignment_centers: ALIGN_V1,
    },
    QrVersionEccMSpec {
        version: 2,
        total_codewords: 44,
        ecc_per_block: 16,
        g1_blocks: 1,
        g1_data_cw: 28,
        g2_blocks: 0,
        g2_data_cw: 0,
        alignment_centers: ALIGN_V2,
    },
    QrVersionEccMSpec {
        version: 3,
        total_codewords: 70,
        ecc_per_block: 26,
        g1_blocks: 1,
        g1_data_cw: 44,
        g2_blocks: 0,
        g2_data_cw: 0,
        alignment_centers: ALIGN_V3,
    },
    QrVersionEccMSpec {
        version: 4,
        total_codewords: 100,
        ecc_per_block: 18,
        g1_blocks: 2,
        g1_data_cw: 32,
        g2_blocks: 0,
        g2_data_cw: 0,
        alignment_centers: ALIGN_V4,
    },
    QrVersionEccMSpec {
        version: 5,
        total_codewords: 134,
        ecc_per_block: 24,
        g1_blocks: 2,
        g1_data_cw: 43,
        g2_blocks: 0,
        g2_data_cw: 0,
        alignment_centers: ALIGN_V5,
    },
    QrVersionEccMSpec {
        version: 6,
        total_codewords: 172,
        ecc_per_block: 16,
        g1_blocks: 4,
        g1_data_cw: 27,
        g2_blocks: 0,
        g2_data_cw: 0,
        alignment_centers: ALIGN_V6,
    },
    QrVersionEccMSpec {
        version: 7,
        total_codewords: 196,
        ecc_per_block: 18,
        g1_blocks: 4,
        g1_data_cw: 31,
        g2_blocks: 0,
        g2_data_cw: 0,
        alignment_centers: ALIGN_V7,
    },
    QrVersionEccMSpec {
        version: 8,
        total_codewords: 242,
        ecc_per_block: 22,
        g1_blocks: 2,
        g1_data_cw: 38,
        g2_blocks: 2,
        g2_data_cw: 39,
        alignment_centers: ALIGN_V8,
    },
    QrVersionEccMSpec {
        version: 9,
        total_codewords: 292,
        ecc_per_block: 22,
        g1_blocks: 3,
        g1_data_cw: 36,
        g2_blocks: 2,
        g2_data_cw: 37,
        alignment_centers: ALIGN_V9,
    },
    QrVersionEccMSpec {
        version: 10,
        total_codewords: 346,
        ecc_per_block: 26,
        g1_blocks: 4,
        g1_data_cw: 43,
        g2_blocks: 1,
        g2_data_cw: 44,
        alignment_centers: ALIGN_V10,
    },
    QrVersionEccMSpec {
        version: 11,
        total_codewords: 404,
        ecc_per_block: 30,
        g1_blocks: 1,
        g1_data_cw: 50,
        g2_blocks: 4,
        g2_data_cw: 51,
        alignment_centers: ALIGN_V11,
    },
    QrVersionEccMSpec {
        version: 12,
        total_codewords: 466,
        ecc_per_block: 22,
        g1_blocks: 6,
        g1_data_cw: 36,
        g2_blocks: 2,
        g2_data_cw: 37,
        alignment_centers: ALIGN_V12,
    },
    QrVersionEccMSpec {
        version: 13,
        total_codewords: 532,
        ecc_per_block: 22,
        g1_blocks: 8,
        g1_data_cw: 37,
        g2_blocks: 1,
        g2_data_cw: 38,
        alignment_centers: ALIGN_V13,
    },
    QrVersionEccMSpec {
        version: 14,
        total_codewords: 581,
        ecc_per_block: 24,
        g1_blocks: 4,
        g1_data_cw: 40,
        g2_blocks: 5,
        g2_data_cw: 41,
        alignment_centers: ALIGN_V14,
    },
    QrVersionEccMSpec {
        version: 15,
        total_codewords: 655,
        ecc_per_block: 24,
        g1_blocks: 5,
        g1_data_cw: 41,
        g2_blocks: 5,
        g2_data_cw: 42,
        alignment_centers: ALIGN_V15,
    },
    QrVersionEccMSpec {
        version: 16,
        total_codewords: 733,
        ecc_per_block: 28,
        g1_blocks: 7,
        g1_data_cw: 45,
        g2_blocks: 3,
        g2_data_cw: 46,
        alignment_centers: ALIGN_V16,
    },
    QrVersionEccMSpec {
        version: 17,
        total_codewords: 815,
        ecc_per_block: 28,
        g1_blocks: 10,
        g1_data_cw: 46,
        g2_blocks: 1,
        g2_data_cw: 47,
        alignment_centers: ALIGN_V17,
    },
    QrVersionEccMSpec {
        version: 18,
        total_codewords: 901,
        ecc_per_block: 26,
        g1_blocks: 9,
        g1_data_cw: 43,
        g2_blocks: 4,
        g2_data_cw: 44,
        alignment_centers: ALIGN_V18,
    },
    QrVersionEccMSpec {
        version: 19,
        total_codewords: 991,
        ecc_per_block: 26,
        g1_blocks: 3,
        g1_data_cw: 44,
        g2_blocks: 11,
        g2_data_cw: 45,
        alignment_centers: ALIGN_V19,
    },
    QrVersionEccMSpec {
        version: 20,
        total_codewords: 1085,
        ecc_per_block: 26,
        g1_blocks: 3,
        g1_data_cw: 41,
        g2_blocks: 13,
        g2_data_cw: 42,
        alignment_centers: ALIGN_V20,
    },
];

/// Generated ISO/IEC 18004 QR Code matrix (`1` = dark `#000000`, `0` = light `#ffffff`), zeroized on drop.
#[derive(Clone, Debug, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct QrCodeMatrix {
    pub version: u8,
    pub size: usize,
    pub mask_id: u8,
    pub modules: Vec<u8>,
}

impl QrCodeMatrix {
    #[inline]
    pub fn get(&self, row: usize, col: usize) -> bool {
        self.modules[row * self.size + col] != 0
    }

    #[inline]
    pub fn total_svg_modules(&self) -> usize {
        self.size + 2 * QR_QUIET_ZONE_MODULES
    }
}

/// Maps an ASCII byte to its ISO/IEC 18004 45-character Alphanumeric table index (`0..=44`).
#[inline]
pub fn qr_alphanumeric_index(byte: u8) -> Option<u16> {
    match byte {
        b'0'..=b'9' => Some((byte - b'0') as u16),
        b'A'..=b'Z' => Some((byte - b'A' + 10) as u16),
        b' ' => Some(36),
        b'$' => Some(37),
        b'%' => Some(38),
        b'*' => Some(39),
        b'+' => Some(40),
        b'-' => Some(41),
        b'.' => Some(42),
        b'/' => Some(43),
        b':' => Some(44),
        _ => None,
    }
}

#[inline]
fn qr_gf256_mul_0x11d(mut a: u8, mut b: u8) -> u8 {
    let mut p: u8 = 0;
    for _ in 0..8 {
        let lsb_mask = 0u8.wrapping_sub(b & 1);
        p ^= a & lsb_mask;
        let carry_mask = 0u8.wrapping_sub((a >> 7) & 1) & QR_RS_POLY_0X11D;
        a = (a << 1) ^ carry_mask;
        b >>= 1;
    }
    p
}

fn build_rs_generator_poly_0x11d(n_ecc: usize) -> Vec<u8> {
    let mut poly = Vec::with_capacity(n_ecc + 1);
    poly.push(1u8);
    let mut alpha_pow: u8 = 1;
    for _ in 0..n_ecc {
        let mut next = vec![0u8; poly.len() + 1];
        for (i, &coeff) in poly.iter().enumerate() {
            next[i] ^= coeff;
            next[i + 1] ^= qr_gf256_mul_0x11d(coeff, alpha_pow);
        }
        poly = next;
        alpha_pow = qr_gf256_mul_0x11d(alpha_pow, 2);
    }
    poly[1..].to_vec()
}

fn compute_rs_ecc_block(data: &[u8], gen_tail: &[u8]) -> Zeroizing<Vec<u8>> {
    let n_ecc = gen_tail.len();
    let mut rem = Zeroizing::new(vec![0u8; n_ecc]);
    for &byte in data {
        let factor = byte ^ rem[0];
        rem.copy_within(1..n_ecc, 0);
        rem[n_ecc - 1] = 0;
        for (r, &g) in rem.iter_mut().zip(gen_tail.iter()) {
            *r ^= qr_gf256_mul_0x11d(g, factor);
        }
    }
    rem
}

struct BitWriter {
    bytes: Zeroizing<Vec<u8>>,
    bit_pos: u8,
}

impl BitWriter {
    fn new(cap_bytes: usize) -> Self {
        Self {
            bytes: Zeroizing::new(Vec::with_capacity(cap_bytes)),
            bit_pos: 0,
        }
    }

    fn total_bits(&self) -> usize {
        if self.bit_pos == 0 {
            self.bytes.len() * 8
        } else {
            (self.bytes.len() - 1) * 8 + (self.bit_pos as usize)
        }
    }

    fn push_bits(&mut self, val: u32, count: usize) {
        for shift in (0..count).rev() {
            let bit = ((val >> shift) & 1) as u8;
            if self.bit_pos == 0 {
                self.bytes.push(bit << 7);
                self.bit_pos = 1;
            } else {
                if let Some(last) = self.bytes.last_mut() {
                    *last |= bit << (7 - self.bit_pos);
                }
                self.bit_pos = (self.bit_pos + 1) % 8;
            }
        }
    }
}

fn pad_qr_data_codewords(bw: &mut BitWriter, data_cw: usize) {
    let cap_bits = data_cw * 8;
    let term_bits = (cap_bits - bw.total_bits()).min(4);
    if term_bits > 0 {
        bw.push_bits(0, term_bits);
    }
    if bw.bit_pos != 0 {
        bw.push_bits(0, (8 - bw.bit_pos) as usize);
    }
    let mut pad_toggle = false;
    while bw.bytes.len() < data_cw {
        bw.bytes.push(if pad_toggle { 0x11 } else { 0xEC });
        pad_toggle = !pad_toggle;
    }
}

fn place_finder_and_separator(
    modules: &mut [u8],
    is_func: &mut [bool],
    size: usize,
    top: usize,
    left: usize,
) {
    for dr in -1isize..=7 {
        for dc in -1isize..=7 {
            let rr = top as isize + dr;
            let cc = left as isize + dc;
            if rr < 0 || cc < 0 || rr >= size as isize || cc >= size as isize {
                continue;
            }
            let r = rr as usize;
            let c = cc as usize;
            let dark = if dr == -1 || dr == 7 || dc == -1 || dc == 7 {
                0u8
            } else if dr == 0
                || dr == 6
                || dc == 0
                || dc == 6
                || ((2..=4).contains(&dr) && (2..=4).contains(&dc))
            {
                1u8
            } else {
                0u8
            };
            modules[r * size + c] = dark;
            is_func[r * size + c] = true;
        }
    }
}

fn overlaps_finder(size: usize, r: usize, c: usize) -> bool {
    (r <= 8 && c <= 8) || (r <= 8 && c >= size - 9) || (r >= size - 9 && c <= 8)
}

fn place_alignment_pattern(
    modules: &mut [u8],
    is_func: &mut [bool],
    size: usize,
    center_r: usize,
    center_c: usize,
) {
    for dr in -2isize..=2 {
        for dc in -2isize..=2 {
            let r = (center_r as isize + dr) as usize;
            let c = (center_c as isize + dc) as usize;
            let dist = dr.abs().max(dc.abs());
            modules[r * size + c] = u8::from(dist == 0 || dist == 2);
            is_func[r * size + c] = true;
        }
    }
}

fn reserve_format_and_version_areas(is_func: &mut [bool], size: usize, version: u8) {
    for i in 0..=8 {
        if i != 6 {
            is_func[8 * size + i] = true;
            is_func[i * size + 8] = true;
        }
    }
    for i in (size - 8)..size {
        is_func[8 * size + i] = true;
        is_func[i * size + 8] = true;
    }
    if version >= 7 {
        for r in 0..6 {
            for c in (size - 11)..(size - 8) {
                is_func[r * size + c] = true;
                is_func[c * size + r] = true;
            }
        }
    }
}

fn write_format_bits(modules: &mut [u8], size: usize, mask_id: u8) {
    let data = u32::from(mask_id & 0x07);
    let mut rem = data << 10;
    for shift in (0..=4).rev() {
        if (rem & (1 << (shift + 10))) != 0 {
            rem ^= 0x537 << shift;
        }
    }
    let format_bits = ((data << 10) | rem) ^ 0x5412;

    modules[(size - 8) * size + 8] = 1;
    let bit = |idx: u32| -> u8 { u8::from(((format_bits >> idx) & 1) != 0) };

    for c in 0..=5 {
        modules[8 * size + c] = bit(14 - c as u32);
    }
    modules[8 * size + 7] = bit(8);
    modules[8 * size + 8] = bit(7);
    modules[7 * size + 8] = bit(6);
    for r in 0..=5 {
        modules[r * size + 8] = bit(r as u32);
    }

    for k in 0..7 {
        modules[(size - 1 - k) * size + 8] = bit(14 - k as u32);
    }
    for k in 0..8 {
        modules[8 * size + (size - 8 + k)] = bit(7 - k as u32);
    }
}

fn write_version_bits(modules: &mut [u8], size: usize, version: u8) {
    if version < 7 {
        return;
    }
    let mut rem = u32::from(version) << 12;
    for shift in (0..=5).rev() {
        if (rem & (1 << (shift + 12))) != 0 {
            rem ^= 0x1F25 << shift;
        }
    }
    let version_bits = (u32::from(version) << 12) | rem;

    for k in 0..18usize {
        let dark = u8::from(((version_bits >> k) & 1) != 0);
        let a = k / 3;
        let b = k % 3;
        modules[a * size + (size - 11 + b)] = dark;
        modules[(size - 11 + b) * size + a] = dark;
    }
}

#[inline]
fn mask_bit(mask_id: u8, r: usize, c: usize) -> bool {
    match mask_id {
        0 => (r + c).is_multiple_of(2),
        1 => r.is_multiple_of(2),
        2 => c.is_multiple_of(3),
        3 => (r + c).is_multiple_of(3),
        4 => ((r / 2) + (c / 3)).is_multiple_of(2),
        5 => ((r * c) % 2 + (r * c) % 3) == 0,
        6 => ((r * c) % 2 + (r * c) % 3).is_multiple_of(2),
        7 => ((r + c) % 2 + (r * c) % 3).is_multiple_of(2),
        _ => false,
    }
}

fn evaluate_mask_penalty(modules: &[u8], size: usize) -> u32 {
    let mut penalty: u32 = 0;

    for r in 0..size {
        let mut run_len = 0u32;
        let mut prev = 0u8;
        let mut c_run_len = 0u32;
        let mut c_prev = 0u8;
        for c in 0..size {
            let cur = modules[r * size + c];
            if c == 0 || cur != prev {
                if run_len >= 5 {
                    penalty += 3 + (run_len - 5);
                }
                prev = cur;
                run_len = 1;
            } else {
                run_len += 1;
            }

            let c_cur = modules[c * size + r];
            if c == 0 || c_cur != c_prev {
                if c_run_len >= 5 {
                    penalty += 3 + (c_run_len - 5);
                }
                c_prev = c_cur;
                c_run_len = 1;
            } else {
                c_run_len += 1;
            }
        }
        if run_len >= 5 {
            penalty += 3 + (run_len - 5);
        }
        if c_run_len >= 5 {
            penalty += 3 + (c_run_len - 5);
        }

        if size >= 11 {
            let row_match = [1u8, 0, 1, 1, 1, 0, 1, 0, 0, 0, 0];
            let row_match_rev = [0u8, 0, 0, 0, 1, 0, 1, 1, 1, 0, 1];
            for k in 0..=(size - 11) {
                let mut h1 = true;
                let mut h2 = true;
                let mut v1 = true;
                let mut v2 = true;
                for d in 0..11 {
                    let hm = modules[r * size + (k + d)];
                    let vm = modules[(k + d) * size + r];
                    h1 &= hm == row_match[d];
                    h2 &= hm == row_match_rev[d];
                    v1 &= vm == row_match[d];
                    v2 &= vm == row_match_rev[d];
                }
                if h1 || h2 {
                    penalty += 40;
                }
                if v1 || v2 {
                    penalty += 40;
                }
            }
        }
    }

    for r in 0..(size - 1) {
        for c in 0..(size - 1) {
            let v = modules[r * size + c];
            if modules[r * size + c + 1] == v
                && modules[(r + 1) * size + c] == v
                && modules[(r + 1) * size + c + 1] == v
            {
                penalty += 3;
            }
        }
    }

    let dark_count = modules.iter().filter(|&&b| b != 0).count();
    let total = modules.len();
    let pct = (dark_count * 100) / total;
    let prev_five = (pct / 5) * 5;
    let next_five = prev_five + 5;
    let d1 = prev_five.abs_diff(50) / 5;
    let d2 = next_five.abs_diff(50) / 5;
    penalty += (d1.min(d2) as u32) * 10;

    penalty
}

fn build_qr_function_skeleton(spec: QrVersionEccMSpec) -> (usize, Zeroizing<Vec<u8>>, Vec<bool>) {
    let size = 17 + 4 * (spec.version as usize);
    let mut base_modules = Zeroizing::new(vec![0u8; size * size]);
    let mut is_func = vec![false; size * size];

    place_finder_and_separator(&mut base_modules, &mut is_func, size, 0, 0);
    place_finder_and_separator(&mut base_modules, &mut is_func, size, 0, size - 7);
    place_finder_and_separator(&mut base_modules, &mut is_func, size, size - 7, 0);

    for i in 8..(size - 8) {
        let dark = u8::from(i.is_multiple_of(2));
        base_modules[6 * size + i] = dark;
        is_func[6 * size + i] = true;
        base_modules[i * size + 6] = dark;
        is_func[i * size + 6] = true;
    }

    for &ar in spec.alignment_centers {
        for &ac in spec.alignment_centers {
            if !overlaps_finder(size, ar, ac) {
                place_alignment_pattern(&mut base_modules, &mut is_func, size, ar, ac);
            }
        }
    }

    reserve_format_and_version_areas(&mut is_func, size, spec.version);
    write_version_bits(&mut base_modules, size, spec.version);
    (size, base_modules, is_func)
}

fn finalize_qr_matrix_from_data_codewords(
    data_cw: &[u8],
    spec: QrVersionEccMSpec,
) -> Result<QrCodeMatrix, VaultKitError> {
    if data_cw.len() != spec.total_data_codewords() {
        return Err(VaultKitError::malformed_input(
            "QR data codeword count does not match version capacity",
        ));
    }

    let gen_poly = build_rs_generator_poly_0x11d(spec.ecc_per_block);
    let total_blocks = spec.total_blocks();
    let mut data_blocks: Vec<&[u8]> = Vec::with_capacity(total_blocks);
    let mut ecc_blocks: Vec<Zeroizing<Vec<u8>>> = Vec::with_capacity(total_blocks);

    let mut offset = 0usize;
    for _ in 0..spec.g1_blocks {
        let blk = &data_cw[offset..offset + spec.g1_data_cw];
        ecc_blocks.push(compute_rs_ecc_block(blk, &gen_poly));
        data_blocks.push(blk);
        offset += spec.g1_data_cw;
    }
    for _ in 0..spec.g2_blocks {
        let blk = &data_cw[offset..offset + spec.g2_data_cw];
        ecc_blocks.push(compute_rs_ecc_block(blk, &gen_poly));
        data_blocks.push(blk);
        offset += spec.g2_data_cw;
    }

    let mut interleaved = Zeroizing::new(Vec::with_capacity(spec.total_codewords));
    let max_data_blk_len = spec.g1_data_cw.max(spec.g2_data_cw);
    for col in 0..max_data_blk_len {
        for blk in &data_blocks {
            if col < blk.len() {
                interleaved.push(blk[col]);
            }
        }
    }
    for col in 0..spec.ecc_per_block {
        for ecc in &ecc_blocks {
            interleaved.push(ecc[col]);
        }
    }
    if interleaved.len() != spec.total_codewords {
        return Err(VaultKitError::malformed_input(
            "Internal QR codeword interleaving length mismatch",
        ));
    }

    let (size, mut base_modules, is_func) = build_qr_function_skeleton(spec);

    let free_modules = is_func.iter().filter(|&&f| !f).count();
    if free_modules / 8 != spec.total_codewords {
        return Err(VaultKitError::malformed_input(format!(
            "QR matrix free module count ({free_modules}) disagrees with total_codewords ({})",
            spec.total_codewords
        )));
    }

    let total_data_ecc_bits = interleaved.len() * 8;
    let mut bit_idx = 0usize;
    let mut col_is_right = size as isize - 1;
    let mut going_up = true;

    while col_is_right > 0 {
        if col_is_right == 6 {
            col_is_right -= 1;
        }
        for step in 0..size {
            let row = if going_up { size - 1 - step } else { step };
            for dc in 0..=1usize {
                let col = (col_is_right - dc as isize) as usize;
                if !is_func[row * size + col] {
                    let bit = if bit_idx < total_data_ecc_bits {
                        let byte = interleaved[bit_idx / 8];
                        let shift = 7 - (bit_idx % 8);
                        bit_idx += 1;
                        u8::from(((byte >> shift) & 1) != 0)
                    } else {
                        0
                    };
                    base_modules[row * size + col] = bit;
                }
            }
        }
        col_is_right -= 2;
        going_up = !going_up;
    }

    let mut best_mask = 0u8;
    let mut best_penalty = u32::MAX;
    let mut best_modules = Zeroizing::new(Vec::new());

    for candidate_mask in 0..8u8 {
        let mut candidate = Zeroizing::new(base_modules.to_vec());
        for r in 0..size {
            for c in 0..size {
                if !is_func[r * size + c] && mask_bit(candidate_mask, r, c) {
                    candidate[r * size + c] ^= 1;
                }
            }
        }
        write_format_bits(&mut candidate, size, candidate_mask);
        let penalty = evaluate_mask_penalty(&candidate, size);
        if penalty < best_penalty {
            best_penalty = penalty;
            best_mask = candidate_mask;
            best_modules = candidate;
        }
    }

    let modules = std::mem::take(&mut *best_modules);
    Ok(QrCodeMatrix {
        version: spec.version,
        size,
        mask_id: best_mask,
        modules,
    })
}

/// Encodes an ISO/IEC 18004 Alphanumeric string (`0-9A-Z $%*+-./:`) at ECC Level `M`
/// (`Versions 1..=20`) inside `Zeroizing` buffers.
pub fn encode_qr_alphanumeric_m(text: &str) -> Result<QrCodeMatrix, VaultKitError> {
    if text.is_empty() {
        return Err(VaultKitError::malformed_input(
            "Cannot encode empty string into QR code",
        ));
    }
    let mut values = Zeroizing::new(Vec::with_capacity(text.len()));
    for &b in text.as_bytes() {
        let idx = qr_alphanumeric_index(b).ok_or_else(|| {
            VaultKitError::malformed_input(
                "QR payload contains character outside ISO/IEC 18004 Alphanumeric alphabet",
            )
        })?;
        values.push(idx);
    }

    let data_bits_needed = 4usize + (values.len() / 2) * 11 + (values.len() % 2) * 6;
    let spec = QR_ECC_M_SPECS
        .iter()
        .copied()
        .find(|s| s.total_data_codewords() * 8 >= data_bits_needed + s.char_count_bits())
        .ok_or_else(|| {
            VaultKitError::qr_capacity_exceeded(format!(
                "Alphanumeric QR payload ({} chars) exceeds Version 20-M capacity",
                values.len()
            ))
        })?;

    let data_cw_len = spec.total_data_codewords();
    let mut bw = BitWriter::new(data_cw_len);
    bw.push_bits(0b0010, 4);
    bw.push_bits(values.len() as u32, spec.char_count_bits());
    let mut i = 0usize;
    while i + 1 < values.len() {
        let pair = (values[i] as u32) * 45 + (values[i + 1] as u32);
        bw.push_bits(pair, 11);
        i += 2;
    }
    if i < values.len() {
        bw.push_bits(values[i] as u32, 6);
    }
    pad_qr_data_codewords(&mut bw, data_cw_len);
    finalize_qr_matrix_from_data_codewords(&bw.bytes, spec)
}

/// Encodes arbitrary bytes in ISO/IEC 18004 **Byte Mode (`0b0100`)** at ECC Level `M`
/// (`Versions 1..=20`) inside `Zeroizing` memory buffers.
pub fn encode_qr_byte_m(bytes: &[u8]) -> Result<QrCodeMatrix, VaultKitError> {
    if bytes.is_empty() {
        return Err(VaultKitError::malformed_input(
            "Cannot encode empty payload into QR code",
        ));
    }

    let payload_bits = bytes
        .len()
        .checked_mul(8)
        .ok_or_else(|| VaultKitError::qr_capacity_exceeded("QR payload length overflow"))?;

    let spec = QR_ECC_M_SPECS
        .iter()
        .copied()
        .find(|s| s.total_data_codewords() * 8 >= 4 + s.byte_count_bits() + payload_bits)
        .ok_or_else(|| {
            VaultKitError::qr_capacity_exceeded(format!(
                "Byte-mode QR payload ({} bytes) exceeds Version 20-M capacity",
                bytes.len()
            ))
        })?;

    let data_cw = spec.total_data_codewords();
    let mut bw = BitWriter::new(data_cw);
    bw.push_bits(0b0100, 4);
    bw.push_bits(bytes.len() as u32, spec.byte_count_bits());
    for &b in bytes {
        bw.push_bits(u32::from(b), 8);
    }
    pad_qr_data_codewords(&mut bw, data_cw);
    finalize_qr_matrix_from_data_codewords(&bw.bytes, spec)
}

/// Encodes `text` into the smallest fitting ECC Level `M` [`QrCodeMatrix`] (`Versions 1..=20`),
/// choosing Alphanumeric Mode (`0b0010`) when eligible and Byte Mode (`0b0100`) otherwise.
pub fn encode_qr_matrix(text: &str) -> Result<QrCodeMatrix, VaultKitError> {
    if text.is_empty() {
        return Err(VaultKitError::malformed_input(
            "Cannot encode empty text into QR code",
        ));
    }
    if text
        .as_bytes()
        .iter()
        .all(|&b| qr_alphanumeric_index(b).is_some())
    {
        encode_qr_alphanumeric_m(text)
    } else {
        encode_qr_byte_m(text.as_bytes())
    }
}

/// Encodes all dark modules of `qr` (with 4-module quiet zone offset) into a single compound SVG
/// `<path d="...">` string inside [`Zeroizing<String>`].
pub fn encode_qr_svg_path_zeroizing(qr: &QrCodeMatrix) -> Zeroizing<String> {
    let mut path_data = Zeroizing::new(String::with_capacity(qr.size * qr.size / 2));
    for r in 0..qr.size {
        let gy = r + QR_QUIET_ZONE_MODULES;
        let mut c = 0usize;
        while c < qr.size {
            if qr.get(r, c) {
                let start_c = c;
                while c < qr.size && qr.get(r, c) {
                    c += 1;
                }
                let run = c - start_c;
                let gx = start_c + QR_QUIET_ZONE_MODULES;
                let _ = write!(*path_data, "M{gx} {gy}h{run}v1h-{run}z");
            } else {
                c += 1;
            }
        }
    }
    path_data
}

/// Encodes `payload_uri` and renders a WCAG 2.1 AAA (`21:1` `#000000` on `#ffffff`) accessible
/// single-`<path>` inline `<svg>` using `crate::app::render_accessible_single_path_svg_shell`
/// inside [`Zeroizing<String>`].
pub fn render_claim_qr_svg_shell(
    payload_uri: &str,
    svg_id: &str,
    title_id: &str,
    title_text: &str,
) -> Result<Zeroizing<String>, VaultKitError> {
    let trimmed = payload_uri.trim();
    if trimmed.is_empty() {
        return Err(VaultKitError::malformed_input(
            "Cannot render empty payload into claim QR SVG",
        ));
    }
    let qr = encode_qr_matrix(trimmed)?;
    let path_data = encode_qr_svg_path_zeroizing(&qr);
    let dim = qr.total_svg_modules() as u32;
    Ok(Zeroizing::new(
        crate::app::render_accessible_single_path_svg_shell(
            svg_id,
            title_id,
            title_text,
            dim,
            path_data.as_str(),
        ),
    ))
}

#[cfg(test)]
pub(crate) mod test_decoder {
    use super::*;

    fn expected_format_bits_ecc_m(mask_id: u8) -> u16 {
        let data = u32::from(mask_id & 0x07);
        let mut rem = data << 10;
        for shift in (0..=4).rev() {
            if (rem & (1 << (shift + 10))) != 0 {
                rem ^= 0x537 << shift;
            }
        }
        (((data << 10) | rem) ^ 0x5412) as u16
    }

    fn expected_version_bits(version: u8) -> u32 {
        let mut rem = u32::from(version) << 12;
        for shift in (0..=5).rev() {
            if (rem & (1 << (shift + 12))) != 0 {
                rem ^= 0x1F25 << shift;
            }
        }
        (u32::from(version) << 12) | rem
    }

    struct BitReader<'a> {
        bytes: &'a [u8],
        bit_offset: usize,
    }

    impl<'a> BitReader<'a> {
        fn new(bytes: &'a [u8]) -> Self {
            Self {
                bytes,
                bit_offset: 0,
            }
        }

        fn bits_remaining(&self) -> usize {
            self.bytes
                .len()
                .saturating_mul(8)
                .saturating_sub(self.bit_offset)
        }

        fn read_bits(&mut self, count: usize) -> Option<u32> {
            if count > 32 || self.bits_remaining() < count {
                return None;
            }
            let mut val = 0u32;
            for _ in 0..count {
                let byte = self.bytes[self.bit_offset / 8];
                let shift = 7 - (self.bit_offset % 8);
                let bit = u32::from((byte >> shift) & 1);
                val = (val << 1) | bit;
                self.bit_offset += 1;
            }
            Some(val)
        }
    }

    /// Pure-Rust ISO/IEC 18004 QR bit-matrix decoder for `Versions 1..=20` (ECC Level `M`,
    /// Byte `0b0100` & Alphanumeric `0b0010` modes), verifying format info, version info, and
    /// `GF(2^8)[0x11D]` Reed-Solomon parity on every block.
    pub(crate) fn decode_qr_matrix(
        matrix: &QrCodeMatrix,
    ) -> Result<Zeroizing<String>, VaultKitError> {
        let size = matrix.size;
        if size < 21 || !(size - 17).is_multiple_of(4) {
            return Err(VaultKitError::malformed_input(
                "Invalid QR matrix dimensions",
            ));
        }
        let version = (size - 17) / 4;
        if !(1..=20).contains(&version) {
            return Err(VaultKitError::malformed_input(format!(
                "Unsupported QR version {version} (expected 1..=20)"
            )));
        }
        if matrix.modules.len() != size * size {
            return Err(VaultKitError::malformed_input(
                "QR matrix module buffer length does not match size^2",
            ));
        }

        let spec = QR_ECC_M_SPECS[version - 1];
        if !matrix.get(size - 8, 8) {
            return Err(VaultKitError::malformed_input(
                "QR matrix missing mandatory dark module",
            ));
        }

        let mut fmt1 = 0u16;
        for c in 0..=5 {
            if matrix.get(8, c) {
                fmt1 |= 1 << (14 - c);
            }
        }
        if matrix.get(8, 7) {
            fmt1 |= 1 << 8;
        }
        if matrix.get(8, 8) {
            fmt1 |= 1 << 7;
        }
        if matrix.get(7, 8) {
            fmt1 |= 1 << 6;
        }
        for r in 0..=5 {
            if matrix.get(r, 8) {
                fmt1 |= 1 << r;
            }
        }

        let mut fmt2 = 0u16;
        for k in 0..7 {
            if matrix.get(size - 1 - k, 8) {
                fmt2 |= 1 << (14 - k);
            }
        }
        for k in 0..8 {
            if matrix.get(8, size - 8 + k) {
                fmt2 |= 1 << (7 - k);
            }
        }

        if fmt1 != fmt2 {
            return Err(VaultKitError::malformed_input(
                "QR format information copies disagree",
            ));
        }
        let mask_id = (0..8u8)
            .find(|&m| expected_format_bits_ecc_m(m) == fmt1)
            .ok_or_else(|| {
                VaultKitError::malformed_input(
                    "QR format information is invalid or not ECC Level M",
                )
            })?;

        if spec.version >= 7 {
            let mut ver1 = 0u32;
            let mut ver2 = 0u32;
            for k in 0..18usize {
                let a = k / 3;
                let b = k % 3;
                if matrix.get(a, size - 11 + b) {
                    ver1 |= 1 << k;
                }
                if matrix.get(size - 11 + b, a) {
                    ver2 |= 1 << k;
                }
            }
            let expected_ver = expected_version_bits(spec.version);
            if ver1 != expected_ver || ver2 != expected_ver {
                return Err(VaultKitError::malformed_input(
                    "QR version information verification failed",
                ));
            }
        }

        let (_, base_modules, is_func) = build_qr_function_skeleton(spec);
        for r in 0..size {
            for c in 0..size {
                let is_format_strip =
                    (r == 8 && (c <= 8 || c >= size - 8)) || (c == 8 && (r <= 8 || r >= size - 8));
                if is_func[r * size + c]
                    && !is_format_strip
                    && matrix.get(r, c) != (base_modules[r * size + c] != 0)
                {
                    return Err(VaultKitError::malformed_input(
                        "QR function/alignment/timing pattern verification failed",
                    ));
                }
            }
        }

        let total_data_ecc_bits = spec.total_codewords * 8;
        let mut interleaved = Zeroizing::new(vec![0u8; spec.total_codewords]);
        let mut bit_idx = 0usize;
        let mut col_is_right = size as isize - 1;
        let mut going_up = true;

        while col_is_right > 0 {
            if col_is_right == 6 {
                col_is_right -= 1;
            }
            for step in 0..size {
                let row = if going_up { size - 1 - step } else { step };
                for dc in 0..=1usize {
                    let col = (col_is_right - dc as isize) as usize;
                    if !is_func[row * size + col] && bit_idx < total_data_ecc_bits {
                        let unmasked = matrix.get(row, col) ^ mask_bit(mask_id, row, col);
                        if unmasked {
                            interleaved[bit_idx / 8] |= 1 << (7 - (bit_idx % 8));
                        }
                        bit_idx += 1;
                    }
                }
            }
            col_is_right -= 2;
            going_up = !going_up;
        }

        if bit_idx != total_data_ecc_bits {
            return Err(VaultKitError::malformed_input(
                "QR matrix codeword bit count mismatch",
            ));
        }

        let total_blocks = spec.total_blocks();
        let mut data_blocks: Vec<Zeroizing<Vec<u8>>> = Vec::with_capacity(total_blocks);
        for _ in 0..spec.g1_blocks {
            data_blocks.push(Zeroizing::new(Vec::with_capacity(spec.g1_data_cw)));
        }
        for _ in 0..spec.g2_blocks {
            data_blocks.push(Zeroizing::new(Vec::with_capacity(spec.g2_data_cw)));
        }

        let mut pos = 0usize;
        let max_data_blk_len = spec.g1_data_cw.max(spec.g2_data_cw);
        for col in 0..max_data_blk_len {
            for (blk_idx, blk) in data_blocks.iter_mut().enumerate() {
                let target_len = if blk_idx < spec.g1_blocks {
                    spec.g1_data_cw
                } else {
                    spec.g2_data_cw
                };
                if col < target_len {
                    blk.push(interleaved[pos]);
                    pos += 1;
                }
            }
        }

        let mut ecc_blocks: Vec<Zeroizing<Vec<u8>>> = (0..total_blocks)
            .map(|_| Zeroizing::new(Vec::with_capacity(spec.ecc_per_block)))
            .collect();
        for _col in 0..spec.ecc_per_block {
            for ecc in &mut ecc_blocks {
                ecc.push(interleaved[pos]);
                pos += 1;
            }
        }

        let gen_poly = build_rs_generator_poly_0x11d(spec.ecc_per_block);
        let mut data_cw = Zeroizing::new(Vec::with_capacity(spec.total_data_codewords()));
        for (blk, ecc) in data_blocks.iter().zip(ecc_blocks.iter()) {
            let computed = compute_rs_ecc_block(blk, &gen_poly);
            if computed.as_slice() != ecc.as_slice() {
                return Err(VaultKitError::invalid_checksum(
                    "QR Reed-Solomon ECC verification failed",
                ));
            }
            data_cw.extend_from_slice(blk);
        }

        let mut reader = BitReader::new(&data_cw);
        let mut out_bytes = Zeroizing::new(Vec::new());

        while reader.bits_remaining() >= 4 {
            let Some(mode) = reader.read_bits(4) else {
                break;
            };
            match mode {
                0b0000 => break,
                0b0010 => {
                    let count = reader.read_bits(spec.char_count_bits()).ok_or_else(|| {
                        VaultKitError::malformed_input("Truncated QR alphanumeric count")
                    })? as usize;
                    let pairs = count / 2;
                    for _ in 0..pairs {
                        let pair = reader.read_bits(11).ok_or_else(|| {
                            VaultKitError::malformed_input("Truncated QR alphanumeric pair")
                        })? as usize;
                        if pair >= 45 * 45 {
                            return Err(VaultKitError::malformed_input(
                                "Invalid QR alphanumeric pair value",
                            ));
                        }
                        out_bytes.push(QR_ALPHANUMERIC_ALPHABET[pair / 45]);
                        out_bytes.push(QR_ALPHANUMERIC_ALPHABET[pair % 45]);
                    }
                    if count % 2 == 1 {
                        let single = reader.read_bits(6).ok_or_else(|| {
                            VaultKitError::malformed_input("Truncated QR alphanumeric char")
                        })? as usize;
                        if single >= 45 {
                            return Err(VaultKitError::malformed_input(
                                "Invalid QR alphanumeric char value",
                            ));
                        }
                        out_bytes.push(QR_ALPHANUMERIC_ALPHABET[single]);
                    }
                }
                0b0100 => {
                    let count = reader
                        .read_bits(spec.byte_count_bits())
                        .ok_or_else(|| VaultKitError::malformed_input("Truncated QR byte count"))?
                        as usize;
                    for _ in 0..count {
                        let b = reader.read_bits(8).ok_or_else(|| {
                            VaultKitError::malformed_input("Truncated QR byte payload")
                        })? as u8;
                        out_bytes.push(b);
                    }
                }
                _ => {
                    return Err(VaultKitError::malformed_input(format!(
                        "Unsupported QR mode indicator 0b{mode:04b}"
                    )));
                }
            }
        }

        let raw_vec = std::mem::take(&mut *out_bytes);
        let s = String::from_utf8(raw_vec)
            .map_err(|_| VaultKitError::malformed_input("Decoded QR payload is not valid UTF-8"))?;
        Ok(Zeroizing::new(s))
    }

    fn find_ascii_ci(haystack: &str, needle: &str) -> Option<usize> {
        let hb = haystack.as_bytes();
        let nb = needle.as_bytes();
        if nb.is_empty() || nb.len() > hb.len() {
            return None;
        }
        hb.windows(nb.len())
            .position(|w| w.eq_ignore_ascii_case(nb))
    }

    fn extract_attr_value<'a>(xml: &'a str, attr_name: &str) -> Option<&'a str> {
        let mut search_from = 0usize;
        while let Some(rel_idx) = find_ascii_ci(&xml[search_from..], attr_name) {
            let start = search_from + rel_idx;
            let boundary_ok = start == 0 || xml.as_bytes()[start - 1].is_ascii_whitespace();
            if boundary_ok {
                let after = &xml[start + attr_name.len()..];
                let trimmed = after.trim_start();
                if let Some(eq_rest) = trimmed.strip_prefix('=') {
                    let val_start = eq_rest.trim_start();
                    if let Some(quote) = val_start.chars().next().filter(|&c| c == '"' || c == '\'')
                    {
                        let inner = &val_start[1..];
                        if let Some(end_q) = inner.find(quote) {
                            return Some(&inner[..end_q]);
                        }
                    }
                }
            }
            search_from = start + attr_name.len();
        }
        None
    }

    fn parse_usize_prefix(mut bytes: &[u8]) -> Option<(usize, &[u8])> {
        let mut val = 0usize;
        let mut digits = 0usize;
        while let Some(&b) = bytes.first() {
            if b.is_ascii_digit() {
                val = val.checked_mul(10)?.checked_add((b - b'0') as usize)?;
                digits += 1;
                bytes = &bytes[1..];
            } else {
                break;
            }
        }
        if digits == 0 {
            None
        } else {
            Some((val, bytes))
        }
    }

    fn skip_ws_or_comma(mut bytes: &[u8]) -> &[u8] {
        while let Some(&b) = bytes.first() {
            if b.is_ascii_whitespace() || b == b',' {
                bytes = &bytes[1..];
            } else {
                break;
            }
        }
        bytes
    }

    pub(crate) fn decode_svg_path_qr(svg: &str) -> Result<Zeroizing<String>, VaultKitError> {
        let vb = extract_attr_value(svg, "viewBox")
            .ok_or_else(|| VaultKitError::malformed_input("Missing SVG viewBox"))?;
        let nums: Vec<usize> = vb
            .split_whitespace()
            .filter_map(|s| s.parse::<usize>().ok())
            .collect();
        if nums.len() != 4 || nums[0] != 0 || nums[1] != 0 || nums[2] != nums[3] {
            return Err(VaultKitError::malformed_input("Invalid QR SVG viewBox"));
        }
        let total_mods = nums[2];
        let min_mods = 21 + 2 * QR_QUIET_ZONE_MODULES;
        let max_mods = 97 + 2 * QR_QUIET_ZONE_MODULES;
        if total_mods < min_mods || total_mods > max_mods {
            return Err(VaultKitError::malformed_input("Unsupported QR SVG size"));
        }
        let size = total_mods - 2 * QR_QUIET_ZONE_MODULES;
        if !(size - 17).is_multiple_of(4) {
            return Err(VaultKitError::malformed_input(
                "Invalid QR module dimension",
            ));
        }
        let version = ((size - 17) / 4) as u8;

        let d_attr = extract_attr_value(svg, "d")
            .ok_or_else(|| VaultKitError::malformed_input("Missing QR SVG path d attribute"))?;
        let mut modules = vec![0u8; size * size];
        let mut bytes = d_attr.as_bytes();

        while !bytes.is_empty() {
            while let Some(&b) = bytes.first() {
                if b.is_ascii_whitespace() {
                    bytes = &bytes[1..];
                } else {
                    break;
                }
            }
            if bytes.is_empty() {
                break;
            }
            if bytes[0] != b'M' {
                return Err(VaultKitError::malformed_input("Expected 'M' in QR path"));
            }
            bytes = &bytes[1..];
            let (gx, rest1) = parse_usize_prefix(bytes)
                .ok_or_else(|| VaultKitError::malformed_input("Bad QR path x"))?;
            let rest1 = skip_ws_or_comma(rest1);
            let (gy, rest2) = parse_usize_prefix(rest1)
                .ok_or_else(|| VaultKitError::malformed_input("Bad QR path y"))?;
            let rest2 = skip_ws_or_comma(rest2);
            if !rest2.starts_with(b"h") {
                return Err(VaultKitError::malformed_input("Expected 'h' in QR path"));
            }
            let (run, rest3) = parse_usize_prefix(&rest2[1..])
                .ok_or_else(|| VaultKitError::malformed_input("Bad QR path run"))?;
            let after_z = rest3
                .iter()
                .position(|&b| b == b'z' || b == b'Z')
                .map(|idx| &rest3[idx + 1..])
                .ok_or_else(|| VaultKitError::malformed_input("Expected 'z' in QR path"))?;
            bytes = after_z;

            if gx < QR_QUIET_ZONE_MODULES || gy < QR_QUIET_ZONE_MODULES {
                return Err(VaultKitError::malformed_input(
                    "QR path violated quiet zone",
                ));
            }
            let r = gy - QR_QUIET_ZONE_MODULES;
            let start_c = gx - QR_QUIET_ZONE_MODULES;
            if r >= size || start_c + run > size {
                return Err(VaultKitError::malformed_input("QR path out of bounds"));
            }
            for c in start_c..(start_c + run) {
                modules[r * size + c] = 1;
            }
        }

        let matrix = QrCodeMatrix {
            version,
            size,
            mask_id: 0,
            modules,
        };
        decode_qr_matrix(&matrix)
    }
}
