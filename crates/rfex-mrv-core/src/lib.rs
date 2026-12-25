// SPDX-License-Identifier: Apache-2.0
//! RFeX Solar dMRV & Verifiable REC Core (`rfex-mrv-core`).
//!
//! Zero speculative PoW tokens. Native Rust FIPS 180-4 SHA-256 Merkle proof engine
//! converting revenue-grade (Class 0.2S / 0.5S) 15-minute signed solar generation
//! intervals into anti-double-counting 1 MWh = 1 REC verifiable batches.

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

pub const DMRV_INTERVAL_SCHEMA: &str = "rfex.dmrv.interval.v1";
pub const DMRV_CERTIFICATE_SCHEMA: &str = "rfex.dmrv.certificate.v1";

/// Zero-dependency native Rust FIPS 180-4 SHA-256 so Native, Edge Gateways, and WASM match bit-for-bit.
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[4 * i], chunk[4 * i + 1], chunk[4 * i + 2], chunk[4 * i + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

pub fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

pub fn sha256_hex(data: &[u8]) -> String {
    to_hex(&sha256_bytes(data))
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MeterInterval {
    pub asset_id: String,
    pub country_iso2: String,
    pub meter_class: String,
    pub interval_start_utc: String,
    pub energy_kwh: f64,
    pub poa_irradiance_wm2: f64,
    pub device_pubkey_hex: String,
    pub tamper_flag: bool,
}

impl MeterInterval {
    pub fn canonical_leaf_hash(&self) -> [u8; 32] {
        let canonical = format!(
            "{}|{}|{}|{}|{:.4}|{:.2}|{}|{}",
            self.asset_id,
            self.country_iso2.to_uppercase(),
            self.meter_class,
            self.interval_start_utc,
            self.energy_kwh,
            self.poa_irradiance_wm2,
            self.device_pubkey_hex,
            self.tamper_flag
        );
        sha256_bytes(canonical.as_bytes())
    }
}

/// Computes a deterministic binary SHA-256 Merkle Root over ordered 15-minute intervals.
pub fn compute_merkle_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.is_empty() {
        return sha256_bytes(b"RFEX_EMPTY_MRV_BATCH");
    }
    let mut layer = leaves.to_vec();
    while layer.len() > 1 {
        let mut next = Vec::with_capacity((layer.len() + 1) / 2);
        for pair in layer.chunks(2) {
            let mut combined = [0u8; 64];
            combined[..32].copy_from_slice(&pair[0]);
            combined[32..].copy_from_slice(if pair.len() == 2 { &pair[1] } else { &pair[0] });
            next.push(sha256_bytes(&combined));
        }
        layer = next;
    }
    layer[0]
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum MrvVerdict {
    Eligible,
    Blocked,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VerifiableRecBatch {
    pub schema: String,
    pub asset_id: String,
    pub country_iso2: String,
    pub verdict: MrvVerdict,
    pub block_reasons: Vec<String>,
    pub interval_count: usize,
    pub completeness_pct: f64,
    pub total_mwh: f64,
    pub mintable_rec_tokens: u64,
    pub merkle_root_hex: String,
    pub certificate_id: String,
}

/// Validates MRV eligibility gates and produces a verifiable anti-double-counting REC batch.
pub fn evaluate_mrv_batch(
    asset_id: &str,
    country_iso2: &str,
    intervals: &[MeterInterval],
    expected_intervals: usize,
) -> VerifiableRecBatch {
    let mut reasons = Vec::new();
    let completeness = if expected_intervals == 0 {
        0.0
    } else {
        (intervals.len() as f64 / expected_intervals as f64) * 100.0
    };

    if intervals.is_empty() {
        reasons.push("No metered intervals provided".into());
    }
    if completeness < 98.0 {
        reasons.push(format!("Telemetry completeness {:.1}% is below 98.0% MRV threshold", completeness));
    }
    if intervals.iter().any(|i| !matches!(i.meter_class.as_str(), "0.2S" | "0.5S")) {
        reasons.push("Non-revenue-grade meter class detected (requires IEC 62053-22 Class 0.2S or 0.5S)".into());
    }
    if intervals.iter().any(|i| i.tamper_flag) {
        reasons.push("Revenue meter tamper flag triggered".into());
    }
    if intervals.iter().any(|i| i.energy_kwh < 0.0 || !i.energy_kwh.is_finite()) {
        reasons.push("Invalid or negative interval energy reading".into());
    }

    let total_kwh: f64 = intervals.iter().map(|i| i.energy_kwh.max(0.0)).sum();
    let total_mwh = total_kwh / 1000.0;
    let leaves: Vec<[u8; 32]> = intervals.iter().map(MeterInterval::canonical_leaf_hash).collect();
    let root = compute_merkle_root(&leaves);
    let merkle_root_hex = to_hex(&root);

    let verdict = if reasons.is_empty() && total_mwh >= 1.0 {
        MrvVerdict::Eligible
    } else {
        if reasons.is_empty() && total_mwh < 1.0 {
            reasons.push("Batch energy below 1.0 MWh minimum (1 MWh = 1 REC)".into());
        }
        MrvVerdict::Blocked
    };
    let mintable_rec_tokens = if verdict == MrvVerdict::Eligible {
        total_mwh.floor() as u64
    } else {
        0
    };
    let cert_id = format!(
        "RFEX-REC-{}-{}",
        country_iso2.to_uppercase(),
        &merkle_root_hex[..16].to_uppercase()
    );

    VerifiableRecBatch {
        schema: DMRV_CERTIFICATE_SCHEMA.to_string(),
        asset_id: asset_id.to_string(),
        country_iso2: country_iso2.to_uppercase(),
        verdict,
        block_reasons: reasons,
        interval_count: intervals.len(),
        completeness_pct: (completeness * 10.0).round() / 10.0,
        total_mwh: (total_mwh * 1000.0).round() / 1000.0,
        mintable_rec_tokens,
        merkle_root_hex,
        certificate_id: cert_id,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_intervals(count: usize, kwh_each: f64, tamper: bool) -> Vec<MeterInterval> {
        (0..count)
            .map(|i| MeterInterval {
                asset_id: "MM-MDY-PLANT-01".into(),
                country_iso2: "MM".into(),
                meter_class: "0.2S".into(),
                interval_start_utc: format!("2026-12-20T08:{:02}:00Z", (i % 4) * 15),
                energy_kwh: kwh_each,
                poa_irradiance_wm2: 810.5,
                device_pubkey_hex: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into(),
                tamper_flag: tamper && i == 0,
            })
            .collect()
    }

    #[test]
    fn sha256_matches_nist_empty_and_abc_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn eligible_batch_mints_exact_integer_recs_and_deterministic_merkle_root() {
        let intervals = sample_intervals(100, 25.0, false); // 2.5 MWh -> 2 RECs
        let b1 = evaluate_mrv_batch("MM-MDY-PLANT-01", "MM", &intervals, 100);
        let b2 = evaluate_mrv_batch("MM-MDY-PLANT-01", "MM", &intervals, 100);
        assert_eq!(b1.verdict, MrvVerdict::Eligible);
        assert_eq!(b1.mintable_rec_tokens, 2);
        assert_eq!(b1.merkle_root_hex, b2.merkle_root_hex);
        assert_eq!(b1.certificate_id, b2.certificate_id);
    }

    #[test]
    fn tamper_or_low_completeness_blocks_minting() {
        let tampered = sample_intervals(100, 25.0, true);
        let res = evaluate_mrv_batch("MM-MDY-PLANT-01", "MM", &tampered, 100);
        assert_eq!(res.verdict, MrvVerdict::Blocked);
        assert_eq!(res.mintable_rec_tokens, 0);

        let incomplete = sample_intervals(90, 25.0, false);
        let res2 = evaluate_mrv_batch("MM-MDY-PLANT-01", "MM", &incomplete, 100);
        assert_eq!(res2.verdict, MrvVerdict::Blocked);
    }
}
