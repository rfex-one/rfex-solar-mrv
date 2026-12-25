// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]

use rfex_mrv_core::{evaluate_mrv_batch, MeterInterval};

fn main() {
    let intervals: Vec<MeterInterval> = (0..96)
        .map(|i| MeterInterval {
            asset_id: "MM-YGN-FACTORY-01".into(),
            country_iso2: "MM".into(),
            meter_class: "0.2S".into(),
            interval_start_utc: format!("2026-12-20T{:02}:{:02}:00Z", i / 4, (i % 4) * 15),
            energy_kwh: 18.5,
            poa_irradiance_wm2: 740.0,
            device_pubkey_hex: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into(),
            tamper_flag: false,
        })
        .collect();
    let batch = evaluate_mrv_batch("MM-YGN-FACTORY-01", "MM", &intervals, 96);
    println!("{}", serde_json::to_string_pretty(&batch).unwrap());
}
