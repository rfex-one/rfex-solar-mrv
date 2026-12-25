# RFeX Solar Digital MRV & Verifiable REC Protocol (`rfex-solar-mrv`)

Open-source, **Apache-2.0**, native Rust Digital Measurement, Reporting, and Verification (dMRV) engine paired with a carbon-neutral EVM (`ERC-1155`-compatible) anti-double-counting Renewable Energy Certificate (`1 MWh = 1 REC`) registry specification.

> **Institutional Clean-Energy Design:** Strictly **zero speculative PoW crypto tokens**. Designed for `<5 MW` commercial & industrial (C&I) rooftop solar, off-grid microgrids, and emerging-market exporters needing tamper-proof Scope 2 / EU CBAM / I-REC(E) audit trails at a fraction of manual audit costs.

## Components

- `crates/rfex-mrv-core/`: Zero-dependency native Rust FIPS 180-4 SHA-256 interval leaf hashing, deterministic binary Merkle roots, IEC 62053-22 `Class 0.2S / 0.5S` revenue-meter checks, `>=98%` completeness gates, and tamper rejection.
- `crates/rfex-mrv-cli/`: Sample CLI emitting verifiable JSON-LD REC batches.
- `contracts/RfexRecRegistry.sol`: Minimal Solidity `^0.8.24` registry enforcing unique `merkleRoot` replay protection and atomic `Mint -> B2B Transfer -> Permanent Retire`.
- `schemas/rfex.dmrv.interval.v1.json`: Open JSON Schema for hardware-signed 15-minute meter telemetry intervals.
- `ROADMAP_BLOCKCHAIN_REC.md`: 2026–2028 phased deployment plan through Evident I-REC(E) registry bridging.

## Quick Start

```bash
cargo test --workspace
cargo run -p rfex-mrv-cli
```

> **Engineering Design Assistance Notice:** This software assists engineering design, metering verification, and dMRV analysis based on user inputs and applicable standards. Final verification, site inspection, and formal sign-off by a qualified/licensed Electrical Engineer (PE/LEW), accredited verifier, and local AHJ remain required before permitting, construction, or REC issuance.
