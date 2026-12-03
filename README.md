# SOLZIN

**An independent, decentralized Proof-of-Work blockchain focused on security, performance, and reliable peer-to-peer networking.**

> **Status: Under active development — Experimental software.**

SOLZIN is an independent blockchain project being developed with Rust. Its long-term goal is to provide a decentralized network with secure transaction processing, efficient execution, low practical fees, and permissionless participation.

The project is not production-ready. A public mainnet is not currently available.

## Project Goals

- Independent blockchain network with its own chain identity.
- Proof-of-Work consensus and full-node validation.
- Decentralized peer-to-peer networking.
- Secure transaction signing and wallet key management.
- Efficient block and chain storage.
- A predictable foundation for future smart-contract capabilities.
- Cross-platform development using a shared Rust codebase.

## Current Development

The repository currently contains components for:

- Blockchain data structures, ledger, and chain validation.
- Proof-of-Work mining and difficulty adjustment.
- Transaction processing and a mempool.
- Peer-to-peer messaging and networking.
- Node identity and authenticated handshake mechanisms.
- Wallet key derivation, signing, and encrypted storage.
- Genesis configuration and supply-limit enforcement.

These components are under continued development and testing. Their presence does not imply production readiness.

## Technology

- **Primary language:** Rust
- **Consensus:** Proof of Work
- **Networking:** Peer-to-peer
- **Cryptography:** Ed25519 and modern cryptographic libraries
- **Wallet architecture:** Non-custodial key management

## Build and Test

Install a compatible Rust toolchain, then run:

```bash
cargo build --release
```

Run the test suite:

```bash
cargo test
```

## Security Notice

SOLZIN is experimental software.

- Do not use it to store or transfer real funds.
- Do not use production private keys or sensitive credentials in development environments.
- Do not assume that the software has undergone an independent security audit.
- Report suspected vulnerabilities responsibly.

## Open Source

The project is distributed under the terms of the MIT License or Apache License 2.0. See the `LICENSE-MIT` and `LICENSE-APACHE` files.

Contributions, technical feedback, and bug reports are welcome. Changes to the official repository require authorization from its maintainers.

## Project Repository

[https://github.com/SolzinChain/solzin-chain](https://github.com/SolzinChain/solzin-chain)

---

**SOLZIN — Independent by design. Decentralized by purpose.**
