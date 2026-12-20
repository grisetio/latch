# Third-Party Notices

All original Latch workspace crates and source files in this repository are licensed under the MIT License. See [LICENSE](LICENSE) for the full text.

Latch bundles or links the following third-party data sets and trust roots under their respective licenses.

## EFF Large Wordlist

- **Path:** `crates/latch-crypto/src/eff_large_wordlist.txt`
- **Source:** Electronic Frontier Foundation (EFF), "EFF's New Wordlists for Random Passphrases" (https://www.eff.org/dice)
- **License:** Creative Commons Attribution 3.0 United States (CC BY 3.0 US) (https://creativecommons.org/licenses/by/3.0/us/)
- **Usage:** Bundled in `latch-crypto` for Diceware passphrase generation (`latch generate`). The wordlist is used unmodified as a word lookup table.

## Mozilla Root Certificates (`webpki-roots`)

- **Path:** `crates/latch-proxy/src/webpki-roots.pem`
- **Dependency:** `webpki-roots` (https://github.com/rustls/webpki-roots)
- **Source:** Derived from the Mozilla CA Certificate Program root store (https://www.mozilla.org/en-US/about/governance/policies/security-group/certs/)
- **License:** Community Data License Agreement - Permissive, Version 2.0 (CDLA-Permissive-2.0) (https://cdla.dev/permissive-2-0/)
- **Usage:** Provides TLS root trust anchors for `rustls` HTTPS clients and outbound proxy verification.

## Rust Crate Dependencies

Latch links open-source Rust crates declared in `Cargo.toml` and pinned in `Cargo.lock`. Each crate remains subject to its own license terms. Run `cargo metadata --format-version 1` to inspect the full dependency graph and license expressions for a given build.
