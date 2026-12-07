# EdgeProof

Zero-Docker formal security verifier for Nginx configurations using Z3 (`z3-solver` WebAssembly and optional native `z3`), built and verified on Android (Termux ARM64 + Android Chrome) at ₹0 cost.

## Verified Device & Runtime Notes
- **Environment:** Samsung Galaxy A17 5G (ARM64, 6 GB RAM, Termux + Android Chrome)
- **Toolchain:** Node.js LTS (`v24.17.0`), `z3-solver` (`5.5.0`), Termux native `z3` (`4.16.0`), pure-JS `typescript` (`5.9.3`), and `node:test`
- **Web Delivery Findings:** Uncompressed `z3-built.wasm` is `38.65 MiB` (exceeds Cloudflare Pages' 25 MiB per-file limit), while gzipped `z3-built.wasm.gz` is `8.95 MiB` (tested via `DecompressionStream` and `wasmBinary` under `crossOriginIsolated: true` and strict CSP)
