## DEVELOPMENT

### Reproducibility

**Build environment:** [Arch Linux x86-64](https://archlinux.org/)

**Toolchain**: [esbuild v0.28.2](https://github.com/evanw/esbuild/releases/tag/v0.28.2), [rust 1.100.1](https://github.com/rust-lang/rust/releases/tag/1.100.1) (including rust-wasm target), [wasm-bindgen 0.2.130](https://github.com/wasm-bindgen/wasm-bindgen/releases/tag/0.2.130) (crate and CLI, versions must match), [binaryen 134.a](https://github.com/WebAssembly/binaryen/releases/tag/version_134.a) and [LLVM 23.1.5](https://github.com/llvm/llvm-project/releases/tag/llvmorg-23.1.5).

To reproduce the [libraries](https://github.com/SenseiDeElite/agecord/tree/main/src/lib), follow the steps below.

**[agecord](https://github.com/SenseiDeElite/agecord/tree/main/wasm) (crate)**

*"WebAssembly Agecord protocol"*

- Our project provides the [`agecord`](https://github.com/SenseiDeElite/agecord/tree/main/wasm) crate, a wrapper around the Rust implementations of [age](https://github.com/str4d/rage) (post-quantum recipients only), [Argon2id](https://github.com/RustCrypto/password-hashes/tree/master/argon2), [XChaCha20Poly1305](https://github.com/RustCrypto/AEADs/tree/master/chacha20poly1305), [SHAKE256](https://github.com/RustCrypto/XOFs/tree/master/shake), and [ML-DSA-87](https://github.com/RustCrypto/signatures/tree/master/ml-dsa), built by compiling native Rust code to WebAssembly.
- Two WASM modules are built from the crate, one per group of functions. Each module contains everything its group needs once, so nothing is duplicated within it and each part of the extension loads only what it uses:
  - [`message`](https://github.com/SenseiDeElite/agecord/tree/main/src/lib/agecord-message.min.js): age (post-quantum), ML-DSA-87 and SHAKE256. Used by the popup and the file worker, which need age and ML-DSA together.
  - [`vault`](https://github.com/SenseiDeElite/agecord/tree/main/src/lib/agecord-vault.min.js): Argon2id and XChaCha20-Poly1305. Used by the vault worker and the background service worker.

- From [`tools`](https://github.com/SenseiDeElite/agecord/tree/main/tools), run:

```sh
./build-wasm.sh
```

  The script compiles the crate once per feature with `cargo`, generates bindings with `wasm-bindgen`, optimizes with `wasm-opt`, then generates each entry file and bundles it into `lib/`.

[**tlottie**](https://github.com/dkaraush/tlottie)

*"Rust library for drawing Lottie animations"*

1. Download [tlottie v1.0.6 source code](https://github.com/dkaraush/tlottie/releases/tag/v1.0.6).

2. In `Cargo.toml`, replace the upstream `[profile.release]` with: 

```toml
[profile.release]
opt-level = 3
lto = "fat"
codegen-units = 1
panic = "abort"
debug = 0
```

   Do not add `strip = true` (or any other `strip` setting) here. Symbols are removed in a separate pass in step 4, after the build, so the build output keeps everything a later tool might need.

3. Build:

```sh
RUSTFLAGS="-C target-feature=+simd128" \
cargo build --locked --target wasm32-unknown-unknown --release \
  --no-default-features --features wasm,std
```

4. Optimize with wasm-opt:

```sh
wasm-opt \
  --enable-bulk-memory \
  --enable-simd \
  --generate-global-effects \
  -O4 \
  --monomorphize \
  --generate-global-effects \
  -O4 \
  --converge \
  --strip-debug \
  --strip-producers \
  target/wasm32-unknown-unknown/release/tlottie.wasm -o tlottie.wasm
```

   `--strip-debug` removes the name section and any debug info, and `--strip-producers` removes the producers section. This is the second pass: the build keeps its symbols and they are removed only once everything has been generated.

5. Bundle into a single JS module. tlottie has no JS glue, so create an `entry.js` next to `tlottie.wasm`:

```js
import wasmBytes from './tlottie.wasm';

export const init = async () =>
    (await WebAssembly.instantiate(wasmBytes, {})).instance.exports;
```

Then bundle it with esbuild:

```sh
esbuild entry.js \
      --bundle \
      --format=esm \
      --minify \
      --charset=utf8 \
      --tree-shaking=true \
      --loader:.wasm=binary \
      --outfile=tlottie.min.js
```

After finishing, move `tlottie.min.js` to [`lib/`](https://github.com/SenseiDeElite/agecord/tree/main/src/lib).

### Packaging

Packaging is handled by [`build.sh`](https://github.com/SenseiDeElite/agecord/blob/main/tools/build.sh). From [`tools`](https://github.com/SenseiDeElite/agecord/tree/main/tools), run:

```sh
./build.sh chromium
./build.sh firefox
./build.sh source
```

### Third-Party Notices

From [`wasm/`](https://github.com/SenseiDeElite/agecord/tree/main/wasm), generate an intermediary file with [cargo-about](https://github.com/EmbarkStudios/cargo-about):
```sh
cargo about generate --all-features --locked --format json -o about.json
```
