#!/usr/bin/env bash

# This source code is licensed under the GNU General Public License v3.0 (GPL-3.0).
# See the full license text: https://github.com/SenseiDeElite/agecord/blob/main/LICENSE

# build-wasm.sh – builds src/lib/agecord-*.min.js from wasm/

# One WASM module is built per group of functions (Cargo feature of the same name):
#   message  age (post-quantum), ML-DSA-87, SHAKE256   popup + file worker
#   vault    Argon2id, XChaCha20-Poly1305              vault worker + background worker
# Each module contains everything its group needs once, with no per-function splitting.

# Requires: wasm-pack and esbuild (see docs/DEVELOPMENT.md for pinned versions).

set -euo pipefail

# Always operate from the repository root (the parent of tools/).
_self="$(realpath -e -- "${BASH_SOURCE[0]}")"
cd -P -- "$(dirname -- "$_self")/.."
ROOT="$(pwd -P)"

CRATE_DIR="wasm"
LIB_DIR="src/lib"
OUT_REL="pkg"

# Variant -> exports. Keep in sync with the #[wasm_bindgen] items in wasm/src/lib.rs
VARIANTS=(message vault)
declare -A EXPORTS=(
  [message]="age_pq_generate_identity age_pq_identity_to_recipient age_pq_validate_recipient age_pq_encrypt AgePqDecryptor ml_dsa87_keygen ml_dsa87_sign ml_dsa87_verify ml_dsa87_verifying_key_from_seed shake256"
  [vault]="xchacha20poly1305_encrypt xchacha20poly1305_decrypt argon2id"
)

if [[ $# -gt 1 ]]; then echo "usage: $0 [${VARIANTS[*]}]" >&2; exit 1; fi
if [[ $# -eq 1 ]]; then
  [[ -n "${EXPORTS[$1]:-}" ]] || { echo "error: unknown variant '$1' (expected: ${VARIANTS[*]})" >&2; exit 1; }
  VARIANTS=("$1")
fi

for tool in wasm-pack esbuild; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "error: '$tool' is required but was not found in PATH" >&2
    exit 1
  fi
done

[[ -f "$CRATE_DIR/Cargo.toml" ]] || { echo "error: $CRATE_DIR/Cargo.toml not found" >&2; exit 1; }
[[ -d "$LIB_DIR" ]]              || { echo "error: $LIB_DIR not found" >&2; exit 1; }

# Removes a previous output dir. Only $CRATE_DIR/pkg/<variant> is accepted, and symlinks are refused.
clean_pkg_dir() {
  local dir="$1" real
  [[ -e "$dir" ]] || return 0
  if [[ -L "$dir" ]]; then
    echo "error: '$dir' is a symlink, refusing to remove" >&2
    exit 1
  fi
  real="$(realpath -e -- "$dir")"
  if [[ "$(dirname -- "$real")" != "$ROOT/$CRATE_DIR/$OUT_REL" ]]; then
    echo "error: '$real' is not inside $CRATE_DIR/$OUT_REL, refusing to remove" >&2
    exit 1
  fi
  find "$dir" -depth -delete
}

build_variant() {
  local variant="$1" name="agecord_$1"
  local pkg="$CRATE_DIR/$OUT_REL/$variant"
  local outfile="$ROOT/$LIB_DIR/agecord-$variant.min.js"

  echo "==> [$variant] Compiling..."
  clean_pkg_dir "$pkg"
  (
    cd -- "$CRATE_DIR"
    wasm-pack build --target web --release \
      --out-dir "$OUT_REL/$variant" --out-name "$name" \
      -- --locked --no-default-features --features "$variant"
  )

  echo "==> [$variant] Bundling..."
  local entry="$pkg/entry.js" f
  {
    echo '/*'
    echo ' * This source code is licensed under the MIT License.'
    echo ' * See the full license text: https://github.com/SenseiDeElite/agecord/blob/main/wasm/LICENSE'
    echo ' */'
    echo
    echo "import wasmBytes from './${name}_bg.wasm';"
    echo "import __init from './${name}.js';"
    echo
    echo 'export {'
    for f in ${EXPORTS[$variant]}; do echo "    $f,"; done
    echo "} from './${name}.js';"
    echo
    echo 'export const init = () => __init({ module_or_path: wasmBytes });'
  } > "$entry"

  (
    cd -- "$CRATE_DIR"
    esbuild "$OUT_REL/$variant/entry.js" \
      --bundle \
      --format=esm \
      --minify \
      --charset=utf8 \
      --tree-shaking=true \
      --loader:.wasm=binary \
      --outfile="$outfile"
  )
  echo "==> [$variant] Done: $LIB_DIR/agecord-$variant.min.js ($(wc -c < "$outfile") bytes, wasm $(wc -c < "$pkg/${name}_bg.wasm") bytes)"
}

for variant in "${VARIANTS[@]}"; do
  build_variant "$variant"
done
