#!/bin/bash
# Builds the driver and its examples with rustc, over coil's libc shim and
# shim/linux.rs. This is for testing the logic on Linux; the real build is
# Rattle's. It needs a checkout of https://github.com/chalfel/coil, which is
# ../coil unless COIL says otherwise.
set -euo pipefail
cd "$(dirname "$0")/.."
out=${1:-build/shim}
coil=${COIL:-../coil}
"$coil/shim/build.sh" > /dev/null
rm -rf "$out" && mkdir -p "$out/src"
cp src/*.rs shim/linux.rs "$out/src/"
cp "$coil/build/shim/libcoil.rlib" "$out/"
sed -i 's/use std::os::linux;/use crate::linux;/' "$out/src/sys.rs"
echo 'mod linux;' >> "$out/src/lib.rs"
rustc --edition 2024 -C opt-level=3 --crate-type rlib --crate-name fang --extern coil="$out/libcoil.rlib" \
    "$out/src/lib.rs" -o "$out/libfang.rlib"
for example in examples/*/; do
  name=$(basename "$example")
  rustc --edition 2024 -C opt-level=3 --extern fang="$out/libfang.rlib" --extern coil="$out/libcoil.rlib" \
      -L "$out" "$example/src/main.rs" -o "$out/$name"
done
