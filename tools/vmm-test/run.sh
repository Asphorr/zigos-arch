#!/usr/bin/env bash
# Off-target test runner for a process's page tables.
#
# vmm.zig and user_tables.zig run as they are, over stubs of what they call
# (stub/). Zig 0.15 forbids an `@import` that escapes the harness module path,
# so the live sources and the stubs are put together in src/ (gitignored) on
# every run. INVLPG is privileged: the one in vmm.zig becomes a call.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"

rm -rf "$HERE/src"
cp -r "$HERE/stub" "$HERE/src"
mkdir -p "$HERE/src/util"
for f in mm/user_tables.zig mm/pte.zig mm/layout.zig util/addr.zig; do
    cp "$ROOT/src/$f" "$HERE/src/$f"
done
sed '/^inline fn invlpg/,/^}/c\const invlpg = tlb.invlpg;' "$ROOT/src/mm/vmm.zig" > "$HERE/src/mm/vmm.zig"

# Prefer $ZIG; else glob the Zig toolchain (the dir is Cyrillic "Загрузки").
ZIG="${ZIG:-$(ls ~/Заг*/zig-x86_64-linux-*/zig 2>/dev/null | head -1 || true)}"
ZIG="${ZIG:-zig}"
echo "ZIG=$ZIG"

# ReleaseSafe: keeps overflow/bounds checks, runs the random phase fast.
"$ZIG" test -O ReleaseSafe "$HERE/test.zig"
echo "EXIT=$?"
