#!/usr/bin/env bash
# Off-target test runner for the structures the tasks are kept in.
#
# task_lists.zig, deadlines.zig and runqueue.zig run as they are, over stubs
# of the task table and the lock (stub/), put together in src/ (gitignored) on
# every run.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"

rm -rf "$HERE/src"
cp -r "$HERE/stub" "$HERE/src"
for f in task_lists deadlines runqueue; do
    cp "$ROOT/src/proc/$f.zig" "$HERE/src/proc/$f.zig"
done

# Prefer $ZIG; else glob the Zig toolchain (the dir is Cyrillic "Загрузки").
ZIG="${ZIG:-$(ls ~/Заг*/zig-x86_64-linux-*/zig 2>/dev/null | head -1 || true)}"
ZIG="${ZIG:-zig}"
echo "ZIG=$ZIG"

# ReleaseSafe: keeps overflow/bounds checks, runs the random phase fast.
"$ZIG" test -O ReleaseSafe "$HERE/test.zig"
echo "EXIT=$?"
