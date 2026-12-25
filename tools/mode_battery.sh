#!/bin/bash
# mode_battery — headless acceptance for the self-test boot modes.
#
# Builds once, then boots that kernel in every mode asked for, a few machines
# at a time. The mode goes to the kernel in its command line (uefi/fw_cfg.zig),
# so no mode needs a build of its own and the boot menu does not come up. Each
# machine has the disk-selftest topology with the serial port on a file; it is
# stopped at the mode's verdict line or at the timeout. The disks are
# throw-away overlays, so the machines do not see each other's writes.
#
#    7  the panic report, whole         (src/test/panic_test.zig)
#   12  [pmmstress] ✓ ALL CLEAN          (src/test/stress_pmm.zig)
#   13  [witness] ... by name            (src/test/witness_selftest.zig)
#   14  [pgcache] PASS                   (src/test/page_cache_selftest.zig)
#   16  [disktest] PASS                  (src/test/disk_selftest.zig)
#   18  [usertest] PASS                  (src/test/user_selftest.zig)
#   19  [linuxtest] PASS                 (src/test/linux_selftest.zig)
#
# Any other mode runs with a generic "PASS"/"FAIL" grep — extend the table
# below when a new self-test grows a verdict line. A mode that failed is booted
# once more when the others are done, alone: a host that stops the whole
# machine for a while makes a test with a clock in it fail, and a bug mostly
# fails again. One that passes then is reported as such, with both logs, and
# not counted. Exit status = number of failed modes. The last serial log of
# each mode stays in serial-modeN.log (the failed one before it in
# serial-modeN.first.log), and mode 16's disk in install.img, for
# tools/disk_selftest_check.sh.
#
# Run on the VM, from the repo root:  bash tools/mode_battery.sh 12 14 16
#
# Mode 19's cases can be shared out among machines: 19:lt_ 19:nettest,nodetest
# are two of them, each with the cases whose path or arguments contain one of
# the words (nodetest wants the npm that nettest installs). Their logs are serial-mode19-WORDS.log. `full` is every mode and
# all of 19 that needs no server on the host.
#
#   JOBS=n           machines at once (default: half the CPUs, each has two)
#   TIMEOUT=s        per mode (default 180)
#   NOBUILD=1        boot what is built already
#   WHOLE=1          build the kernel as it ships, not with -Dfast-kernel
#   LINUX_IMG=file   the ext2 image for mode 19 (tools/add_rootfs_to_image.sh)
#   CMDLINE="..."    more words for the kernel
#   NIC=card         QEMU's network card: e1000 (default), e1000e, virtio-net-pci
#   ONCE=1           no second boot for a mode that failed
cd "$(dirname "$(readlink -f "$0")")/.." || exit 1

ZIG=${ZIG:-/opt/zig-x86_64-linux-0.15.2/zig}
QEMU=${QEMU:-qemu-system-x86_64}
TIMEOUT=${TIMEOUT:-180}
JOBS=${JOBS:-$(( ($(nproc) + 1) / 2 ))}
MODES=("$@")
[ ${#MODES[@]} -eq 0 ] && MODES=(12 14 16)
# Everything there is, the longest first.
[ "$*" = full ] && MODES=(19:lt_proc,lt_basic,lt_dyn,lt_tty 19:lt_net,lt_signal 18 19:lt_mm,lt_thread,lt_fs,lt_pty
    19:nettest,nodetest 19:bbtest,typed-shell,alptest 19:nodestress 19:lt_oom 19:lt_many 12 7 14 15 16)

pass_marker() {
    case "$1" in
        7)  echo 'SYSTEM HALTED' ;;
        12) echo '\[pmmstress\] ✓ ALL CLEAN' ;;
        14) echo '\[pgcache\] PASS' ;;
        16) echo '\[disktest\] PASS' ;;
        18) echo '\[usertest\] PASS' ;;
        19) echo '\[linuxtest\] PASS' ;;
        *)  echo 'PASS' ;;
    esac
}
fail_marker() {
    case "$1" in
        7)  echo 'panic-test: no panic' ;;
        12) echo '\[pmmstress\] ✗|\[pmmstress\] FAIL' ;;
        14) echo '\[pgcache\] FAIL' ;;
        16) echo '\[disktest\] FAIL' ;;
        18) echo '\[usertest\] FAIL \(' ;;
        19) echo '\[linuxtest\] FAIL \(' ;;
        *)  echo 'FAIL' ;;
    esac
}
CRASH='!!! WATCHDOG|KERNEL PANIC|\[panic\]|OFF-GRAPH'

if [ -z "$NOBUILD" ]; then
    args=(-Doptimize=ReleaseSafe)
    [ -z "$WHOLE" ] && [ -e /usr/lib/x86_64-linux-gnu/libLLVM-20.so ] && args+=(-Dfast-kernel)
    started=$SECONDS
    if ! "$ZIG" build "${args[@]}" > build-battery.log 2>&1; then
        echo "[battery] BUILD FAILED"; grep -nE "error:" build-battery.log | head -5
        exit ${#MODES[@]}
    fi
    echo "[battery] built in $((SECONDS - started))s"
fi

work=$(mktemp -d "${TMPDIR:-/tmp}/zigos-battery.XXXXXX") || exit 1
trap 'kill $(jobs -p) 2>/dev/null; wait; rm -rf "$work"' EXIT

run_mode() {
    local name=${1//[:\/,]/-} mode=${1%%:*} cases="" mem=256 ext2=ext2.img
    [ "$1" != "$mode" ] && cases="linuxtest=${1#*:}"
    local dir="$work/$name" log="$PWD/serial-mode$name.log"
    local pass fail verdict="" qpid t0=${EPOCHREALTIME/[.,]/} target
    pass=$(pass_marker "$mode"); fail=$(fail_marker "$mode")
    local crash=$CRASH
    [ "$mode" = 7 ] && crash='!!! WATCHDOG'
    mkdir -p "$dir"; rm -f "$log"
    cp /usr/share/OVMF/OVMF_VARS_4M.fd "$dir/vars.fd"
    truncate -s 128M "$dir/swap.img"
    target="$dir/install.img"
    [ "$mode" = 16 ] && { target=install.img; rm -f "$target"; }
    truncate -s 256M "$target"
    [ "$mode" = 19 ] && { mem=1024; ext2=${LINUX_IMG:-ext2.img}; }
    # A comma inside fw_cfg's string is written twice.
    local words="boot_mode=$mode $cases $CMDLINE"
    "$QEMU" \
        -m $mem -accel kvm -cpu host -smp 2 -no-reboot \
        -vga std -display none \
        -fw_cfg "name=opt/zigos/cmdline,string=${words//,/,,}" \
        -drive if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd \
        -drive if=pflash,format=raw,file="$dir/vars.fd" \
        -drive file=disk.tar,format=raw,if=none,id=nvm_tar,snapshot=on \
        -device nvme,drive=nvm_tar,serial=zigos-tarfs \
        -drive file=fat:zig-out/esp,format=raw,if=none,id=esp,snapshot=on \
        -device ide-hd,drive=esp,bus=ide.0,bootindex=0 \
        -drive file="$ext2",format=raw,if=none,id=nvm_ext2,snapshot=on \
        -device nvme,drive=nvm_ext2,serial=zigos-ext2 \
        -drive file="$dir/swap.img",format=raw,if=none,id=nvm_swap \
        -device nvme,drive=nvm_swap,serial=zigos-swap \
        -drive file="$target",format=raw,if=none,id=nvm_install \
        -device nvme,drive=nvm_install,serial=zigos-install \
        -device "${NIC:-e1000}",netdev=n0 -netdev user,id=n0 \
        -serial "file:$log" 2> "$dir/qemu.txt" &
    qpid=$!
    while [ $(( (${EPOCHREALTIME/[.,]/} - t0) / 1000000 )) -lt "$TIMEOUT" ]; do
        sleep 0.2
        if grep -aqE "$pass" "$log" 2>/dev/null; then verdict=PASS; break; fi
        if grep -aqE "$fail" "$log" 2>/dev/null; then verdict=FAIL; break; fi
        # The rest of a crash report, before the machine goes.
        if grep -aqE "$crash" "$log" 2>/dev/null; then verdict=CRASH; sleep 3; break; fi
        kill -0 "$qpid" 2>/dev/null || { verdict=EXITED; break; }
    done
    kill "$qpid" 2>/dev/null; wait "$qpid" 2>/dev/null
    local ms=$(( (${EPOCHREALTIME/[.,]/} - t0) / 1000 ))
    {
        echo "[battery] mode $name: ${verdict:=TIMEOUT} ($((ms / 1000)).$((ms % 1000 / 100))s)"
        [ "$verdict" = EXITED ] && head -3 "$dir/qemu.txt"
        grep -aE "$pass|$fail|$crash|\[smi\] stall|\[pause\]|\[watchdog\]|slow completion|timeout" "$log" 2>/dev/null | cut -c1-200 | tail -12
    } > "$dir/report"
    cat "$dir/report"
    [ "$verdict" = PASS ] || echo "$1" >> "$work/failed"
}

started=$SECONDS
for mode in "${MODES[@]}"; do
    while [ "$(jobs -rp | wc -l)" -ge "$JOBS" ]; do wait -n; done
    run_mode "$mode" &
done
wait
total=${#MODES[@]} unsteady=0
if [ -s "$work/failed" ] && [ -z "$ONCE" ]; then
    mapfile -t again < "$work/failed"
    rm "$work/failed"
    for mode in "${again[@]}"; do
        log="serial-mode${mode//[:\/,]/-}"
        mv -f "$log.log" "$log.first.log"
        echo "[battery] once more, alone: $mode (the failure: $log.first.log)"
        run_mode "$mode"
    done
    unsteady=$(( ${#again[@]} - $(cat "$work/failed" 2>/dev/null | wc -l) ))
fi
failed=$(cat "$work/failed" 2>/dev/null | wc -l)
echo "[battery] done in $((SECONDS - started))s: $failed failed of $total$([ $unsteady != 0 ] && echo ", $unsteady passed only the second time")"
exit "$failed"
