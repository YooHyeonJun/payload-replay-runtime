#!/bin/bash

run_debug_mode() {
    if [ ! -d "$BUILD_DIR/qemu-$BUILD" ]; then
        echo "No debug build found in $BUILD_DIR/qemu-$BUILD. Please run \`\`s2e build -g\`\`"
        exit 1
    fi

    local qemu
    local libs2e
    local gdb_cmd

    qemu="$BUILD_DIR/qemu-$BUILD/x86_64-softmmu/qemu-system-x86_64"
    libs2e="$BUILD_DIR/libs2e-$BUILD/x86_64-$S2E_MODE-softmmu/libs2e.so"

    rm -f gdb.ini
    cat > gdb.ini <<EOF_GDB
handle SIGUSR1 noprint
handle SIGUSR2 noprint
set disassembly-flavor intel
set print pretty on
set environment S2E_CONFIG=$S2E_CONFIG
set environment S2E_SHARED_DIR=$S2E_SHARED_DIR
set environment LD_PRELOAD=$libs2e
set environment S2E_UNBUFFERED_STREAM=1
# set environment LIBCPU_LOG_LEVEL=in_asm,int,exec
# set environment LIBCPU_LOG_FILE=/tmp/log.txt
# set environment S2E_QMP_SERVER=127.0.0.1:3322
set python print-stack full

python
import sys
sys.path.insert(0, '/usr/share/gcc/python')
from libstdcxx.v6.printers import register_libstdcxx_printers
register_libstdcxx_printers (None)
end
EOF_GDB

    gdb_cmd="gdb --init-command=gdb.ini --args"
    $gdb_cmd "$qemu" $QEMU_ARGS "$@"
    local status=$?
    archive_run_live_log
    exit $status
}

run_release_mode() {
    local qemu
    local libs2e

    qemu="$INSTALL_DIR/bin/qemu-system-x86_64"
    libs2e="$INSTALL_DIR/share/libs2e/libs2e-x86_64-$S2E_MODE.so"

    if [ -n "$QEMU_OVERRIDE" ]; then
        qemu="$QEMU_OVERRIDE"
    fi

    if [ -n "$LIBS2E_OVERRIDE" ]; then
        libs2e="$LIBS2E_OVERRIDE"
    fi

    echo "Using QEMU: $qemu"
    echo "Using libs2e: $libs2e"

    LD_PRELOAD="$libs2e" "$qemu" $QEMU_ARGS "$@" &
    local child_pid=$!
    trap "kill $child_pid" SIGINT
    wait "$child_pid"
    local status=$?
    archive_run_live_log
    exit $status
}
