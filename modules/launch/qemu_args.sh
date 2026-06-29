#!/bin/bash

configure_qemu_runtime() {
    IMAGE_PATH="$ENV_DIR/images/windows-10pro1909-x86_64/image.raw.s2e"
    IMAGE_JSON="$(dirname "$IMAGE_PATH")/image.json"

    if [ ! -f "$IMAGE_PATH" ] || [ ! -f "$IMAGE_JSON" ]; then
        echo "$IMAGE_PATH and/or $IMAGE_JSON do not exist. Please check that your images are built properly."
        exit 1
    fi

    local running_qemu
    running_qemu=$(pgrep -af "qemu-system-x86_64.*$IMAGE_PATH" || true)
    if [ -n "$running_qemu" ]; then
        echo "Another QEMU instance is already running with $IMAGE_PATH"
        echo "$running_qemu"
        echo "Stop existing instance before starting a new run."
        exit 1
    fi

    QEMU_DRIVE="-drive file=$IMAGE_PATH,format=s2e,cache=writeback"
    QEMU_EXTRA_FLAGS=$(jq -r '.qemu_extra_flags' "$IMAGE_JSON")
    QEMU_MEMORY=$(jq -r '.memory' "$IMAGE_JSON")
    QEMU_SNAPSHOT=$(jq -r '.snapshot' "$IMAGE_JSON")

    if [ "${DISABLE_SNAPSHOT:-0}" = "1" ]; then
        QEMU_SNAPSHOT=""
    fi

    if [ -n "${S2E_SNAPSHOT_NAME:-}" ]; then
        QEMU_SNAPSHOT="$S2E_SNAPSHOT_NAME"
    fi

    QEMU_ARGS="-k en-us -monitor null -enable-kvm -serial file:serial.txt $GRAPHICS -m $QEMU_MEMORY $QEMU_EXTRA_FLAGS"

    if [ -n "$QEMU_DRIVE" ]; then
        QEMU_ARGS="$QEMU_ARGS $QEMU_DRIVE"
    fi

    if [ -n "$QEMU_SNAPSHOT" ]; then
        QEMU_ARGS="$QEMU_ARGS -loadvm $QEMU_SNAPSHOT"
    fi

    if [ -n "${QEMU_BIOS:-}" ]; then
        QEMU_ARGS="$QEMU_ARGS $QEMU_BIOS"
        QEMU_ARGS="$QEMU_ARGS -chardev stdio,id=seabios -device isa-debugcon,iobase=0x402,chardev=seabios"
    fi
}
