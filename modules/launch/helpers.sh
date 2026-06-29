#!/bin/bash

pick_profile_file() {
    local explicit="$1"
    local profile_candidate="$2"
    local fallback="$3"

    if [ -n "$explicit" ]; then
        echo "$explicit"
        return
    fi

    if [ -n "$profile_candidate" ] && [ -f "$profile_candidate" ]; then
        echo "$profile_candidate"
        return
    fi

    echo "$fallback"
}

load_profile_env() {
    local file
    local runtime_overrides
    runtime_overrides="$(dirname "$PROFILE_ENV_FILE")/generated/runtime_overrides.env"
    for file in "$PROFILE_ENV_FILE" "$PROFILE_LOCAL_ENV_FILE" "$runtime_overrides"; do
        if [ -f "$file" ]; then
            set -a
            # shellcheck disable=SC1090
            . "$file"
            set +a
        fi
    done
}

set_default_dll_arch() {
    if [ -n "${S2E_C2_DLL_ARCH:-}" ]; then
        return
    fi

    if file -L "$PROJECT_DIR/$S2E_TARGET_FILE" 2>/dev/null | grep -q "PE32 executable"; then
        export S2E_C2_DLL_ARCH="wow64"
    else
        export S2E_C2_DLL_ARCH="native"
    fi
}

archive_run_live_log() {
    local src="$PROJECT_DIR/run_live.log"
    local run_dir
    local dst

    if [ ! -f "$src" ]; then
        return
    fi

    run_dir="$(readlink -f "$PROJECT_DIR/s2e-last" 2>/dev/null || true)"
    if [ -z "$run_dir" ] || [ ! -d "$run_dir" ]; then
        return
    fi

    dst="$run_dir/run_live.log"
    cp -f "$src" "$dst"
    echo "Archived live log to $dst"
}
