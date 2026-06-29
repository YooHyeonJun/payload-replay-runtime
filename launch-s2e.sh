#!/bin/bash
#
# Modular launcher for payload_replay_runtime_clean.
# Original generated launcher behavior is preserved while separating concerns
# into modules/launch/*.sh.
#

ENV_DIR="/home/tako/hjyoo/s2e"
INSTALL_DIR="$ENV_DIR/install"
BUILD_DIR="$ENV_DIR/build"
BUILD=debug
QEMU_OVERRIDE="${S2E_QEMU_OVERRIDE:-}"
LIBS2E_OVERRIDE="${S2E_LIBS2E_OVERRIDE:-}"

# Either s2e for symbolic execution support or s2e_sp for single-path mode
S2E_MODE=s2e
DEBUG=""
GRAPHICS=""

if [ "${GUI:-0}" != "1" ]; then
    GRAPHICS=-nographic
fi

if [ "${1:-}" = "debug" ]; then
    DEBUG=1
    shift
fi

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$PROJECT_DIR"

PROFILE_NAME="${S2E_PROFILE:-default}"
PROFILE_DIR="${S2E_PROFILE_DIR:-$PROJECT_DIR/profiles/$PROFILE_NAME}"
PROFILE_ENV_FILE="${S2E_PROFILE_ENV:-$PROFILE_DIR/profile.env}"
PROFILE_LOCAL_ENV_FILE="${S2E_PROFILE_LOCAL_ENV:-$PROFILE_DIR/profile.local.env}"

# shellcheck disable=SC1091
. "$PROJECT_DIR/modules/launch/helpers.sh"
# shellcheck disable=SC1091
. "$PROJECT_DIR/modules/launch/runtime_env.sh"
# shellcheck disable=SC1091
. "$PROJECT_DIR/modules/launch/qemu_args.sh"
# shellcheck disable=SC1091
. "$PROJECT_DIR/modules/launch/run_modes.sh"

load_profile_env

export S2E_PROFILE="$PROFILE_NAME"
export S2E_PROFILE_DIR="$PROFILE_DIR"
export S2E_PROFILE_ENV="$PROFILE_ENV_FILE"

export_runtime_env
configure_qemu_runtime

if [ -n "$DEBUG" ]; then
    run_debug_mode "$@"
else
    run_release_mode "$@"
fi
