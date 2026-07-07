`profiles/` holds malware-specific settings so the baseline runtime can stay fixed.

Layout:
- `profiles/<name>/profile.env`: main per-sample configuration
- `profiles/<name>/runtime.env`: maintained runtime overlay for sample-specific RVAs, dispatcher offsets, profile hooks, and replay knobs
- `profiles/<name>/profile.local.env`: optional local overrides, ignored by design if absent
- `profiles/<name>/feedback_strategies/*.env`: ordered strategy overlays for feedback-loop retries
- `profiles/<name>/hooks.lua`: optional per-profile Lua hooks loaded by `S2E_C2_PROFILE_HOOKS`
- `profiles/<name>/c2-scenarios.lua`: optional per-profile scenario table
- `profiles/<name>/c2-symbolic-sites.lua`: optional per-profile symbolic site list
- `profiles/<name>/generated/`: generated focus/probe artifacts from automation scripts; `runtime_overrides.env` is kept as a compatibility wrapper

Template bootstrap:
- copy `profiles/template/` to `profiles/<name>/`
- edit `profile.env` first, put stable sample-specific runtime values in `runtime.env`, then add machine-specific overrides to `profile.local.env`
- put retry overlays into `feedback_strategies/*.env` in execution order

Recommended split:
- Keep shared hook/runtime code in `c2pid/`, `bootstrap.sh`, `launch-s2e.sh`
- Put target filename, target kind, DLL export list, and broad network emulation defaults in `profile.env`
- Put confirmed sample-specific RVAs, parser gates, dispatcher offsets, scenario replay settings, and `S2E_C2_PROFILE_HOOKS` in `runtime.env`
- Put sample-only scenario bytes or symbolic receive sites next to the profile, not in the repo root

Main entrypoint:
- `./scripts/entrypoints/profilectl.sh run <profile>`
- `./scripts/entrypoints/profilectl.sh tail <profile>`
- `./scripts/entrypoints/profilectl.sh status <profile>`
- `./scripts/entrypoints/profilectl.sh rerun <profile>`
- `./scripts/entrypoints/check_profile.sh <profile>` for a no-QEMU sanity check of profile/runtime/hook separation
- `./c2pid/run_feedback_loop.sh [seed_log]` for baseline+strategy iterative reruns with loop-escape
- `./scripts/entrypoints/run_staged_profile.sh <profile>` for Stage1 only (single forced pass)
- `./scripts/entrypoints/run_staged_profile.sh <profile> --feedback` for full 3-step flow:
  stage1 forced-concrete mapping -> stage2 minimal symbolic ingress -> stage3 compare-driven expansion
- `./scripts/entrypoints/run_rat_staged.sh` is a compatibility shortcut for `rat_staged`

`launch-s2e.sh` will auto-load `profiles/<profile>/profile.env` when `S2E_PROFILE=<profile>` is set.
