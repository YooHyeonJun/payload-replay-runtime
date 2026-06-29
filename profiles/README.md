`profiles/` holds malware-specific settings so the baseline runtime can stay fixed.

Layout:
- `profiles/<name>/profile.env`: main per-sample configuration
- `profiles/<name>/profile.local.env`: optional local overrides, ignored by design if absent
- `profiles/<name>/feedback_strategies/*.env`: ordered strategy overlays for feedback-loop retries
- `profiles/<name>/c2-scenarios.lua`: optional per-profile scenario table
- `profiles/<name>/c2-symbolic-sites.lua`: optional per-profile symbolic site list
- `profiles/<name>/generated/`: generated focus/probe artifacts from automation scripts

Template bootstrap:
- copy `profiles/template/` to `profiles/<name>/`
- edit `profile.env` first, then add machine-specific overrides to `profile.local.env`
- put retry overlays into `feedback_strategies/*.env` in execution order

Recommended split:
- Keep shared hook/runtime code in `c2pid/`, `bootstrap.sh`, `launch-s2e.sh`
- Put target filename, target kind, DLL export list, compare gates, network emulation values, and extra hook offsets in `profile.env`
- Put sample-only scenario bytes or symbolic receive sites next to the profile, not in the repo root

Main entrypoint:
- `./scripts/entrypoints/profilectl.sh run <profile>`
- `./scripts/entrypoints/profilectl.sh tail <profile>`
- `./scripts/entrypoints/profilectl.sh status <profile>`
- `./scripts/entrypoints/profilectl.sh rerun <profile>`
- `./c2pid/run_feedback_loop.sh [seed_log]` for baseline+strategy iterative reruns with loop-escape
- `./scripts/entrypoints/run_rat_staged.sh rat_staged` for Stage1 only (single forced pass)
- `./scripts/entrypoints/run_rat_staged.sh rat_staged --feedback` for full 3-step flow:
  stage1 forced-concrete mapping -> stage2 minimal symbolic ingress -> stage3 compare-driven expansion

`launch-s2e.sh` will auto-load `profiles/<profile>/profile.env` when `S2E_PROFILE=<profile>` is set.
