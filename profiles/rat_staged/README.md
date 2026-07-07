# rat_staged Profile

This profile is the current known-good replay setup for the staged RAT sample.

Files to edit when retargeting:
- `profile.env`: broad execution mode, target kind, target filename/module, and common network emulation defaults.
- `runtime.env`: confirmed sample-specific runtime values such as parser RVAs, dispatcher offsets, forced gate values, scenario replay knobs, and `S2E_C2_PROFILE_HOOKS`.
- `hooks.lua`: Lua handlers for sample-specific internal target RVAs referenced by `S2E_C2_EXTRA_HOOKS`.
- `c2-scenarios.lua`: replay scenario table for this sample, currently selected by `S2E_C2_SCENARIO=rat_multi_cmd`.
- `c2-symbolic-sites.lua`: receive/read callsites that should become symbolic for this sample.

Files not meant for hand-maintained behavior:
- `generated/`: automation output and compatibility wrappers. `generated/runtime_overrides.env` only sources `../runtime.env` so older launch paths keep working.
- `profile.local.env`: local machine or temporary experiment overrides. It is ignored by git.

Known-good indicators from recent runs:
- `api=dispatcher_cmd phase=apply` appears.
- `api=deep_enter fn=sub_404150` appears.
- `api=deep_enter fn=sub_405d80 phase=forced_success` appears.
- A `SEND cmd=0x9b` packet containing `C:\Windows\System32\cmd.exe` appears.
