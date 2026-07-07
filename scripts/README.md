# Scripts Layout

- `entrypoints/`: operator-facing run commands
  - `profilectl.sh`: run/rerun/tail/status by profile
  - `run_staged_profile.sh`: staged Stage1 -> optional Stage2/3 feedback workflow by profile
  - `run_rat_staged.sh`: compatibility shortcut for the `rat_staged` profile
  - `run_dll_payload.sh`: DLL payload runner
  - `run_parser_gate_feedback.sh`: iterative parser-gate feedback harness
  - `run_socket_symbolic_focus.sh`: apply generated socket-focus overlays
- `analysis/`: post-run analysis/report scripts
- `automation/`: generation/normalization/tuning helpers used by entrypoints

Use entrypoints from project root, for example:

```bash
./scripts/entrypoints/profilectl.sh run rat_staged
./scripts/entrypoints/run_staged_profile.sh rat_staged --feedback
```
