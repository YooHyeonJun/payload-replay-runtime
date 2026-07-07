-- Project-level fallback scenarios only.
-- Put sample-specific scenarios in profiles/<profile>/c2-scenarios.lua and point
-- S2E_C2_SCENARIO_FILE at that file from the profile runtime.env.

C2_SCENARIOS = C2_SCENARIOS or {}
C2_SCENARIOS.default = {
    name = "default-fallback",
    responses = {
        "OK\n",
    },
    symbolic_ranges = {},
}
