-- Project-level fallback symbolic input sites only.
-- Put sample-specific symbolic receive/read sites in
-- profiles/<profile>/c2-symbolic-sites.lua and point S2E_C2_SYMBOLIC_SITES_FILE
-- at that file from the profile runtime.env.

return {
    recv = {},
    wsarecv = {},
    recvfrom = {},
    internetreadfile = {},
    winhttpreaddata = {},
}
