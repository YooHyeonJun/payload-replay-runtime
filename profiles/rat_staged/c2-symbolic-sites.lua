return {
    -- Stage 3 compare-driven expansion.
    -- Put only parser/compare-relevant ingress sites here.
    -- Keep this narrow to avoid solver blowups.

    -- Example:
    -- recv = { 0x5421 }
    -- wsarecv = { 0x401234 }
    recv = {},
    wsarecv = {},
    recvfrom = {},
    internetreadfile = {},
    winhttpreaddata = {},
}
