#!/usr/bin/env python3
"""
show_packets.py — C2 send/recv packet timeline from c2trace log.

Usage:
    python3 scripts/show_packets.py [log_file]
    python3 scripts/show_packets.py logs/profiles/rat_staged/latest.log
    python3 scripts/show_packets.py --sid 1 --only send logs/...
"""

import re
import sys
import argparse
from pathlib import Path

HEX_SEP = re.compile(r'\\s|\s+|,')


def parse_hex(raw: str) -> bytes:
    """
    Parse hex strings like:
        "41\\s00\\s01"
        "41 00 01"
        "41,00,01"
    """
    if not raw:
        return b""

    parts = HEX_SEP.split(raw.strip())
    out = []

    for x in parts:
        x = x.strip()
        if not x:
            continue
        # Masked symbolic byte in logs: keep byte count stable.
        if x == "??":
            out.append(0)
            continue
        x = x.removeprefix("0x").removeprefix("0X")
        out.append(int(x, 16))

    return bytes(out)


def hexdump(data: bytes, width: int = 16, indent: str = "    ") -> str:
    lines = []
    for i in range(0, len(data), width):
        chunk = data[i:i + width]
        hex_part = " ".join(f"{b:02X}" for b in chunk)
        asc_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{indent}{i:04x}  {hex_part:<{width * 3}}  {asc_part}")
    return "\n".join(lines)


def extract_field(line: str, key: str) -> str | None:
    """
    Extract key=value from c2trace line.

    Assumes value has no spaces.
    Example:
        key=head from "head=41\\s00\\s01"
    """
    m = re.search(rf'\b{re.escape(key)}=(\S+)', line)
    return m.group(1) if m else None


def extract_hex_field(line: str) -> tuple[str | None, bool, str]:
    """
    Prefer full recv/send hex fields over preview head.

    Returns:
        raw_hex, is_full, source_field
    """

    # Full dump candidates.
    for key in ("full_hex", "dump_hex", "hex"):
        value = extract_field(line, key)
        if value:
            return value, True, key

    # Preview fallback.
    value = extract_field(line, "head")
    if value:
        return value, False, "head"

    return None, False, ""


def summarize_packet(data: bytes, direction: str) -> list[str]:
    tags = []

    if not data:
        return tags

    if direction == "SEND" and len(data) >= 4:
        wire_len = int.from_bytes(data[:4], "little")
        if wire_len == len(data) - 4:
            tags.append(f"len=0x{wire_len:x}")
            if len(data) >= 5:
                tags.append(f"cmd=0x{data[4]:02x}")
                payload_len = len(data) - 5
                tags.append(f"payload={payload_len}")

    elif direction == "RECV":
        if len(data) == 4:
            tags.append(f"len_hdr=0x{int.from_bytes(data, 'little'):x}")
        elif len(data) >= 1:
            tags.append(f"cmd=0x{data[0]:02x}")
            if len(data) > 1:
                tags.append(f"payload={len(data) - 1}")

    return tags


def parse_log(path: str):
    events = []

    with open(path, "r", errors="replace") as f:
        for line in f:
            if "[c2trace]" not in line:
                continue

            kind = extract_field(line, "kind")
            api = extract_field(line, "api")
            sid = extract_field(line, "sid") or "1"
            seq = extract_field(line, "seq")

            # ── RECV ──────────────────────────────────────────────
            if kind == "net_read" and api == "recv":
                n = extract_field(line, "n") or "?"
                sym_mode = extract_field(line, "sym_mode") or ""
                sym_mask = extract_field(line, "sym_mask") or ""

                hex_raw, is_full, source_field = extract_hex_field(line)
                data = parse_hex(hex_raw) if hex_raw else b""

                events.append({
                    "dir": "RECV",
                    "sid": sid,
                    "seq": int(seq) if seq else 0,
                    "n": n,
                    "data": data,
                    "full": is_full,
                    "source_field": source_field,
                    "pkt_kind": kind,
                    "sym_mode": sym_mode,
                    "sym_mask": sym_mask,
                })

            # ── SEND pre_dump ─────────────────────────────────────
            elif api == "send_mem":
                phase = extract_field(line, "phase") or ""

                if phase == "pre_dump":
                    n = (
                        extract_field(line, "dump_n")
                        or extract_field(line, "n")
                        or "?"
                    )

                    hex_raw, is_full, source_field = extract_hex_field(line)
                    data = parse_hex(hex_raw) if hex_raw else b""

                    events.append({
                        "dir": "SEND",
                        "sid": sid,
                        "seq": int(seq) if seq else 0,
                        "n": n,
                        "data": data,
                        "full": is_full,
                        "source_field": source_field,
                        "pkt_kind": "",
                        "sym_mode": "",
                        "sym_mask": "",
                    })

    return events


def print_events(events, only=None, sid_filter=None):
    seq_global = 0

    for ev in events:
        if only and ev["dir"].lower() != only:
            continue

        if sid_filter and ev["sid"] != sid_filter:
            continue

        seq_global += 1

        direction = ev["dir"]
        arrow = "→" if direction == "SEND" else "←"
        color_on = "\033[93m" if direction == "SEND" else "\033[96m"
        color_off = "\033[0m"

        n = ev["n"]
        sid = ev["sid"]
        sym_mode = ev["sym_mode"]
        pkt_kind = ev["pkt_kind"]
        source_field = ev.get("source_field", "")
        full = ev.get("full", False)

        tags = summarize_packet(ev["data"], direction)

        if pkt_kind and pkt_kind not in ("payload", ""):
            tags.append(pkt_kind)

        if sym_mode:
            tags.append(f"sym={sym_mode}")

        if source_field:
            if full:
                tags.append(f"src={source_field}:full")
            else:
                tags.append(f"src={source_field}:preview")

        tag_str = f"  [{', '.join(tags)}]" if tags else ""

        header = (
            f"{color_on}#{seq_global:3d}  {arrow} {direction:<4}  "
            f"sid={sid}  {n} bytes{tag_str}{color_off}"
        )

        print(header)

        data = ev["data"]

        if data:
            print(hexdump(data))
            if not full:
                print("    ... preview only; full recv buffer was not present in log")
        else:
            print("    (no data)")

        print()


def main():
    ap = argparse.ArgumentParser(
        description="Show C2 packet timeline from c2trace log."
    )

    ap.add_argument(
        "log",
        nargs="?",
        help="Log file (default: logs/profiles/rat_staged/latest.log)"
    )

    ap.add_argument(
        "--only",
        choices=["send", "recv"],
        help="Show only send or recv"
    )

    ap.add_argument(
        "--sid",
        help="Filter by state ID"
    )

    ap.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI color"
    )

    args = ap.parse_args()

    if args.no_color:
        import builtins

        _print = builtins.print

        def print_nocolor(*a, **kw):
            text = " ".join(str(x) for x in a)
            text = re.sub(r'\033\[[0-9;]*m', '', text)
            _print(text, **kw)

        builtins.print = print_nocolor

    log_path = args.log

    if not log_path:
        default = Path("logs/profiles/rat_staged/latest.log")

        if default.exists():
            log_path = str(default)
        else:
            ap.error("No log file specified and default not found.")

    events = parse_log(log_path)

    if not events:
        print("No send/recv events found.")
        sys.exit(1)

    print_events(events, only=args.only, sid_filter=args.sid)
    print(f"Total: {len(events)} events")


if __name__ == "__main__":
    main()
