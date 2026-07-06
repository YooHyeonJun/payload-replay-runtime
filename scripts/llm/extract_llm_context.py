#!/usr/bin/env python3
"""
Extract a compact JSON context for LLM-assisted hotspot triage.

This script does not call any LLM API. It reduces noisy S2E/c2trace logs into
packet summaries, origin/taint evidence, branch/fork evidence, and hotspot
candidates that are small enough to pass to an external LLM prompt.
"""

from __future__ import annotations

import argparse
import json
import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any


PROJECT = Path(__file__).resolve().parents[2]
ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
KV_RE = re.compile(r"(\w+)=(\S*)")
STATE_RE = re.compile(r"\[State\s+(\d+)\]")
HSBRANCH_RE = re.compile(r"\[hsbranch\]\s+(.*)")


NETWORK_APIS = {
    "recv",
    "WSARecv",
    "recvfrom",
    "InternetReadFile",
    "WinHttpReadData",
    "send",
    "send_mem",
    "WSASend",
    "sendto",
    "InternetWriteFile",
}
ACTION_APIS = {
    "CreateFileA",
    "CreateFileW",
    "ReadFile",
    "WriteFile",
    "CreateProcessA",
    "CreateProcessW",
    "CreateThread",
    "CreateRemoteThread",
    "ShellExecuteA",
    "ShellExecuteW",
    "OpenProcess",
    "VirtualAllocEx",
    "WriteProcessMemory",
}
CRYPTO_APIS = {
    "CryptAcquireContextA",
    "CryptAcquireContextW",
    "CryptGenKey",
    "CryptImportKey",
    "CryptCreateHash",
    "CryptHashData",
    "CryptDeriveKey",
    "CryptEncrypt",
    "CryptDecrypt",
    "CryptProtectData",
    "CryptUnprotectData",
    "BCryptOpenAlgorithmProvider",
    "BCryptGenerateSymmetricKey",
    "BCryptImportKey",
    "BCryptCreateHash",
    "BCryptHashData",
    "BCryptFinishHash",
    "BCryptEncrypt",
    "BCryptDecrypt",
    "NCryptEncrypt",
    "NCryptDecrypt",
    "NCryptImportKey",
    "SystemFunction032",
    "SystemFunction033",
}
HOTSPOT_APIS = {
    "dispatcher_cmd",
    "deep_enter",
    "parser_gate",
    "parser_gate_def",
    "gate_force",
    "ctx_force",
    "api_symbolic",
    "payload_extract",
}


def clean_line(line: str) -> str:
    return ANSI_RE.sub("", line.rstrip("\n"))


def parse_kv(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    counts: dict[str, int] = defaultdict(int)
    for m in KV_RE.finditer(text):
        key = m.group(1)
        value = m.group(2)
        counts[key] += 1
        if key not in out:
            out[key] = value
        else:
            out[f"{key}_{counts[key]}"] = value
    return out


def norm_hex_field(value: str | None, max_bytes: int = 32) -> str:
    if not value:
        return ""
    parts = re.split(r"\\s|\s+|,", value.strip())
    out: list[str] = []
    for p in parts:
        if not p:
            continue
        if p == "??":
            out.append("??")
            continue
        p = p.removeprefix("0x").removeprefix("0X")
        if len(p) == 1:
            p = "0" + p
        out.append(p.upper())
        if len(out) >= max_bytes:
            break
    return " ".join(out)


def parse_int(value: str | None, default: int = 0) -> int:
    if not value:
        return default
    try:
        return int(value, 0)
    except ValueError:
        return default


def compact_event(fields: dict[str, str], line_no: int, keep: list[str]) -> dict[str, Any]:
    out: dict[str, Any] = {"line": line_no}
    for k in keep:
        if k in fields and fields[k] != "":
            out[k] = fields[k]
    for hex_key in ("head", "hex", "pre_hex", "post_hex", "lhs_head", "rhs_head", "origin_head"):
        if hex_key in out:
            out[hex_key] = norm_hex_field(str(out[hex_key]))
    return out


def packet_from_event(fields: dict[str, str], line_no: int) -> dict[str, Any] | None:
    api = fields.get("api", "")
    kind = fields.get("kind", "")
    phase = fields.get("phase", "")

    if kind == "net_read":
        n = parse_int(fields.get("n"))
        head = norm_hex_field(fields.get("head"))
        return {
            "line": line_no,
            "dir": "recv",
            "api": api,
            "seq": parse_int(fields.get("seq")),
            "pkt_kind": fields.get("kind_2") or fields.get("tag") or fields.get("kind"),
            "n": n,
            "req": parse_int(fields.get("req")),
            "sock": fields.get("sock", ""),
            "retaddr": fields.get("retaddr", ""),
            "module": fields.get("module", ""),
            "head": head,
            "sym_mode": fields.get("sym_mode", ""),
            "sym_mask": fields.get("sym_mask", ""),
            "sym_chunk_idx": fields.get("sym_chunk_idx", ""),
            "sym_chunk_size": fields.get("sym_chunk_size", ""),
        }

    if api == "send_mem" and phase == "pre_dump":
        hex_raw = fields.get("hex") or fields.get("head")
        return {
            "line": line_no,
            "dir": "send",
            "api": "send",
            "n": parse_int(fields.get("n")),
            "dump_n": parse_int(fields.get("dump_n")),
            "sock": fields.get("sock", ""),
            "retaddr": fields.get("retaddr", ""),
            "module": fields.get("module", ""),
            "head": norm_hex_field(hex_raw),
            "trunc": parse_int(fields.get("trunc")),
        }

    return None


def summarize_packet(packet: dict[str, Any]) -> None:
    raw_head = packet.get("head", "")
    parts = [p for p in str(raw_head).split() if p]
    if not parts:
        return
    if packet.get("dir") == "send" and len(parts) >= 5:
        packet["cmd_preview"] = "0x" + parts[4].lower()
        if len(parts) >= 4 and all(p != "??" for p in parts[:4]):
            try:
                length = int.from_bytes(bytes(int(p, 16) for p in parts[:4]), "little")
                packet["wire_len_preview"] = length
            except ValueError:
                pass
    elif packet.get("dir") == "recv":
        if packet.get("n") == 4 and len(parts) >= 4 and all(p != "??" for p in parts[:4]):
            try:
                packet["len_hdr_preview"] = int.from_bytes(bytes(int(p, 16) for p in parts[:4]), "little")
            except ValueError:
                pass
        else:
            packet["cmd_preview"] = "0x" + parts[0].lower()


def candidate_key(fields: dict[str, str]) -> tuple[str, str, str]:
    module = fields.get("module") or "unknown"
    rva = fields.get("off") or fields.get("pc_off") or fields.get("caller", "")
    cand_type = classify_candidate(fields)
    return module, rva or "unknown", cand_type


def classify_candidate(fields: dict[str, str]) -> str:
    api = fields.get("api", "")
    kind = fields.get("kind", "")
    if api == "dispatcher_cmd":
        return "dispatcher"
    if api == "deep_enter":
        fn = fields.get("fn", "")
        if fn and ("404150" in fn or "405d80" in fn):
            return "command_handler"
        return "deep_state"
    if api in {"parser_gate", "parser_gate_def", "gate_force", "ctx_force"}:
        return "gate_or_trigger"
    if api in CRYPTO_APIS:
        return "decoder_or_crypto"
    if api in ACTION_APIS:
        return "command_behavior"
    if kind in {"origin_compare", "branch_cmp"}:
        return "recv_derived_compare"
    if kind in {"branch_symbolic", "branch_window"}:
        return "branch_probe"
    return "hotspot"


def add_candidate(
    candidates: dict[tuple[str, str, str], dict[str, Any]],
    fields: dict[str, str],
    line_no: int,
    reason: str,
    evidence: dict[str, Any],
) -> None:
    key = candidate_key(fields)
    module, rva, cand_type = key
    item = candidates.get(key)
    if item is None:
        item = {
            "module": module,
            "rva": rva,
            "candidate_type": cand_type,
            "score": 0,
            "lines": [],
            "evidence": [],
            "suggested_symbolic_target": suggest_symbolic_target(cand_type),
        }
        candidates[key] = item
    item["score"] += score_reason(reason, fields)
    if len(item["lines"]) < 12:
        item["lines"].append(line_no)
    if len(item["evidence"]) < 12:
        ev = {"reason": reason, "line": line_no}
        ev.update(evidence)
        item["evidence"].append(ev)


def suggest_symbolic_target(candidate_type: str) -> str:
    if candidate_type == "dispatcher":
        return "recv_cmd_byte_or_derived_stack_byte"
    if candidate_type in {"gate_or_trigger", "recv_derived_compare"}:
        return "recv_buffer_field_or_parser_gate_value"
    if candidate_type == "decoder_or_crypto":
        return "recv_payload_or_crypto_input_buffer"
    if candidate_type == "command_handler":
        return "command_byte_and_handler_payload"
    return "recv_buffer"


def score_reason(reason: str, fields: dict[str, str]) -> int:
    api = fields.get("api", "")
    if api == "dispatcher_cmd":
        return 30
    if api == "deep_enter":
        return 20
    if reason in {"origin_compare", "branch_cmp"}:
        return 18
    if api in ACTION_APIS:
        return 14
    if api in CRYPTO_APIS:
        return 14
    if api in {"parser_gate", "gate_force", "ctx_force"}:
        return 12
    if reason == "fork":
        return 10
    return 5


def parse_log(path: Path, args: argparse.Namespace) -> dict[str, Any]:
    summary: dict[str, Any] = {
        "log": str(path),
        "total_lines": 0,
        "c2trace_lines": 0,
        "states": set(),
        "api_counts": Counter(),
        "kind_counts": Counter(),
        "fork_count": 0,
        "symbolic_event_count": 0,
        "deep_enter_count": 0,
        "dispatcher_apply_count": 0,
    }
    packets: list[dict[str, Any]] = []
    taint_origin: list[dict[str, Any]] = []
    forks: list[dict[str, Any]] = []
    timeline: list[dict[str, Any]] = []
    candidates: dict[tuple[str, str, str], dict[str, Any]] = {}

    with path.open("r", encoding="utf-8", errors="replace") as f:
        for line_no, raw in enumerate(f, 1):
            summary["total_lines"] = line_no
            line = clean_line(raw)

            state_m = STATE_RE.search(line)
            if state_m:
                summary["states"].add(state_m.group(1))

            hs = HSBRANCH_RE.search(line)
            if hs:
                fields = parse_kv(hs.group(1))
                if fields.get("kind") in {"fork", "fork_decide", "post_branch"}:
                    summary["fork_count"] += 1 if fields.get("kind") == "fork" else 0
                    ev = compact_event(fields, line_no, ["kind", "sid", "tracked", "allow", "pc", "children", "child_ids", "cond", "outcome"])
                    if len(forks) < args.max_forks:
                        forks.append(ev)
                    add_candidate(
                        candidates,
                        {"module": "target.exe", "off": fields.get("pc", ""), "kind": "branch_symbolic"},
                        line_no,
                        "fork",
                        ev,
                    )
                continue

            if "[c2trace]" not in line:
                continue

            summary["c2trace_lines"] += 1
            payload = line.split("[c2trace]", 1)[1].strip()
            fields = parse_kv(payload)
            api = fields.get("api", "")
            kind = fields.get("kind", "")
            phase = fields.get("phase", "")
            if api:
                summary["api_counts"][api] += 1
            if kind:
                summary["kind_counts"][kind] += 1
            if "sym" in payload or api in {"dispatcher_cmd", "api_symbolic"}:
                summary["symbolic_event_count"] += 1
            if api == "deep_enter":
                summary["deep_enter_count"] += 1
            if api == "dispatcher_cmd" and phase == "apply":
                summary["dispatcher_apply_count"] += 1

            packet = packet_from_event(fields, line_no)
            if packet:
                summarize_packet(packet)
                if len(packets) < args.max_packets:
                    packets.append(packet)

            if kind in {"origin_copy", "origin_compare"}:
                ev = compact_event(
                    fields,
                    line_no,
                    [
                        "kind",
                        "api",
                        "module",
                        "caller",
                        "retaddr",
                        "src",
                        "dst",
                        "n",
                        "origin_id",
                        "parent_id",
                        "recv_seq",
                        "origin_kind",
                        "origin_side",
                        "origin_changed",
                        "lhs_recv_overlap",
                        "rhs_recv_overlap",
                        "taint_offsets",
                        "lhs_head",
                        "rhs_head",
                        "origin_head",
                    ],
                )
                if len(taint_origin) < args.max_taint:
                    taint_origin.append(ev)
                add_candidate(candidates, fields, line_no, kind, ev)

            if kind in {"branch_cmp", "branch_symbolic"}:
                ev = compact_event(
                    fields,
                    line_no,
                    ["kind", "module", "caller", "pc", "off", "lhs", "rhs", "recv_seq", "reason", "taint_offsets"],
                )
                add_candidate(candidates, fields, line_no, kind, ev)

            if api in HOTSPOT_APIS or api in ACTION_APIS or api in CRYPTO_APIS:
                ev = compact_event(
                    fields,
                    line_no,
                    [
                        "kind",
                        "api",
                        "phase",
                        "module",
                        "caller",
                        "retaddr",
                        "pc",
                        "off",
                        "fn",
                        "hit",
                        "call",
                        "cmd_addr",
                        "stack_off",
                        "n",
                        "recv_seq",
                        "recv_fd",
                        "gate",
                        "ctx_addr",
                        "forced_fd",
                        "source",
                        "name",
                        "handle",
                        "req",
                        "head",
                    ],
                )
                add_candidate(candidates, fields, line_no, api or kind, ev)

            if should_keep_timeline(fields):
                ev = compact_event(
                    fields,
                    line_no,
                    ["kind", "api", "phase", "module", "caller", "retaddr", "pc", "off", "fn", "n", "seq", "sock", "head", "sym_mode"],
                )
                if len(timeline) < args.max_timeline:
                    timeline.append(ev)

    candidate_list = sorted(
        candidates.values(),
        key=lambda item: (-int(item["score"]), str(item["module"]), str(item["rva"])),
    )[: args.max_hotspots]

    return {
        "schema": "s2e_llm_context.v1",
        "source": {
            "project": str(PROJECT),
            "log": str(path),
        },
        "summary": {
            "total_lines": summary["total_lines"],
            "c2trace_lines": summary["c2trace_lines"],
            "state_count": len(summary["states"]),
            "states": sorted(summary["states"], key=lambda x: int(x))[: args.max_states],
            "fork_count": summary["fork_count"],
            "symbolic_event_count": summary["symbolic_event_count"],
            "deep_enter_count": summary["deep_enter_count"],
            "dispatcher_apply_count": summary["dispatcher_apply_count"],
            "top_apis": summary["api_counts"].most_common(args.top_counts),
            "top_kinds": summary["kind_counts"].most_common(args.top_counts),
        },
        "packets": packets,
        "taint_origin": taint_origin,
        "forks": forks,
        "hotspot_candidates": candidate_list,
        "timeline": timeline,
        "llm_task_hint": {
            "goal": "Rank likely C2 dispatcher, decoder/decryptor, command handler, and trigger-check hotspots.",
            "required_output_fields": [
                "candidate_type",
                "module",
                "rva",
                "confidence",
                "evidence",
                "suggested_symbolic_target",
            ],
            "caution": "Treat LLM output as ranking only; final decisions require trace/probe evidence.",
        },
    }


def should_keep_timeline(fields: dict[str, str]) -> bool:
    api = fields.get("api", "")
    kind = fields.get("kind", "")
    phase = fields.get("phase", "")
    if kind in {"net_read", "first_recv_9b", "first_send_99", "origin_copy", "origin_compare", "branch_cmp", "branch_symbolic"}:
        return True
    if api in NETWORK_APIS | ACTION_APIS | CRYPTO_APIS | HOTSPOT_APIS:
        if phase == "call" and api not in ACTION_APIS | CRYPTO_APIS:
            return False
        return True
    return False


def resolve_log_path(arg: str | None) -> Path:
    if arg:
        return Path(arg)
    return PROJECT / "logs" / "profiles" / "rat_staged" / "latest.log"


def main() -> int:
    ap = argparse.ArgumentParser(description="Extract compact LLM context from S2E c2trace logs")
    ap.add_argument("log", nargs="?", help="Input log path (default: rat_staged latest.log)")
    ap.add_argument("--out", help="Write JSON to path instead of stdout")
    ap.add_argument("--max-packets", type=int, default=40)
    ap.add_argument("--max-taint", type=int, default=80)
    ap.add_argument("--max-forks", type=int, default=40)
    ap.add_argument("--max-hotspots", type=int, default=40)
    ap.add_argument("--max-timeline", type=int, default=120)
    ap.add_argument("--max-states", type=int, default=64)
    ap.add_argument("--top-counts", type=int, default=20)
    ap.add_argument("--pretty", action="store_true", help="Pretty-print JSON")
    args = ap.parse_args()

    log_path = resolve_log_path(args.log)
    if not log_path.exists():
        raise SystemExit(f"log not found: {log_path}")

    data = parse_log(log_path, args)
    text = json.dumps(data, ensure_ascii=False, indent=2 if args.pretty else None)

    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text + "\n", encoding="utf-8")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
