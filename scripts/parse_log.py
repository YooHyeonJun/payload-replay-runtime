#!/usr/bin/env python3
"""
parse_log.py — Summarize c2trace log files into readable output.

Extracts key events: recv/send, anti-debug, crashes, process lifecycle.
Strips the noise (LII_DIAG, translate_miss, etc.)

Usage:
    python3 parse_log.py [log_file]
    python3 parse_log.py                     # uses logs/.../latest.log
    python3 parse_log.py --s2e-out s2e-out-5 # extracts events from info.txt too
"""

import sys
import re
import os
import argparse

PROJECT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# ---------------------------------------------------------------------------
# Which c2trace kinds to show
# ---------------------------------------------------------------------------
SHOW_KINDS = {
    'net_read', 'first_recv_9b', 'handshake_window_begin',
    'interesting_api', 'branch_symbolic',
}

# interesting_api: which api= values to show
SHOW_APIS = {
    'recv', 'wsarecv', 'recvfrom', 'send', 'wsasend',
    'connect', 'gethostbyname',
    'ntqueryinformationprocess', 'createprocessa', 'createprocessw',
    'virtualalloc', 'virtualprotect',
    'target_entry',
    # deep verify hooks
    'hook_enter_sub_404150', 'hook_enter_case_9b',
    'hook_enter_sub_405d80', 'hook_enter_sub_401000',
}

# phases to skip for cleaner output
SKIP_PHASES = {
    'call',           # only show ret/forced/bypassed
}

# ---------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------

def parse_c2trace(line):
    """Return dict of key=value pairs from a c2trace line, or None."""
    if '[c2trace]' not in line:
        return None
    m = re.search(r'\[c2trace\]\s+(.*)', line)
    if not m:
        return None
    kv = {}
    for tok in re.finditer(r'(\w+)=(\S+)', m.group(1)):
        kv[tok.group(1)] = tok.group(2)
    return kv


def format_recv(kv):
    head = kv.get('head', '').replace('\\s', ' ')
    sym = kv.get('sym_mask', '')
    sym_str = f'  sym=[{sym}]' if sym else ''
    return (f"  RECV  seq={kv.get('seq','?'):>6}  n={kv.get('n','?'):>4}"
            f"  kind={kv.get('kind','?'):<14}  {head}{sym_str}")


def format_api(kv):
    api   = kv.get('api', '?')
    phase = kv.get('phase', '')
    extra_keys = ['name', 'ip', 'port', 'class', 'sock', 'dst',
                  'req', 'forced', 'len', 'head', 'patch_val', 'patch_ret',
                  'buf', 'n', 'hproc']
    parts = [f"{k}={kv[k]}" for k in extra_keys if k in kv]
    return f"  API   {api:<35} phase={phase:<20} {' '.join(parts)}"


def format_branch(kv):
    return (f"  BRANCH off={kv.get('off','?')}  phase={kv.get('phase','?')}"
            f"  rcx={kv.get('rcx','?')}  reason={kv.get('reason','')}")


def should_show(kv):
    kind = kv.get('kind', '')
    if kind not in SHOW_KINDS:
        return False
    if kind == 'interesting_api':
        api   = kv.get('api', '').lower()
        phase = kv.get('phase', '').lower()
        if api not in SHOW_APIS:
            return False
        if phase in SKIP_PHASES:
            return False
    return True


def format_entry(kv):
    kind = kv.get('kind', '')
    if kind == 'net_read':
        return format_recv(kv)
    if kind == 'interesting_api':
        return format_api(kv)
    if kind in ('first_recv_9b', 'handshake_window_begin'):
        head = kv.get('head', '').replace('\\s', ' ')
        return f"  {kind.upper():<30}  head={head}  seq={kv.get('seq','?')}"
    if kind == 'branch_symbolic':
        return format_branch(kv)
    return f"  {kind}  {kv}"


# ---------------------------------------------------------------------------
# Crash / process events from debug.txt / info.txt
# ---------------------------------------------------------------------------

CRASH_RE = re.compile(
    r'(\d+)\s+\[State\s+\d+\].*?'
    r'(EXCEPTION_DEBUG_EVENT|Program.*?crashed|WerFault|caught process (creation|termination))',
    re.IGNORECASE
)

def scan_s2e_events(path):
    """Return notable lines from debug.txt or info.txt."""
    events = []
    if not os.path.exists(path):
        return events
    with open(path, errors='replace') as fh:
        for line in fh:
            line = line.rstrip()
            if any(k in line for k in [
                'EXCEPTION_DEBUG_EVENT', 'crashed', 'WerFault',
                'NtQueryInformationProcess',
                'code: 0x',
                'caught process creation', 'caught process termination',
                'silently concretizing',
                'trackedSymbols',
            ]):
                events.append(line)
    return events


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser(description='Summarize c2trace log')
    ap.add_argument('log', nargs='?', default=None, help='Log file path')
    ap.add_argument('--s2e-out', default=None,
                    help='s2e-out-* dir (adds crash/exception info)')
    ap.add_argument('--no-recv', action='store_true',
                    help='Hide net_read lines')
    ap.add_argument('--recv-every', type=int, default=0,
                    help='Show only every Nth recv (0=all)')
    args = ap.parse_args()

    # Resolve log path
    if args.log:
        log_path = args.log
    else:
        log_path = os.path.join(
            PROJECT, 'logs', 'profiles', 'rat_staged', 'latest.log')

    if not os.path.exists(log_path):
        print(f'ERROR: log not found: {log_path}', file=sys.stderr)
        sys.exit(1)

    print(f'[*] Log : {log_path}  ({os.path.getsize(log_path)//1024} KB)')

    # Optionally scan s2e-out for crash info
    s2e_out = args.s2e_out
    if s2e_out is None:
        last = os.path.join(PROJECT, 's2e-last')
        if os.path.islink(last):
            s2e_out = os.path.realpath(last)
    if s2e_out:
        for fname in ('debug.txt', 'warnings.txt'):
            fpath = os.path.join(s2e_out, fname)
            events = scan_s2e_events(fpath)
            if events:
                print(f'\n[*] Notable lines from {fname}:')
                for e in events:
                    print(f'    {e}')

    # Parse c2trace log
    print(f'\n[*] c2trace events:\n')
    recv_count = 0
    shown = 0
    with open(log_path, errors='replace') as fh:
        for line in fh:
            kv = parse_c2trace(line)
            if kv is None:
                continue
            if not should_show(kv):
                continue
            # recv throttle
            if kv.get('kind') == 'net_read':
                if args.no_recv:
                    continue
                recv_count += 1
                if args.recv_every > 0 and recv_count % args.recv_every != 0:
                    continue
            print(format_entry(kv))
            shown += 1

    print(f'\n[*] {shown} events shown  (recv total: {recv_count})')
    if recv_count > 1000:
        print(f'    Tip: use --recv-every 1000 to sample 1-in-1000 recvs')


if __name__ == '__main__':
    main()
