#!/usr/bin/env python3
"""The table of where a sign-in's time went, from signin_bench.sh traces.

    summarize.py DIR [PROFILE...]

Per profile: the median and 95th percentile of each part, in ms. Agent
parts are the time between its consecutive progress lines; inside the
signing rounds, "rounds: waiting" is time the agent spent waiting for the
relay (its `wait` to `mail` lines) and "rounds: computing" the rest. The
cosigner's lines (same clock) say how much of that wait was the cosigner
working.
"""
import glob, os, statistics, sys

PARTS = [
    ("process start", "spawn", "start"),
    ("read request and PIN", "start", "pin"),
    ("unlock (Argon2id, profiles)", "pin", "unlocked"),
    ("settle kept files", "unlocked", "settled"),
    ("load share", "settled", "share"),
    ("verify log (relay, witnesses)", "share", "log"),
    ("sign the request (device key)", "log", "request"),
    ("relay session", "request", "relay-session"),
    ("mailbox position", "relay-session", "mailbox"),
    ("send invitation", "mailbox", "invite"),
    ("session context", "invite", "context"),
    ("round 1 (local)", "context", "round-1"),
    ("signing rounds", "round-1", "rounds-done"),
    ("save mailbox position", "rounds-done", "saved"),
    ("verify signature", "saved", "signed"),
    ("print and exit", "signed", "exit"),
]


def pct(xs, p):
    xs = sorted(xs)
    if not xs:
        return float("nan")
    k = (len(xs) - 1) * p
    lo, hi = int(k), min(int(k) + 1, len(xs) - 1)
    return xs[lo] + (xs[hi] - xs[lo]) * (k - lo)


def parse(path):
    agent, cos, marks = [], [], {}
    for line in open(path):
        f = line.split()
        if f[0] in ("spawn", "exit"):
            marks[f[0]] = int(f[1])
        elif f[0] == "agent":
            agent.append((f[2], int(f[3])))
        elif f[0] == "cosigner":
            cos.append((f[2], int(f[3])))
    return marks, agent, cos


def first(seq, name, after=None):
    for n, t in seq:
        if n == name and (after is None or t >= after):
            return t
    return None


def row(marks, agent, cos):
    t = dict(marks)
    for n, v in agent:
        t.setdefault(n, v)
    if "rounds-done" in t:
        t["rounds-done"] = max(v for n, v in agent if n == "rounds-done")
    out = {}
    for label, a, b in PARTS:
        if a in t and b in t:
            out[label] = t[b] - t[a]
    # Waiting inside the rounds.
    r0, r1 = t.get("round-1"), t.get("rounds-done")
    if r0 is not None and r1 is not None:
        waiting, w = 0, None
        for n, v in agent:
            if v < r0 or v > r1:
                continue
            if n == "wait":
                w = v
            elif n == "mail" and w is not None:
                waiting += v - w
                w = None
        out["  rounds: waiting for mail"] = waiting
        out["  rounds: computing"] = (r1 - r0) - waiting
    inv, ci = t.get("invite"), first(cos, "cos-invite")
    if inv is not None and ci is not None:
        out["  cosigner: invitation reached it"] = ci - inv
        cl, cp = first(cos, "cos-log"), first(cos, "cos-policy")
        if cl is not None:
            out["  cosigner: verify log"] = cl - ci
        if cp is not None and cl is not None:
            out["  cosigner: policy"] = cp - cl
        cr = [v for n, v in cos if n.startswith("round-")]
        cw = 0
        w = None
        for n, v in cos:
            if n == "wait":
                w = v
            elif n == "mail" and w is not None:
                cw += v - w
                w = None
        if cr and cp is not None:
            out["  cosigner: computing in rounds"] = (max(cr) - cp) - cw
    out["total"] = t["exit"] - t["spawn"]
    return out


def main():
    d = sys.argv[1]
    profiles = sys.argv[2:] or sorted({os.path.basename(p).rsplit("-", 1)[0] for p in glob.glob(f"{d}/*.trace")})
    rows = {p: [row(*parse(f)) for f in sorted(glob.glob(f"{d}/{p}-*.trace"))] for p in profiles}
    labels = []
    for p in profiles:
        for r in rows[p]:
            for k in r:
                if k not in labels:
                    labels.append(k)
    labels = [l for l in labels if l != "total"] + ["total"]
    print("| Part | " + " | ".join(f"{p} median | {p} p95" for p in profiles) + " |")
    print("|---|" + "---:|---:|" * len(profiles))
    for l in labels:
        cells = []
        for p in profiles:
            xs = [r[l] for r in rows[p] if l in r]
            cells += [f"{statistics.median(xs):.0f}" if xs else "", f"{pct(xs, 0.95):.0f}" if xs else ""]
        print(f"| {l} | " + " | ".join(cells) + " |")
    print()
    print("Runs: " + ", ".join(f"{p} {len(rows[p])}" for p in profiles))


main()
