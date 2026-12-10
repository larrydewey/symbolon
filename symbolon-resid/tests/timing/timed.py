#!/usr/bin/env python3
"""Runs a command with stdin from STDIN_TEXT and prints, on its own
standard error after the command's, `spawn MS` and `exit MS` on the
monotonic clock the agent's progress lines use (CLOCK_MONOTONIC).

    timed.py STDIN_TEXT CMD...
"""
import subprocess, sys, time
t0 = time.monotonic_ns() // 1000000
p = subprocess.run(sys.argv[2:], input=sys.argv[1].encode())
t1 = time.monotonic_ns() // 1000000
sys.stderr.write(f"spawn {t0}\nexit {t1}\n")
sys.exit(p.returncode)
