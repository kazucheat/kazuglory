#!/usr/bin/env python3

import os
import signal
import subprocess
import sys
import time

signal.signal(signal.SIGHUP, signal.SIG_IGN)

while True:
    print("Starting app.py...")

    process = subprocess.Popen(
        [sys.executable, "app.py"],
        stdin=subprocess.PIPE,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        text=True,
        preexec_fn=os.setsid,
    )

    process.stdin.write("3\n")
    process.stdin.flush()

    process.stdin.write("1000\n")
    process.stdin.flush()

    process.stdin.close()

    exit_code = process.wait()

    print(f"app.py exited with code {exit_code}. Restarting in 5 seconds...")
    time.sleep(5)