#!/usr/bin/env python3
"""Measure what the Rust core costs, on one machine, without touching the network.

The client, the core and the target all live here, so the number is the core's
own capacity and nothing else. This is the same shape as the Go kernel's
``bench/tunnel_bench.sh`` and the number the Clash kernel publishes.

  --mode proxy  the client goes straight into the core's mixed inbound. This
                measures the relay path without a tunnel device.
  --mode tun    the client's packets go through the tunnel device, so the
                core's user-space TCP stack is measured too. Needs root: the
                device and its route belong to the system.

The first transfer warms caches and the congestion window and is printed but
excluded. The median of the remaining transfers is the verdict; cv and spread
are printed so a noisy runner cannot be mistaken for a result.
"""

import argparse
import fcntl
import functools
import http.server
import os
import shutil
import socket
import statistics
import struct
import subprocess
import tempfile
import threading
import time

TUNSETIFF = 0x400454CA
IFF_TUN = 0x0001
IFF_NO_PI = 0x1000
DEVICE = "skyward-bench"
TUN_ADDRESS = "172.31.0.1/30"
CLIENT_ROUTE = "198.18.0.0/16"
CLIENT_ADDRESS = "198.18.0.2"


class QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


def free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def report(values):
    median = statistics.median(values)
    mean = statistics.fmean(values)
    stdev = statistics.stdev(values) if len(values) > 1 else 0.0
    cv = stdev / mean * 100 if mean else 0.0
    low, high = min(values), max(values)
    spread = (high / low - 1) * 100 if low else 0.0
    print(f"median: {median:.1f} MiB/s")
    print(f"mean:   {mean:.1f} MiB/s")
    print(f"stdev:  {stdev:.1f} MiB/s (cv {cv:.1f}%)")
    print(f"min:    {low:.1f} MiB/s")
    print(f"max:    {high:.1f} MiB/s")
    print(f"spread: {spread:.1f}% (max/min - 1)")
    print(f"gbit_s: {median * 8 * 1048576 / 1e9:.2f}")
    print("stable: " + ("yes" if cv <= 5 and spread <= 10 else "no"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core", required=True, help="path to the Rust core binary")
    parser.add_argument("--mode", choices=("proxy", "tun"), default="proxy")
    parser.add_argument("--size", type=int, default=512, help="payload size in MiB")
    parser.add_argument("--runs", type=int, default=9, help="measured transfers")
    parser.add_argument("--warmup", type=int, default=1, help="unmeasured transfers first")
    args = parser.parse_args()
    if args.size < 1 or args.runs < 1 or args.warmup < 0:
        parser.error("size and runs must be positive; warmup may be zero")

    work = tempfile.mkdtemp(prefix="skyward-rust-bench-")
    tun_fd = None
    route_added = False
    core = None
    target = None
    log = None
    try:
        payload = os.path.join(work, "payload.bin")
        with open(payload, "wb") as stream:
            stream.truncate(args.size * 1024 * 1024)

        target_port, mixed_port = free_port(), free_port()
        config = os.path.join(work, "config.yaml")
        with open(config, "w", encoding="utf-8") as stream:
            stream.write(
                f"mixed-port: {mixed_port}\n"
                "mode: rule\n"
                "log-level: warning\n"
                "rules:\n"
                "  - MATCH,DIRECT\n"
                "dns:\n"
                "  enable: false\n"
            )

        handler = functools.partial(QuietHandler, directory=work)
        target = http.server.ThreadingHTTPServer(("127.0.0.1", target_port), handler)
        threading.Thread(target=target.serve_forever, daemon=True).start()
        subprocess.run(
            ["curl", "--silent", "--fail", "--max-time", "10", "-o", os.devnull,
             f"http://127.0.0.1:{target_port}/payload.bin"],
            check=True,
        )

        command = [args.core, "-c", config, "-d", work]
        pass_fds = ()
        if args.mode == "tun":
            tun_fd = os.open("/dev/net/tun", os.O_RDWR)
            name = struct.pack("16sh", DEVICE.encode(), IFF_TUN | IFF_NO_PI)
            struct.unpack("16sh", fcntl.ioctl(tun_fd, TUNSETIFF, name))
            subprocess.run(["ip", "addr", "add", TUN_ADDRESS, "dev", DEVICE], check=True)
            subprocess.run(["ip", "link", "set", "dev", DEVICE, "up"], check=True)
            subprocess.run(["ip", "route", "add", CLIENT_ROUTE, "dev", DEVICE], check=True)
            route_added = True
            command += ["--bench-tun-fd", str(tun_fd)]
            pass_fds = (tun_fd,)
            url = f"http://{CLIENT_ADDRESS}:{target_port}/payload.bin"
            proxy_args = []
        else:
            url = f"http://127.0.0.1:{target_port}/payload.bin"
            proxy_args = ["--proxy", f"http://127.0.0.1:{mixed_port}"]

        log = open(os.path.join(work, "core.log"), "wb")
        core = subprocess.Popen(
            command, stdout=log, stderr=subprocess.STDOUT,
            pass_fds=pass_fds, env=dict(os.environ, RUST_LOG="warn"),
        )
        time.sleep(3)
        if core.poll() is not None:
            raise RuntimeError(f"the core exited during startup; log: {work}/core.log")

        print(f"mode={args.mode} size={args.size}MiB runs={args.runs} warmup={args.warmup}")
        speeds = []
        for index in range(1, args.runs + args.warmup + 1):
            output = subprocess.check_output(
                ["curl", "--silent", "--output", os.devnull,
                 "--write-out", "%{speed_download} %{time_total}", "--max-time", "600",
                 *proxy_args, url],
                text=True,
            )
            speed_mib = float(output.split()[0]) / 1048576
            label = "warmup" if index <= args.warmup else f"run {index - args.warmup}"
            print(f"{label}: {speed_mib:.1f} MiB/s")
            if index > args.warmup:
                speeds.append(speed_mib)
        report(speeds)
    finally:
        if core is not None and core.poll() is None:
            core.terminate()
            try:
                core.wait(timeout=10)
            except subprocess.TimeoutExpired:
                core.kill()
        if route_added:
            subprocess.run(
                ["ip", "route", "del", CLIENT_ROUTE, "dev", DEVICE],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
        if tun_fd is not None:
            os.close(tun_fd)
        if target is not None:
            target.shutdown()
        if log is not None:
            log.close()
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main()
