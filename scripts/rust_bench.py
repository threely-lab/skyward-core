#!/usr/bin/env python3
"""Measure single-connection Rust throughput on a Linux CI runner.

baseline: curl -> local origin (harness capacity)
proxy:    curl -> Rust mixed inbound -> local HTTP CONNECT node -> origin
tun:      curl -> real TUN -> Rust TCP stack -> same node -> same origin

All peers live on this machine. HTTP CONNECT is plaintext: these results are
neither encrypted-protocol performance nor public internet bandwidth. Warm-up
transfers are excluded; medians, CV and spread use all measured transfers.
"""

import argparse
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import shutil
import socket
import statistics
import struct
import subprocess
import tempfile
import time
import urllib.request

TUNSETIFF = 0x400454CA
IFF_TUN = 0x0001
IFF_NO_PI = 0x1000
DEVICE = "skyward-bench"
TUN_ADDRESS = "172.31.0.1/30"
CLIENT_ROUTE = "198.18.0.0/16"
DNS_ADDRESS = "198.18.0.2"
HOST = "bench.invalid"
LOCAL_HTTP = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def get_json(url):
    with LOCAL_HTTP.open(url, timeout=2) as response:
        return json.load(response)


def wait_ready(check, process):
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f"process exited during startup: {process.args}")
        try:
            return check()
        except (OSError, ValueError):
            time.sleep(0.1)
    raise RuntimeError(f"process did not become ready: {process.args}")


def fake_ip():
    # Exercise the production DNS path: unknown literals in the fake-IP pool
    # are deliberately refused by the core. No benchmark-only mapping exists.
    query_id = os.urandom(2)
    question = b"".join(bytes([len(label)]) + label.encode() for label in HOST.split("."))
    query = query_id + struct.pack("!5H", 0x0100, 1, 0, 0, 0) + question + b"\0\0\1\0\1"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as dns:
        dns.settimeout(2)
        dns.connect((DNS_ADDRESS, 53))
        dns.send(query)
        answer = dns.recv(4096)
    if answer[:2] != query_id or len(answer) < 16:
        raise ValueError("invalid TUN DNS reply")
    flags, _, records, _, _ = struct.unpack("!5H", answer[2:12])
    if flags & 0x800F != 0x8000 or records != 1 or answer[-6:-4] != b"\0\4":
        raise ValueError("TUN DNS reply did not contain one IPv4 answer")
    address = socket.inet_ntoa(answer[-4:])
    if ipaddress.ip_address(address) not in ipaddress.ip_network(CLIENT_ROUTE):
        raise ValueError(f"DNS did not allocate a fake IP: {address}")
    return address


def transfer(url, proxy_args, expected_bytes, env):
    output = subprocess.check_output(
        ["curl", "--silent", "--show-error", "--fail", "--http1.1",
         "--output", os.devnull, "--write-out", "%{json}",
         "--connect-timeout", "10", "--max-time", "600",
         "--speed-limit", "1", "--speed-time", "30", *proxy_args, url],
        text=True, env=env,
    )
    result = json.loads(output)
    if result["http_code"] != 200 or result["size_download"] != expected_bytes:
        raise RuntimeError(f"incomplete download: {result}")
    seconds = result["time_total"]
    if seconds <= 0:
        raise RuntimeError("invalid transfer duration")
    return expected_bytes / 1048576 / seconds, seconds


def report(values):
    median = statistics.median(values)
    mean = statistics.fmean(values)
    stdev = statistics.stdev(values) if len(values) > 1 else 0.0
    cv = stdev / mean * 100
    low, high = min(values), max(values)
    spread = (high / low - 1) * 100
    # A single sample cannot establish stability, even though its SD is zero.
    stable = len(values) >= 3 and cv <= 5 and spread <= 10
    print(f"median: {median:.1f} MiB/s", flush=True)
    print(f"mean:   {mean:.1f} MiB/s")
    print(f"stdev:  {stdev:.1f} MiB/s (cv {cv:.1f}%)")
    print(f"min:    {low:.1f} MiB/s")
    print(f"max:    {high:.1f} MiB/s")
    print(f"spread: {spread:.1f}% (max/min - 1)")
    print(f"gbit_s: {median * 8 * 1048576 / 1e9:.3f}")
    print("stable: " + ("yes" if stable else "no"), flush=True)
    return {
        "median_mib_s": median, "gbit_s": median * 8 * 1048576 / 1e9,
        "cv_percent": cv, "spread_percent": spread, "stable": stable,
        "samples_mib_s": values,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core", required=True, help="Rust core binary from CI")
    parser.add_argument("--peer", required=True, help="benchmark_peer example binary")
    parser.add_argument("--mode", choices=("baseline", "proxy", "tun"), default="proxy")
    parser.add_argument("--size", type=int, default=512, help="payload size in MiB")
    parser.add_argument("--runs", type=int, default=9, help="measured transfers")
    parser.add_argument("--warmup", type=int, default=1, help="unmeasured transfers")
    parser.add_argument("--output", type=Path, required=True, help="result JSON and log prefix")
    args = parser.parse_args()
    if args.size < 1 or args.runs < 1 or args.warmup < 0:
        parser.error("size and runs must be positive; warmup may be zero")

    args.output.parent.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="skyward-rust-bench-"))
    # An inherited NO_PROXY can silently bypass an explicit proxy. Force the
    # intended route on every curl call and never use environment proxies.
    env = {key: value for key, value in os.environ.items() if not key.lower().endswith("_proxy")}
    tun_fd = None
    route_added = False
    processes = []
    logs = []
    try:
        ready = work / "peer.json"
        peer_log = args.output.with_suffix(".peer.log").open("wb")
        logs.append(peer_log)
        peer = subprocess.Popen(
            [args.peer, str(args.size), str(ready)], stdout=peer_log, stderr=subprocess.STDOUT,
            env=env,
        )
        processes.append(peer)
        ports = wait_ready(lambda: json.loads(ready.read_text()), peer)
        origin = f"http://127.0.0.1:{ports['origin_port']}"
        wait_ready(lambda: get_json(origin + "/stats"), peer)

        controller = None
        url = origin + "/payload.bin"
        proxy_args = ["--proxy", "", "--noproxy", "*"]
        if args.mode != "baseline":
            mixed_port, controller_port = free_port(), free_port()
            controller = f"http://127.0.0.1:{controller_port}"
            config = work / "config.yaml"
            config.write_text(
                f"mixed-port: {mixed_port}\n"
                f"external-controller: 127.0.0.1:{controller_port}\n"
                "mode: rule\nlog-level: warning\n"
                "proxies:\n"
                "  - name: local\n    type: http\n    server: 127.0.0.1\n"
                f"    port: {ports['node_port']}\n"
                "rules:\n  - MATCH,local\ndns:\n  enable: false\n",
                encoding="utf-8",
            )
            command = [args.core, "-c", str(config), "-d", str(work)]
            pass_fds = ()
            if args.mode == "tun":
                tun_fd = os.open("/dev/net/tun", os.O_RDWR)
                name = struct.pack("16sh", DEVICE.encode(), IFF_TUN | IFF_NO_PI)
                fcntl.ioctl(tun_fd, TUNSETIFF, name)
                subprocess.run(["ip", "addr", "add", TUN_ADDRESS, "dev", DEVICE], check=True)
                subprocess.run(["ip", "link", "set", "dev", DEVICE, "mtu", "1500", "up"], check=True)
                subprocess.run(["ip", "route", "add", CLIENT_ROUTE, "dev", DEVICE], check=True)
                route_added = True
                command += ["--bench-tun-fd", str(tun_fd)]
                pass_fds = (tun_fd,)

            core_log = args.output.with_suffix(".core.log").open("wb")
            logs.append(core_log)
            core = subprocess.Popen(
                command, stdout=core_log, stderr=subprocess.STDOUT,
                pass_fds=pass_fds, env=dict(env, RUST_LOG="warn"),
            )
            processes.append(core)
            wait_ready(lambda: get_json(controller + "/version"), core)
            url = f"http://{HOST}:{ports['origin_port']}/payload.bin"
            if args.mode == "tun":
                address = wait_ready(fake_ip, core)
                print(f"TUN DNS allocated {HOST} -> {address}", flush=True)
                proxy_args += ["--resolve", f"{HOST}:{ports['origin_port']}:{address}"]
            else:
                proxy_args = ["--proxy", f"http://127.0.0.1:{mixed_port}", "--noproxy", ""]

        expected_bytes = args.size * 1024 * 1024
        print(f"mode={args.mode} size={args.size}MiB runs={args.runs} warmup={args.warmup}", flush=True)
        print("protocol=HTTP CONNECT (plaintext); single connection; MTU=1500 for TUN", flush=True)
        speeds = []
        for index in range(args.runs + args.warmup):
            node_before = get_json(origin + "/stats")["node_connections"]
            down_before = get_json(controller + "/traffic")["down"] if controller else 0
            speed, seconds = transfer(url, proxy_args, expected_bytes, env)
            node_after = get_json(origin + "/stats")["node_connections"]
            if controller:
                down_after = get_json(controller + "/traffic")["down"]
                if node_after != node_before + 1 or down_after - down_before < expected_bytes:
                    raise RuntimeError("download bypassed the local node or core traffic counters")
            elif node_after != node_before:
                raise RuntimeError("baseline unexpectedly passed through the proxy node")
            label = f"warmup {index + 1}" if index < args.warmup else f"run {index - args.warmup + 1}"
            print(f"{label}: {speed:.1f} MiB/s ({expected_bytes} bytes in {seconds:.3f}s; path verified)", flush=True)
            if index >= args.warmup:
                speeds.append(speed)
        result = report(speeds)
        result.update(mode=args.mode, size_mib=args.size, runs=args.runs, warmup=args.warmup,
                      protocol="http-connect-plaintext", path_verified=True,
                      payload_bytes_per_transfer=expected_bytes)
        args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    finally:
        for process in reversed(processes):
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=10)
        if route_added:
            subprocess.run(
                ["ip", "route", "del", CLIENT_ROUTE, "dev", DEVICE],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
        if tun_fd is not None:
            os.close(tun_fd)
        for log in logs:
            log.close()
        shutil.rmtree(work)


if __name__ == "__main__":
    main()
