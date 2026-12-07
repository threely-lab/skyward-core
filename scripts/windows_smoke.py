import ctypes
from ctypes import wintypes
import http.server
import json
import msvcrt
import os
from pathlib import Path
import socket
import socketserver
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import uuid


class Origin(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"skyward-windows-rust-proxy-ok"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def read_exact(stream, count):
    result = bytearray()
    while len(result) < count:
        part = stream.read(count - len(result))
        if not part:
            raise EOFError("core closed the named pipe")
        result.extend(part)
    return bytes(result)


def read_socket(stream, count):
    result = bytearray()
    while len(result) < count:
        part = stream.recv(count - len(result))
        if not part:
            raise EOFError("proxy closed the connection")
        result.extend(part)
    return bytes(result)


def probe(port, origin_port, socks=False, host="127.0.0.1", direct=False):
    with socket.create_connection((host, port), timeout=10) as stream:
        if socks:
            stream.sendall(b"\x05\x01\x00")
            assert read_socket(stream, 2) == b"\x05\x00"
            stream.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01" + struct.pack("!H", origin_port))
            assert read_socket(stream, 10)[:2] == b"\x05\x00"
            target = "/smoke"
        elif not direct:
            target = f"http://127.0.0.1:{origin_port}/smoke"
        else:
            target = "/smoke"
        stream.sendall(f"GET {target} HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n".encode())
        response = bytearray()
        while True:
            chunk = stream.recv(4096)
            if not chunk:
                break
            response.extend(chunk)
        assert b"skyward-windows-rust-proxy-ok" in response, response


class Dns(socketserver.BaseRequestHandler):
    def handle(self):
        query, stream = self.request
        qtype = struct.unpack("!H", query[-4:-2])[0]
        answer = b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x01\x00\x04\x7f\x00\x00\x01"
        response = query[:2] + b"\x81\x80\x00\x01" + struct.pack("!H", int(qtype == 1)) + b"\x00\x00\x00\x00" + query[12:]
        stream.sendto(response + (answer if qtype == 1 else b""), self.client_address)


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        payload, stream = self.request
        stream.sendto(payload, self.client_address)


def tun_dns(ipv6=False, hostname="skyward.test"):
    name = b"".join(bytes([len(label)]) + label.encode() for label in hostname.split(".")) + b"\x00"
    query = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + name + b"\x00\x01\x00\x01"
    family = socket.AF_INET6 if ipv6 else socket.AF_INET
    server = "fdfe:dcba:9876::2" if ipv6 else "198.18.0.2"
    with socket.socket(family, socket.SOCK_DGRAM) as stream:
        stream.settimeout(10)
        stream.sendto(query, (server, 53))
        response = stream.recv(4096)
        assert response[:2] == query[:2] and response[6:8] == b"\x00\x01", response
        return socket.inet_ntoa(response[-4:])


def network_state(device=None):
    expression = "@(Get-DnsClientServerAddress | Where-Object { $_.InterfaceAlias -ne 'SkywardRustTunSmoke' } | Select-Object InterfaceIndex, AddressFamily, ServerAddresses) | ConvertTo-Json -Compress -Depth 4"
    if device:
        expression = "@(Get-NetAdapter -IncludeHidden | Where-Object Name -eq 'SkywardRustTunSmoke').Count"
    return subprocess.check_output(["powershell", "-NoProfile", "-NonInteractive", "-Command", expression], text=True).strip()


def assert_tun_removed():
    deadline = time.monotonic() + 15
    while network_state(device=True) != "0":
        if time.monotonic() > deadline:
            raise AssertionError("Wintun adapter survived stop or host disconnect")


def probe_tun(origin_port, echo_port):
    fake = tun_dns()
    assert fake.startswith("198.18."), fake
    assert tun_dns(ipv6=True) == fake
    probe(origin_port, origin_port, host=fake, direct=True)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as stream:
        stream.settimeout(10)
        stream.sendto(b"windows-wintun-udp-ok", (fake, echo_port))
        assert stream.recv(4096) == b"windows-wintun-udp-ok"


def probe_tun_internet():
    with socket.create_connection((tun_dns(hostname="example.com"), 443), timeout=20) as stream:
        with ssl.create_default_context().wrap_socket(stream, server_hostname="example.com") as secure:
            secure.sendall(b"GET / HTTP/1.0\r\nHost: example.com\r\n\r\n")
            response = bytearray()
            while True:
                chunk = secure.recv(4096)
                if not chunk:
                    break
                response.extend(chunk)
            assert b"Example Domain" in response, response[:1024]


def main():
    executable = str(Path(sys.argv[1]).resolve())
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateNamedPipeW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                                      wintypes.DWORD, wintypes.DWORD, wintypes.DWORD,
                                      wintypes.DWORD, ctypes.c_void_p]
    kernel.CreateNamedPipeW.restype = wintypes.HANDLE
    kernel.ConnectNamedPipe.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
    kernel.GetNamedPipeClientProcessId.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.ULONG)]
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    origin = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Origin)
    threading.Thread(target=origin.serve_forever, daemon=True).start()
    dns = socketserver.ThreadingUDPServer(("127.0.0.1", 0), Dns)
    echo = socketserver.ThreadingUDPServer(("127.0.0.1", 0), Echo)
    for server in (dns, echo):
        threading.Thread(target=server.serve_forever, daemon=True).start()
    original_dns = network_state()
    physical_dns = list(dict.fromkeys(server for adapter in json.loads(original_dns)
                                     for server in adapter["ServerAddresses"]
                                     if adapter["AddressFamily"] == 2 and not server.startswith("127.")))
    assert physical_dns, "runner has no physical IPv4 DNS server"
    events = []
    with tempfile.TemporaryDirectory(prefix="skyward-windows-rust-") as directory:
        profile = Path(directory, "profile.yaml")
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
        profile.write_text(json.dumps({"mixed-port": port, "mode": "rule",
                                      "proxy-groups": [{"name": "SMOKE", "type": "select",
                                                        "proxies": ["DIRECT", "REJECT"]}],
                                      "rules": ["MATCH,SMOKE"]}), encoding="utf-8")
        for iteration in range(2):
            address = rf"\\.\pipe\SkywardRustSmoke_{uuid.uuid4().hex}"
            handle = kernel.CreateNamedPipeW(address, 3, 0, 1, 65536, 65536, 5000, None)
            if handle == ctypes.c_void_p(-1).value:
                raise ctypes.WinError(ctypes.get_last_error())
            with open(Path(directory, f"core-{iteration}.log"), "wb") as log:
                core = subprocess.Popen([executable, address], stdout=log, stderr=log)
                watchdog = threading.Timer(360, core.kill)
                watchdog.start()
                try:
                    if not kernel.ConnectNamedPipe(handle, None) and ctypes.get_last_error() != 535:
                        raise ctypes.WinError(ctypes.get_last_error())
                    peer = wintypes.ULONG()
                    assert kernel.GetNamedPipeClientProcessId(handle, ctypes.byref(peer))
                    assert peer.value == core.pid, (peer.value, core.pid)
                    fd = msvcrt.open_osfhandle(handle, os.O_BINARY | os.O_RDWR)
                    handle = None
                    with os.fdopen(fd, "r+b", buffering=0) as pipe:
                        sequence = 0

                        def rpc(method, arguments=None):
                            nonlocal sequence
                            sequence += 1
                            call_id = str(sequence)
                            payload = json.dumps({"id": call_id, "method": method,
                                                  "arguments": arguments}).encode()
                            pipe.write(struct.pack("<I", len(payload)) + payload)
                            while True:
                                size = struct.unpack("<I", read_exact(pipe, 4))[0]
                                assert size <= 64 * 1024 * 1024
                                response = json.loads(read_exact(pipe, size))
                                if response.get("method") == "message":
                                    events.extend(response["arguments"])
                                    continue
                                assert response.get("id") == call_id, response
                                assert not response.get("error"), response
                                return response.get("result")

                        assert "Rust" in rpc("coreVersion")
                        assert rpc("initClash", {"home-dir": directory}) is True
                        rpc("startLog")
                        overlay = json.dumps({"mixed-port": port, "mode": "rule",
                                              "hosts": {"preserve.test": "127.0.0.1"},
                                              "dns": {"enable": False}})
                        assert rpc("setupConfig", {"base": {"path": str(profile), "overlay": overlay},
                                                   "selected-map": {"SMOKE": "DIRECT"}}) == ""
                        assert rpc("startListener") is True
                        probe(port, origin.server_port)
                        probe(port, origin.server_port, socks=True)
                        assert rpc("updateConfig", {"mode": "direct", "tun": {"enable": False}}) == ""
                        updated = rpc("getConfig", str(Path(directory, "config.yaml")))
                        assert updated["hosts"] == {"preserve.test": "127.0.0.1"}, updated
                        assert updated["dns"] == {"enable": False}, updated
                        probe(port, origin.server_port)
                        tun = {"enable": True, "device": "SkywardRustTunSmoke", "mtu": 1400,
                               "route-address": ["198.18.0.0/16", "fdfe:dcba:9876::/64"],
                               "route-exclude-address": ["198.18.200.0/24"]}
                        assert rpc("updateConfig", {"ipv6": True, "tun": tun,
                                                   "dns": {"enable": True, "nameserver": [f"127.0.0.1:{dns.server_address[1]}"]}}) == ""
                        probe_tun(origin.server_port, echo.server_address[1])
                        assert rpc("updateConfig", {"tun": {"enable": False}}) == ""
                        assert_tun_removed()
                        assert network_state() == original_dns, "physical adapter DNS changed"
                        assert rpc("updateConfig", {"tun": {"enable": True}}) == ""
                        updated = rpc("getConfig", str(Path(directory, "config.yaml")))
                        assert updated["tun"]["mtu"] == 1400 and updated["tun"]["route-address"] == tun["route-address"], updated
                        probe_tun(origin.server_port, echo.server_address[1])
                        assert rpc("updateConfig", {"mode": "rule"}) == ""
                        assert "SMOKE" in rpc("getProxies")["proxies"]
                        assert rpc("changeProxy", {"group-name": "SMOKE", "proxy-name": "REJECT"})["message"] == ""
                        try:
                            probe(origin.server_port, origin.server_port, host=tun_dns(), direct=True)
                        except (OSError, AssertionError):
                            pass
                        else:
                            raise AssertionError("TUN kept the previous direct engine after switching to rule mode")
                        assert rpc("changeProxy", {"group-name": "SMOKE", "proxy-name": "DIRECT"})["message"] == ""
                        probe_tun(origin.server_port, echo.server_address[1])
                        assert rpc("stopListener") is True
                        assert_tun_removed()
                        try:
                            socket.create_connection(("127.0.0.1", port), timeout=1).close()
                        except OSError:
                            pass
                        else:
                            raise AssertionError("listener stayed open after stop")
                        assert rpc("startListener") is True
                        probe_tun(origin.server_port, echo.server_address[1])
                        assert rpc("updateConfig", {"ipv6": False,
                                                   "tun": {"route-address": [], "route-exclude-address": []},
                                                   "dns": {"enable": True, "nameserver": physical_dns}}) == ""
                        probe_tun_internet()
                        if iteration == 0:
                            assert rpc("shutdown") is True
                            assert_tun_removed()
                    assert core.wait(timeout=10) == 0
                    assert_tun_removed()
                    assert network_state() == original_dns, "physical adapter DNS changed"
                except BaseException:
                    if core.poll() is None:
                        core.kill()
                    core.wait(timeout=10)
                    print(Path(directory, f"core-{iteration}.log").read_text(errors="replace"))
                    raise
                finally:
                    watchdog.cancel()
                    if handle is not None:
                        kernel.CloseHandle(handle)
        assert any(event.get("type") == "log" for event in events), events
    origin.shutdown()
    dns.shutdown()
    echo.shutdown()
    print("PASS: named-pipe PID, RPC, events, HTTP/SOCKS, real Wintun TCP/UDP, IPv4/IPv6 DNS, rule switches, full-route Internet TLS and protected DNS, toggles, stop/restart, host disconnect and DNS preservation")


if __name__ == "__main__":
    main()
