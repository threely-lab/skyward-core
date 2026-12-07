import ctypes
from ctypes import wintypes
import http.server
import json
import msvcrt
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import threading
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


def probe(port, origin_port, socks=False):
    with socket.create_connection(("127.0.0.1", port), timeout=5) as stream:
        if socks:
            stream.sendall(b"\x05\x01\x00")
            assert read_socket(stream, 2) == b"\x05\x00"
            stream.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01" + struct.pack("!H", origin_port))
            assert read_socket(stream, 10)[:2] == b"\x05\x00"
            target = "/smoke"
        else:
            target = f"http://127.0.0.1:{origin_port}/smoke"
        stream.sendall(f"GET {target} HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n".encode())
        response = bytearray()
        while True:
            chunk = stream.recv(4096)
            if not chunk:
                break
            response.extend(chunk)
        assert b"skyward-windows-rust-proxy-ok" in response, response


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
                watchdog = threading.Timer(90, core.kill)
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
                        assert "system proxy only" in rpc("updateConfig", {"tun": {"enable": True}})
                        assert rpc("updateConfig", {"mode": "rule"}) == ""
                        assert "SMOKE" in rpc("getProxies")["proxies"]
                        assert rpc("stopListener") is True
                        try:
                            socket.create_connection(("127.0.0.1", port), timeout=1).close()
                        except OSError:
                            pass
                        else:
                            raise AssertionError("listener stayed open after stop")
                        if iteration == 0:
                            assert rpc("shutdown") is True
                    assert core.wait(timeout=10) == 0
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
    print("PASS: named-pipe peer PID, RPC, events, config updates, HTTP/SOCKS, stop, restart and host disconnect")


if __name__ == "__main__":
    main()
