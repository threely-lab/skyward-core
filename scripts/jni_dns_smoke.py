import http.server
import json
from pathlib import Path
import shutil
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading


class Dns(socketserver.BaseRequestHandler):
    def handle(self):
        query, stream = self.request
        qtype = struct.unpack("!H", query[-4:-2])[0]
        if self.server.silent or qtype == 28:
            return
        answer = b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04" + self.server.ip
        response = query[:2] + b"\x81\x80\x00\x01" + struct.pack("!H", int(qtype == 1))
        response += b"\x00\x00\x00\x00" + query[12:]
        stream.sendto(response + (answer if qtype == 1 else b""), self.client_address)


class Origin(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = self.server.body
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def main():
    library = Path(sys.argv[1]).resolve()
    root = Path(__file__).resolve().parent.parent
    with_geo = '--with-geo' in sys.argv[2:]
    app_geo = Path(sys.argv[sys.argv.index('--geo-dir') + 1]) if '--geo-dir' in sys.argv else None
    servers = []
    try:
        origins = []
        resolvers = []
        port = 0
        addresses = ['89.160.20.128', '81.2.69.142'] if with_geo else ['8.8.8.8', '1.1.1.1']
        for host, public in zip(['127.0.0.1', '127.0.0.2'], addresses):
            origin = http.server.ThreadingHTTPServer((host, port), Origin)
            servers.append(origin)
            port = origin.server_port
            origin.body = f"ip={public}".encode()
            origins.append(public)
            dns = socketserver.UDPServer(("127.0.0.1", 0), Dns)
            servers.append(dns)
            dns.ip = bytes(map(int, host.split(".")))
            dns.silent = False
            resolvers.append(f"127.0.0.1:{dns.server_address[1]}")
            for server in [origin, dns]:
                threading.Thread(target=server.serve_forever, daemon=True).start()

        silent = socketserver.UDPServer(("127.0.0.1", 0), Dns)
        silent.silent = True
        servers.append(silent)
        threading.Thread(target=silent.serve_forever, daemon=True).start()
        blackhole = f"127.0.0.1:{silent.server_address[1]}"

        with tempfile.TemporaryDirectory(prefix="skyward-jni-dns-") as temporary:
            directory = Path(temporary)
            if with_geo:
                fixtures = root / 'tests/fixtures/maxmind'
                shutil.copyfile(fixtures / 'GeoIP2-City-Test.mmdb', directory / 'GEOIP.metadb')
                shutil.copyfile(fixtures / 'GeoLite2-ASN-Test.mmdb', directory / 'ASN.mmdb')
            if app_geo:
                for name in ['GEOIP.metadb', 'ASN.mmdb']:
                    shutil.copyfile(app_geo / name, directory / name)
            classes = directory / "classes"
            classes.mkdir()
            sources = list((root / "jni/java/com/follow/clash/core/mobile").glob("*.java"))
            sources.append(root / "tests/jni/SystemDnsSmoke.java")
            subprocess.run(["javac", "-d", str(classes), *map(str, sources)], check=True)
            commands = ["dns: , " + resolvers[0] + " , "]
            expected = []

            def invoke(method, arguments, check):
                commands.append(json.dumps({"method": method, "arguments": arguments}))
                expected.append(check)

            invoke("initClash", {"home-dir": temporary, "version": 1}, True)

            def setup(name, nameserver):
                path = directory / name
                path.write_text(
                    f"dns:\n  nameserver: [{nameserver}]\n"
                    "geo-auto-update: false\nrules: ['MATCH,DIRECT']\n"
                )
                invoke("setupConfig", {"path": str(path)}, "")

            def probe(expected_ip):
                invoke("outboundIp", {
                    "proxy-name": "DIRECT",
                    "urls": [f"http://skyward-jni.invalid:{port}/"],
                    "timeout": 2000,
                }, expected_ip)

            setup("system.yaml", "system")
            probe(origins[0])
            setup("app-system.yaml", "system://")
            probe(origins[0])
            commands.append("dns:" + resolvers[1])
            probe(origins[1])
            setup("explicit.yaml", resolvers[0])
            probe(origins[0])
            commands.append("dns:")
            probe(origins[0])
            setup("empty-system.yaml", "system://")
            probe(None)
            commands.append("dns:" + resolvers[1])
            probe(origins[1])
            setup("reloaded-system.yaml", "system://")
            probe(origins[1])
            setup("silent-first.yaml", blackhole + ", " + resolvers[0])
            probe(origins[0])
            setup("late-system.yaml", "system://")
            commands.append("dns:")
            probe(None)
            invoke("watchRoute", True, "snapshot")
            commands.append("dns:" + resolvers[0])
            commands.append("route")
            expected.append("routeChanged")
            probe(origins[0])
            commands.append("reset")
            commands.append("route")
            expected.append("routeChanged")
            probe(origins[0])
            invoke("watchRoute", False, "snapshot")

            result = subprocess.run([
                "java", "-Xcheck:jni", f"-Djava.library.path={library.parent}",
                "-cp", str(classes), "SystemDnsSmoke",
            ], input="\n".join(commands) + "\n", text=True, capture_output=True, timeout=60)
            assert result.returncode == 0, result.stderr
            responses = [json.loads(line) for line in result.stdout.splitlines()]
            assert len(responses) == len(expected), result.stdout
            epoch = 0
            for response, check in zip(responses, expected):
                assert not response.get("error"), response
                if check == "routeChanged":
                    assert response.get("method") == "message", response
                    events = [event for event in response["arguments"] if event.get("type") == check]
                    assert len(events) == 1, response
                    assert events[0]["data"]["core-epoch"] > epoch, response
                    epoch = events[0]["data"]["core-epoch"]
                    continue
                actual = response["result"]
                if check == "snapshot":
                    epoch = actual["core-epoch"]
                    continue
                if check in origins:
                    assert actual.get("body") == f"ip={check}", response
                    if app_geo:
                        geo = actual['geo']
                        assert geo['ip'] == check, response
                        assert geo['country-code'] == ('US' if check == origins[0] else 'AU'), response
                        assert geo['asn'] == (15169 if check == origins[0] else 13335), response
                        assert geo['organization'] == ('GOOGLE' if check == origins[0] else 'CLOUDFLARENET'), response
                    if with_geo:
                        geo = actual['geo']
                        assert geo['ip'] == check, response
                        assert geo['country-code'] == ('SE' if check == origins[0] else 'GB'), response
                        if check == origins[0]:
                            assert geo['asn'] == 29518, response
                            assert geo['organization'] == 'Bredband2 AB', response
                        else:
                            assert geo['city'] == '伦敦', response
                            assert geo['asn'] is None, response
                elif check is None:
                    assert actual.get("error") == "probe failed", response
                else:
                    assert actual == check, response
            print("JNI system/system:// DNS: VPN-off probes, startup inheritance, live switch, cache invalidation, explicit DNS, empty list, recovery, reload, silent upstream/AAAA and DNS/reset route notifications passed")
    finally:
        for server in servers:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    main()
