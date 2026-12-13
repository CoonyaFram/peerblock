"""Exercise the same transport, archive readers and replacement operation used by the updater."""
import base64
import gzip
import io
import os
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile
import threading
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROWS = b"192.0.2.1\n198.51.100.0/24\n"
# 7-Zip container holding only the two documentation ranges in ROWS.
SEVEN = base64.b64decode("N3q8ryccAANsPZpGIwAAAAAAAABIAAAAAAAAALvHVkgAGI5CiHS3Se69NpuxFv+34OxUpAWkKdy/44WHrXj/8OWcAAEEBgABCSMABwsBAAEjAwEBBV0AAIAADBoACAoBEItM/gAABQERFwBmAGUAZQBkAC4AaQBwAHMAZQB0AAAAFQYBACCApIEAAA==")

def archive(bad):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("README.txt", "Source description")
        z.writestr("feed.netset", ROWS)
        z.writestr("second.dat", b"<html>invalid" if bad else b"203.0.113.1 - 203.0.113.2,000,DAT\n")
    return out.getvalue()

class Distribution(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        routes = {"/ipset": ROWS, "/gzip": gzip.compress(ROWS), "/zip": archive(False),
                  "/members": gzip.compress(ROWS) + gzip.compress(ROWS), "/7z": SEVEN, "/truncated-7z": SEVEN[:-4], "/truncated-zip": archive(False)[:-20], "/bad-zip": archive(True), "/truncated-gzip": gzip.compress(ROWS)[:-5],
                  "/bad": ROWS+b"example.invalid\n", "/empty": b"# nothing\n", "/encoding": gzip.compress(ROWS),
                  "/encoded-zip": gzip.compress(archive(False)), "/encoded-gzip": gzip.compress(gzip.compress(ROWS)),
                  "/truncated-encoding": gzip.compress(ROWS)[:-5], "/bad-encoding": ROWS, "/wrong-gzip": ROWS}
        if self.path in ("/redirect", "/loop", "/downgrade"):
            self.send_response(302)
            self.send_header("Location", {"/redirect": "/encoding", "/loop": "/loop", "/downgrade": self.server.clear_url+"/ipset"}[self.path])
        elif self.path == "/unchanged":
            self.send_response(304)
        elif self.path in routes or self.path == "/partial":
            data = routes.get(self.path, ROWS)
            self.send_response(200)
            self.send_header("Content-Length", str(len(data) + (100 if self.path == "/partial" else 0)))
            if self.path in ("/encoding", "/encoded-zip", "/encoded-gzip", "/truncated-encoding", "/wrong-gzip"):
                self.send_header("Content-Encoding", "gzip")
            elif self.path == "/bad-encoding":
                self.send_header("Content-Encoding", "unknown")
            self.end_headers()
            self.wfile.write(data)
            return
        else:
            self.send_response(404)
        self.end_headers()

def main(exe, work):
    plain, tls = (ThreadingHTTPServer(("127.0.0.1", 0), Distribution) for _ in range(2))
    http = "http://localhost:" + str(plain.server_port)
    https = "https://localhost:" + str(tls.server_port)
    cert, key = str(work/"cert.pem"), str(work/"key.pem")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
                    "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
                    "-addext", "basicConstraints=critical,CA:TRUE", "-keyout", key, "-out", cert],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    tls.socket = ctx.wrap_socket(tls.socket, server_side=True)
    for server in (plain, tls):
        server.clear_url = http
        threading.Thread(target=server.serve_forever, daemon=True).start()
    env = dict(os.environ, NO_PROXY="localhost,127.0.0.1", no_proxy="localhost,127.0.0.1")
    installed = work/"installed.list"

    def check(url, count=2, *, trusted=False, success=True):
        before = installed.read_bytes() if installed.exists() else None
        args = [exe, url, str(count)] + ([cert] if trusted else [])
        result = subprocess.run(args, cwd=work, env=env, capture_output=True, text=True, timeout=20)
        assert (result.returncode == 0) == success, f"Failed at {url}: {result.returncode}, {result.stdout}, {result.stderr}"
        if not success or url.endswith("/unchanged"):
            assert installed.read_bytes() == before, f"Failed at {url}: previous list changed"

    try:
        check(http+"/ipset")
        check(https+"/redirect", trusted=True)
        check(https+"/ipset", success=False)
        check(https.replace("localhost", "127.0.0.1")+"/ipset", trusted=True, success=False)
        check(https+"/downgrade", trusted=True, success=False)
        check(http+"/gzip")
        check(http+"/encoded-gzip")
        check(http+"/encoded-zip", 3)
        check(http+"/members", 4)
        check(http+"/7z")
        check(http+"/zip", 3)
        check(http+"/unchanged", 3)
        for failure in ("bad", "truncated-zip", "truncated-7z", "bad-zip", "truncated-gzip", "truncated-encoding", "bad-encoding", "wrong-gzip", "empty", "404", "partial", "loop"):
            check(http+"/"+failure, success=False)
        check(https+"/ipset", trusted=True)
    finally:
        for server in (plain, tls):
            server.shutdown()
            server.server_close()

if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as d:
        main(str(Path(sys.argv[1]).resolve()), Path(d))
