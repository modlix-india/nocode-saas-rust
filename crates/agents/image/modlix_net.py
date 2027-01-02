"""The way out for `requests` and the command line programs: a proxy inside the container.

The container has no network. This listens on its own loopback address, opens what a program sends through it (with a
certificate made here, which only this container trusts), and hands each request to the gatekeeper, which decides and
makes it. So an agent's sites, the cards and the keys work the same for every program.
"""

import base64
import datetime
import os
import ssl
import threading
from http.client import responses
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

FOLDER = "/work/.net"
BUNDLE = f"{FOLDER}/ca.pem"
MAX_BODY = 15 << 20


def _pem(path, *parts):
    with open(path, "wb") as f:
        f.write(b"".join(parts))


class Papers:
    """A certificate for each name asked for, signed by one made for this run."""

    def __init__(self):
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import NameOID

        self._x509, self._hashes, self._serial, self._ec, self._oid = x509, hashes, serialization, ec, NameOID
        self._lock, self._made = threading.Lock(), {}
        self._key = ec.generate_private_key(ec.SECP256R1())
        self._name = self._named("Modlix sandbox")
        self._ca = self._sign(self._name, self._key.public_key(), x509.BasicConstraints(ca=True, path_length=0))
        os.makedirs(FOLDER, exist_ok=True)
        import certifi

        with open(certifi.where(), "rb") as f:
            _pem(BUNDLE, self._ca.public_bytes(serialization.Encoding.PEM), f.read())

    def _named(self, name):
        return self._x509.Name([self._x509.NameAttribute(self._oid.COMMON_NAME, name[:64])])

    def _sign(self, subject, key, kind, host=None):
        x509, now = self._x509, datetime.datetime.now(datetime.timezone.utc)
        made = (
            x509.CertificateBuilder().subject_name(subject).issuer_name(self._name).public_key(key).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=30)).add_extension(kind, critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(self._key.public_key()), critical=False)
        )
        if host:
            made = made.add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
        else:
            made = made.add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
        return made.sign(self._key, self._hashes.SHA256())

    def context(self, host):
        with self._lock:
            if host not in self._made:
                key = self._ec.generate_private_key(self._ec.SECP256R1())
                paper = self._sign(self._named(host), key.public_key(), self._x509.BasicConstraints(ca=False, path_length=None), host)
                s, path = self._serial, f"{FOLDER}/{len(self._made)}.pem"
                _pem(path, key.private_bytes(s.Encoding.PEM, s.PrivateFormat.PKCS8, s.NoEncryption()), paper.public_bytes(s.Encoding.PEM))
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                context.load_cert_chain(path)
                self._made[host] = context
            return self._made[host]


def start(ask):
    """Starts the proxy; gives back the environment that points programs at it."""
    papers = Papers()

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        inside = ""

        def log_message(self, *_):
            pass

        def do_CONNECT(self):
            host, _, port = self.path.rpartition(":")
            if port != "443":
                return self._say(403, "Only the usual https port can be opened.")
            self.wfile.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
            self.wfile.flush()
            try:
                self.connection = papers.context(host).wrap_socket(self.connection, server_side=True)
            except (OSError, ValueError):
                self.close_connection = True
                return None
            self.inside = host
            self.rfile, self.wfile = self.connection.makefile("rb", -1), self.connection.makefile("wb", -1)
            self.close_connection = False
            return None

        def _say(self, status, text):
            self._send(status, [("content-type", "text/plain; charset=utf-8")], f"{text}\n".encode())

        def _send(self, status, headers, body):
            self.send_response_only(status, responses.get(status, ""))
            for name, value in headers:
                if name.lower() not in ("content-length", "connection"):
                    self.send_header(name, value)
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _body(self):
            if "chunked" in (self.headers.get("transfer-encoding") or "").lower():
                parts, size = [], 0
                while n := int(self.rfile.readline().split(b";")[0], 16):
                    size += n
                    if size > MAX_BODY:
                        return None
                    parts.append(self.rfile.read(n))
                    self.rfile.readline()
                self.rfile.readline()
                return b"".join(parts)
            length = int(self.headers.get("content-length") or 0)
            return None if length > MAX_BODY else self.rfile.read(length)

        def _pass(self):
            body = self._body()
            if body is None:
                self.close_connection = True
                return self._say(413, "That is too much to send at once.")
            url = f"https://{self.inside}{self.path}" if self.inside else self.path
            if not urlsplit(url).hostname:
                return self._say(400, "Not a web address.")
            answer = ask("web", {"method": self.command, "url": url, "headers": list(self.headers.items()), "body": base64.b64encode(body).decode()})
            if not answer.get("ok"):
                error = answer.get("error") or {}
                return self._say(error.get("status") or 502, error.get("message") or "The request failed.")
            got = answer["value"]
            return self._send(got["status"], got["headers"], base64.b64decode(got["body"]))

        do_GET = do_HEAD = do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = _pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    here = f"http://127.0.0.1:{server.server_port}"
    env = {name: here for name in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy")}
    env.update({name: BUNDLE for name in ("SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "GIT_SSL_CAINFO", "NODE_EXTRA_CA_CERTS")})
    return env
