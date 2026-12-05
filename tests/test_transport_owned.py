"""Product transport gates using two independently observed HTTP/2 TLS listeners."""

from __future__ import annotations

import ipaddress
import socket
import ssl
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from weir.engines import pinned_http as http
from weir.engines.base import WeirEngineError

NAMES = ("first.weir.invalid", "second.weir.invalid")
IPS = ("127.0.0.1", "127.0.0.2")


def make_certs(directory):
    key = ec.generate_private_key(ec.SECP256R1())
    root = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Weir fixture CA")])
    now = datetime.now(timezone.utc)

    def builder(name, public_key):
        return (
            x509.CertificateBuilder()
            .issuer_name(root)
            .subject_name(name)
            .public_key(public_key)
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(hours=1))
        )

    ca = (
        builder(root, key.public_key())
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(
            x509.KeyUsage(False, False, False, False, False, True, True, False, False),
            critical=True,
        )
        .sign(key, hashes.SHA256())
    )
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    leaf = (
        builder(
            x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, NAMES[0])]), leaf_key.public_key()
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()), critical=False
        )
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    *(x509.DNSName(n) for n in NAMES),
                    x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                ]
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    (directory / "ca.pem").write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    (directory / "cert.pem").write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
    (directory / "key.pem").write_bytes(
        leaf_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )


@contextmanager
def servers(root):
    pytest.importorskip("curl_cffi")
    pytest.importorskip("h2")
    from h2.config import H2Configuration
    from h2.connection import H2Connection
    from h2.events import RequestReceived

    make_certs(root)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(root / "cert.pem", root / "key.pem")
    tls.set_alpn_protocols(["h2"])
    names, requests = [], []
    tls.set_servername_callback(lambda conn, name, _: names.append((conn.getsockname()[0], name)))
    sockets, threads = [], []
    done = threading.Event()

    def listen(server):
        while not done.is_set():
            try:
                raw, _ = server.accept()
            except (TimeoutError, OSError):
                continue
            try:
                with tls.wrap_socket(raw, server_side=True) as conn:
                    conn.settimeout(3)
                    h2 = H2Connection(H2Configuration(client_side=False, header_encoding="utf-8"))
                    h2.initiate_connection()
                    conn.sendall(h2.data_to_send())
                    while data := conn.recv(16384):
                        events = h2.receive_data(data)
                        for e in events:
                            if not isinstance(e, RequestReceived):
                                continue
                            headers = dict(e.headers)
                            path = headers[":path"]
                            requests.append(
                                (
                                    conn.getsockname()[0],
                                    headers[":authority"],
                                    path,
                                    conn.selected_alpn_protocol(),
                                )
                            )
                            status = (
                                "302"
                                if path == "/redirect"
                                else path.strip("/")
                                if path.strip("/").isdigit()
                                else "200"
                            )
                            reply = [(":status", status), ("content-type", "text/plain")]
                            if status == "302":
                                reply.append(("location", f"https://{NAMES[1]}:{port}/next"))
                            h2.send_headers(e.stream_id, reply)
                            h2.send_data(e.stream_id, b"Owned control.", end_stream=True)
                        conn.sendall(h2.data_to_send())
                        if any(isinstance(e, RequestReceived) for e in events):
                            conn.settimeout(0.4)
                            while conn.recv(16384):
                                pass
                            break
            except (ssl.SSLError, OSError):
                pass

    try:
        port = 0
        for ip in IPS:
            s = socket.socket()
            sockets.append(s)
            s.bind((ip, port))
            port = s.getsockname()[1]
            s.listen()
            s.settimeout(0.15)
            worker = threading.Thread(target=listen, args=(s,), daemon=True)
            worker.start()
            threads.append(worker)
        yield port, names, requests
    finally:
        done.set()
        for s in sockets:
            s.close()
        for t in threads:
            t.join(4)


def test_real_redirect_sni_pins_peer_change_and_ignored_proxy(tmp_path, monkeypatch):
    with servers(tmp_path) as (port, names, log):
        monkeypatch.setenv("https_proxy", "http://127.0.0.1:1")
        ca = str(tmp_path / "ca.pem")

        def url(host, path):
            return f"https://{host}:{port}{path}"

        def choose(host, *_):
            return IPS[NAMES.index(host)]

        r, hops = http.fetch(url(NAMES[0], "/redirect"), [], ca, lambda *_: {}, resolver=choose)
        assert r.body == b"Owned control."
        assert len(hops) == 2
        http.transfer(url(NAMES[0], "/again"), IPS[1], ca, time.monotonic() + 3)
        with pytest.raises(WeirEngineError, match="transfer_failed"):
            http.transfer(url("wrong.weir.invalid", "/wrong"), IPS[0], ca, time.monotonic() + 3)
        assert log == [
            (IPS[0], f"{NAMES[0]}:{port}", "/redirect", "h2"),
            (IPS[1], f"{NAMES[1]}:{port}", "/next", "h2"),
            (IPS[1], f"{NAMES[0]}:{port}", "/again", "h2"),
        ]
        assert names == [
            (IPS[0], NAMES[0]),
            (IPS[1], NAMES[1]),
            (IPS[1], NAMES[0]),
            (IPS[0], "wrong.weir.invalid"),
        ]


def test_real_denials_make_one_request_each(tmp_path):
    with servers(tmp_path) as (port, _, log):
        for status in (401, 403, 429):
            with pytest.raises(WeirEngineError) as caught:
                http.fetch(
                    f"https://{NAMES[0]}:{port}/{status}",
                    [],
                    str(tmp_path / "ca.pem"),
                    lambda *_: {},
                    resolver=lambda *_: IPS[0],
                )
            assert caught.value.upstream_status == status, (log, caught.value.__cause__)
        assert [path for _, _, path, _ in log] == ["/401", "/403", "/429"]
