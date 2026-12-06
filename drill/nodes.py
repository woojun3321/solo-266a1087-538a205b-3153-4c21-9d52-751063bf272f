"""Live mTLS nodes and link probes.

Each built-in node is a real TLS server listening on ``127.0.0.1`` on an
ephemeral port.  The server presents the node's current leaf certificate and
requires a client certificate signed by one of the CAs in its current trust
bundle (``CERT_REQUIRED``).  A node reload swaps the PEM material under
``runtime/<node>/live`` and rebuilds the TLS listener on the same port.

``probe_link`` opens a *fresh* mutual-TLS connection from the source node's
current identity/trust to the target node's listener and exchanges a small
HTTP ping over the TLS channel.  Both directions of certificate verification
therefore really happen in the OpenSSL stack.
"""

from __future__ import annotations

import json
import socket
import ssl
import threading
from dataclasses import asdict, dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from .pki import Pki
from .topology import NODE_ORDER, NODES, STATE_A, STATE_INFO, TRUST_KIND, CERT_GENERATION


class NodeReloadError(RuntimeError):
    """Raised when a simulated node reload fails (the node rolls back)."""


@dataclass
class ProbeResult:
    key: str
    source: str
    target: str
    ok: bool
    detail: str = ""
    tls_version: str | None = None
    cipher: str | None = None
    server_issuer: str | None = None
    client_issuer: str | None = None
    server_subject: str | None = None
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _rdn_cn(rdn: Any) -> str | None:
    """Extract the commonName from an ssl ``getpeercert()`` RDN structure."""
    try:
        for rdn_seq in rdn or ():
            for attr in rdn_seq:
                if isinstance(attr, tuple) and attr and attr[0] == "commonName":
                    return str(attr[1])
    except Exception:  # pragma: no cover - defensive
        return None
    return None


class _MtlsHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    # Silence default access logging; the drill records its own probes.
    def log_message(self, fmt: str, *args: Any) -> None:
        return

    def _handle(self) -> None:
        tls_socket = self.connection
        try:
            peer_cert = tls_socket.getpeercert() or {}
        except Exception:
            peer_cert = {}
        body = json.dumps(
            {
                "node": self.server.node_id,  # type: ignore[attr-defined]
                "role": NODES[self.server.node_id]["role"],  # type: ignore[attr-defined]
                "tls_version": tls_socket.version(),
                "cipher": (tls_socket.cipher() or [None])[0],
                "client_cert_subject_cn": _rdn_cn(peer_cert.get("subject")),
                "client_cert_issuer_cn": _rdn_cn(peer_cert.get("issuer")),
            },
            ensure_ascii=False,
        ).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = _handle  # type: ignore[assignment]
    do_POST = _handle  # type: ignore[assignment]


class TlsThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, address: tuple[str, int], handler: type[BaseHTTPRequestHandler],
                 context: ssl.SSLContext, node_id: str):
        self.tls_context = context
        self.node_id = node_id
        super().__init__(address, handler)

    def get_request(self):  # type: ignore[override]
        raw_sock, addr = self.socket.accept()
        try:
            tls_sock = self.tls_context.wrap_socket(raw_sock, server_side=True)
            return tls_sock, addr
        except Exception:
            try:
                raw_sock.close()
            except OSError:
                pass
            raise

    def handle_error(self, request, client_address):  # type: ignore[override]
        # Handshake failures from rejected peer certificates are expected when
        # probing negative cases; keep the console quiet.
        return


class NodeServer:
    """One built-in node: PEM material on disk + a reloadable mTLS server."""

    def __init__(self, node_id: str, pki: Pki, runtime_dir: str | Path):
        if node_id not in NODES:
            raise KeyError(node_id)
        self.node_id = node_id
        self.pki = pki
        self.root = Path(runtime_dir) / node_id
        self.live_dir = self.root / "live"
        self.live_dir.mkdir(parents=True, exist_ok=True)

        self._lock = threading.RLock()
        self._httpd: TlsThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.port: int | None = None
        self.state: int = STATE_A

        self._install_material(self.state)
        self._start_listener()

    # ------------------------------------------------------------------ material
    def _cert_key(self) -> tuple[bytes, bytes]:
        return self.pki.leaf(self.node_id, CERT_GENERATION[self.state])

    def _install_material(self, state: int) -> None:
        cert_pem, key_pem = self.pki.leaf(self.node_id, CERT_GENERATION[state])
        trust_pem = self.pki.trust_bundle(TRUST_KIND[state])
        tmp_dir = self.live_dir
        (tmp_dir / "cert.pem").write_bytes(cert_pem)
        (tmp_dir / "key.pem").write_bytes(key_pem)
        (tmp_dir / "trust.pem").write_bytes(trust_pem)
        (tmp_dir / "state.json").write_text(
            json.dumps(
                {
                    "node_id": self.node_id,
                    "state": state,
                    "state_key": STATE_INFO[state]["key"],
                    "cert_generation": CERT_GENERATION[state],
                    "trust_kind": TRUST_KIND[state],
                },
                ensure_ascii=False,
                indent=2,
            ),
            encoding="utf-8",
        )

    def _build_server_context(self, state: int) -> ssl.SSLContext:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_cert_chain(
            certfile=str(self.live_dir / "cert.pem"),
            keyfile=str(self.live_dir / "key.pem"),
        )
        ctx.load_verify_locations(cafile=str(self.live_dir / "trust.pem"))
        return ctx

    # ------------------------------------------------------------------ listener
    def _start_listener(self) -> None:
        ctx = self._build_server_context(self.state)
        httpd = TlsThreadingHTTPServer(
            ("127.0.0.1", 0), _MtlsHandler, ctx, self.node_id
        )
        self._httpd = httpd
        self.port = httpd.server_address[1]
        self._thread = threading.Thread(
            target=httpd.serve_forever,
            kwargs={"poll_interval": 0.02},
            name=f"mtls-node-{self.node_id}",
            daemon=True,
        )
        self._thread.start()

    def _stop_listener(self) -> None:
        httpd, thread = self._httpd, self._thread
        self._httpd = None
        self._thread = None
        if httpd is not None:
            httpd.shutdown()
            httpd.server_close()
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=5)

    def shutdown(self) -> None:
        with self._lock:
            self._stop_listener()

    # ------------------------------------------------------------------ reload
    def reload_to(self, target_state: int, inject_failure: bool = False) -> dict[str, Any]:
        """Reload this single node to ``target_state``.

        On ``inject_failure`` the reload is simulated to fail after the old
        listener is stopped; the previous committed configuration is restored
        and the listener brought back up (rollback), then ``NodeReloadError``
        is raised so the engine halts at the current step.
        """
        with self._lock:
            previous = self.state
            if target_state == previous and not inject_failure:
                return {"changed": False, "node_id": self.node_id, "state": previous}

            if inject_failure:
                # Tear down the live listener as a real reload would, then the
                # simulated reload fails before the new config is committed.
                self._stop_listener()
                try:
                    raise NodeReloadError(
                        f"模拟重载失败：{NODES[self.node_id]['label']}（{self.node_id}）"
                        f" 的重载进程未完成切换，编排器已回滚到上一步配置（状态 "
                        f"{STATE_INFO[previous]['key']}）。"
                    )
                finally:
                    # live/ still contains the previous committed PEM bundle.
                    self.state = previous
                    self._start_listener()
                # The raise above propagates after the finally block.

            # Normal commit: stop, atomically-ish replace material, restart.
            self._stop_listener()
            self._install_material(target_state)
            self.state = target_state
            self._start_listener()
            return {
                "changed": True,
                "node_id": self.node_id,
                "from_state": previous,
                "to_state": target_state,
                "port": self.port,
            }

    def health_probe(self) -> ProbeResult:
        """Connect this node to itself with its current identity (rollback check)."""
        return _self_probe(self)


def _self_probe(node: NodeServer) -> ProbeResult:
    """mTLS self-connection used to confirm a rolled-back listener is healthy."""
    return _probe(
        key=f"{node.node_id}-><self>",
        source=node.node_id,
        target=node.node_id,
        source_live=node.live_dir,
        target_port=node.port or 0,
        target_hostname=node.node_id,
    )


def _build_client_context(live_dir: Path) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(cafile=str(live_dir / "trust.pem"))
    ctx.load_cert_chain(
        certfile=str(live_dir / "cert.pem"),
        keyfile=str(live_dir / "key.pem"),
    )
    return ctx


def _probe(
    *,
    key: str,
    source: str,
    target: str,
    source_live: Path,
    target_port: int,
    target_hostname: str,
    timeout: float = 6.0,
    client_cert_pem: bytes | None = None,
    client_key_pem: bytes | None = None,
    trust_pem: bytes | None = None,
) -> ProbeResult:
    """Perform one fresh mTLS GET /ping and return a structured result."""
    result = ProbeResult(key=key, source=source, target=target, ok=False)
    raw: socket.socket | None = None
    tls: ssl.SSLSocket | None = None
    try:
        ctx = _build_client_context(source_live)
        if client_cert_pem is not None and client_key_pem is not None:
            # Negative tests may override the client identity.
            import tempfile

            with tempfile.TemporaryDirectory() as td:
                cdir = Path(td)
                (cdir / "cert.pem").write_bytes(client_cert_pem)
                (cdir / "key.pem").write_bytes(client_key_pem)
                if trust_pem is not None:
                    (cdir / "trust.pem").write_bytes(trust_pem)
                    ctx = _build_client_context(cdir)
                else:
                    ctx.load_cert_chain(
                        certfile=str(cdir / "cert.pem"), keyfile=str(cdir / "key.pem")
                    )
        if trust_pem is not None and client_cert_pem is None:
            import tempfile

            with tempfile.TemporaryDirectory() as td:
                tdir = Path(td)
                (tdir / "trust.pem").write_bytes(trust_pem)
                ctx.load_verify_locations(cafile=str(tdir / "trust.pem"))

        raw = socket.create_connection(("127.0.0.1", target_port), timeout=timeout)
        tls = ctx.wrap_socket(raw, server_hostname=target_hostname)
        result.tls_version = tls.version()
        result.cipher = (tls.cipher() or [None])[0]
        server_peer = tls.getpeercert() or {}
        result.server_issuer = _rdn_cn(server_peer.get("issuer"))
        result.server_subject = _rdn_cn(server_peer.get("subject"))

        request = (
            f"GET /ping HTTP/1.1\r\nHost: {target_hostname}\r\n"
            "Connection: close\r\nX-Drill-Probe: mtls-root-rotation\r\n\r\n"
        ).encode("ascii")
        tls.sendall(request)
        chunks: list[bytes] = []
        while True:
            chunk = tls.recv(4096)
            if not chunk:
                break
            chunks.append(chunk)
        tls.close()
        tls = None
        raw = None

        payload = b"".join(chunks)
        header_blob, _, body = payload.partition(b"\r\n\r\n")
        status_line = header_blob.split(b"\r\n", 1)[0].decode("latin-1", "replace")
        if b" 200 " not in status_line.encode("latin-1", "replace"):
            result.error = f"HTTP 状态异常: {status_line}"
            return result
        info = json.loads(body.decode("utf-8"))
        result.client_issuer = info.get("client_cert_issuer_cn")
        result.ok = True
        result.detail = (
            f"TLS {result.tls_version} / {result.cipher}；"
            f"对端证书签发 CA={result.server_issuer}，"
            f"本端证书被对端识别为 {result.client_issuer}"
        )
        return result
    except Exception as exc:  # any handshake / IO failure means the link is down
        result.error = f"{type(exc).__name__}: {exc}"
        result.detail = "mTLS 连接建立失败"
        return result
    finally:
        if tls is not None:
            try:
                tls.close()
            except OSError:
                pass
        if raw is not None:
            try:
                raw.close()
            except OSError:
                pass


class DrillWorld:
    """Owns the PKI and the four live node servers."""

    def __init__(self, data_dir: str | Path):
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.pki = Pki(self.data_dir / "pki")
        self.lock = threading.RLock()
        self.nodes: dict[str, NodeServer] = {
            nid: NodeServer(nid, self.pki, self.data_dir / "runtime") for nid in NODE_ORDER
        }

    def state_dict(self) -> dict[str, int]:
        return {nid: self.nodes[nid].state for nid in NODE_ORDER}

    def state_tuple(self) -> tuple[int, ...]:
        return tuple(self.nodes[nid].state for nid in NODE_ORDER)

    def reset_initial(self) -> None:
        """Put every node back to the baseline A config (used by new plans)."""
        with self.lock:
            for nid in NODE_ORDER:
                self.nodes[nid].reload_to(STATE_A)

    def reload_node(self, node_id: str, target_state: int, inject_failure: bool = False):
        with self.lock:
            return self.nodes[node_id].reload_to(target_state, inject_failure)

    def probe_link(self, key: str) -> ProbeResult:
        source_id, target_id = key.split("->", 1)
        source = self.nodes[source_id]
        target = self.nodes[target_id]
        return _probe(
            key=key,
            source=source_id,
            target=target_id,
            source_live=source.live_dir,
            target_port=target.port or 0,
            target_hostname=target_id,
        )

    def probe_all(self, link_keys: list[str]) -> list[ProbeResult]:
        return [self.probe_link(key) for key in link_keys]

    def probe_self(self, node_id: str) -> ProbeResult:
        return _self_probe(self.nodes[node_id])

    def negative_old_client_probe(self, target_id: str) -> ProbeResult:
        """Connect to a node presenting an OLD-CA leaf and no special trust.

        Uses an independently issued old-CA client leaf against the target's
        current listener; a node that only trusts NEW (state D) must reject it.
        """
        client_cert, client_key = self.pki.leaf("negative-old-client", "old")
        target = self.nodes[target_id]
        # The client side trusts nothing relevant here; verification of the
        # *server* cert may fail first depending on the client trust bundle, so
        # supply a dual bundle for the client context to isolate server-side
        # client-cert enforcement.
        dual_trust = self.pki.trust_bundle("dual")
        return _probe(
            key=f"negative-old-client->{target_id}",
            source="negative-old-client",
            target=target_id,
            source_live=target.live_dir,  # unused when overrides given
            target_port=target.port or 0,
            target_hostname=target_id,
            client_cert_pem=client_cert,
            client_key_pem=client_key,
            trust_pem=dual_trust,
        )

    def shutdown(self) -> None:
        with self.lock:
            for node in self.nodes.values():
                node.shutdown()
