"""Local PKI with volume-persisted, validated CA and leaf material.

Startup contract for the preserved-data-volume rebuild workflow:

* **Empty data volume** — generate both root CAs (OLD / NEW) and the
  4 nodes × 2 generations of leaf certificates as usual.
* **Existing volume** — load the two CAs from ``pki/<gen>/ca.cert.pem``
  and ``pki/<gen>/ca.key.pem``.  If *either* generation is missing a
  file, unreadable/corrupt, or its certificate and private key do not
  match, :class:`VolumeMaterialError` names the generation and startup
  stops.  The failing loader never writes anything, so the original
  files are preserved.
* **Leaf reuse** — per-node, per-generation leaf pairs live at
  ``pki/leaves/<node>/<gen>/{cert,key}.pem``.  Valid pairs (correct
  node CN, issued by the matching generation CA, cert/key match and
  signature verifies) are reused verbatim.  A bad slot is first
  recovered from the legacy active bundle
  ``runtime/<node>/live/{cert,key}.pem`` (this is what an
  old-version volume leaves behind, including the NEW certificate still
  in use at the end of the previous round); otherwise *only that one*
  leaf is re-signed.  All reconciliation finishes before any node TLS
  listener is started.

Every certificate is standard PEM so Python's :mod:`ssl` stack can use
the files directly for real mutual TLS.
"""

from __future__ import annotations

import datetime as _dt
import ipaddress
import os
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from .topology import NODE_ORDER, NODES


GEN_OLD = "old"
GEN_NEW = "new"
GENERATIONS: tuple[str, ...] = (GEN_OLD, GEN_NEW)

# generation -> stable identity metadata used by errors and the UI.
CA_SPECS: dict[str, dict[str, str]] = {
    GEN_OLD: {
        "common_name": "DRILL-OLD-CA",
        "label": "OLD CA（旧根）",
        "short": "OLD",
        "dir": "old",
    },
    GEN_NEW: {
        "common_name": "DRILL-NEW-CA",
        "label": "NEW CA（新根）",
        "short": "NEW",
        "dir": "new",
    },
}

# Leaf provenance statuses surfaced by /api/pki and the web ledger.
LEAF_STATUS_REUSED = "reused"      # valid pair in the per-gen leaf store
LEAF_STATUS_ADOPTED = "adopted"    # recovered from a legacy runtime/live bundle
LEAF_STATUS_ISSUED = "issued"      # freshly generated on an empty volume
LEAF_STATUS_REISSUED = "reissued"  # defective slot replaced by a new signature

LEAF_STATUS_LABELS: dict[str, str] = {
    LEAF_STATUS_REUSED: "卷内复用",
    LEAF_STATUS_ADOPTED: "上轮材料沿用",
    LEAF_STATUS_ISSUED: "空卷首次签发",
    LEAF_STATUS_REISSUED: "缺损补签",
}


class VolumeMaterialError(RuntimeError):
    """Fatal CA material problem: startup must stop and name the generation."""

    def __init__(self, generation: str, reason: str, *, path: str | Path | None = None):
        self.generation = generation
        self.reason = reason
        self.path = str(path) if path is not None else None
        spec = CA_SPECS.get(generation, {})
        label = spec.get("label", generation)
        where = f"，路径 {self.path}" if self.path else ""
        super().__init__(
            f"数据卷 PKI 启动核对失败：{label}（generation={generation}{where}）：{reason}。"
            "为保留原有演练材料，应用已停止启动，且不会自动删除或覆盖卷内任何文件；"
            "请按上面指出的代别修复材料后重新启动，或由运维确认旧材料不再需要后清空数据卷再初始化。"
        )


class LeafDefect(Exception):
    """A leaf slot is unusable; carries a human-readable reason."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def _now() -> _dt.datetime:
    return _dt.datetime.now(_dt.timezone.utc)


def _rsa_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _pem_key(key: rsa.RSAPrivateKey) -> bytes:
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


def _pem_cert(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


def _cn(name: x509.Name) -> str | None:
    attrs = name.get_attributes_for_oid(NameOID.COMMON_NAME)
    return str(attrs[0].value) if attrs else None


def fingerprint_colon(cert: x509.Certificate) -> str:
    """OpenSSL-style SHA-256 fingerprint: ``AB:CD:...`` uppercase hex."""
    return ":".join(f"{byte:02X}" for byte in cert.fingerprint(hashes.SHA256()))


def fingerprint_short(fingerprint: str, groups: int = 6) -> str:
    parts = fingerprint.split(":")
    return ":".join(parts[:groups]) + "…"


def _iso_utc(value: _dt.datetime) -> str:
    if value.tzinfo is None:  # cryptography >= 42 returns aware datetimes
        value = value.replace(tzinfo=_dt.timezone.utc)
    return value.astimezone(_dt.timezone.utc).isoformat()


def _same_public_key(cert: x509.Certificate, key: Any) -> bool:
    """True when the certificate's public key and the private key match."""
    try:
        cert_der = cert.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        key_der = key.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return cert_der == key_der
    except Exception:
        return False


def atomic_write(path: str | Path, data: bytes) -> None:
    """Write bytes via a same-directory temp file + atomic ``os.replace``."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(f".{target.name}.tmp-{os.getpid()}")
    try:
        tmp.write_bytes(data)
        os.replace(tmp, target)
    finally:
        try:
            tmp.unlink()
        except FileNotFoundError:
            pass


def _load_leaf_pair(node_id: str, ca: "CA", cert_path: Path, key_path: Path):
    """Validate a leaf cert/key pair against node name and issuing CA.

    Returns ``(cert, key)`` or raises :class:`LeafDefect` with the precise
    problem (missing/corrupt file, key mismatch, node-name mismatch,
    issuer/chain mismatch).
    """
    if not cert_path.is_file():
        raise LeafDefect("缺少叶证书 cert.pem（缺件）")
    if not key_path.is_file():
        raise LeafDefect("缺少叶私钥 key.pem（缺件）")
    try:
        cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
    except Exception as exc:
        raise LeafDefect(f"叶证书损坏或无法解析（{type(exc).__name__}）") from exc
    try:
        key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
    except Exception as exc:
        raise LeafDefect(f"叶私钥损坏或无法解析（{type(exc).__name__}）") from exc
    if not _same_public_key(cert, key):
        raise LeafDefect("叶证书与私钥不配对（证书公钥与私钥公钥不一致）")
    subject_cn = _cn(cert.subject)
    if subject_cn != node_id:
        raise LeafDefect(
            f"叶证书与节点名对不上（证书 CN={subject_cn!r}，节点应为 {node_id!r}）"
        )
    if cert.issuer != ca.cert.subject:
        raise LeafDefect(
            f"叶证书与签发根对不上（签发者 CN={_cn(cert.issuer)!r}，"
            f"应为 {ca.common_name!r}）"
        )
    try:
        cert.verify_directly_issued_by(ca.cert)
    except Exception as exc:
        raise LeafDefect(
            f"叶证书未通过签发根签名校验（{type(exc).__name__}: {exc}）"
        ) from exc
    return cert, key


def build_ca_certificate(common_name: str, key: rsa.RSAPrivateKey) -> x509.Certificate:
    """Build the self-signed root certificate used for a generation CA."""
    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "mTLS Root Rotation Drill"),
            x509.NameAttribute(NameOID.COUNTRY_NAME, "CN"),
        ]
    )
    now = _now()
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - _dt.timedelta(minutes=10))
        .not_valid_after(now + _dt.timedelta(days=3650))
        .add_extension(
            x509.BasicConstraints(ca=True, path_length=None), critical=True
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )


def issue_leaf_cert(
    node_id: str, ca: "CA"
) -> tuple[bytes, bytes, x509.Certificate]:
    """Issue a fresh node leaf signed by ``ca``.

    Returns ``(certificate PEM, private-key PEM, certificate object)``.
    """
    key = _rsa_key()
    now = _now()
    names = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, node_id),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "mTLS Root Rotation Drill"),
        ]
    )
    san = x509.SubjectAlternativeName(
        [
            x509.DNSName(node_id),
            x509.DNSName("localhost"),
            x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
        ]
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(names)
        .issuer_name(ca.cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - _dt.timedelta(minutes=10))
        .not_valid_after(now + _dt.timedelta(days=3650))
        .add_extension(
            x509.BasicConstraints(ca=False, path_length=None), critical=True
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage(
                [ExtendedKeyUsageOID.CLIENT_AUTH, ExtendedKeyUsageOID.SERVER_AUTH]
            ),
            critical=False,
        )
        .add_extension(san, critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca.key.public_key()),
            critical=False,
        )
        .sign(ca.key, hashes.SHA256())
    )
    return _pem_cert(cert), _pem_key(key), cert


class CA:
    """One generation root CA, either loaded from the volume or freshly born."""

    def __init__(
        self,
        generation: str,
        directory: str | Path,
        *,
        cert: x509.Certificate,
        key: rsa.RSAPrivateKey,
        source: str,
        common_name: str,
    ):
        if generation not in CA_SPECS:
            raise ValueError(f"unknown CA generation: {generation!r}")
        self.generation = generation
        self.spec = CA_SPECS[generation]
        self.label = self.spec["label"]
        self.directory = Path(directory)
        self.cert = cert
        self.key = key
        # "volume" = verified files reused from the data volume;
        # "generated" = created during this startup on an empty volume.
        self.source = source
        self.common_name = common_name

    @classmethod
    def load_or_create(
        cls, generation: str, pki_dir: str | Path, *, can_generate: bool
    ) -> "CA":
        """Load ``pki_dir/<gen>/ca.{cert,key}.pem`` or create the CA.

        Raises :class:`VolumeMaterialError` (naming ``generation``) on any
        missing/corrupt/mismatched material in an existing volume.
        """
        spec = CA_SPECS[generation]
        directory = Path(pki_dir) / spec["dir"]
        cert_path = directory / "ca.cert.pem"
        key_path = directory / "ca.key.pem"
        cert_present = cert_path.is_file()
        key_present = key_path.is_file()

        if not cert_present and not key_present:
            if not can_generate:
                raise VolumeMaterialError(
                    generation,
                    "CA 证书与私钥文件均缺失（未找到 ca.cert.pem / ca.key.pem）",
                    path=directory,
                )
            return cls._generate(generation, directory)

        if not cert_present:
            raise VolumeMaterialError(
                generation, "缺少 CA 证书文件 ca.cert.pem（缺件）", path=cert_path
            )
        if not key_present:
            raise VolumeMaterialError(
                generation, "缺少 CA 私钥文件 ca.key.pem（缺件）", path=key_path
            )

        try:
            cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
        except Exception as exc:
            raise VolumeMaterialError(
                generation,
                f"CA 证书损坏或无法解析（{type(exc).__name__}: {exc}）",
                path=cert_path,
            ) from exc
        try:
            key = serialization.load_pem_private_key(
                key_path.read_bytes(), password=None
            )
        except Exception as exc:
            raise VolumeMaterialError(
                generation,
                f"CA 私钥损坏或无法解析（{type(exc).__name__}: {exc}）",
                path=key_path,
            ) from exc
        if not _same_public_key(cert, key):
            raise VolumeMaterialError(
                generation,
                "CA 证书与私钥不配对（证书公钥与私钥公钥不一致）",
                path=directory,
            )
        try:
            cert.verify_directly_issued_by(cert)
        except Exception as exc:
            raise VolumeMaterialError(
                generation,
                f"CA 自签名校验失败，证书可能损坏或被替换（{type(exc).__name__}）",
                path=cert_path,
            ) from exc

        common_name = _cn(cert.subject) or spec["common_name"]
        return cls(
            generation,
            directory,
            cert=cert,
            key=key,
            source="volume",
            common_name=common_name,
        )

    @classmethod
    def _generate(cls, generation: str, directory: Path) -> "CA":
        directory.mkdir(parents=True, exist_ok=True)
        spec = CA_SPECS[generation]
        key = _rsa_key()
        cert = build_ca_certificate(spec["common_name"], key)
        atomic_write(directory / "ca.key.pem", _pem_key(key))
        atomic_write(directory / "ca.cert.pem", _pem_cert(cert))
        return cls(
            generation,
            directory,
            cert=cert,
            key=key,
            source="generated",
            common_name=spec["common_name"],
        )

    @property
    def cert_pem(self) -> bytes:
        return _pem_cert(self.cert)

    def info(self) -> dict[str, Any]:
        return {
            "generation": self.generation,
            "label": self.label,
            "short": self.spec["short"],
            "common_name": self.common_name,
            "source": self.source,
            "fingerprint_sha256": fingerprint_colon(self.cert),
            "fingerprint_short": fingerprint_short(fingerprint_colon(self.cert), 4),
            "not_before": _iso_utc(self.cert.not_valid_before_utc),
            "not_after": _iso_utc(self.cert.not_valid_after_utc),
            "serial_number": str(self.cert.serial_number),
            "path": str(self.directory),
        }


class Pki:
    """Holds the two CAs and the validated per-node/per-generation leaf store."""

    def __init__(self, pki_dir: str | Path):
        # DrillWorld passes ``<data_dir>/pki``; the data root is its parent so
        # the legacy ``runtime/<node>/live`` bundle stays reachable.
        self.root_dir = Path(pki_dir)
        self.data_dir = self.root_dir.parent
        self.runtime_dir = self.data_dir / "runtime"

        # (node_id, generation) -> (certificate PEM, private key PEM)
        self._leaf_cache: dict[tuple[str, str], tuple[bytes, bytes]] = {}
        # node_id -> generation -> serializable ledger entry
        self.leaf_inventory: dict[str, dict[str, dict[str, Any]]] = {}
        # Human-readable repair/adoption events for the startup banner.
        self.repairs: list[dict[str, Any]] = []

        self.volume_mode = "empty" if not self._volume_has_material() else "existing"
        can_generate = self.volume_mode == "empty"

        # CA loading is all-or-nothing per generation: a fatal problem raises
        # before any leaf work and before the node listeners are constructed.
        self.old_ca = CA.load_or_create(GEN_OLD, self.root_dir, can_generate=can_generate)
        self.new_ca = CA.load_or_create(GEN_NEW, self.root_dir, can_generate=can_generate)

        self._reconcile_builtin_leaves()

    # ------------------------------------------------------------------ layout
    def _volume_has_material(self) -> bool:
        """True when the volume already contains PKI or runtime artifacts."""
        for base in (self.root_dir, self.runtime_dir):
            if base.exists():
                for child in base.rglob("*"):
                    if child.is_file():
                        return True
        return False

    def _ca(self, generation: str) -> CA:
        if generation == GEN_OLD:
            return self.old_ca
        if generation == GEN_NEW:
            return self.new_ca
        raise ValueError(f"unknown certificate generation: {generation!r}")

    def ca_cert_pem(self, generation: str) -> bytes:
        return self._ca(generation).cert_pem

    def trust_bundle(self, kind: str) -> bytes:
        """Concatenated CA trust bundle.

        kind: ``old`` (OLD only), ``new`` (NEW only) or ``dual`` (both).
        """
        if kind == "old":
            return self.old_ca.cert_pem
        if kind == "new":
            return self.new_ca.cert_pem
        if kind == "dual":
            return self.old_ca.cert_pem + self.new_ca.cert_pem
        raise ValueError(f"unknown trust kind: {kind!r}")

    # ------------------------------------------------------------------ leaves
    def _leaf_store_paths(
        self, node_id: str, generation: str
    ) -> tuple[Path, Path]:
        slot = self.root_dir / "leaves" / node_id / generation
        return slot / "cert.pem", slot / "key.pem"

    def _leaf_ledger_entry(
        self,
        node_id: str,
        generation: str,
        status: str,
        cert: x509.Certificate,
        reason: str,
        defect: str | None = None,
    ) -> dict[str, Any]:
        fp = fingerprint_colon(cert)
        return {
            "node_id": node_id,
            "node_label": NODES.get(node_id, {}).get("label", node_id),
            "generation": generation,
            "generation_label": CA_SPECS[generation]["label"],
            "status": status,
            "status_label": LEAF_STATUS_LABELS[status],
            "reason": reason,
            "defect": defect,
            "fingerprint_sha256": fp,
            "fingerprint_short": fingerprint_short(fp),
            "subject_cn": _cn(cert.subject),
            "issuer_cn": _cn(cert.issuer),
            "not_after": _iso_utc(cert.not_valid_after_utc),
        }

    def _reconcile_builtin_leaves(self) -> None:
        """Prepare every node × generation leaf before listeners start."""
        for node_id in NODE_ORDER:
            self.leaf_inventory[node_id] = {}
            for generation in GENERATIONS:
                info, cert_pem, key_pem = self._reconcile_one(node_id, generation)
                self.leaf_inventory[node_id][generation] = info
                self._leaf_cache[(node_id, generation)] = (cert_pem, key_pem)

    def _reconcile_one(
        self, node_id: str, generation: str
    ) -> tuple[dict[str, Any], bytes, bytes]:
        ca = self._ca(generation)
        cert_path, key_path = self._leaf_store_paths(node_id, generation)
        store_existed = cert_path.is_file() or key_path.is_file()

        # 1) Canonical per-node/per-generation store: valid -> reuse.
        try:
            cert, _key = _load_leaf_pair(node_id, ca, cert_path, key_path)
            cert_pem, key_pem = _pem_cert(cert), _pem_key(_key)
            info = self._leaf_ledger_entry(
                node_id,
                generation,
                LEAF_STATUS_REUSED,
                cert,
                "叶库材料完整且校验通过（节点名、签发根、证书/私钥配对均一致），直接复用。",
            )
            return info, cert_pem, key_pem
        except LeafDefect as exc:
            store_problem = exc.reason

        # 2) Old-volume / round-end migration: adopt the node's active live
        #    bundle when it is exactly this generation's valid leaf.  This is
        #    how the NEW certificate still in use at the end of the previous
        #    round survives a container rebuild on a legacy volume.
        live_cert = self.runtime_dir / node_id / "live" / "cert.pem"
        live_key = self.runtime_dir / node_id / "live" / "key.pem"
        try:
            cert, key = _load_leaf_pair(node_id, ca, live_cert, live_key)
            cert_pem, key_pem = _pem_cert(cert), _pem_key(key)
            atomic_write(cert_path, cert_pem)
            atomic_write(key_path, key_pem)
            reason = (
                f"叶库槽位不可用（{store_problem}）；已从上一轮节点 live 束沿用有效的"
                f"{ca.label}叶证书并写入叶库，节点身份保持不变。"
            )
            info = self._leaf_ledger_entry(
                node_id,
                generation,
                LEAF_STATUS_ADOPTED,
                cert,
                reason,
                defect=store_problem,
            )
            self.repairs.append(
                {
                    "node_id": node_id,
                    "node_label": NODES[node_id]["label"],
                    "generation": generation,
                    "action": LEAF_STATUS_ADOPTED,
                    "defect": store_problem,
                    "reason": reason,
                }
            )
            return info, cert_pem, key_pem
        except LeafDefect:
            pass

        # 3) Only this leaf is missing/defective or mismatched -> re-sign it
        #    under the preserved generation CA and stage it before use.
        cert_pem, key_pem, cert = issue_leaf_cert(node_id, ca)
        atomic_write(cert_path, cert_pem)
        atomic_write(key_path, key_pem)
        if self.volume_mode == "empty" and not store_existed:
            status = LEAF_STATUS_ISSUED
            reason = "空数据卷初始化：按节点与签发代首次签发该叶证书。"
            defect: str | None = None
        else:
            status = LEAF_STATUS_REISSUED
            reason = (
                f"叶证书缺损或与节点名/签发根/私钥对不上（{store_problem}）；"
                "已只补签这一份并在节点监听启用前写入叶库。"
            )
            defect = store_problem
            self.repairs.append(
                {
                    "node_id": node_id,
                    "node_label": NODES[node_id]["label"],
                    "generation": generation,
                    "action": LEAF_STATUS_REISSUED,
                    "defect": store_problem,
                    "reason": reason,
                }
            )
        info = self._leaf_ledger_entry(
            node_id, generation, status, cert, reason, defect=defect
        )
        return info, cert_pem, key_pem

    def leaf(self, node_id: str, generation: str) -> tuple[bytes, bytes]:
        """Return ``(certificate PEM, private key PEM)`` for a node/CA gen.

        Built-in node/generation pairs are prepared and cached at startup.
        Unknown identities (e.g. the negative-test client) are issued
        ephemerally and cached for the process.
        """
        cache_key = (node_id, generation)
        cached = self._leaf_cache.get(cache_key)
        if cached is not None:
            return cached
        ca = self._ca(generation)
        cert_pem, key_pem, _cert = issue_leaf_cert(node_id, ca)
        material = (cert_pem, key_pem)
        self._leaf_cache[cache_key] = material
        return material

    # ------------------------------------------------------------------ report
    def status_dict(self) -> dict[str, Any]:
        counts = {
            "ca_volume": sum(1 for ca in (self.old_ca, self.new_ca) if ca.source == "volume"),
            "ca_generated": sum(1 for ca in (self.old_ca, self.new_ca) if ca.source == "generated"),
            LEAF_STATUS_REUSED: 0,
            LEAF_STATUS_ADOPTED: 0,
            LEAF_STATUS_ISSUED: 0,
            LEAF_STATUS_REISSUED: 0,
        }
        for node_leaves in self.leaf_inventory.values():
            for entry in node_leaves.values():
                counts[entry["status"]] = counts.get(entry["status"], 0) + 1
        return {
            "ok": True,
            "data_dir": str(self.data_dir),
            "pki_dir": str(self.root_dir),
            "volume_mode": self.volume_mode,
            "ca": {GEN_OLD: self.old_ca.info(), GEN_NEW: self.new_ca.info()},
            "leaves": self.leaf_inventory,
            "repairs": self.repairs,
            "counts": counts,
        }
