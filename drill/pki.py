"""Local PKI: two root CAs (OLD / NEW) and per-node leaf certificates.

Everything is generated with ``cryptography`` and written as standard PEM so
that Python's :mod:`ssl` stack can use the files directly for real mTLS.
"""

from __future__ import annotations

import datetime as _dt
import ipaddress
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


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


class CA:
    def __init__(self, generation: str, common_name: str, directory: Path):
        self.generation = generation  # "old" or "new"
        self.common_name = common_name
        self.directory = Path(directory) / generation
        self.directory.mkdir(parents=True, exist_ok=True)

        self.key = _rsa_key()
        subject = issuer = x509.Name(
            [
                x509.NameAttribute(NameOID.COMMON_NAME, common_name),
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "mTLS Root Rotation Drill"),
                x509.NameAttribute(NameOID.COUNTRY_NAME, "CN"),
            ]
        )
        now = _now()
        self.cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(self.key.public_key())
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
                x509.SubjectKeyIdentifier.from_public_key(self.key.public_key()),
                critical=False,
            )
            .sign(self.key, hashes.SHA256())
        )
        (self.directory / "ca.key.pem").write_bytes(_pem_key(self.key))
        (self.directory / "ca.cert.pem").write_bytes(_pem_cert(self.cert))

    @property
    def cert_pem(self) -> bytes:
        return _pem_cert(self.cert)


class Pki:
    """Holds the two CAs and cached node leaf material."""

    def __init__(self, root_dir: str | Path):
        self.root_dir = Path(root_dir)
        self.root_dir.mkdir(parents=True, exist_ok=True)
        self.old_ca = CA("old", "DRILL-OLD-CA", self.root_dir)
        self.new_ca = CA("new", "DRILL-NEW-CA", self.root_dir)
        # (node_id, generation) -> (cert_pem, key_pem)
        self._leaf_cache: dict[tuple[str, str], tuple[bytes, bytes]] = {}

    def ca_cert_pem(self, generation: str) -> bytes:
        return self.old_ca.cert_pem if generation == "old" else self.new_ca.cert_pem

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

    def leaf(self, node_id: str, generation: str) -> tuple[bytes, bytes]:
        """Return (certificate PEM, private key PEM) for a node/CA generation."""
        cache_key = (node_id, generation)
        cached = self._leaf_cache.get(cache_key)
        if cached is not None:
            return cached
        if generation == "old":
            ca = self.old_ca
        elif generation == "new":
            ca = self.new_ca
        else:
            raise ValueError(f"unknown certificate generation: {generation!r}")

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
        material = (_pem_cert(cert), _pem_key(key))
        self._leaf_cache[cache_key] = material
        return material
