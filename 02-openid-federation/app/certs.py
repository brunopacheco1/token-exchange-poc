"""Runs once at start: the test certificate authority (CA) and the TLS certificates.

    /ca/ca.pem             the CA's certificate, for everyone
    /ca-key/ca.key         the CA's private key, seen by this container only
    /tls/<x>/tls.crt .key  two certificates per participant, each in its own volume

This CA only says "this server really is kc-a". WHO is a member is still decided by the
Authority's signed statements (federation.py). In real life, use certificates from a public
CA and renew them; here they are made once and kept until a day before they expire.
"""

import datetime
import os

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

DAYS = 90
KEYCLOAK_UID = 1000  # Keycloak does not run as root, and must read its key
NAMES = {
    "authority": ["authority"],
    **{p: [f"kc-{p}", f"idp-{p}", f"gateway-{p}"] for p in ("a", "b", "c")},
    # Its own key: the app and the service must not be able to pose as the Keycloak or the gateway.
    **{f"{p}-apps": [f"app-{p}", f"egress-{p}", f"service-{p}"] for p in ("a", "b", "c")},
    # For the tests: a dishonest member, and a good certificate for the wrong name.
    "d": ["member-d"],
    "other-name": ["someone-else"],
}


def _certificate(name: str, public_key, issuer: x509.Name, issuer_key, names: list[str] | None) -> x509.Certificate:
    """names=None: a CA. Otherwise a server certificate for these DNS names."""
    now, ca = datetime.datetime.now(datetime.timezone.utc), names is None
    usage = dict.fromkeys(("content_commitment", "key_encipherment", "data_encipherment", "key_agreement",
                           "encipher_only", "decipher_only"), False)
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])).issuer_name(issuer)
        .public_key(public_key).serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5)).not_valid_after(now + datetime.timedelta(days=DAYS))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=0 if ca else None), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=not ca, key_cert_sign=ca, crl_sign=ca, **usage), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()), critical=False)
    )
    if not ca:
        builder = (builder
                   .add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]), critical=False)
                   .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False))
    return builder.sign(issuer_key, hashes.SHA256())


def new_ca(name: str):
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    return _certificate(name, key.public_key(), subject, key, None), key


def write(path: str, data: bytes, mode: int, uid: int = 0) -> None:
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode), "wb") as f:
        os.fchown(f.fileno(), uid, 0)
        os.fchmod(f.fileno(), mode)
        f.write(data)


def write_key(path: str, key, uid: int = 0) -> None:
    write(path, key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()), 0o400, uid)


def issue(folder: str, names: list[str], ca_cert, ca_key) -> None:
    """A new key and a certificate for these names, as folder/tls.key and folder/tls.crt."""
    key = ec.generate_private_key(ec.SECP256R1())
    cert = _certificate(names[0], key.public_key(), ca_cert.subject, ca_key, names)
    write_key(f"{folder}/tls.key", key, KEYCLOAK_UID)
    write(f"{folder}/tls.crt", cert.public_bytes(serialization.Encoding.PEM), 0o444)


def load(path: str) -> x509.Certificate | None:
    if not os.path.exists(path):
        return None
    with open(path, "rb") as f:
        cert = x509.load_pem_x509_certificate(f.read())
    tomorrow = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=1)
    return cert if cert.not_valid_after_utc > tomorrow else None


def main() -> None:
    ca_cert = load("/ca/ca.pem")
    if ca_cert and os.path.exists("/ca-key/ca.key"):
        with open("/ca-key/ca.key", "rb") as f:
            ca_key = serialization.load_pem_private_key(f.read(), None)
    else:
        ca_cert, ca_key = new_ca("PoC 2 test CA")
        write_key("/ca-key/ca.key", ca_key)
        write("/ca/ca.pem", ca_cert.public_bytes(serialization.Encoding.PEM), 0o444)
    for owner, names in NAMES.items():
        have = load(f"/tls/{owner}/tls.crt")
        if (have is None or not os.path.exists(f"/tls/{owner}/tls.key")
                or have.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier).value
                != x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key())
                or have.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(
                    x509.DNSName) != names):
            issue(f"/tls/{owner}", names, ca_cert, ca_key)
            print(f"new certificate for {', '.join(names)}", flush=True)
    print("certificates ready", flush=True)


if __name__ == "__main__":
    main()
