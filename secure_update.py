"""Signed firmware update: the certificate authority (CA), the tester that signs, and the ECU that checks.

The ECU knows only one thing in advance: the certificate of the CA. It installs a firmware only if
1. the certificate of the tester is signed by this CA and is valid today,
2. the list of chunks (version, number of chunks, SHA-256 of every chunk) is signed by that tester,
3. every chunk has the hash that is in the signed list,
4. the version is not older than the one that is installed.
"""
import datetime
import hashlib
import json
import struct

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import NameOID

CHUNK_SIZE = 4096
LARGEST_MESSAGE = 64 * 1024 * 1024
PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)
PEM = serialization.Encoding.PEM


class UpdateRejected(Exception):
    """The ECU must not install this update."""


def name(common):
    return x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, common),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "AutomotiveCyberSecurityOrg"),
        x509.NameAttribute(NameOID.COUNTRY_NAME, "IN"),
    ])


def new_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def key_to_pem(key):
    return key.private_bytes(PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


def certificate(subject, public_key, issuer, issuer_key, is_ca, days=365):
    now = datetime.datetime.now(datetime.timezone.utc)
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=is_ca, path_length=0 if is_ca else None), critical=True)
        .sign(issuer_key, hashes.SHA256())
    )


def new_ca():
    """Private key and self-signed certificate of the CA."""
    key = new_key()
    return key, certificate(name("JSS Certificate Authority"), key.public_key(), name("JSS Certificate Authority"), key, True, 3650)


def certificate_request(key, common="tester"):
    """The tester keeps its private key and sends only this request."""
    return x509.CertificateSigningRequestBuilder().subject_name(name(common)).sign(key, hashes.SHA256()).public_bytes(PEM)


def issue_certificate(request_pem, ca_key, ca_cert):
    """CA side: the request must be signed with the key that it contains."""
    request = x509.load_pem_x509_csr(request_pem)
    if not request.is_signature_valid:
        raise ValueError("the certificate request has a wrong signature")
    if not isinstance(request.public_key(), rsa.RSAPublicKey):
        raise ValueError("only RSA keys are allowed")
    return certificate(request.subject, request.public_key(), ca_cert.subject, ca_key, False).public_bytes(PEM)


def signed_part(version, sums):
    return json.dumps({"version": version, "sha256": sums}, sort_keys=True, separators=(",", ":")).encode()


def build_package(firmware, version, key, certificate_pem):
    """Tester side: firmware bytes -> signed package."""
    chunks = [firmware[i:i + CHUNK_SIZE] for i in range(0, len(firmware), CHUNK_SIZE)]
    sums = [hashlib.sha256(c).hexdigest() for c in chunks]
    return json.dumps({
        "certificate": certificate_pem.decode(),
        "version": version,
        "sha256": sums,
        "signature": key.sign(signed_part(version, sums), PSS, hashes.SHA256()).hex(),
        "chunks": [c.hex() for c in chunks],
    }).encode()


def check_certificate(pem, ca_cert):
    cert = x509.load_pem_x509_certificate(pem)
    try:
        cert.verify_directly_issued_by(ca_cert)
    except (InvalidSignature, ValueError, TypeError) as problem:
        raise UpdateRejected("the certificate is not from our certificate authority") from problem
    now = datetime.datetime.now(datetime.timezone.utc)
    if not cert.not_valid_before_utc <= now <= cert.not_valid_after_utc:
        raise UpdateRejected("the certificate is not valid today")
    if not isinstance(cert.public_key(), rsa.RSAPublicKey):
        raise UpdateRejected("the certificate has no RSA key")
    return cert


def verify_package(package, ca_cert, installed_version=0):
    """ECU side: returns (version, firmware), or raises UpdateRejected."""
    try:
        box = json.loads(package)
        version, sums, chunks = box["version"], box["sha256"], [bytes.fromhex(c) for c in box["chunks"]]
        signature, pem = bytes.fromhex(box["signature"]), box["certificate"].encode()
        cert = check_certificate(pem, ca_cert)
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError) as problem:
        raise UpdateRejected("the package cannot be read") from problem
    if type(version) is not int or not chunks:
        raise UpdateRejected("the package cannot be read")
    try:
        cert.public_key().verify(signature, signed_part(version, sums), PSS, hashes.SHA256())
    except InvalidSignature as problem:
        raise UpdateRejected("the signature is wrong") from problem
    if [hashlib.sha256(c).hexdigest() for c in chunks] != sums:
        raise UpdateRejected("a chunk was changed, is missing or is in the wrong place")
    if version < installed_version:
        raise UpdateRejected(f"version {version} is older than the installed version {installed_version}")
    return version, b"".join(chunks)


def send_message(sock, data):
    """Four bytes with the length, then the data: one recv() call may return only a part."""
    sock.sendall(struct.pack(">I", len(data)) + data)


def receive_exactly(sock, size):
    parts = bytearray()
    while len(parts) < size:
        part = sock.recv(min(65536, size - len(parts)))
        if not part:
            raise ConnectionError("the connection ended in the middle of a message")
        parts += part
    return bytes(parts)


def receive_message(sock):
    size = struct.unpack(">I", receive_exactly(sock, 4))[0]
    if size > LARGEST_MESSAGE:
        raise ConnectionError("the message is too long")
    return receive_exactly(sock, size)
