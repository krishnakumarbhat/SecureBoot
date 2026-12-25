"""Certificate authority. Signs certificate requests; it never sees the private key of a tester.

First start: creates keys/ca_key.pem (secret, stays here) and keys/ca_cert.pem (give this file to the ECU).
"""
import argparse
import os
import pathlib
import socket

from cryptography import x509
from cryptography.hazmat.primitives import serialization

import secure_update as su


def load_ca(folder):
    key_file, cert_file = folder / "ca_key.pem", folder / "ca_cert.pem"
    if not key_file.exists():
        folder.mkdir(parents=True, exist_ok=True)
        key, cert = su.new_ca()
        cert_file.write_bytes(cert.public_bytes(su.PEM))
        new = key_file.with_name("ca_key.pem.new")
        new.unlink(missing_ok=True)
        with os.fdopen(os.open(new, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as out:
            out.write(su.key_to_pem(key))
        os.replace(new, key_file)  # last step: a key without its certificate cannot exist
    return serialization.load_pem_private_key(key_file.read_bytes(), None), x509.load_pem_x509_certificate(cert_file.read_bytes())


def serve(server, ca_key, ca_cert, requests=None):
    """Answer `requests` clients, or all clients if it is None."""
    while requests is None or requests > 0:
        client, address = server.accept()
        with client:
            client.settimeout(30)
            try:
                su.send_message(client, su.issue_certificate(su.receive_message(client), ca_key, ca_cert))
                print(f"Certificate sent to {address}")
            except (ValueError, OSError) as problem:
                print(f"Request from {address} refused: {problem}")
        requests = None if requests is None else requests - 1


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--host", default="localhost")
    p.add_argument("--port", type=int, default=48000)
    p.add_argument("--keys", type=pathlib.Path, default=pathlib.Path("keys"))
    a = p.parse_args()
    ca = load_ca(a.keys)
    with socket.create_server((a.host, a.port)) as server:
        print(f"Certificate authority on {a.host}:{a.port}")
        serve(server, *ca)


if __name__ == "__main__":
    main()
