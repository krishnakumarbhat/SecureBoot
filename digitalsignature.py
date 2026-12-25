"""Tester: makes its own key, asks the certificate authority for a certificate, signs a firmware and sends it to the ECU."""
import argparse
import pathlib
import socket

import secure_update as su


def ask_for_certificate(address, key):
    with socket.create_connection(address, timeout=30) as ca:
        su.send_message(ca, su.certificate_request(key))
        return su.receive_message(ca)


def send_update(firmware, version, ca_address, ecu_address):
    """Returns the answer of the ECU."""
    key = su.new_key()
    package = su.build_package(firmware, version, key, ask_for_certificate(ca_address, key))
    with socket.create_connection(ecu_address, timeout=30) as ecu:
        su.send_message(ecu, package)
        return su.receive_message(ecu).decode()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("firmware", nargs="?", default="firmware.uf2", type=pathlib.Path)
    p.add_argument("--version", type=int, default=1, help="number of this firmware version")
    p.add_argument("--ca", default="localhost:48000")
    p.add_argument("--ecu", default="localhost:50000")
    a = p.parse_args()
    ca, ecu = ((host, int(port)) for host, port in (x.rsplit(":", 1) for x in (a.ca, a.ecu)))
    print("ECU:", send_update(a.firmware.read_bytes(), a.version, ca, ecu))


if __name__ == "__main__":
    main()
