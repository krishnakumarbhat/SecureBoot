"""ECU: receives an update, checks it, and installs it only if every check passes."""
import argparse
import hashlib
import json
import os
import pathlib
import socket

from cryptography import x509

import secure_update as su


def installed(folder):
    """What the flash memory holds: version and name of the firmware file."""
    state = folder / "installed.json"
    return json.loads(state.read_text()) if state.exists() else {"version": 0, "file": None}


def write_safely(file, data):
    """The data is on the disk under another name before the rename."""
    new = file.with_name(file.name + ".new")
    with new.open("wb") as out:
        out.write(data)
        out.flush()
        os.fsync(out.fileno())
    os.replace(new, file)


def install(folder, version, firmware):
    """The firmware gets its own file. The switch to it is one rename of installed.json, so version and firmware always fit together."""
    folder.mkdir(parents=True, exist_ok=True)
    file = folder / f"firmware-{version}-{hashlib.sha256(firmware).hexdigest()[:16]}.uf2"
    write_safely(file, firmware)
    write_safely(folder / "installed.json", json.dumps({"version": version, "file": file.name}).encode())
    for old in folder.glob("firmware-*"):
        if old != file:
            old.unlink()


def serve(server, ca_cert, folder, updates=None):
    while updates is None or updates > 0:
        client, address = server.accept()
        with client:
            client.settimeout(30)
            try:
                version, firmware = su.verify_package(su.receive_message(client), ca_cert, installed(folder)["version"])
                install(folder, version, firmware)
                answer = f"installed version {version}"
            except su.UpdateRejected as problem:
                answer = f"rejected: {problem}"
            except OSError as problem:
                answer = f"rejected: {problem}"
            print(f"{address}: {answer}")
            try:
                su.send_message(client, answer.encode())
            except OSError:
                print("the sender has gone")
        updates = None if updates is None else updates - 1


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--host", default="localhost")
    p.add_argument("--port", type=int, default=50000)
    p.add_argument("--ca-cert", type=pathlib.Path, default=pathlib.Path("keys/ca_cert.pem"))
    p.add_argument("--flash", type=pathlib.Path, default=pathlib.Path("flash"), help="folder that stands for the flash memory")
    a = p.parse_args()
    ca_cert = x509.load_pem_x509_certificate(a.ca_cert.read_bytes())
    with socket.create_server((a.host, a.port)) as server:
        print(f"ECU on {a.host}:{a.port}, installed version {installed(a.flash)['version']}")
        serve(server, ca_cert, a.flash)


if __name__ == "__main__":
    main()
