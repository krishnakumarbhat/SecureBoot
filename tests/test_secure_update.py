"""An ECU must refuse everything that was not signed by a tester with a certificate from our authority."""
import json
import pathlib
import socket
import sys
import threading

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import digitalsignature  # noqa: E402
import ecu  # noqa: E402
import pki  # noqa: E402
import secure_update as su  # noqa: E402

FIRMWARE = (ROOT / "firmware.uf2").read_bytes()[:20_000]


@pytest.fixture(scope="module")
def authority():
    return su.new_ca()


@pytest.fixture(scope="module")
def tester(authority):
    key = su.new_key()
    return key, su.issue_certificate(su.certificate_request(key), *authority)


@pytest.fixture
def package(tester):
    return json.loads(su.build_package(FIRMWARE, 3, *tester))


def check(package, authority, installed=0):
    return su.verify_package(json.dumps(package).encode(), authority[1], installed)


def test_a_signed_firmware_comes_back_unchanged(package, authority):
    assert check(package, authority) == (3, FIRMWARE)


def flip_a_bit(p):
    p["chunks"][1] = f"{int(p['chunks'][1][:2], 16) ^ 1:02x}" + p["chunks"][1][2:]


def flip_a_bit_and_repair_the_hash(p):
    flip_a_bit(p)
    p["sha256"][1] = su.hashlib.sha256(bytes.fromhex(p["chunks"][1])).hexdigest()


def swap_two_chunks_with_hashes(p):
    for part in (p["chunks"], p["sha256"]):
        part[0], part[1] = part[1], part[0]


def leave_out_the_last_chunk(p):
    p["chunks"].pop()
    p["sha256"].pop()


def claim_a_newer_version(p):
    p["version"] = 9


def no_signature(p):
    p["signature"] = ""


def not_a_package(p):
    p.clear()


@pytest.mark.parametrize("attack", [flip_a_bit, flip_a_bit_and_repair_the_hash, swap_two_chunks_with_hashes, leave_out_the_last_chunk, claim_a_newer_version, no_signature, not_a_package])
def test_a_changed_package_is_rejected(attack, package, authority):
    attack(package)
    with pytest.raises(su.UpdateRejected):
        check(package, authority)


def test_a_certificate_of_another_authority_is_rejected(authority):
    key = su.new_key()
    foreign = su.issue_certificate(su.certificate_request(key), *su.new_ca())
    with pytest.raises(su.UpdateRejected, match="not from our"):
        su.verify_package(su.build_package(FIRMWARE, 3, key, foreign), authority[1])


def test_an_expired_certificate_is_rejected(authority):
    key = su.new_key()
    old = su.certificate(su.name("tester"), key.public_key(), authority[1].subject, authority[0], False, days=0)
    now = su.datetime.datetime.now(su.datetime.timezone.utc)
    assert old.not_valid_after_utc <= now
    with pytest.raises(su.UpdateRejected, match="not valid today"):
        su.verify_package(su.build_package(FIRMWARE, 3, key, old.public_bytes(su.PEM)), authority[1])


def test_an_older_version_is_rejected(package, authority):
    with pytest.raises(su.UpdateRejected, match="older"):
        check(package, authority, installed=4)
    assert check(package, authority, installed=3)[0] == 3


def test_authority_tester_and_ecu_work_together(tmp_path):
    ca_key, ca_cert = pki.load_ca(tmp_path / "keys")
    assert pki.load_ca(tmp_path / "keys")[1] == ca_cert
    with socket.create_server(("localhost", 0)) as ca, socket.create_server(("localhost", 0)) as unit:
        jobs = [threading.Thread(target=pki.serve, args=(ca, ca_key, ca_cert, 2), daemon=True), threading.Thread(target=ecu.serve, args=(unit, ca_cert, tmp_path / "flash", 2), daemon=True)]
        for job in jobs:
            job.start()
        answers = [digitalsignature.send_update(data, version, ca.getsockname(), unit.getsockname()) for data, version in ((FIRMWARE, 2), (b"old", 1))]
        for job in jobs:
            job.join(20)
    assert answers == ["installed version 2", "rejected: version 1 is older than the installed version 2"]
    assert running(tmp_path / "flash") == (2, FIRMWARE)


def running(folder):
    state = ecu.installed(folder)
    return state["version"], (folder / state["file"]).read_bytes()


@pytest.mark.parametrize("cut", [0, 1])
def test_a_power_cut_leaves_the_old_version_complete(tmp_path, monkeypatch, cut):
    ecu.install(tmp_path, 1, b"old")
    rename, calls = ecu.os.replace, []

    def replace(*names):
        calls.append(names)
        if len(calls) == cut + 1:
            raise OSError("power cut")
        rename(*names)

    monkeypatch.setattr(ecu.os, "replace", replace)
    with pytest.raises(OSError, match="power cut"):
        ecu.install(tmp_path, 2, b"new")
    assert running(tmp_path) == (1, b"old")
    ecu.install(tmp_path, 2, b"new")
    assert running(tmp_path) == (2, b"new")
    assert len(list(tmp_path.glob("firmware-*"))) == 1


def test_a_deeply_nested_package_is_rejected(authority):
    deep = b'{"version":' + b"[" * 100_000 + b"]" * 100_000 + b"}"
    with pytest.raises(su.UpdateRejected, match="cannot be read"):
        su.verify_package(deep, authority[1])


def test_an_interrupted_first_start_of_the_authority_is_repeated(tmp_path, monkeypatch):
    def power_cut(*names):
        raise OSError("power cut")

    with monkeypatch.context() as patch:
        patch.setattr(pki.os, "replace", power_cut)
        with pytest.raises(OSError, match="power cut"):
            pki.load_ca(tmp_path)
    key, cert = pki.load_ca(tmp_path)
    assert key.public_key() == cert.public_key()


def test_other_key_types_are_refused(authority, tester):
    key = ec.generate_private_key(ec.SECP256R1())
    with pytest.raises(ValueError, match="only RSA"):
        su.issue_certificate(su.certificate_request(key), *authority)
    cert = su.certificate(su.name("tester"), key.public_key(), authority[1].subject, authority[0], False)
    with pytest.raises(su.UpdateRejected, match="no RSA key"):
        su.verify_package(su.build_package(FIRMWARE, 3, tester[0], cert.public_bytes(su.PEM)), authority[1])
