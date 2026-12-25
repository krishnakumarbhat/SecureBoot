"""The web page of the tester: sign-up on a fresh installation, and an update that nobody answers."""
import io
import pathlib
import shutil
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]


def test_sign_up_and_a_failed_update(tmp_path, monkeypatch):
    shutil.copytree(ROOT / "testerwebpage" / "website", tmp_path / "testerwebpage" / "website")
    monkeypatch.chdir(tmp_path)
    monkeypatch.syspath_prepend(str(ROOT))
    monkeypatch.syspath_prepend(str(tmp_path / "testerwebpage"))
    for old in [m for m in sys.modules if m == "website" or m.startswith("website.")]:
        monkeypatch.delitem(sys.modules, old)
    from website import create_app

    client = create_app().test_client()
    form = {"email": "a@example.org", "firstName": "Asha", "password1": "secret-12", "password2": "secret-12"}
    assert client.post("/sign-up", data=form).status_code == 302
    form = {"ip_address": "localhost", "port": "1", "ip_address1": "localhost", "port1": "1", "version": "1", "file": (io.BytesIO(b"x"), "firmware.uf2")}
    answer = client.post("/", data=form, content_type="multipart/form-data")
    assert answer.status_code == 200
    assert b"The update was not sent" in answer.data
