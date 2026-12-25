"""Programs for the Pico take their passwords from a file that is not in Git."""
import ast
import pathlib

ROOT = pathlib.Path(__file__).resolve().parents[1]
SECRET = ("PASSWORD", "KEY", "SSID", "TOKEN")


def test_no_password_or_key_is_written_in_a_pico_program():
    found = []
    for file in (ROOT / "pico w").glob("*.py"):
        for node in ast.walk(ast.parse(file.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant) and node.value.value:
                found += [f"{file.name}: {t.id}" for t in node.targets if isinstance(t, ast.Name) and t.id.endswith(SECRET)]
    assert not found
