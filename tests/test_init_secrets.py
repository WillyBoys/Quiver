import importlib.util
import stat
from pathlib import Path

_spec = importlib.util.spec_from_file_location(
    "init_secrets", Path(__file__).parent.parent / "scripts" / "init_secrets.py"
)
init_secrets_mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(init_secrets_mod)
init_secrets = init_secrets_mod.init_secrets


def test_creates_all_secrets(tmp_path):
    results = init_secrets(tmp_path)
    assert set(results) == set(init_secrets_mod.SECRETS) | set(init_secrets_mod.OPERATOR_SECRETS)
    assert all(results[name] == "created" for name in init_secrets_mod.SECRETS)
    for name in init_secrets_mod.SECRETS:
        value = (tmp_path / "secrets" / name).read_text()
        assert len(value) >= 32


def test_secret_dir_is_private(tmp_path):
    init_secrets(tmp_path)
    mode = stat.S_IMODE((tmp_path / "secrets").stat().st_mode)
    assert mode == 0o700


def test_rerun_never_overwrites(tmp_path):
    init_secrets(tmp_path)
    before = {p.name: p.read_text() for p in (tmp_path / "secrets").iterdir()}
    results = init_secrets(tmp_path)
    assert all(results[name] == "kept" for name in init_secrets_mod.SECRETS)
    after = {p.name: p.read_text() for p in (tmp_path / "secrets").iterdir()}
    assert before == after


def test_empty_file_is_regenerated(tmp_path):
    init_secrets(tmp_path)
    (tmp_path / "secrets" / "postgres_password").write_text("")
    results = init_secrets(tmp_path)
    assert results["postgres_password"] == "created"
    assert (tmp_path / "secrets" / "postgres_password").read_text()


def test_values_are_unique(tmp_path):
    init_secrets(tmp_path)
    values = [(tmp_path / "secrets" / name).read_text() for name in init_secrets_mod.SECRETS]
    assert len(values) == len(set(values))


def test_claude_credentials_are_created_empty_and_never_overwritten(tmp_path):
    results = init_secrets(tmp_path)
    for name in init_secrets_mod.OPERATOR_SECRETS:
        assert results[name] == "empty"
        assert (tmp_path / "secrets" / name).read_text() == ""
    (tmp_path / "secrets" / "claude_oauth_token").write_text("operator-value")
    results = init_secrets(tmp_path)
    assert results["claude_oauth_token"] == "kept"
    assert results["anthropic_api_key"] == "empty"
    assert (tmp_path / "secrets" / "claude_oauth_token").read_text() == "operator-value"
