"""Every test gets its own TUP_TRUST_HOME, so nothing is written to the user's real folders."""

import pytest


@pytest.fixture(autouse=True)
def isolated_home(tmp_path, monkeypatch):
    home = tmp_path / "tup-trust-home"
    monkeypatch.setenv("TUP_TRUST_HOME", str(home))
    return home
