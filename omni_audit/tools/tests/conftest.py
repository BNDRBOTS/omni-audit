from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path

import pytest

TOOLS = Path(__file__).resolve().parents[1]
AUDIT_ROOT = TOOLS.parent
REPO_ROOT = AUDIT_ROOT.parent
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))


class ByteEncoder:
    """Deterministic test double; never used as a production token metric."""

    def encode(self, text: str) -> list[int]:
        return list(text.encode("utf-8"))


@pytest.fixture
def encoders():
    return {"o200k_base": ByteEncoder(), "cl100k_base": ByteEncoder()}


@pytest.fixture
def clean_repo(tmp_path):
    """Copy the uploaded tree without Git metadata or generated caches."""
    destination = tmp_path / "repo"
    shutil.copytree(
        REPO_ROOT,
        destination,
        ignore=shutil.ignore_patterns(".git", "__pycache__", ".pytest_cache", "build", "*.pyc"),
    )
    return destination


@pytest.fixture
def fake_tiktoken(tmp_path):
    directory = tmp_path / "fake-tiktoken"
    directory.mkdir()
    (directory / "tiktoken.py").write_text(
        "class E:\n"
        "    def encode(self, text):\n"
        "        return list(text.encode('utf-8'))\n"
        "def get_encoding(name):\n"
        "    return E()\n",
        encoding="utf-8",
    )
    return directory


@pytest.fixture
def script_env(fake_tiktoken):
    env = os.environ.copy()
    env["PYTHONPATH"] = str(fake_tiktoken)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    # The test double is local; this flag only authorizes its loader path and
    # cannot cause a real network request.
    env["OMNI_ALLOW_TIKTOKEN_NETWORK"] = "1"
    return env
