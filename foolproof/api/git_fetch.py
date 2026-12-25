"""HTTPS-only, hook-free git clone for Step 0's Git-link input path.

No submodules, no hooks, and GIT_TERMINAL_PROMPT=0 so a private or unreachable repo fails
fast with an error instead of hanging on a credential prompt.
"""
from __future__ import annotations

import os
import subprocess
from pathlib import Path
from urllib.parse import urlparse

from ..errors import FoolProofError


def clone_repo(url: str, dest_dir: str | Path) -> None:
    parsed = urlparse(url)
    if parsed.scheme != "https":
        raise FoolProofError("git_failed", "Only https:// Git URLs are accepted.")

    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
    result = subprocess.run(
        ["git", "clone", "--depth", "1", "--no-recurse-submodules", "--no-hardlinks", url, str(dest_dir)],
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    if result.returncode != 0:
        raise FoolProofError(
            "git_failed",
            "Could not clone the repository - check that the URL is correct and public.",
            stderr=result.stderr[-2000:],
        )
