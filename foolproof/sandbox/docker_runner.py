"""Builds a Docker image for the target server, then hands back a `docker run` command
line that launches it with no network access.

Dependencies are installed during the image *build* (which needs network access to reach
PyPI); the server itself is always run with `--network none`, matching the "fresh isolated
container... no network" requirement. The resulting command line is handed straight to the
MCP SDK's stdio client as the subprocess to spawn (see discovery/sandbox_launch.py) -
Docker is just what that subprocess happens to be, so we reuse the SDK's own stdio
transport instead of hand-rolling Docker's lower-level attach-socket API.
"""
from __future__ import annotations

import docker
from docker.errors import DockerException

from ..errors import FoolProofError

_BASE_IMAGE = "python:3.11-slim"


def build_image(code_dir: str, tag: str) -> None:
    dockerfile = f"""\
FROM {_BASE_IMAGE}
WORKDIR /app
COPY . /app
RUN if [ -f requirements.txt ]; then pip install --no-cache-dir -q -r requirements.txt; fi
"""
    try:
        client = docker.from_env()
        client.images.build(path=code_dir, dockerfile=_write_dockerfile(code_dir, dockerfile), tag=tag, rm=True)
    except DockerException as exc:
        raise FoolProofError("install_failed", f"Could not build the sandbox image: {exc}") from exc


def _write_dockerfile(code_dir: str, contents: str) -> str:
    from pathlib import Path

    path = Path(code_dir) / ".foolproof.Dockerfile"
    path.write_text(contents)
    return path.name


def docker_run_command(tag: str, command: list[str], env: dict[str, str]) -> list[str]:
    """A `docker run` command line with no network, suitable for the MCP SDK's
    StdioServerParameters to spawn directly."""
    run_cmd = ["docker", "run", "-i", "--rm", "--network", "none"]
    for key, value in env.items():
        run_cmd += ["-e", f"{key}={value}"]
    run_cmd.append(tag)
    run_cmd += command
    return run_cmd


def remove_image(tag: str) -> None:
    try:
        client = docker.from_env()
        client.images.remove(tag, force=True)
    except DockerException:
        pass  # best-effort cleanup only
