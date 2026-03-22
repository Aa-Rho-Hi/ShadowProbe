"""Repository acquisition for ShadowProbe."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import re

from git import GitCommandError, InvalidGitRepositoryError, Repo


_REPO_NAME_PATTERN = re.compile(r"([^/]+?)(?:\.git)?$")


@dataclass(slots=True)
class CloneResult:
    """Represents the cloned repository location and acquisition metadata."""

    repository_url: str
    local_path: Path
    reused_existing_checkout: bool


def _derive_repo_directory_name(repository_url: str) -> str:
    match = _REPO_NAME_PATTERN.search(repository_url.rstrip("/"))
    if not match:
        raise ValueError(f"Unable to derive repository name from URL: {repository_url}")
    return match.group(1)


def clone_repository(repository_url: str, destination_root: Path) -> CloneResult:
    """Clone a repository into the managed workspace.

    The acquisition step is intentionally isolated from the controller so the
    pipeline can later swap in alternative sources such as local archives or
    mirrored repositories without changing orchestration logic.
    """

    if not repository_url.startswith(("https://", "git@")):
        raise ValueError("Repository URL must use https:// or git@ syntax.")

    destination_root.mkdir(parents=True, exist_ok=True)
    local_path = destination_root / _derive_repo_directory_name(repository_url)

    if local_path.exists():
        try:
            Repo(local_path)
        except InvalidGitRepositoryError as exc:
            raise ValueError(f"Destination exists but is not a git repository: {local_path}") from exc
        return CloneResult(
            repository_url=repository_url,
            local_path=local_path,
            reused_existing_checkout=True,
        )

    try:
        Repo.clone_from(repository_url, local_path)
    except GitCommandError as exc:
        raise RuntimeError(f"Failed to clone repository: {repository_url}") from exc

    return CloneResult(
        repository_url=repository_url,
        local_path=local_path,
        reused_existing_checkout=False,
    )
