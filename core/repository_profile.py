"""Repository profiling helpers for ShadowProbe."""

from __future__ import annotations

from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import Path


SUPPORTED_EXTENSIONS = {
    ".py": "python",
    ".js": "javascript",
    ".ts": "typescript",
    ".php": "php",
    ".rb": "ruby",
    ".go": "go",
    ".java": "java",
    ".cs": "csharp",
    ".c": "c",
    ".cpp": "cpp",
    ".cc": "cpp",
    ".rs": "rust",
}


@dataclass(slots=True)
class RepositoryProfile:
    """Summarizes whether a repository contains scannable source code."""

    total_files: int
    source_files: int
    languages: dict[str, int]
    dominant_language: str | None
    is_docs_heavy: bool
    notes: list[str]


def profile_repository(repository_path: Path) -> RepositoryProfile:
    """Describe repository contents before scanning."""

    total_files = 0
    language_counter: Counter[str] = Counter()

    for path in repository_path.rglob("*"):
        if not path.is_file() or ".git" in path.parts:
            continue
        total_files += 1
        language = SUPPORTED_EXTENSIONS.get(path.suffix.lower())
        if language:
            language_counter[language] += 1

    source_files = sum(language_counter.values())
    dominant_language = language_counter.most_common(1)[0][0] if language_counter else None
    is_docs_heavy = total_files > 0 and source_files == 0

    notes: list[str] = []
    if total_files == 0:
        notes.append("Repository appears empty after clone.")
    elif source_files == 0:
        notes.append(
            "No supported source files were found. This repository appears to be documentation, metadata, or a curated list."
        )
    elif source_files < 3:
        notes.append(
            "Very few supported source files were found. Zero findings may be expected even when the pipeline is working correctly."
        )

    return RepositoryProfile(
        total_files=total_files,
        source_files=source_files,
        languages=dict(language_counter),
        dominant_language=dominant_language,
        is_docs_heavy=is_docs_heavy,
        notes=notes,
    )


def serialize_repository_profile(profile: RepositoryProfile) -> dict:
    """Convert repository profile objects into report-safe dictionaries."""

    return asdict(profile)
