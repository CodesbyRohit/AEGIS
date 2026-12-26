"""Static programming language detection based solely on file names and extensions."""

from __future__ import annotations

from collections import defaultdict
from pathlib import Path

from .models import LanguageStat

_EXTENSION_MAP: dict[str, str] = {
    ".py": "Python",
    ".pyi": "Python",
    ".ts": "TypeScript",
    ".tsx": "TypeScript",
    ".mts": "TypeScript",
    ".cts": "TypeScript",
    ".js": "JavaScript",
    ".jsx": "JavaScript",
    ".mjs": "JavaScript",
    ".cjs": "JavaScript",
    ".go": "Go",
    ".rs": "Rust",
    ".java": "Java",
    ".kt": "Kotlin",
    ".kts": "Kotlin",
    ".rb": "Ruby",
    ".php": "PHP",
    ".c": "C",
    ".h": "C",
    ".cc": "C++",
    ".cpp": "C++",
    ".cxx": "C++",
    ".hpp": "C++",
    ".cs": "C#",
    ".swift": "Swift",
    ".scala": "Scala",
    ".sql": "SQL",
    ".sh": "Shell",
    ".bash": "Shell",
    ".ps1": "PowerShell",
    ".html": "HTML",
    ".htm": "HTML",
    ".css": "CSS",
    ".scss": "SCSS",
    ".json": "JSON",
    ".yaml": "YAML",
    ".yml": "YAML",
    ".toml": "TOML",
    ".tf": "Terraform",
    ".hcl": "HCL",
    ".md": "Markdown",
}

_FILENAME_MAP: dict[str, str] = {
    "dockerfile": "Dockerfile",
    "makefile": "Makefile",
    "jenkinsfile": "Groovy",
}


def detect_languages(files: list[tuple[str, int]]) -> list[LanguageStat]:
    """Summarize detected languages from `(relative_path, byte_size)` pairs.

    Never reads file contents or executes code.
    """
    counts: dict[str, int] = defaultdict(int)
    sizes: dict[str, int] = defaultdict(int)

    for rel_path, size in files:
        name = Path(rel_path).name.lower()
        language = _FILENAME_MAP.get(name)
        if language is None:
            ext = Path(name).suffix.lower()
            language = _EXTENSION_MAP.get(ext)
        if language is None:
            continue
        counts[language] += 1
        sizes[language] += max(0, size)

    total_bytes = sum(sizes.values())
    if not counts:
        return []

    stats = [
        LanguageStat(
            language=lang,
            file_count=counts[lang],
            byte_size=sizes[lang],
            percentage=round((sizes[lang] / total_bytes) * 100.0, 2)
            if total_bytes > 0
            else round((counts[lang] / sum(counts.values())) * 100.0, 2),
        )
        for lang in counts
    ]
    stats.sort(key=lambda s: (-s.byte_size, -s.file_count, s.language))
    return stats
