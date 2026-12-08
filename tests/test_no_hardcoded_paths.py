#!/usr/bin/env python3
"""Guard: no user-specific absolute paths may be committed to this repo.

Installs must be system-independent: per-system directories (home-relative
paths, environment variables) only. This test scans every tracked text file
for literal absolute paths into a user profile (Windows drive-letter Users
folders, macOS/Linux /Users or /home) unless the first path segment is an
explicit placeholder. The plugin repo runs the same guard over its own files.
"""
import pathlib
import re
import subprocess
import unittest

REPO = pathlib.Path(__file__).resolve().parent.parent
SELF = pathlib.Path(__file__).resolve()
SKIP_DIRS = {".git", "__pycache__", "node_modules", "references", ".venv"}
TEXT_SUFFIXES = {".py", ".md", ".json", ".yaml", ".yml", ".ts", ".tsx",
                 ".txt", ".toml", ".cfg", ".ini", ".sh", ".ps1", ".js",
                 ".html", ".css", ".vue", ".rs", ".go"}

# Assembled from fragments so this guard file never matches its own patterns.
# Windows drive-letter profile roots, plus POSIX /Users and /home roots that
# are not glued to a preceding host or path fragment (e.g. "example.com/home").
_WIN_PROFILE = re.compile(
    r"[A-Za-z]:[\\/](?:Users|Documents and Settings)[\\/]([^\\/\s\"'<>{|,.;:)\]]+)")
_POSIX_PROFILE = re.compile(
    r"(?<![\\\w.:\-])(?:/Users|/home)/([^\\/\s\"'<>{|,.;:)\]]+)")

# Segments that are generic examples, not real accounts. Compared
# case-sensitively on purpose: a real account name with unusual casing is
# exactly what this guard exists to catch.
_GENERIC_SEGMENTS = {
    "username", "user", "name", "me", "yourname", "your_name", "example",
    "placeholder", "someone", "jdoe", "USERNAME", "USER", "UserName",
    "Public", "Default", "All Users", "AllUsers", "default", "public",
}


def _tracked_files():
    """Tracked plus untracked-but-not-ignored files, so new code is guarded
    before its first commit."""
    try:
        out = subprocess.run(["git", "ls-files", "-z", "--cached",
                              "--others", "--exclude-standard"], cwd=REPO,
                             capture_output=True, timeout=30)
        if out.returncode == 0:
            names = [n for n in out.stdout.decode("utf-8", "replace").split("\0") if n]
            return [REPO / n for n in names]
    except (OSError, subprocess.SubprocessError):
        pass
    files = []
    for path in REPO.rglob("*"):
        if not path.is_file() or SKIP_DIRS & set(path.parts):
            continue
        files.append(path)
    return files


def _violations(text: str):
    found = []
    for pattern in (_WIN_PROFILE, _POSIX_PROFILE):
        for match in pattern.finditer(text):
            segment = match.group(1)
            if segment in _GENERIC_SEGMENTS:
                continue
            found.append(match.group(0))
    return found


class NoHardcodedPathsTest(unittest.TestCase):

    def test_no_user_specific_absolute_paths_in_tracked_files(self):
        offenders = []
        for path in _tracked_files():
            if path == SELF or path.suffix.lower() not in TEXT_SUFFIXES:
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                continue
            for hit in _violations(text):
                offenders.append(f"{path.relative_to(REPO).as_posix()}: {hit}")
        self.assertEqual(offenders, [],
                         "hard-coded user-specific path(s) found; use ~ or "
                         "STANDING_RULES_HOME instead:\n" + "\n".join(offenders))


class GuardRegexSelfTest(unittest.TestCase):
    """The guard must actually catch real profile paths and accept the
    placeholder forms the docs are allowed to use."""

    def test_flags_real_profile_paths(self):
        text = ('exe = "C:/Users/User/AppData/Local/hermes/tools/python.exe"\n'
                "see /home/deploy/.bashrc and C:\\Users\\Bob\\notes.md")
        self.assertEqual(len(_violations(text)), 3)

    def test_passes_placeholders_and_relative_paths(self):
        text = ("home is ~/.standing-rules-database\n"
                "C:/Users/<name>/x and /home/username/.bashrc\n"
                "https://example.com/home/x and relative/skills/path")
        self.assertEqual(_violations(text), [])


if __name__ == "__main__":
    unittest.main()