#!/usr/bin/env python3
"""Bootstrap the KitDrop monorepo hierarchy, core files, and git remote."""

from __future__ import annotations

import argparse
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import sys
from urllib.parse import urlsplit

MONOREPO_DIRS: tuple[str, ...] = (
    "docs",
    "shared-spec",
    "android",
    "windows",
    "tools/sim",
    "scripts",
)

AGENTS_MD = """# AGENTS.md

Engineering rules and canonical architecture defaults for **KitDrop**.

## Overview

KitDrop is an offline-first peer-to-peer LAN file transfer system targeting Android (Kotlin / Jetpack Compose) and Windows (.NET 8+). All transfers run strictly on the local network with zero internet, cloud relay, or external account dependencies.

## Monorepo Layout

- `docs/` - Architecture notes, threat model, protocol design, and UI specification.
- `shared-spec/` - Canonical wire schemas, constants, state machines, and interoperability vectors.
- `android/` - Android application implemented in Kotlin and Jetpack Compose.
- `windows/` - Windows desktop application implemented in .NET 8+.
- `tools/sim/` - Local simulator, peer harness, and cross-platform protocol test tools.
- `scripts/` - Build, lint, test, and verification automation scripts.

## Canonical Defaults

- **Transport Security**: TLS 1.3 strictly on TCP port `53319`. Reject TLS 1.2 and below; plaintext file transfer is prohibited.
- **Peer Discovery**: mDNS (`_kitdrop._tcp.local.`) paired with UDP discovery on port `53318`.
- **Chunking**: Fixed `2 MiB` (`2,097,152` bytes) maximum chunk size for framing and offset resume.
- **Staging and Integrity**: Write incoming payloads to `<filename>.part` staging files with strict path containment, verify SHA-256 checksums, and atomically rename to the final target path only after full verification. Interrupted transfers resume from verified `.part` offsets.
- **Credentials**: Never embed tokens, passwords, private keys, or credentials in source code, configuration, or scripts.

## Implementation Rules

1. Deliver complete, runnable implementations in every change with zero placeholders, stubs, or incomplete omissions.
2. Enforce strict path traversal checks on all incoming filenames, transfer destinations, and workspace paths.
3. Preserve wire compatibility between Android and Windows using `shared-spec/` as the single source of truth.
4. Keep UI native, flat, and restrained on both Android (Kotlin/Compose) and Windows (.NET 8+): no gradients, no glassmorphism, no nested cards, and no emojis.
"""

GITIGNORE = """# OS and editor metadata
.DS_Store
Thumbs.db
desktop.ini
*.swp
*.swo
*~
.vscode/
.idea/
*.iml

# Local secrets, keystores, and certificates
.env
.env.*
*.pem
*.key
*.pfx
*.p12
*.jks
*.keystore

# Transfer runtime artifacts
*.part
*.tmp

# Android / Gradle / Kotlin
.gradle/
build/
android/.gradle/
android/build/
android/*/build/
local.properties
*.apk
*.aab
*.ap_
*.dex
captures/
.cxx/
.kotlin/

# Windows / .NET 8+
bin/
obj/
out/
artifacts/
TestResults/
.vs/
packages/
*.user
*.suo
*.userosscache
*.sln.docstates
*.nupkg
*.snupkg
project.lock.json
project.fragment.lock.json

# Python / Simulation tools
__pycache__/
*.py[cod]
*$py.class
.pytest_cache/
.mypy_cache/
.ruff_cache/
.venv/
venv/

# Keep directory structure markers tracked
!.gitkeep
"""

README_MD = """# KitDrop

Offline peer-to-peer LAN file transfer between Android (Kotlin / Jetpack Compose) and Windows (.NET 8+).

## Protocol and Architecture Defaults

| Component | Default |
| --- | --- |
| Transport Security | TLS 1.3 on TCP port `53319` |
| Peer Discovery | mDNS + UDP on port `53318` |
| Chunk Size | `2 MiB` (`2,097,152` bytes) |
| Staging and Resume | `.part` temporary staging files with offset resume |
| Integrity Verification | SHA-256 verification before atomic rename |
| Android Client | Kotlin / Jetpack Compose |
| Windows Client | .NET 8+ |

## Monorepo Structure

- `docs/` - Architecture documentation, threat model, and UI rules.
- `shared-spec/` - Canonical wire protocol schemas, constants, and test vectors.
- `android/` - Android Kotlin/Compose client.
- `windows/` - Windows .NET 8+ client.
- `tools/sim/` - Local protocol simulator and interoperability harness.
- `scripts/` - Build, lint, test, and verification scripts.

## Design Principles

- **Offline LAN Only**: Direct peer-to-peer local network operation with zero cloud or internet dependencies.
- **Verified Transfers**: Enforces TLS 1.3 transport, strict path containment, `.part` atomic staging, and SHA-256 integrity checks.
- **Restrained Native UI**: Platform-native, flat, restrained layouts without gradients, glassmorphism, nested cards, or emojis.
"""


def validate_base_dir(raw_dir: str) -> Path:
    if not raw_dir or not raw_dir.strip():
        raise ValueError("--dir must not be empty.")
    if "\x00" in raw_dir:
        raise ValueError("--dir must not contain NUL bytes.")

    expanded = Path(raw_dir).expanduser()
    resolved = expanded.resolve()
    if resolved == resolved.parent:
        raise ValueError(f"Refusing filesystem root as target directory: {resolved}")
    if resolved.exists() and not resolved.is_dir():
        raise ValueError(f"Target path exists and is not a directory: {resolved}")
    return resolved


def validate_remote(raw_remote: str) -> str:
    if not raw_remote or not raw_remote.strip():
        raise ValueError("--remote must not be empty.")
    if raw_remote != raw_remote.strip():
        raise ValueError("--remote must not have leading or trailing whitespace.")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_remote):
        raise ValueError("--remote must not contain control characters.")
    if raw_remote.startswith("-"):
        raise ValueError("--remote must not begin with '-'.")

    if "://" in raw_remote:
        parsed = urlsplit(raw_remote)
        if not parsed.scheme:
            raise ValueError("--remote URL is missing a scheme.")
        if parsed.password is not None:
            raise ValueError("--remote URL must not embed passwords or tokens.")
        if parsed.scheme.lower() in {"http", "https"} and parsed.username is not None:
            raise ValueError("--remote HTTP/HTTPS URL must not embed usernames or tokens.")
    elif "@" in raw_remote and ":" in raw_remote and not re.match(r"^[A-Za-z]:[\\/]", raw_remote):
        before_at = raw_remote.split("@", 1)[0]
        if ":" in before_at and "/" not in before_at and "\\" not in before_at:
            raise ValueError("--remote SCP address must not embed passwords or tokens.")

    return raw_remote


def safe_child_path(base_dir: Path, rel_path: str) -> Path:
    if not rel_path or "\x00" in rel_path:
        raise ValueError("Relative path must be non-empty and free of NUL bytes.")
    if "\\" in rel_path or ":" in rel_path:
        raise ValueError(f"Invalid characters in relative path: {rel_path}")

    posix = PurePosixPath(rel_path)
    if posix.is_absolute() or not posix.parts:
        raise ValueError(f"Path must be relative to base directory: {rel_path}")
    if any(part in {"", ".", ".."} for part in posix.parts):
        raise ValueError(f"Unsafe path component in relative path: {rel_path}")

    current = base_dir
    for part in posix.parts:
        current = current / part
        if current.is_symlink():
            raise ValueError(f"Refusing symlink inside managed repository: {current}")

    resolved = current.resolve()
    if resolved == base_dir or not resolved.is_relative_to(base_dir):
        raise ValueError(f"Resolved path escapes target directory: {rel_path}")
    return current


def write_bytes_if_changed(target: Path, payload: bytes) -> bool:
    if target.is_symlink():
        raise ValueError(f"Refusing to write to symlink: {target}")
    if target.exists():
        if target.is_dir():
            raise ValueError(f"Expected file path, found directory: {target}")
        if target.read_bytes() == payload:
            return False
    target.write_bytes(payload)
    return True


def create_monorepo_structure(repo_dir: Path) -> None:
    repo_dir.mkdir(parents=True, exist_ok=True)
    for rel_dir in MONOREPO_DIRS:
        dir_path = safe_child_path(repo_dir, rel_dir)
        if dir_path.exists() and not dir_path.is_dir():
            raise ValueError(f"Expected directory at {dir_path}, found non-directory.")
        dir_path.mkdir(parents=True, exist_ok=True)
        resolved = dir_path.resolve()
        if dir_path.is_symlink() or not resolved.is_relative_to(repo_dir):
            raise ValueError(f"Directory failed containment check: {dir_path}")

        has_other_entries = any(entry.name != ".gitkeep" for entry in dir_path.iterdir())
        if not has_other_entries:
            gitkeep = safe_child_path(repo_dir, f"{rel_dir}/.gitkeep")
            write_bytes_if_changed(gitkeep, b"")


def write_core_files(repo_dir: Path) -> None:
    files: tuple[tuple[str, str], ...] = (
        ("AGENTS.md", AGENTS_MD),
        (".gitignore", GITIGNORE),
        ("README.md", README_MD),
    )
    for rel_file, content in files:
        target = safe_child_path(repo_dir, rel_file)
        write_bytes_if_changed(target, content.encode("utf-8"))


def run_git(
    args: list[str],
    cwd: Path,
    *,
    check: bool = True,
    capture: bool = True,
) -> subprocess.CompletedProcess[str]:
    git_bin = shutil.which("git")
    if git_bin is None:
        raise RuntimeError("git executable was not found in PATH.")

    cmd = [git_bin, *args]
    if capture:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd),
            shell=False,
            check=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
    else:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd),
            shell=False,
            check=False,
            text=True,
            encoding="utf-8",
            errors="replace",
        )

    if check and proc.returncode != 0:
        details = (proc.stderr or proc.stdout or "").strip() if capture else ""
        suffix = f": {details}" if details else ""
        raise RuntimeError(
            f"Command `git {' '.join(args)}` failed with exit code {proc.returncode}{suffix}"
        )
    return proc


def get_git_config(repo_dir: Path, key: str) -> str | None:
    proc = run_git(["config", "--get", key], cwd=repo_dir, check=False)
    if proc.returncode == 0:
        value = proc.stdout.strip()
        return value if value else None
    return None


def ensure_git_repository(repo_dir: Path) -> None:
    git_entry = repo_dir / ".git"
    if git_entry.is_symlink():
        raise ValueError(f"Refusing symlinked .git entry at {git_entry}")

    if not git_entry.exists():
        init_proc = run_git(["init", "-b", "main"], cwd=repo_dir, check=False)
        if init_proc.returncode != 0:
            err_lower = init_proc.stderr.lower()
            if "unknown switch" in err_lower or "usage: git init" in err_lower:
                run_git(["init"], cwd=repo_dir, check=True)
                run_git(["symbolic-ref", "HEAD", "refs/heads/main"], cwd=repo_dir, check=True)
            else:
                details = init_proc.stderr.strip() or init_proc.stdout.strip()
                raise RuntimeError(
                    f"Command `git init -b main` failed with exit code {init_proc.returncode}: {details}"
                )
        return

    has_head = run_git(["rev-parse", "--verify", "HEAD"], cwd=repo_dir, check=False).returncode == 0
    sym_proc = run_git(["symbolic-ref", "--short", "HEAD"], cwd=repo_dir, check=False)
    current_branch = sym_proc.stdout.strip() if sym_proc.returncode == 0 else None

    if not has_head:
        if current_branch != "main":
            run_git(["symbolic-ref", "HEAD", "refs/heads/main"], cwd=repo_dir, check=True)
        return

    if current_branch != "main":
        main_exists = (
            run_git(["show-ref", "--verify", "--quiet", "refs/heads/main"], cwd=repo_dir, check=False).returncode
            == 0
        )
        if not main_exists and current_branch == "master":
            run_git(["branch", "-m", "master", "main"], cwd=repo_dir, check=True)
        else:
            raise RuntimeError(
                f"Repository HEAD is on '{current_branch or 'detached HEAD'}', expected branch 'main'."
            )


def configure_remote(repo_dir: Path, remote: str) -> None:
    remotes_proc = run_git(["remote"], cwd=repo_dir, check=True)
    remotes = {line.strip() for line in remotes_proc.stdout.splitlines() if line.strip()}
    if "origin" not in remotes:
        run_git(["remote", "add", "origin", remote], cwd=repo_dir, check=True)
        return

    url_proc = run_git(["remote", "get-url", "origin"], cwd=repo_dir, check=True)
    existing = url_proc.stdout.strip()
    if existing != remote:
        run_git(["remote", "set-url", "origin", remote], cwd=repo_dir, check=True)


def stage_all(repo_dir: Path) -> None:
    run_git(["add", "-A"], cwd=repo_dir, check=True)


def commit_if_changed(repo_dir: Path) -> bool:
    has_head = run_git(["rev-parse", "--verify", "HEAD"], cwd=repo_dir, check=False).returncode == 0
    diff_proc = run_git(["diff", "--cached", "--quiet"], cwd=repo_dir, check=False)
    if diff_proc.returncode == 0:
        print("No staged changes to commit; skipping commit.")
        return False
    if diff_proc.returncode != 1:
        details = diff_proc.stderr.strip() or diff_proc.stdout.strip()
        raise RuntimeError(
            f"Command `git diff --cached --quiet` failed with exit code {diff_proc.returncode}: {details}"
        )

    commit_args: list[str] = []
    if not get_git_config(repo_dir, "user.name"):
        commit_args.extend(["-c", "user.name=KitDrop Bootstrap"])
    if not get_git_config(repo_dir, "user.email"):
        commit_args.extend(["-c", "user.email=bootstrap@kitdrop.local"])

    message = "Update KitDrop bootstrap files" if has_head else "Bootstrap KitDrop monorepo"
    commit_args.extend(["commit", "-m", message])
    run_git(commit_args, cwd=repo_dir, check=True)
    return True


def push_main(repo_dir: Path) -> None:
    has_head = run_git(["rev-parse", "--verify", "HEAD"], cwd=repo_dir, check=False).returncode == 0
    if not has_head:
        raise RuntimeError("Cannot push 'main': repository has no commits.")
    run_git(["push", "-u", "origin", "main"], cwd=repo_dir, check=True, capture=False)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="bootstrap_kitdrop.py",
        description="Bootstrap the KitDrop monorepo hierarchy, core files, and git remote.",
    )
    parser.add_argument(
        "--dir",
        required=True,
        help="Target local directory for the KitDrop monorepo.",
    )
    parser.add_argument(
        "--remote",
        required=True,
        help="Git remote URL or path for 'origin' (no embedded credentials).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    if sys.version_info < (3, 10):
        print("Python 3.10 or higher is required.", file=sys.stderr)
        return 1

    args = parse_args(argv)
    try:
        repo_dir = validate_base_dir(args.dir)
        remote = validate_remote(args.remote)
        create_monorepo_structure(repo_dir)
        write_core_files(repo_dir)
        ensure_git_repository(repo_dir)
        configure_remote(repo_dir, remote)
        stage_all(repo_dir)
        commit_if_changed(repo_dir)
        push_main(repo_dir)
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    print(f"KitDrop repository ready at {repo_dir} (origin -> {remote}, branch -> main).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())