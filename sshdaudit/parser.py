"""Parse sshd_config files (with Include and Match) or `sshd -T` output.

sshd uses the *first* value it reads for most keywords, so later duplicates are
ignored. The exceptions are list keywords such as HostKey, Port, ListenAddress,
AllowUsers and AcceptEnv, which accumulate. Settings inside a ``Match`` block
only apply to connections that match, so they are kept separately.
"""
from __future__ import annotations

import glob
import os
import shlex
from dataclasses import dataclass, field
from pathlib import Path

ACCUMULATE = {
    "hostkey", "port", "listenaddress", "allowusers", "denyusers", "allowgroups",
    "denygroups", "acceptenv", "subsystem", "include",
}


class ParseError(ValueError):
    pass


@dataclass
class Setting:
    key: str          # lower-case keyword
    value: str        # raw argument string
    source: str       # file name
    line: int

    @property
    def where(self) -> str:
        return f"{self.source}:{self.line}"


@dataclass
class MatchBlock:
    criteria: str
    source: str
    line: int
    settings: dict[str, Setting] = field(default_factory=dict)


@dataclass
class SshdConfig:
    path: str
    settings: dict[str, Setting] = field(default_factory=dict)
    lists: dict[str, list[Setting]] = field(default_factory=dict)
    matches: list[MatchBlock] = field(default_factory=list)
    duplicates: list[tuple[Setting, Setting]] = field(default_factory=list)
    effective: bool = False   # True when parsed from `sshd -T`
    files: list[str] = field(default_factory=list)

    def get(self, key: str) -> Setting | None:
        return self.settings.get(key.lower())

    def value(self, key: str, default: str | None = None) -> str | None:
        s = self.get(key)
        return s.value if s else default

    def all(self, key: str) -> list[Setting]:
        return self.lists.get(key.lower(), [])


def _split(line: str) -> tuple[str, str] | None:
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    # keyword and argument may be separated by whitespace or "="
    for i, ch in enumerate(line):
        if ch.isspace() or ch == "=":
            key = line[:i]
            rest = line[i:].lstrip(" \t=").strip()
            break
    else:
        key, rest = line, ""
    # strip trailing comments that start after whitespace
    if " #" in rest:
        rest = rest.split(" #", 1)[0].rstrip()
    if len(rest) >= 2 and rest[0] == rest[-1] == '"':
        rest = rest[1:-1]
    return key.lower(), rest


def _store(cfg: SshdConfig, block: MatchBlock | None, s: Setting) -> None:
    if s.key in ACCUMULATE:
        cfg.lists.setdefault(s.key, []).append(s)
        if block is None and s.key not in cfg.settings:
            cfg.settings[s.key] = s
        return
    target = block.settings if block is not None else cfg.settings
    if s.key in target:
        cfg.duplicates.append((target[s.key], s))   # first one wins
    else:
        target[s.key] = s


def _resolve_include(pattern: str, base_dir: Path) -> list[Path]:
    paths: list[Path] = []
    for token in shlex.split(pattern):
        p = Path(token)
        if not p.is_absolute():
            p = base_dir / p
        matches = sorted(glob.glob(str(p)))
        paths.extend(Path(m) for m in matches)
    return paths


def _read(cfg: SshdConfig, path: Path, base_dir: Path, depth: int, block: MatchBlock | None) -> MatchBlock | None:
    if depth > 16:
        raise ParseError(f"Include nesting too deep at {path}")
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as e:
        raise ParseError(f"cannot read {path}: {e}") from e
    cfg.files.append(str(path))
    name = str(path) if depth == 0 else os.path.relpath(path, base_dir)
    for no, raw in enumerate(text.splitlines(), 1):
        kv = _split(raw)
        if kv is None:
            continue
        key, val = kv
        if key == "match":
            if val.lower() == "all":
                block = None
                continue
            block = MatchBlock(val, name, no)
            cfg.matches.append(block)
            continue
        if key == "include":
            _store(cfg, None, Setting(key, val, name, no))
            for inc in _resolve_include(val, base_dir):
                block = _read(cfg, inc, base_dir, depth + 1, block)
            continue
        _store(cfg, block, Setting(key, val, name, no))
    return block


def looks_like_sshd_t(text: str) -> bool:
    """`sshd -T` prints every effective option in lower case, one per line."""
    lines = [l for l in text.splitlines() if l.strip()]
    if len(lines) < 20:
        return False
    lower = sum(1 for l in lines if l.split(" ", 1)[0].islower())
    return lower / len(lines) > 0.95 and any(l.startswith("permitrootlogin ") for l in lines)


def parse(path: str | os.PathLike, base_dir: str | os.PathLike | None = None) -> SshdConfig:
    p = Path(path)
    if not p.is_file():
        raise ParseError(f"not a file: {p}")
    text = p.read_text(encoding="utf-8", errors="replace")
    cfg = SshdConfig(path=str(p))
    if looks_like_sshd_t(text):
        cfg.effective = True
        cfg.files.append(str(p))
        for no, raw in enumerate(text.splitlines(), 1):
            kv = _split(raw)
            if kv:
                _store(cfg, None, Setting(kv[0], kv[1], p.name, no))
        return cfg
    # Relative Include paths are relative to /etc/ssh on a real host; for an
    # exported config the directory of the file plays that role.
    _read(cfg, p, Path(base_dir) if base_dir else p.parent, 0, None)
    return cfg
