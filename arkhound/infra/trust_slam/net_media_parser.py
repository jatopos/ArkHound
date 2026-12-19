"""Static entry-point extractors for DSoftBus/Distributed and Multimedia/Image archetypes."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from arkhound.infra.fs_walk import CPP_SRC_EXTS, walk_repo_files

from .ipc_stub_parser import _find_matching_brace, _offset_to_line

CPP_FUNC_DEF_RE = re.compile(
    r"^\s*(?:static\s+|inline\s+|virtual\s+)?(?:[\w:<>&*\s]+?)\s+((?:[A-Za-z_]\w*::)?[A-Za-z_]\w*)\s*\(([^;{}]*)\)\s*(?:const\s*)?\{",
    re.MULTILINE,
)

DSOFTBUS_ENTRY_NAME_RE = re.compile(
    r"(?:OnBytesReceived|OnMessageReceived|OnDataReceived|OnPacketReceived|"
    r"ProcessAuthData|AuthOnDataReceived|HandleDataReceived|Unpack|Decode|"
    r"Parse.*(?:Msg|Packet|Frame|Head|Tlv|Json|Request)|RecvData|TransOnData)",
    re.IGNORECASE,
)

DSOFTBUS_PREAUTH_HINT_RE = re.compile(
    r"(?:Auth|Handshake|VerifyDevice|UnpackDeviceInfo|Coap|Ble|Discovery|SessionOpen|ProcessNewAuth)",
    re.IGNORECASE,
)

MEDIA_ENTRY_NAME_RE = re.compile(
    r"(?:Decode|Parse|Demux|ReadHeader|ReadAtom|ReadBox|ReadChunk|GetImageInfo|"
    r"CreateImageSource|DecodeHeader|ProcessChunk|ParseMetadata|Extract|Unpack)",
    re.IGNORECASE,
)

MEM_COPY_ALLOC_RE = re.compile(
    r"\b(memcpy|memcpy_s|memmove|strcpy|strncpy|SoftBusCalloc|SoftBusMalloc|"
    r"malloc|calloc|realloc|new\s+\w+\[|resize|reserve|cJSON_Parse)\b"
)

ARITH_OVERFLOW_HINT_RE = re.compile(
    r"\b(?:width|height|stride|size|len|length|count|num|offset|chunk|frames?)\s*[*+]\s*"
    r"(?:width|height|stride|size|len|length|count|num|bpp|bytesPerPixel|channels|\d+)",
    re.IGNORECASE,
)


@dataclass(slots=True)
class GenericEntryInfo:
    file_path: str
    symbol: str
    start_line: int
    end_line: int
    archetype: str
    risk_signals: list[str] = field(default_factory=list)
    score_bonus: float = 0.0


def _iter_source_files(repo_root: Path) -> list[Path]:
    return walk_repo_files(repo_root, exts=CPP_SRC_EXTS, include_tests=False)


def analyze_dsoftbus_repo(repo_root: Path, *, src_files: list[Path] | None = None) -> list[GenericEntryInfo]:
    """Locate network/session receive & protocol parser handlers in distributed repos."""
    entries: list[GenericEntryInfo] = []
    files = src_files if src_files is not None else _iter_source_files(repo_root)
    for src_file in files:
        text = src_file.read_text(encoding="utf-8", errors="replace")
        rel_path = src_file.relative_to(repo_root).as_posix()
        for m in CPP_FUNC_DEF_RE.finditer(text):
            symbol = m.group(1)
            short_name = symbol.split("::")[-1]
            if not DSOFTBUS_ENTRY_NAME_RE.search(short_name):
                continue
            open_brace = m.end() - 1
            close_brace = _find_matching_brace(text, open_brace)
            start_line = _offset_to_line(text, m.start())
            end_line = _offset_to_line(text, close_brace)
            if end_line - start_line < 5:
                continue
            body = text[open_brace : close_brace + 1]

            signals: list[str] = []
            bonus = 35.0
            if DSOFTBUS_PREAUTH_HINT_RE.search(symbol) or DSOFTBUS_PREAUTH_HINT_RE.search(rel_path):
                signals.append("pre_auth_or_discovery_path")
                bonus += 35.0
            mem_hits = set(MEM_COPY_ALLOC_RE.findall(body))
            if mem_hits:
                signals.append(f"mem_ops:{','.join(sorted(mem_hits)[:4])}")
                bonus += 25.0
            if ARITH_OVERFLOW_HINT_RE.search(body):
                signals.append("length_arithmetic_before_alloc")
                bonus += 20.0
            rel_low = rel_path.lower()
            if rel_low.startswith(("core/", "services/")) or "/core/" in rel_low:
                bonus += 20.0
            elif rel_low.startswith("sdk/") or "/sdk/" in rel_low:
                bonus -= 25.0

            entries.append(
                GenericEntryInfo(
                    file_path=rel_path,
                    symbol=symbol,
                    start_line=start_line,
                    end_line=end_line,
                    archetype="DSOFTBUS_NET",
                    risk_signals=signals,
                    score_bonus=max(10.0, bonus),
                )
            )
    return entries


def analyze_media_repo(repo_root: Path, *, src_files: list[Path] | None = None) -> list[GenericEntryInfo]:
    """Locate container/codec/image parser entry points with arithmetic/buffer risk signals."""
    entries: list[GenericEntryInfo] = []
    files = src_files if src_files is not None else _iter_source_files(repo_root)
    for src_file in files:
        text = src_file.read_text(encoding="utf-8", errors="replace")
        rel_path = src_file.relative_to(repo_root).as_posix()
        for m in CPP_FUNC_DEF_RE.finditer(text):
            symbol = m.group(1)
            short_name = symbol.split("::")[-1]
            if not MEDIA_ENTRY_NAME_RE.search(short_name):
                continue
            open_brace = m.end() - 1
            close_brace = _find_matching_brace(text, open_brace)
            start_line = _offset_to_line(text, m.start())
            end_line = _offset_to_line(text, close_brace)
            if end_line - start_line < 8:
                continue
            body = text[open_brace : close_brace + 1]

            signals: list[str] = []
            bonus = 15.0
            mem_hits = set(MEM_COPY_ALLOC_RE.findall(body))
            if mem_hits:
                signals.append(f"mem_ops:{','.join(sorted(mem_hits)[:4])}")
                bonus += 25.0
            if ARITH_OVERFLOW_HINT_RE.search(body):
                signals.append("dimension_or_chunk_arithmetic")
                bonus += 30.0
            if not signals:
                continue

            entries.append(
                GenericEntryInfo(
                    file_path=rel_path,
                    symbol=symbol,
                    start_line=start_line,
                    end_line=end_line,
                    archetype="MEDIA_PARSER",
                    risk_signals=signals,
                    score_bonus=bonus,
                )
            )
    return entries
