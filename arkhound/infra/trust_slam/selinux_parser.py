"""Deterministic OpenHarmony SELinux policy parser (Layer 1 of OH-TrustSLAM).

Supports:
- `service_contexts` parsing (`SA_ID -> sa_label`)
- `.te` `typeattribute` / `type foo, attr1, attr2;` attribute expansion
- `allow <src> <tgt>:samgr_class { get };` domain reachability resolution
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from arkhound.infra.fs_walk import walk_repo_files

SERVICE_CONTEXT_RE = re.compile(
    r"^\s*(\d+)\s+u:object_r:([A-Za-z0-9_]+):s0\b",
    re.MULTILINE,
)

# e.g. typeattribute normal_hap hap_domain, domain;
TYPEATTRIBUTE_RE = re.compile(
    r"^\s*typeattribute\s+([A-Za-z0-9_]+)\s+([^;]+);",
    re.MULTILINE,
)

# e.g. type normal_hap, hap_domain, domain;
TYPE_DECL_RE = re.compile(
    r"^\s*type\s+([A-Za-z0-9_]+)\s*,\s*([^;]+);",
    re.MULTILINE,
)

# Matches: allow normal_hap sa_accountmgr:samgr_class { get };
ALLOW_SAMGR_RE = re.compile(
    r"allow\s+(\{[^}]+\}|[A-Za-z0-9_]+)\s+(\{[^}]+\}|[A-Za-z0-9_]+)\s*:\s*samgr_class\s*(\{[^}]+\}|[A-Za-z0-9_]+)\s*;",
    re.MULTILINE,
)

LOW_PRIV_DOMAINS: frozenset[str] = frozenset(
    {
        "normal_hap",
        "normal_hap_attr",
        "hap_domain",
        "sh",
        "shell",
        "untrusted_app",
        "isolated_render",
        "isolated_gpu",
        "sandbox_hap",
        "system_basic_hap",
        "system_basic_hap_attr",
    }
)


def _expand_tokens(expr: str) -> list[str]:
    cleaned = expr.strip().lstrip("{").rstrip("}")
    return [tok for tok in re.split(r"[\s,]+", cleaned) if tok and not tok.startswith("-")]


@dataclass(slots=True)
class SelinuxPolicyIndex:
    sa_id_to_label: dict[str, str] = field(default_factory=dict)
    label_to_callers: dict[str, set[str]] = field(default_factory=dict)
    attr_to_types: dict[str, set[str]] = field(default_factory=dict)

    @classmethod
    def from_sepolicy_dir(cls, sepolicy_root: Path) -> "SelinuxPolicyIndex":
        index = cls()
        if not sepolicy_root.exists():
            return index

        # 1. Parse service_contexts & .te files in a single pruned directory walk
        te_texts: list[str] = []
        for path in walk_repo_files(sepolicy_root, include_tests=False):
            fname = path.name
            if "service_contexts" in fname:
                text = path.read_text(encoding="utf-8", errors="replace")
                for sa_id, label in SERVICE_CONTEXT_RE.findall(text):
                    index.sa_id_to_label[sa_id] = label
            elif path.suffix.lower() == ".te":
                te_texts.append(path.read_text(encoding="utf-8", errors="replace"))

        # 2. Build attribute -> concrete types map (typeattribute & type declarations)
        for text in te_texts:
            for type_name, attrs_raw in TYPEATTRIBUTE_RE.findall(text):
                for attr in _expand_tokens(attrs_raw):
                    index.attr_to_types.setdefault(attr, set()).add(type_name)
            for type_name, attrs_raw in TYPE_DECL_RE.findall(text):
                for attr in _expand_tokens(attrs_raw):
                    index.attr_to_types.setdefault(attr, set()).add(type_name)

        # 3. Parse samgr_class { get } rules and expand attributes into concrete domains
        for text in te_texts:
            for src_expr, tgt_expr, perm_expr in ALLOW_SAMGR_RE.findall(text):
                perms = set(_expand_tokens(perm_expr))
                if "get" not in perms and "*" not in perms:
                    continue
                expanded_srcs: set[str] = set()
                for src in _expand_tokens(src_expr):
                    expanded_srcs.add(src)
                    expanded_srcs.update(index.attr_to_types.get(src, set()))
                for tgt in _expand_tokens(tgt_expr):
                    bucket = index.label_to_callers.setdefault(tgt, set())
                    bucket.update(expanded_srcs)

        return index

    def get_callers_for_sa(self, sa_id: str | None, sa_label_hint: str | None = None) -> list[str]:
        callers: set[str] = set()
        if sa_id and sa_id in self.sa_id_to_label:
            label = self.sa_id_to_label[sa_id]
            callers.update(self.label_to_callers.get(label, set()))
        if sa_label_hint:
            hint_lower = sa_label_hint.lower()
            for label, domains in self.label_to_callers.items():
                if hint_lower in label.lower():
                    callers.update(domains)
        return sorted(callers)

    @staticmethod
    def has_untrusted_caller(callers: list[str]) -> bool:
        return any(c in LOW_PRIV_DOMAINS for c in callers)
