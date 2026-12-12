"""Deterministic OpenHarmony SELinux policy parser (Layer 1 of OH-TrustSLAM).

Maps System Ability (SA) IDs and service labels to allowed caller domains so
static auditing prioritizes interfaces reachable from untrusted/low-privilege domains
(such as `normal_hap`, `sh`, `shell`, `hap_domain`) and deprioritizes unreachable
internal-only services.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

SERVICE_CONTEXT_RE = re.compile(
    r"^\s*(\d+)\s+u:object_r:([A-Za-z0-9_]+):s0\b",
    re.MULTILINE,
)

# Matches: allow normal_hap sa_accountmgr:samgr_class { get };
# or:      allow { normal_hap system_basic_hap } sa_bundle_mgr:samgr_class { get list };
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
    return [tok for tok in re.split(r"\s+", cleaned) if tok and not tok.startswith("-")]


@dataclass(slots=True)
class SelinuxPolicyIndex:
    sa_id_to_label: dict[str, str] = field(default_factory=dict)
    label_to_callers: dict[str, set[str]] = field(default_factory=dict)

    @classmethod
    def from_sepolicy_dir(cls, sepolicy_root: Path) -> "SelinuxPolicyIndex":
        index = cls()
        if not sepolicy_root.exists():
            return index

        # 1. Parse service_contexts files (SA ID -> SELinux service label)
        for ctx_file in sepolicy_root.rglob("*service_contexts*"):
            if not ctx_file.is_file():
                continue
            text = ctx_file.read_text(encoding="utf-8", errors="replace")
            for sa_id, label in SERVICE_CONTEXT_RE.findall(text):
                index.sa_id_to_label[sa_id] = label

        # 2. Parse .te files for samgr_class { get } rules
        for te_file in sepolicy_root.rglob("*.te"):
            if not te_file.is_file():
                continue
            text = te_file.read_text(encoding="utf-8", errors="replace")
            for src_expr, tgt_expr, perm_expr in ALLOW_SAMGR_RE.findall(text):
                perms = set(_expand_tokens(perm_expr))
                if "get" not in perms and "*" not in perms:
                    continue
                srcs = _expand_tokens(src_expr)
                tgts = _expand_tokens(tgt_expr)
                for tgt in tgts:
                    bucket = index.label_to_callers.setdefault(tgt, set())
                    bucket.update(srcs)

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
