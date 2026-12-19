"""Macro worker patterns for OpenHarmony white-box security auditing and falsification."""

from .audit_patterns import (
    build_batch_triage_task,
    build_cwe_prompt,
    build_deep_audit_task,
    build_falsifier_task,
    build_module_prefix,
    build_patch_advisor_task,
    build_presubmit_verify_task,
    build_sem_bisect_prompt,
    build_triage_task,
)

__all__ = [
    "build_batch_triage_task",
    "build_cwe_prompt",
    "build_deep_audit_task",
    "build_falsifier_task",
    "build_module_prefix",
    "build_patch_advisor_task",
    "build_presubmit_verify_task",
    "build_sem_bisect_prompt",
    "build_triage_task",
]
