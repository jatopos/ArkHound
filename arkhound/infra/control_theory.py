"""Control-theoretic & cybernetic closed-loop controllers for ArkHound.

Complements `arkhound.infra.info_theory` with three zero-dependency feedback
mechanisms grounded in Control Theory and 2025-2026 cybernetic LLM-agent research:

1. **Closed-Loop Signal Reliability Controller (`SignalReliabilityController`)**:
   Negative/positive feedback over static risk-signal families (Ashby/Wiener
   cybernetic regulation). Suppresses noisy signal families producing repeated
   `KILLED_FP`s while boosting high-yield bug-class families across all shards.
2. **Bounded Discrete PID + Horizon Pacing Controller (`CyberneticPIDController`)**:
   Regulates candidate confidence gate, falsifier turn depth, and worker turn
   horizon against target survival-precision (`r* = 0.65`) and remaining wall-clock
   budget (MPC-style lookahead + anti-windup integral clamp).
3. **Structured Reasoning Grounding Audit (`audit_reasoning_grounding`)**:
   Inspired by VERA (2026) & Code-Augur (2026): verifies that key code symbols
   cited in a `SURVIVED` finding's `root_predicate` / `root_cause` actually appear
   near the reported `trigger_line` in the real source file, flagging fabricated
   reasoning paths before they consume scarce contest submission attempts.
"""

from __future__ import annotations

import math
import re
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

_CODE_IDENT_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]{3,})\b")
_GENERIC_C_WORDS = frozenset(
    {
        "null", "nullptr", "NULL", "true", "false", "void", "char", "bool", "auto", "const",
        "static", "return", "struct", "class", "enum", "uint8_t", "uint16_t", "uint32_t",
        "uint64_t", "int32_t", "int64_t", "size_t", "ssize_t", "string", "vector", "shared_ptr",
        "unique_ptr", "weak_ptr", "mutex", "lock_guard", "unique_lock", "buffer", "pointer",
        "memory", "overflow", "underflow", "bounds", "check", "guard", "length", "size",
        "index", "line", "file", "function", "method", "caller", "callee", "error", "return",
        "value", "count", "data", "code", "path", "lock", "race", "thread", "async", "free",
        "alloc", "deref", "when", "without", "before", "after", "missing", "unchecked", "invalid",
        "uninitialized", "dangling", "integer", "signed", "unsigned", "trigger", "flaw", "bug",
    }
)


def _norm_family(sig: str) -> str:
    return sig.split(":", 1)[0].strip()


# ---------------------------------------------------------------------------
# 1. Closed-Loop Signal Reliability Controller (Negative/Positive Feedback)
# ---------------------------------------------------------------------------


class SignalReliabilityController:
    """Online closed-loop gain controller over static risk-signal families.

    Maintains a Beta precision estimate per signal family:
    - `SURVIVED` findings reinforce the signal family's gain (cross-shard transfer).
    - `KILLED_FP` and repeated `CLEAN` outcomes apply negative feedback damping so
      false-positive-prone heuristics stop monopolizing the audit queue.
    """

    def __init__(
        self,
        *,
        alpha0: float = 1.5,
        beta0: float = 2.0,
        max_boost: float = 10.0,
        max_damp: float = 14.0,
    ) -> None:
        self.alpha0 = alpha0
        self.beta0 = beta0
        self.max_boost = max_boost
        self.max_damp = max_damp
        self._prior = alpha0 / (alpha0 + beta0)
        self._alpha: dict[str, float] = {}
        self._beta: dict[str, float] = {}

    def record_node_feedback(
        self,
        signals: list[str],
        *,
        survived_count: int = 0,
        killed_fp_count: int = 0,
        is_clean: bool = False,
    ) -> None:
        fams = {_norm_family(s) for s in signals if s}
        if not fams:
            return
        for fam in fams:
            a = self._alpha.get(fam, self.alpha0)
            b = self._beta.get(fam, self.beta0)
            if survived_count > 0:
                a += 1.4 * min(survived_count, 3)
            if killed_fp_count > 0:
                # Stronger negative feedback on verified false positives
                b += 1.5 * min(killed_fp_count, 3)
            elif is_clean and survived_count == 0:
                b += 0.45
            self._alpha[fam] = a
            self._beta[fam] = b

    def node_gain(self, signals: list[str]) -> float:
        """Compute bounded control gain (pts) for a node given its signal families."""
        fams = {_norm_family(s) for s in signals if s}
        if not fams:
            return 0.0
        deltas: list[float] = []
        for fam in fams:
            if fam not in self._alpha and fam not in self._beta:
                continue
            a = self._alpha.get(fam, self.alpha0)
            b = self._beta.get(fam, self.beta0)
            precision = a / (a + b)
            err = precision - self._prior
            # Scale gain smoothly with sample confidence sqrt(n / (n + 4))
            n_obs = (a - self.alpha0) + (b - self.beta0)
            conf_w = math.sqrt(max(0.0, n_obs) / (max(0.0, n_obs) + 4.0))
            deltas.append(24.0 * err * conf_w)
        if not deltas:
            return 0.0
        avg = sum(deltas) / len(deltas)
        return round(max(-self.max_damp, min(self.max_boost, avg)), 2)

    def snapshot(self) -> dict[str, dict[str, float]]:
        out: dict[str, dict[str, float]] = {}
        for fam in sorted(set(self._alpha) | set(self._beta)):
            a = self._alpha.get(fam, self.alpha0)
            b = self._beta.get(fam, self.beta0)
            out[fam] = {
                "precision": round(a / (a + b), 3),
                "gain": self.node_gain([fam]),
            }
        return out


# ---------------------------------------------------------------------------
# 2. Bounded Discrete PID + MPC Horizon Pacing Controller
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class ControlAction:
    """Closed-loop control setpoints emitted for the next worker task."""

    candidate_conf_gate: float
    deep_turn_delta: int
    falsify_turn_delta: int
    fp_error: float


class CyberneticPIDController:
    """Discrete PID controller regulating precision/FP-rate & wall-clock pacing.

    - Setpoint `target_precision = 0.65` (Falsifier survival rate).
    - Anti-windup integral clamp prevents runaway threshold drift.
    - Horizon pacing adjusts `deep_turn_delta` in `{-1, 0, +1}` when a soft
      `deadline_monotonic` is configured.
    """

    def __init__(
        self,
        *,
        target_precision: float = 0.65,
        kp: float = 0.22,
        ki: float = 0.08,
        kd: float = 0.10,
        base_conf_gate: float = 0.50,
    ) -> None:
        self.target_precision = target_precision
        self.kp = kp
        self.ki = ki
        self.kd = kd
        self.base_conf_gate = base_conf_gate
        self._survived = 0
        self._killed = 0
        self._integral = 0.0
        self._prev_err = 0.0
        self._node_durations: list[float] = []

    def record_step(self, *, survived: int, killed_fp: int, duration_s: float) -> None:
        self._survived += max(0, survived)
        self._killed += max(0, killed_fp)
        if duration_s > 0.0:
            self._node_durations.append(duration_s)
            if len(self._node_durations) > 20:
                self._node_durations.pop(0)

        total_judged = self._survived + self._killed
        if total_judged >= 2:
            # Smoothed survival precision with light Beta(1, 0.5) prior
            prec = (self._survived + 1.0) / (total_judged + 1.5)
            err = self.target_precision - prec  # >0 means FP rate is too high
            self._integral = max(-0.6, min(0.6, self._integral + err))
            self._prev_err = err

    def compute_action(
        self,
        *,
        remaining_nodes: int,
        concurrency: int = 4,
        deadline_monotonic: float | None = None,
        now_monotonic: float | None = None,
    ) -> ControlAction:
        total_judged = self._survived + self._killed
        if total_judged < 2:
            err = 0.0
            u_prec = 0.0
        else:
            prec = (self._survived + 1.0) / (total_judged + 1.5)
            err = self.target_precision - prec
            deriv = err - self._prev_err
            u_prec = self.kp * err + self.ki * self._integral + self.kd * deriv

        # Clamp candidate confidence gate tightly to [0.46, 0.66] so recall is never choked
        conf_gate = round(max(0.46, min(0.66, self.base_conf_gate + u_prec)), 2)
        falsify_delta = 1 if u_prec >= 0.08 else 0

        # Horizon pacing (MPC-style): compare projected completion time vs remaining deadline
        deep_delta = 0
        if deadline_monotonic is not None and remaining_nodes > 0 and self._node_durations:
            now = time.monotonic() if now_monotonic is None else now_monotonic
            rem_s = deadline_monotonic - now
            avg_node_s = sum(self._node_durations) / len(self._node_durations)
            proj_s = (avg_node_s * remaining_nodes) / max(1, concurrency)
            if rem_s > 0 and proj_s > rem_s * 1.15:
                deep_delta = -1
            elif rem_s > proj_s * 2.0 and err <= 0.05:
                deep_delta = 1

        return ControlAction(
            candidate_conf_gate=conf_gate,
            deep_turn_delta=deep_delta,
            falsify_turn_delta=falsify_delta,
            fp_error=round(err, 3),
        )


# ---------------------------------------------------------------------------
# 3. Structured Reasoning Grounding Audit (VERA-inspired)
# ---------------------------------------------------------------------------


def audit_reasoning_grounding(
    repo_root: Path,
    *,
    file_path: str,
    trigger_line: int,
    root_predicate: str,
    root_cause: str = "",
    window_radius: int = 35,
) -> dict[str, Any]:
    """Verify that code symbols cited in a finding's reasoning actually appear near `trigger_line`.

    Catches fabricated execution paths where an LLM invents plausible-sounding variable or
    function names that do not exist in the target file.
    """
    full_path = repo_root / file_path
    if not full_path.is_file():
        return {"grounded": False, "reason": "file_missing", "matched_symbols": [], "missing_symbols": [], "ratio": 0.0}

    lines = full_path.read_text(encoding="utf-8", errors="replace").splitlines()
    if trigger_line < 1 or trigger_line > len(lines):
        return {"grounded": False, "reason": "line_out_of_range", "matched_symbols": [], "missing_symbols": [], "ratio": 0.0}

    trig_text = lines[trigger_line - 1].strip()
    is_block_comment_cont = trig_text == "*" or trig_text.startswith(("* ", "*\t", "*/"))
    if not trig_text or trig_text.startswith(("//", "/*")) or is_block_comment_cont:
        return {"grounded": False, "reason": "comment_or_blank_trigger_line", "matched_symbols": [], "missing_symbols": [], "ratio": 0.0}

    lo = max(0, trigger_line - 1 - window_radius)
    hi = min(len(lines), trigger_line + window_radius)
    local_window = "\n".join(lines[lo:hi])
    full_text = "\n".join(lines)

    # Extract camelCase / snake_case / C++ code symbols from root_predicate (preferring exact code tokens)
    raw_text = f"{root_predicate} {root_cause[:400]}"
    candidates: list[str] = []
    for tok in _CODE_IDENT_RE.findall(raw_text):
        low = tok.lower()
        if low in _GENERIC_C_WORDS or tok.startswith("CWE"):
            continue
        # Prioritize code-shaped identifiers: snake_case, camelCase, trailing `_`, or `g_` prefix
        is_code_shaped = ("_" in tok) or (any(c.isupper() for c in tok[1:]) and any(c.islower() for c in tok))
        if is_code_shaped and tok not in candidates:
            candidates.append(tok)
        if len(candidates) >= 10:
            break

    if not candidates:
        return {"grounded": True, "reason": "no_specific_code_symbols", "matched_symbols": [], "missing_symbols": [], "ratio": 1.0}

    matched_local = [s for s in candidates if s in local_window]
    matched_file = [s for s in candidates if s in full_text]
    missing = [s for s in candidates if s not in full_text]
    ratio = round(len(matched_file) / len(candidates), 3)
    grounded = bool(matched_local) or (ratio >= 0.40)
    return {
        "grounded": grounded,
        "reason": "ok" if grounded else "cited_symbols_absent_from_window",
        "matched_symbols": matched_local[:6] or matched_file[:6],
        "missing_symbols": missing[:6],
        "ratio": ratio,
    }
