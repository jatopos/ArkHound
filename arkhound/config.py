"""Typed configuration loader for ArkHound."""

from __future__ import annotations

import json
import os
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

_BASELINE_REF_CACHE: dict[tuple[str, str], str] = {}

BLOCKED_OFFLINE_LLM_HOSTS: frozenset[str] = frozenset(
    {
        "api.deepseek.com",
        "api.openai.com",
        "api.anthropic.com",
        "generativelanguage.googleapis.com",
        "open.bigmodel.cn",
        "openrouter.ai",
        "api.siliconflow.cn",
        "dashscope.aliyuncs.com",
        "api.moonshot.cn",
        "ark.cn-beijing.volces.com",
    }
)

DEFAULT_ONSITE_LLM_HOSTS: frozenset[str] = frozenset(
    {
        "openharmonyctf.tsinghua.edu.cn",
        "127.0.0.1",
        "localhost",
    }
)


def clear_baseline_ref_cache() -> None:
    """Clear cached git baseline ref resolutions (e.g. after switching source roots or branches)."""
    _BASELINE_REF_CACHE.clear()


@dataclass(slots=True)
class RepoTarget:
    name: str
    rel_path: str
    archetype: str  # SA_IPC | DSOFTBUS_NET | MEDIA_PARSER | ENGINE_SUBDIR
    git_repo_path: str | None = None
    subdir: str | None = None
    l1_path_prefix: str = ""
    baseline_ref: str | None = None


@dataclass(slots=True)
class ModelTierConfig:
    provider: str = "openai_compat"  # openai_compat | anthropic | gemini
    model: str = "deepseek-chat"
    base_url: str = "https://api.deepseek.com/v1"
    api_key_envs: list[str] = field(default_factory=lambda: ["OPENAI_API_KEY"])
    input_cost_per_1m: float = 0.5
    cached_input_cost_per_1m: float = 0.1
    output_cost_per_1m: float = 1.5
    max_tokens: int = 4096
    temperature: float = 0.1
    timeout_s: float = 120.0
    thinking: str = "auto"  # auto | enabled | disabled | hybrid (Anthropic reasoning-model control)
    supports_prompt_cache: bool = True
    supports_tool_choice_none: bool = True

    def resolve_api_keys(self) -> list[str]:
        keys: list[str] = []
        for env_name in self.api_key_envs:
            val = os.environ.get(env_name, "").strip()
            if val:
                keys.extend([k.strip() for k in val.split(",") if k.strip()])
        return keys


@dataclass(slots=True)
class BudgetConfig:
    max_total_usd: float = 100.0
    budget_currency: str = "USD"  # USD | CNY
    max_concurrency: int = 4
    max_worker_turns: int = 14
    max_context_chars: int = 120_000
    escalate_confidence_min: float = 0.45
    escalate_confidence_max: float = 0.85
    dispatch_interval_s: float = 0.10


DEFAULT_COOKIE_JAR = Path.home() / ".cache" / "harmony_ctf_platform" / "agent.cookies"


@dataclass(slots=True)
class PlatformConfig:
    base_url: str = "https://thuctf.tsinghua.edu.cn/harmonyctf/"
    cookie_jar: Path = field(default_factory=lambda: DEFAULT_COOKIE_JAR)
    game_id: int | None = None
    max_attempts_per_vuln: int = 10
    safe_attempt_cap: int = 8
    min_submit_confidence: float = 0.65
    auto_submit: bool = False
    timeout_s: float = 20.0

    def resolve_base_url(self) -> str:
        env_url = os.environ.get("HARMONY_CTF_BASE_URL", "").strip()
        return (env_url or self.base_url).rstrip("/") + "/"

    def resolve_cookie_jar(self) -> Path:
        env_jar = os.environ.get("HARMONY_CTF_COOKIE_JAR", "").strip()
        return Path(env_jar).expanduser() if env_jar else self.cookie_jar.expanduser()


@dataclass(slots=True)
class SanitizerConfig:
    forbidden_terms: list[str] = field(default_factory=list)
    strip_absolute_paths: bool = True
    strip_emails_and_phones: bool = True


DEFAULT_FINALS_REPOS: list[RepoTarget] = [
    RepoTarget("account_os_account", "base/account/os_account", "SA_IPC"),
    RepoTarget("ability_ability_runtime", "foundation/ability/ability_runtime", "SA_IPC"),
    RepoTarget("communication_dsoftbus", "foundation/communication/dsoftbus", "DSOFTBUS_NET"),
    RepoTarget("security_access_token", "base/security/access_token", "SA_IPC"),
    RepoTarget("bundlemanager_bundle_framework", "foundation/bundlemanager/bundle_framework", "SA_IPC"),
    RepoTarget("ability_dmsfwk", "foundation/ability/dmsfwk", "SA_IPC"),
    RepoTarget("distributeddatamgr_datamgr_service", "foundation/distributeddatamgr/datamgr_service", "DSOFTBUS_NET"),
    RepoTarget("ability_form_fwk", "foundation/ability/form_fwk", "SA_IPC"),
    RepoTarget("multimedia_player_framework", "foundation/multimedia/player_framework", "MEDIA_PARSER"),
    RepoTarget("multimedia_image_framework", "foundation/multimedia/image_framework", "MEDIA_PARSER"),
]


@dataclass(slots=True)
class AppConfig:
    workspace_root: Path = Path("./runs/default")
    ohos_source_root: Path = Path("./ohos_src/OpenHarmony-v7.0-Release")
    sepolicy_root: Path = Path("./ohos_src/OpenHarmony-v7.0-Release/base/security/selinux_adapter")
    advisory_mirror_root: Path | None = None
    release_tag: str = "OpenHarmony-7.0-Release"
    upstream_ref: str = "origin/master"
    offline_mode: bool = False
    repos: list[RepoTarget] = field(default_factory=lambda: list(DEFAULT_FINALS_REPOS))
    tier1: ModelTierConfig = field(default_factory=ModelTierConfig)
    tier2: ModelTierConfig = field(default_factory=ModelTierConfig)
    tier3: ModelTierConfig = field(default_factory=ModelTierConfig)
    budget: BudgetConfig = field(default_factory=BudgetConfig)
    platform: PlatformConfig = field(default_factory=PlatformConfig)
    sanitizer: SanitizerConfig = field(default_factory=SanitizerConfig)

    @property
    def db_path(self) -> Path:
        return self.workspace_root / "arkhound.db"

    @property
    def logs_dir(self) -> Path:
        return self.workspace_root / "logs"

    def get_tier_config(self, tier: int) -> ModelTierConfig:
        if tier <= 1:
            return self.tier1
        if tier == 2:
            return self.tier2
        return self.tier3

    def resolve_repo_path(self, repo_name: str) -> Path:
        root = self.ohos_source_root.expanduser()
        for repo in self.repos:
            if repo.name == repo_name:
                direct = root / repo.name
                if direct.exists():
                    return direct
                return root / repo.rel_path
        return root / repo_name

    def resolve_git_repo_path(self, repo_name: str) -> Path:
        for repo in self.repos:
            if repo.name == repo_name and repo.git_repo_path:
                return Path(repo.git_repo_path).expanduser()
        src_path = self.resolve_repo_path(repo_name)
        if (src_path / ".git").exists():
            return src_path
        # Check shared hydrated .git cache when tarball source has no inline .git
        env_cache = os.environ.get("ARKHOUND_GIT_CACHE_DIR", "").strip()
        if env_cache:
            cache_root = Path(env_cache).expanduser().resolve()
        else:
            ws = self.workspace_root.expanduser().resolve()
            cache_root = (ws.parent.parent / ".arkhound_git_cache") if ws.parent.name == "runs" else (ws / ".arkhound_git_cache")
        cached = cache_root / repo_name
        if (cached / ".git").exists():
            return cached
        return src_path

    def resolve_baseline_ref(self, repo_name: str) -> str:
        for repo in self.repos:
            if repo.name == repo_name and repo.baseline_ref:
                return repo.baseline_ref
        git_root = self.resolve_git_repo_path(repo_name)
        if not (git_root / ".git").exists():
            return self.release_tag
        cache_key = (str(git_root.resolve()), self.release_tag)
        cached = _BASELINE_REF_CACHE.get(cache_key)
        if cached is not None:
            return cached
        env = dict(os.environ)
        env["GIT_TERMINAL_PROMPT"] = "0"
        try:
            chk = subprocess.run(
                ["git", "-C", str(git_root), "rev-parse", "--verify", f"{self.release_tag}^{{commit}}"],
                capture_output=True,
                text=True,
                env=env,
                timeout=5,
                check=False,
            )
            if chk.returncode == 0:
                _BASELINE_REF_CACHE[cache_key] = self.release_tag
                return self.release_tag
            head_chk = subprocess.run(
                ["git", "-C", str(git_root), "rev-parse", "--verify", "HEAD^{commit}"],
                capture_output=True,
                text=True,
                env=env,
                timeout=5,
                check=False,
            )
            if head_chk.returncode == 0 and head_chk.stdout.strip():
                resolved = head_chk.stdout.strip()
                _BASELINE_REF_CACHE[cache_key] = resolved
                return resolved
        except (OSError, subprocess.SubprocessError):
            pass
        return self.release_tag

    def is_offline_mode(self) -> bool:
        if self.offline_mode:
            return True
        return os.environ.get("ARKHOUND_OFFLINE_MODE", "").strip().lower() in {"1", "true", "yes"}

    def resolve_repo_subdir(self, repo_name: str) -> str | None:
        for repo in self.repos:
            if repo.name == repo_name and repo.subdir:
                return repo.subdir.replace("\\", "/").strip("/")
        return None

    def resolve_advisory_mirror_root(self) -> Path | None:
        if self.advisory_mirror_root is not None:
            return self.advisory_mirror_root.expanduser()
        env_dir = os.environ.get("ARKHOUND_ADVISORY_DIR", "").strip()
        if env_dir:
            return Path(env_dir).expanduser()
        # Auto-discover sibling local `advisories/security` clone next to `ohos_source_root`
        src_root = self.ohos_source_root.expanduser()
        for cand in (
            src_root.parent / "advisories" / "security",
            src_root / "advisories" / "security",
            self.workspace_root.expanduser().parent / "advisories" / "security",
        ):
            if cand.is_dir():
                return cand
        return None


def validate_offline_gateway_allowlist(cfg: AppConfig, *, strict_onsite: bool = False) -> None:
    """Enforce onsite network isolation rules so no tier leaks source code to external LLM APIs."""
    if not cfg.is_offline_mode() and not strict_onsite:
        return
    extra_env = os.environ.get("ARKHOUND_ALLOWED_LLM_HOSTS", "").strip()
    allowed_hosts = set(DEFAULT_ONSITE_LLM_HOSTS)
    if extra_env:
        allowed_hosts.update(h.strip().lower() for h in extra_env.split(",") if h.strip())

    violations: list[str] = []
    for tier_idx in (1, 2, 3):
        tcfg = cfg.get_tier_config(tier_idx)
        parsed = urlparse(tcfg.base_url.strip())
        host = (parsed.hostname or "").lower()
        if not host:
            violations.append(f"tier{tier_idx}: missing/invalid base_url {tcfg.base_url!r}")
            continue
        if host in BLOCKED_OFFLINE_LLM_HOSTS:
            violations.append(f"tier{tier_idx}: external LLM host {host!r} is forbidden in offline/onsite mode")
            continue
        if strict_onsite and host not in allowed_hosts:
            violations.append(
                f"tier{tier_idx}: host {host!r} not in onsite gateway allowlist ({sorted(allowed_hosts)})"
            )
    if violations:
        raise RuntimeError("Offline/onsite LLM gateway policy violation: " + "; ".join(violations))


def _parse_tier(raw: dict[str, Any] | None, fallback: ModelTierConfig) -> ModelTierConfig:
    if not raw:
        return fallback
    return ModelTierConfig(
        provider=str(raw.get("provider", fallback.provider)),
        model=str(raw.get("model", fallback.model)),
        base_url=str(raw.get("base_url", fallback.base_url)),
        api_key_envs=list(raw.get("api_key_envs", fallback.api_key_envs)),
        input_cost_per_1m=float(raw.get("input_cost_per_1m", fallback.input_cost_per_1m)),
        cached_input_cost_per_1m=float(raw.get("cached_input_cost_per_1m", fallback.cached_input_cost_per_1m)),
        output_cost_per_1m=float(raw.get("output_cost_per_1m", fallback.output_cost_per_1m)),
        max_tokens=int(raw.get("max_tokens", fallback.max_tokens)),
        temperature=float(raw.get("temperature", fallback.temperature)),
        timeout_s=float(raw.get("timeout_s", fallback.timeout_s)),
        thinking=str(raw.get("thinking", fallback.thinking)).strip().lower() or "auto",
        supports_prompt_cache=bool(raw.get("supports_prompt_cache", fallback.supports_prompt_cache)),
        supports_tool_choice_none=bool(raw.get("supports_tool_choice_none", fallback.supports_tool_choice_none)),
    )


def _load_dotenv(search_dirs: list[Path]) -> None:
    """Load KEY=VALUE pairs from local `.env` files without overriding existing env vars."""
    for base in search_dirs:
        env_file = base / ".env"
        if not env_file.is_file():
            continue
        for raw_line in env_file.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            key = k.strip()
            val = v.strip().strip('"').strip("'")
            if key and key not in os.environ:
                os.environ[key] = val


def load_config(path: str | Path | None = None) -> AppConfig:
    search_dirs = [Path.cwd()]
    if path is not None:
        search_dirs.insert(0, Path(path).resolve().parent)
    _load_dotenv(search_dirs)

    cfg = AppConfig()
    if path is None:
        return cfg
    cfg_path = Path(path)
    if not cfg_path.exists():
        raise FileNotFoundError(f"Config file not found: {cfg_path}")

    raw_text = cfg_path.read_text(encoding="utf-8")
    if cfg_path.suffix.lower() == ".json":
        data = json.loads(raw_text) or {}
    else:
        try:
            import yaml
        except ModuleNotFoundError as exc:
            raise RuntimeError("Loading YAML config requires PyYAML (`pip install pyyaml`) or a .json config file.") from exc
        data = yaml.safe_load(raw_text) or {}
    cfg.workspace_root = Path(data.get("workspace_root", cfg.workspace_root)).expanduser()
    cfg.ohos_source_root = Path(data.get("ohos_source_root", cfg.ohos_source_root)).expanduser()
    cfg.sepolicy_root = Path(data.get("sepolicy_root", cfg.sepolicy_root)).expanduser()
    if data.get("advisory_mirror_root"):
        cfg.advisory_mirror_root = Path(data["advisory_mirror_root"]).expanduser()
    cfg.release_tag = str(data.get("release_tag", cfg.release_tag))
    cfg.upstream_ref = str(data.get("upstream_ref", cfg.upstream_ref))
    cfg.offline_mode = bool(data.get("offline_mode", cfg.offline_mode))

    if "repos" in data and isinstance(data["repos"], list):
        cfg.repos = [
            RepoTarget(
                name=str(r["name"]),
                rel_path=str(r.get("rel_path", r["name"])),
                archetype=str(r.get("archetype", "SA_IPC")),
                git_repo_path=str(Path(r["git_repo_path"]).expanduser()) if r.get("git_repo_path") else None,
                subdir=str(r["subdir"]) if r.get("subdir") else None,
                l1_path_prefix=str(r.get("l1_path_prefix", "")),
                baseline_ref=str(r["baseline_ref"]) if r.get("baseline_ref") else None,
            )
            for r in data["repos"]
        ]

    models_raw = data.get("models") or {}
    cfg.tier1 = _parse_tier(models_raw.get("tier1"), cfg.tier1)
    cfg.tier2 = _parse_tier(models_raw.get("tier2"), cfg.tier2)
    cfg.tier3 = _parse_tier(models_raw.get("tier3"), cfg.tier3)

    if b := data.get("budget"):
        raw_max_total = b.get("max_total_budget", b.get("max_total_usd", cfg.budget.max_total_usd))
        cfg.budget = BudgetConfig(
            max_total_usd=float(raw_max_total),
            budget_currency=str(b.get("budget_currency", cfg.budget.budget_currency)).strip().upper() or "USD",
            max_concurrency=int(b.get("max_concurrency", cfg.budget.max_concurrency)),
            max_worker_turns=int(b.get("max_worker_turns", cfg.budget.max_worker_turns)),
            max_context_chars=int(b.get("max_context_chars", cfg.budget.max_context_chars)),
            escalate_confidence_min=float(b.get("escalate_confidence_min", cfg.budget.escalate_confidence_min)),
            escalate_confidence_max=float(b.get("escalate_confidence_max", cfg.budget.escalate_confidence_max)),
            dispatch_interval_s=float(b.get("dispatch_interval_s", cfg.budget.dispatch_interval_s)),
        )

    if p := data.get("platform"):
        raw_game_id = p.get("game_id")
        raw_jar = p.get("cookie_jar")
        cfg.platform = PlatformConfig(
            base_url=str(p.get("base_url", cfg.platform.base_url)),
            cookie_jar=Path(raw_jar).expanduser() if raw_jar else cfg.platform.cookie_jar,
            game_id=int(raw_game_id) if raw_game_id not in (None, "") else None,
            max_attempts_per_vuln=int(p.get("max_attempts_per_vuln", cfg.platform.max_attempts_per_vuln)),
            safe_attempt_cap=int(p.get("safe_attempt_cap", cfg.platform.safe_attempt_cap)),
            min_submit_confidence=float(p.get("min_submit_confidence", cfg.platform.min_submit_confidence)),
            auto_submit=bool(p.get("auto_submit", cfg.platform.auto_submit)),
            timeout_s=float(p.get("timeout_s", cfg.platform.timeout_s)),
        )

    if s := data.get("sanitizer"):
        cfg.sanitizer = SanitizerConfig(
            forbidden_terms=list(s.get("forbidden_terms", [])),
            strip_absolute_paths=bool(s.get("strip_absolute_paths", True)),
            strip_emails_and_phones=bool(s.get("strip_emails_and_phones", True)),
        )

    return cfg
