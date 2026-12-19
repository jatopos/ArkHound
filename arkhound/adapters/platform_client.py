"""Official OpenHarmony CTF platform API adapter for ArkHound.

Aligned directly with `openharmonyctf-platformskill`:
- Cookie-jar player session auth (`~/.cache/harmony_ctf_platform/agent.cookies`, MozillaCookieJar)
- Automatic `GET /api/config` X25519 + SHA-256 + AES-GCM encryption for `password` & `flag` fields
- Never solves or bypasses CAPTCHA / PoW challenges (halts and asks user to authenticate via browser)
- Deterministic preflight checks before every submission:
  * Falsifier `SURVIVED` survival gate + safe attempt cap (<= 10)
  * Strict format validation: L1 (`rel/path:line`), L2 (`40-hex SHA`), L3 (`CWE-<int>`)
  * Live challenge state check: `cooldown.cooldownUntil`, `challengeLock.isLocked`,
    `bannedTrackId`/`bannedLevel`, and per-track `Solved`/`Banned`/`Locked` status
  * Strict `trackId` binding (omitted on L1, mandatory on L2/L3) + `/status/{submitId}` polling
  * Zero-day ticket gate (`canSubmitZeroDay`) and sensitive-field redaction in all logs/outputs
"""

from __future__ import annotations

import asyncio
import base64
import datetime as dt
import json
import os
import re
import secrets
import stat
import subprocess
import time
from http.cookiejar import MozillaCookieJar
from pathlib import Path
from typing import Any
from urllib.parse import urljoin

from arkhound.config import AppConfig
from arkhound.controller.state_db import StateDB

L1_RE = re.compile(r"^[^:\s]+:(\d+)(?:-(\d+))?$")
SHA40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
CWE_RE = re.compile(r"^CWE-[1-9]\d*$")

SENSITIVE_EXACT_KEYS: frozenset[str] = frozenset(
    {
        "answer",
        "banonanswers",
        "bantriggeranswer",
        "flag",
        "flags",
        "flagvalue",
        "lockonanswers",
        "rawanswer",
        "triggeranswer",
    }
)
SENSITIVE_KEY_PARTS: tuple[str, ...] = (
    "cookie",
    "invitecode",
    "password",
    "privatekey",
    "secret",
    "teamtoken",
    "token",
)


class SubmissionGuardError(RuntimeError):
    """Raised when a submission fails validation, cooldown/ban/lock, attempt cap, or falsifier gates."""

    def __init__(
        self,
        message: str,
        *,
        scope: str | None = None,
        resets_at: float | None = None,
        used: int | None = None,
        limit: int | None = None,
        remaining: int | None = None,
    ) -> None:
        super().__init__(message)
        self.scope = scope
        self.resets_at = resets_at
        self.used = used
        self.limit = limit
        self.remaining = remaining


class CaptchaRequiredError(SubmissionGuardError):
    """Raised when the platform requires interactive CAPTCHA / PoW authentication by the user."""


def redact_sensitive(data: Any) -> Any:
    """Recursively redact sensitive answer, trap, cookie, password, and token fields."""
    if isinstance(data, dict):
        redacted: dict[str, Any] = {}
        for key, value in data.items():
            normalized = key.replace("_", "").replace("-", "").lower()
            if normalized in SENSITIVE_EXACT_KEYS or any(part in normalized for part in SENSITIVE_KEY_PARTS):
                redacted[key] = "<redacted>"
            else:
                redacted[key] = redact_sensitive(value)
        return redacted
    if isinstance(data, list):
        return [redact_sensitive(item) for item in data]
    return data


def encrypt_api_data(plain_text: str, public_key: str | None) -> str:
    """Encrypt `password` / `flag` payloads using platform X25519 + SHA-256 + AES-GCM when `apiPublicKey` is set."""
    if not public_key:
        return plain_text
    try:
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import x25519
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError as exc:
        raise SubmissionGuardError(
            "Server enables apiPublicKey encryption, but package 'cryptography' is missing (`pip install cryptography`)."
        ) from exc

    recipient = x25519.X25519PublicKey.from_public_bytes(base64.b64decode(public_key))
    ephemeral = x25519.X25519PrivateKey.generate()
    shared = ephemeral.exchange(recipient)
    digest = hashes.Hash(hashes.SHA256())
    digest.update(shared)
    key = digest.finalize()
    nonce = secrets.token_bytes(12)
    ciphertext = AESGCM(key).encrypt(nonce, plain_text.encode("utf-8"), None)
    ephemeral_public = ephemeral.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return base64.b64encode(ephemeral_public + nonce + ciphertext).decode("ascii")


def _parse_timestamp_epoch(raw: Any) -> float | None:
    """Parse an ISO-8601 string or Unix epoch (sec or ms) into Unix epoch seconds."""
    if raw is None or raw == "":
        return None
    if isinstance(raw, (int, float)):
        val = float(raw)
        if val > 1e12:
            val /= 1000.0
        return val
    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            return None
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            parsed = dt.datetime.fromisoformat(text)
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=dt.timezone.utc)
            return parsed.timestamp()
        except ValueError:
            return None
    return None


def _parse_timestamp_is_future(raw: Any) -> bool:
    """Return True if an ISO-8601 string or Unix epoch timestamp lies in the future."""
    ts = _parse_timestamp_epoch(raw)
    return ts is not None and ts > time.time()


def compact_games(payload: Any) -> dict[str, Any]:
    games = payload.get("data", payload) if isinstance(payload, dict) else payload
    if not isinstance(games, list):
        return {"raw": redact_sensitive(payload)}
    rows = []
    now = time.time()
    for game in games:
        start = game.get("start")
        end = game.get("end")
        state = "unknown"
        if isinstance(start, str) or isinstance(end, str):
            state = "listed"
        elif isinstance(start, (int, float)) and isinstance(end, (int, float)):
            s_val = start / 1000.0 if start > 1e12 else start
            e_val = end / 1000.0 if end > 1e12 else end
            state = "pending" if now < s_val else ("ended" if now > e_val else "running")
        rows.append(
            {
                "id": game.get("id"),
                "title": game.get("title"),
                "summary": game.get("summary"),
                "state": state,
                "start": start,
                "end": end,
                "limit": game.get("limit"),
            }
        )
    return {"games": rows, "total": payload.get("total") if isinstance(payload, dict) else len(rows)}


def compact_details(payload: Any) -> dict[str, Any]:
    if not isinstance(payload, dict):
        return {"raw": redact_sensitive(payload)}
    challenges = []
    raw_ch = payload.get("challenges")
    if isinstance(raw_ch, dict):
        for category, items in raw_ch.items():
            for item in items or []:
                challenges.append(
                    {
                        "id": item.get("id"),
                        "title": item.get("title"),
                        "category": category,
                        "score": item.get("score"),
                        "solved": item.get("solved"),
                        "repository": item.get("repository"),
                    }
                )
    elif isinstance(raw_ch, list):
        for item in raw_ch:
            challenges.append(
                {
                    "id": item.get("id"),
                    "title": item.get("title"),
                    "category": item.get("category"),
                    "score": item.get("score"),
                    "solved": item.get("solved"),
                    "repository": item.get("repository"),
                }
            )
    return {
        "rank": payload.get("rank"),
        "challengeCount": payload.get("challengeCount"),
        "zeroDayNdayScoreRequirement": payload.get("zeroDayNdayScoreRequirement"),
        "ndayScore": payload.get("ndayScore"),
        "canSubmitZeroDay": payload.get("canSubmitZeroDay"),
        "cooldownMinutes": payload.get("cooldownMinutes"),
        "challenges": challenges,
    }


def compact_challenge(payload: Any) -> dict[str, Any]:
    """Return safe challenge-state summary stripping raw answer/trap fields."""
    if not isinstance(payload, dict):
        return {"raw": redact_sensitive(payload)}

    def _compact_level(lv: Any) -> dict[str, Any]:
        if not isinstance(lv, dict):
            return {"rawType": type(lv).__name__}
        return {
            "level": lv.get("level"),
            "title": lv.get("title"),
            "status": lv.get("status"),
            "attemptsUsed": lv.get("attemptsUsed"),
            "solvedAt": lv.get("solvedAt"),
            "unlocksAt": lv.get("unlocksAt"),
        }

    tracks = [
        {
            "trackId": t.get("trackId"),
            "title": t.get("title"),
            "isEnabled": t.get("isEnabled", True),
            "levels": [_compact_level(lv) for lv in (t.get("levels") or [])],
        }
        for t in (payload.get("tracks") or [])
        if isinstance(t, dict)
    ]

    visible_flags = [
        {
            "level": fl.get("level"),
            "trackId": fl.get("trackId"),
            "answerType": fl.get("answerType"),
            "isSolved": fl.get("isSolved"),
        }
        for fl in (payload.get("flags") or [])
        if isinstance(fl, dict)
    ]

    lock = payload.get("challengeLock")
    if isinstance(lock, dict):
        lock = {
            "isLocked": lock.get("isLocked"),
            "unlocksAt": lock.get("unlocksAt"),
            "reason": lock.get("reason"),
            "bannedTrackId": lock.get("bannedTrackId"),
            "bannedLevel": lock.get("bannedLevel"),
        }

    sc = payload.get("submissionControl")
    compact_sc: dict[str, Any] | None = None
    if isinstance(sc, dict):
        compact_sc = {
            k: sc.get(k)
            for k in ("gameDailyTeam", "challengeDailyTeam", "challengeTotalTeam", "cooldown")
            if k in sc
        }

    return {
        "id": payload.get("id"),
        "title": payload.get("title"),
        "repository": payload.get("repository"),
        "score": payload.get("score"),
        "attempts": payload.get("attempts"),
        "currentLevel": payload.get("currentLevel"),
        "activeTrackId": payload.get("activeTrackId"),
        "cooldown": payload.get("cooldown"),
        "challengeLock": lock,
        "submissionControl": compact_sc,
        "tracks": tracks,
        "visibleFlags": visible_flags,
    }


class CompetitionPlatformClient:
    """Cookie-authenticated OpenHarmony CTF backend client with deterministic anti-Trap guardrails."""

    def __init__(self, cfg: AppConfig, db: StateDB) -> None:
        self.cfg = cfg
        self.db = db
        self.base_url = cfg.platform.resolve_base_url()
        self.cookie_jar_path = cfg.platform.resolve_cookie_jar()
        self.jar = MozillaCookieJar(str(self.cookie_jar_path))
        self._client: Any = None
        self._config_cache: dict[str, Any] | None = None
        self._captcha_cache: dict[str, Any] | None = None

    def _get_client(self) -> Any:
        if self._client is None:
            try:
                import httpx
            except ModuleNotFoundError as exc:
                raise SubmissionGuardError("Live platform calls require httpx (`pip install httpx`).") from exc

            cookies = httpx.Cookies()
            loaded_any = False
            if self.cookie_jar_path.is_file():
                if self.cookie_jar_path.suffix.lower() == ".json":
                    loaded_any = self._load_json_session_cookies(self.cookie_jar_path, cookies)
                else:
                    try:
                        self.jar.load(ignore_discard=True, ignore_expires=True)
                        # Sort cookies by RFC 6265 path specificity descending (and newer expiry first)
                        # and deduplicate per (domain, name) so a stale `path=/` cookie never shadows `/harmonyctf`.
                        ordered = sorted(
                            self.jar,
                            key=lambda c: (len(str(c.path or "")), float(c.expires or 0)),
                            reverse=True,
                        )
                        seen_keys: set[tuple[str, str]] = set()
                        for c in ordered:
                            key = (str(c.domain or "").lower(), str(c.name or ""))
                            if key in seen_keys:
                                continue
                            seen_keys.add(key)
                            cookies.set(c.name, c.value, domain=c.domain, path=c.path)
                            loaded_any = True
                    except OSError:
                        pass
            if not loaded_any:
                # Seamless fallback to official `ohctf_cli.py` JSON session (`~/.ohctf_session.json`)
                ohctf_sess = Path(os.environ.get("OHCTF_SESSION_FILE") or "~/.ohctf_session.json").expanduser()
                if ohctf_sess.is_file():
                    self._load_json_session_cookies(ohctf_sess, cookies)

            no_proxy = str(os.environ.get("OHCTF_NO_PROXY") or "").strip().lower() in {"1", "true", "yes"}
            self._client = httpx.AsyncClient(
                headers={"Accept": "application/json"},
                cookies=cookies,
                timeout=self.cfg.platform.timeout_s,
                follow_redirects=True,
                trust_env=(not no_proxy),
            )
        return self._client

    def _load_json_session_cookies(self, session_path: Path, cookies: Any) -> bool:
        """Load `HarmonyCTF_Token` and sibling cookies from an `ohctf_cli.py` JSON session file."""
        try:
            data = json.loads(session_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return False
        if not isinstance(data, dict):
            return False
        raw_cookies = data.get("cookies")
        if not isinstance(raw_cookies, dict) or not raw_cookies:
            return False
        saved_base = str(data.get("base_url") or "").strip().rstrip("/")
        if saved_base and saved_base != self.base_url.rstrip("/"):
            # Only reuse cookies when host matches
            from urllib.parse import urlparse

            if urlparse(saved_base).netloc != urlparse(self.base_url).netloc:
                return False
        loaded = False
        for k, v in raw_cookies.items():
            if isinstance(k, str) and isinstance(v, str) and v:
                cookies.set(k, v)
                loaded = True
        return loaded

    def _save_cookies(self) -> None:
        if self._client is None:
            return
        self.cookie_jar_path.parent.mkdir(parents=True, exist_ok=True)
        for cookie in self._client.cookies.jar:
            self.jar.set_cookie(cookie)
        try:
            self.jar.save(ignore_discard=True, ignore_expires=True)
            self.cookie_jar_path.chmod(stat.S_IRUSR | stat.S_IWUSR)
        except OSError:
            pass

    async def aclose(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    async def _request_json(self, method: str, path: str, **kwargs: Any) -> Any:
        url = urljoin(self.base_url, path.lstrip("/"))
        method_up = method.upper()
        # Only retry idempotent GET requests on transient transport/5xx hiccups; NEVER auto-retry POST submissions
        max_attempts = 3 if method_up == "GET" else 1
        resp: Any = None
        for attempt in range(max_attempts):
            try:
                resp = await self._get_client().request(method_up, url, **kwargs)
            except Exception as exc:  # noqa: BLE001
                if attempt + 1 < max_attempts:
                    await asyncio.sleep(0.8 * (attempt + 1))
                    continue
                raise SubmissionGuardError(f"Network error on {method_up} {path}: {exc}") from exc
            if resp.headers.get_list("set-cookie"):
                self._save_cookies()
            if resp.status_code in {502, 503, 504} and attempt + 1 < max_attempts:
                await asyncio.sleep(0.8 * (attempt + 1))
                continue
            break
        assert resp is not None
        if resp.status_code >= 400:
            scope: str | None = None
            resets_at: float | None = None
            used_v: int | None = None
            limit_v: int | None = None
            rem_v: int | None = None
            try:
                raw_json = resp.json()
                body = redact_sensitive(raw_json)
                if isinstance(raw_json, dict) and raw_json.get("scope"):
                    scope = str(raw_json.get("scope"))
                    resets_at = _parse_timestamp_epoch(raw_json.get("resetsAt") or raw_json.get("cooldownUntil"))
                    used_v = int(raw_json["used"]) if raw_json.get("used") is not None else None
                    limit_v = int(raw_json["limit"]) if raw_json.get("limit") is not None else None
                    rem_v = int(raw_json["remaining"]) if raw_json.get("remaining") is not None else None
            except ValueError:
                body = resp.text[:400]
            raise SubmissionGuardError(
                f"HTTP {resp.status_code} on {method_up} {path}: {json.dumps(body, ensure_ascii=False)}",
                scope=scope,
                resets_at=resets_at,
                used=used_v,
                limit=limit_v,
                remaining=rem_v,
            )
        if not resp.content:
            return None
        try:
            return resp.json()
        except ValueError:
            return resp.text

    # ------------------------------------------------------------------
    # Platform Discovery & Account Endpoints
    # ------------------------------------------------------------------
    async def get_config(self) -> dict[str, Any]:
        if self._config_cache is None:
            data = await self._request_json("GET", "/api/config")
            self._config_cache = data if isinstance(data, dict) else {}
        return self._config_cache

    async def get_captcha(self) -> dict[str, Any]:
        if self._captcha_cache is None:
            data = await self._request_json("GET", "/api/captcha")
            self._captcha_cache = data if isinstance(data, dict) else {}
        return self._captcha_cache

    async def whoami(self) -> dict[str, Any]:
        data = await self._request_json("GET", "/api/account/profile")
        return redact_sensitive(data) if isinstance(data, dict) else {"raw": data}

    async def login(self, username: str, password: str, *, captcha_token: str | None = None) -> dict[str, Any]:
        """Log in via `/api/account/login`. Refuses to auto-solve CAPTCHA/PoW gates."""
        cap = await self.get_captcha()
        cap_type = str(cap.get("type") or "None")
        if cap_type != "None" and not captcha_token:
            raise CaptchaRequiredError(
                f"Platform requires '{cap_type}' human/PoW verification. "
                "Please sign in via the browser UI or supply an authenticated cookie jar at "
                f"{self.cookie_jar_path} (or pass a user-obtained --captcha-token)."
            )
        pub_key = (await self.get_config()).get("apiPublicKey")
        payload: dict[str, Any] = {
            "userName": username,
            "password": encrypt_api_data(password, pub_key if isinstance(pub_key, str) else None),
        }
        if captcha_token:
            payload["challenge"] = captcha_token
        await self._request_json("POST", "/api/account/login", json=payload)
        return {"ok": True, "cookieJar": str(self.cookie_jar_path)}

    async def list_games(self, *, count: int = 50, skip: int = 0) -> dict[str, Any]:
        data = await self._request_json("GET", "/api/game", params={"count": count, "skip": skip})
        return compact_games(data)

    async def get_game(self, game_id: int) -> dict[str, Any]:
        data = await self._request_json("GET", f"/api/game/{game_id}")
        return redact_sensitive(data) if isinstance(data, dict) else {"raw": data}

    async def list_teams(self) -> Any:
        data = await self._request_json("GET", "/api/team")
        return redact_sensitive(data)

    async def check_game(self, game_id: int) -> Any:
        data = await self._request_json("GET", f"/api/game/{game_id}/check")
        return redact_sensitive(data)

    async def get_game_details(self, game_id: int) -> dict[str, Any]:
        data = await self._request_json("GET", f"/api/game/{game_id}/details")
        return compact_details(data)

    async def get_scoreboard(self, game_id: int) -> dict[str, Any]:
        """Fetch live game scoreboard (team rankings, bloods, and score timelines)."""
        data = await self._request_json("GET", f"/api/game/{game_id}/scoreboard")
        return redact_sensitive(data) if isinstance(data, dict) else {"raw": redact_sensitive(data)}

    async def get_notices(self, game_id: int) -> list[dict[str, Any]]:
        """Fetch live game notices (first/second/third bloods, score adjustments, announcements)."""
        data = await self._request_json("GET", f"/api/game/{game_id}/notices")
        items: Any = data
        if isinstance(data, dict):
            for key in ("data", "notices", "items", "list"):
                if isinstance(data.get(key), list):
                    items = data[key]
                    break
        if isinstance(items, list):
            return [redact_sensitive(item) for item in items if isinstance(item, dict)]
        return []

    async def get_challenge_status(self, game_id: int, challenge_id: int) -> dict[str, Any]:
        data = await self._request_json("GET", f"/api/game/{game_id}/challenges/{challenge_id}")
        return compact_challenge(data)

    async def poll_submission_status(self, game_id: int, challenge_id: int, submit_id: int) -> Any:
        data = await self._request_json("GET", f"/api/game/{game_id}/challenges/{challenge_id}/status/{submit_id}")
        return redact_sensitive(data)

    # ------------------------------------------------------------------
    # Deterministic Validation & Anti-Trap Preflight Guards
    # ------------------------------------------------------------------
    @staticmethod
    def validate_level1(answer: str, repo_root: Path | None = None) -> tuple[str, str]:
        cleaned = answer.strip().replace("\\", "/").lstrip("/")
        m = L1_RE.match(cleaned)
        if not m:
            raise SubmissionGuardError(f"Invalid Level 1 format (expected rel/path:line or rel/path:start-end): {answer!r}")
        rel_path, line_spec = cleaned.rsplit(":", 1)
        start_line = int(m.group(1))
        end_line = int(m.group(2)) if m.group(2) else start_line
        if start_line <= 0 or end_line < start_line:
            raise SubmissionGuardError(f"Invalid Level 1 line range: {line_spec}")
        if repo_root is not None:
            # Handle both full OHOS prefix (`base/sensors/...`) and repo-relative paths
            target = repo_root / rel_path
            if not target.is_file() and rel_path.count("/") >= 1:
                parts = Path(rel_path).parts
                for trim in (3, 2, 1):
                    if len(parts) > trim:
                        cand = repo_root.joinpath(*parts[trim:])
                        if cand.is_file():
                            target = cand
                            break
            if not target.is_file():
                raise SubmissionGuardError(f"Level 1 file missing on baseline: {rel_path}")
            total_lines = len(target.read_text(encoding="utf-8", errors="replace").splitlines())
            if end_line > total_lines:
                raise SubmissionGuardError(f"Level 1 line {end_line} exceeds baseline file length ({total_lines})")
        return rel_path, line_spec

    @staticmethod
    def validate_level2(
        commit_sha: str,
        git_repo_root: Path | None = None,
        baseline_ref: str = "HEAD",
    ) -> str:
        cleaned = commit_sha.strip()
        if not SHA40_RE.match(cleaned):
            raise SubmissionGuardError(f"Invalid Level 2 commit hash (expected 40-char SHA): {commit_sha!r}")
        sha_lower = cleaned.lower()
        if git_repo_root is not None and (git_repo_root / ".git").exists():
            git_env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
            chk_obj = subprocess.run(
                ["git", "-C", str(git_repo_root), "cat-file", "-t", sha_lower],
                capture_output=True,
                text=True,
                env=git_env,
                timeout=5,
                check=False,
            )
            if chk_obj.returncode != 0 or chk_obj.stdout.strip() != "commit":
                raise SubmissionGuardError(
                    f"Level 2 commit {sha_lower} does not exist in local git repository {git_repo_root}."
                )
            ref = baseline_ref.strip() or "HEAD"
            chk_ref = subprocess.run(
                ["git", "-C", str(git_repo_root), "rev-parse", "--verify", f"{ref}^{{commit}}"],
                capture_output=True,
                text=True,
                env=git_env,
                timeout=5,
                check=False,
            )
            effective_ref = ref if chk_ref.returncode == 0 else "HEAD"
            chk_anc = subprocess.run(
                ["git", "-C", str(git_repo_root), "merge-base", "--is-ancestor", sha_lower, effective_ref],
                capture_output=True,
                text=True,
                env=git_env,
                timeout=5,
                check=False,
            )
            if chk_anc.returncode != 0:
                raise SubmissionGuardError(
                    f"Level 2 commit {sha_lower} is not an ancestor of {effective_ref} in {git_repo_root}."
                )
        return sha_lower

    @staticmethod
    def validate_level3(cwe_id: str) -> str:
        cleaned = cwe_id.strip().upper()
        if not CWE_RE.match(cleaned):
            raise SubmissionGuardError(f"Invalid Level 3 CWE format (expected CWE-<int>): {cwe_id!r}")
        return cleaned

    @staticmethod
    def check_challenge_state_guards(
        challenge_state: dict[str, Any],
        *,
        level: int,
        track_id: str | None = None,
        max_attempts_per_vuln: int = 10,
        safe_attempt_cap: int = 10,
    ) -> tuple[bool, str]:
        """Inspect live compact challenge state for cooldowns, submissionControl quotas, challenge locks, trap bans, or solved levels."""
        sc = challenge_state.get("submissionControl")
        if isinstance(sc, dict):
            for q_key, label in (
                ("gameDailyTeam", "GameDailyTeam"),
                ("challengeDailyTeam", "ChallengeDailyTeam"),
                ("challengeTotalTeam", "ChallengeTotalTeam"),
            ):
                q = sc.get(q_key)
                if isinstance(q, dict) and not q.get("unlimited"):
                    exceeded = bool(q.get("exceeded"))
                    rem = q.get("remaining")
                    if exceeded or (rem is not None and int(rem) <= 0):
                        return (
                            False,
                            f"{label} quota exceeded ({q.get('used')}/{q.get('limit')}, resetsAt={q.get('resetsAt')})",
                        )
            sc_cd = sc.get("cooldown")
            if isinstance(sc_cd, dict) and _parse_timestamp_is_future(sc_cd.get("cooldownUntil")):
                return False, f"Challenge is in cooldown until {sc_cd.get('cooldownUntil')}"

        cooldown = challenge_state.get("cooldown")
        if isinstance(cooldown, dict) and _parse_timestamp_is_future(cooldown.get("cooldownUntil")):
            return False, f"Challenge is in cooldown until {cooldown.get('cooldownUntil')}"

        if challenge_state.get("challengeLocked"):
            return False, f"Challenge is locked (unlocksAt={challenge_state.get('unlocksAt')})"

        lock = challenge_state.get("challengeLock")
        if isinstance(lock, dict):
            if lock.get("isLocked"):
                return False, f"Challenge is locked (reason={lock.get('reason')}, unlocksAt={lock.get('unlocksAt')})"
            if lock.get("bannedTrackId") and (track_id is None or lock.get("bannedTrackId") == track_id):
                if lock.get("bannedLevel") in (None, level):
                    return False, f"Trap/ban active on track={lock.get('bannedTrackId')} level={lock.get('bannedLevel')}"

        eff_cap = min(max_attempts_per_vuln, safe_attempt_cap)
        if track_id:
            for tr in challenge_state.get("tracks") or []:
                if tr.get("trackId") != track_id:
                    continue
                if tr.get("isEnabled") is False:
                    return False, f"Track {track_id} is disabled on platform"
                track_used = 0
                for lv in tr.get("levels") or []:
                    used = int(lv.get("attemptsUsed") or 0)
                    track_used += used
                    if lv.get("level") == level:
                        status = str(lv.get("status") or "")
                        if status in {"Solved", "Banned", "Locked"}:
                            return False, f"Track {track_id} Level {level} already has status={status}"
                        if eff_cap > 0 and used >= eff_cap:
                            return False, f"Track {track_id} Level {level} reached attempt cap ({used}/{eff_cap})"
                if max_attempts_per_vuln > 0 and track_used >= max_attempts_per_vuln:
                    return False, f"Track {track_id} reached total attempt cap ({track_used}/{max_attempts_per_vuln})"
        return True, "OK"

    def _check_finding_guards(
        self,
        finding_id: str,
        *,
        level: int = 1,
        ignore_attempt_cap: bool = False,
    ) -> dict[str, Any]:
        matches = [f for f in self.db.list_findings() if f["finding_id"] == finding_id]
        if not matches:
            raise SubmissionGuardError(f"Finding not found in StateDB: {finding_id}")
        finding = matches[0]
        if finding["falsify_verdict"] != "SURVIVED":
            raise SubmissionGuardError(
                f"Blocked submission for {finding_id}: falsify_verdict={finding['falsify_verdict']} (must be SURVIVED)."
            )
        if not ignore_attempt_cap:
            if level == 1:
                min_conf = float(self.cfg.platform.min_submit_confidence or 0.0)
                f_conf = float(finding.get("confidence") or 0.0)
                if min_conf > 0.0 and f_conf < min_conf:
                    raise SubmissionGuardError(
                        f"Blocked Level 1 submission for {finding_id}: confidence {f_conf:.2f} below min_submit_confidence ({min_conf:.2f})."
                    )
            hard_cap = self.cfg.platform.max_attempts_per_vuln
            if int(finding["submit_attempts"]) >= hard_cap:
                raise SubmissionGuardError(
                    f"Blocked submission for {finding_id}: reached attempt cap ({finding['submit_attempts']}/{hard_cap})."
                )
        return finding

    async def submit_level(
        self,
        *,
        game_id: int | None = None,
        challenge_id: int,
        finding_id: str,
        level: int,
        answer: str,
        track_id_override: str | None = None,
        dry_run: bool | None = None,
        poll: bool = True,
        ignore_attempt_cap: bool = False,
        max_l1_cap_override: int | None = None,
    ) -> dict[str, Any]:
        """Submit Level 1/2/3 via `POST /api/game/{gameId}/challenges/{challengeId}` with full guardrails."""
        gid = game_id if game_id is not None else self.cfg.platform.game_id
        if gid is None:
            raise SubmissionGuardError("Missing game_id (set platform.game_id in config or pass --game-id).")

        finding = self._check_finding_guards(finding_id, level=level, ignore_attempt_cap=ignore_attempt_cap)
        repo_root = self.cfg.resolve_repo_path(finding["repo"])

        track_id: str | None = None
        if level == 1:
            rel_path, line_spec = self.validate_level1(answer, repo_root if repo_root.exists() else None)
            clean_answer = f"{rel_path}:{line_spec}"
            # Official rule: Level 1 starts/selects a chain and MUST omit trackId
        elif level == 2:
            track_id = track_id_override or finding.get("platform_track")
            if not track_id:
                raise SubmissionGuardError(f"Level 2 requires an active trackId returned by Level 1 ({finding_id}).")
            git_root = self.cfg.resolve_git_repo_path(finding["repo"])
            bref = self.cfg.resolve_baseline_ref(finding["repo"])
            clean_answer = self.validate_level2(
                answer,
                git_repo_root=git_root if (git_root / ".git").exists() else None,
                baseline_ref=bref,
            )
        elif level == 3:
            track_id = track_id_override or finding.get("platform_track")
            if not track_id:
                raise SubmissionGuardError(f"Level 3 requires an active trackId returned by Level 1 ({finding_id}).")
            clean_answer = self.validate_level3(answer)
        else:
            raise SubmissionGuardError(f"Unsupported level: {level} (expected 1, 2, or 3)")

        effective_dry_run = (not self.cfg.platform.auto_submit) if dry_run is None else dry_run
        if effective_dry_run:
            return {
                "dry_run": True,
                "game_id": gid,
                "challenge_id": challenge_id,
                "finding_id": finding_id,
                "endpoint": f"/api/game/{gid}/challenges/{challenge_id}",
                "payload": {"level": level, "trackId": track_id, "flag": "<redacted_in_dry_run>"},
            }

        # Global local deduplication (exact + cross-wave L1 proximity) & per-track attempt cap guard before hitting network
        if self.db.has_submitted_answer(
            game_id=gid,
            challenge_id=challenge_id,
            level=level,
            answer=clean_answer,
            track_id=track_id,
        ):
            raise SubmissionGuardError(
                f"Blocked duplicate submission on challenge #{challenge_id} L{level} (already submitted locally)."
            )
        if level == 1 and not ignore_attempt_cap and self.db.has_nearby_l1_submission(
            game_id=gid,
            challenge_id=challenge_id,
            answer=clean_answer,
            reject_tolerance=5,
            accepted_tolerance=15,
        ):
            raise SubmissionGuardError(
                f"Blocked near-duplicate Level 1 submission on challenge #{challenge_id}: {clean_answer} is within tolerance of a prior submission."
            )
        if not ignore_attempt_cap:
            # Chain-unlocked scoring (L1 -> L2 -> L3) means holding back the final attempt on an un-unlocked level
            # is strictly dominated; always allow up to `max_attempts_per_vuln` (10) per track across L1/L2/L3.
            hard_cap = self.cfg.platform.max_attempts_per_vuln
            if track_id:
                track_cnt = self.db.count_challenge_submissions(
                    game_id=gid,
                    challenge_id=challenge_id,
                    track_id=track_id,
                )
                if track_cnt >= hard_cap:
                    raise SubmissionGuardError(
                        f"Blocked submission on track {track_id}: local track cap reached ({track_cnt}/{hard_cap})."
                    )

        # Mandatory live preflight check before burning an attempt
        ch_state = await self.get_challenge_status(gid, challenge_id)
        if not ignore_attempt_cap and level == 1:
            enabled_tracks = [t for t in (ch_state.get("tracks") or []) if t.get("isEnabled", True) is not False]
            num_tracks = max(1, len(enabled_tracks))
            sc_total = (ch_state.get("submissionControl") or {}).get("challengeTotalTeam") if isinstance(ch_state.get("submissionControl"), dict) else None
            if isinstance(sc_total, dict) and sc_total.get("limit") and not sc_total.get("unlimited"):
                hard_l1 = int(sc_total["limit"])
            else:
                hard_l1 = self.cfg.platform.max_attempts_per_vuln * num_tracks
            l1_challenge_cap = min(hard_l1, max(1, int(max_l1_cap_override))) if max_l1_cap_override is not None else hard_l1
            local_l1_cnt = self.db.count_challenge_submissions(
                game_id=gid,
                challenge_id=challenge_id,
                level=1,
            )
            if local_l1_cnt >= l1_challenge_cap:
                raise SubmissionGuardError(
                    f"Blocked Level 1 submission on challenge #{challenge_id}: L1 cap reached ({local_l1_cnt}/{l1_challenge_cap})."
                )
        allowed, reason = self.check_challenge_state_guards(
            ch_state,
            level=level,
            track_id=track_id,
            max_attempts_per_vuln=self.cfg.platform.max_attempts_per_vuln,
            safe_attempt_cap=self.cfg.platform.max_attempts_per_vuln,
        )
        if not allowed:
            raise SubmissionGuardError(f"Preflight guard blocked submission: {reason}")

        pub_key = (await self.get_config()).get("apiPublicKey")
        body: dict[str, Any] = {
            "flag": encrypt_api_data(clean_answer, pub_key if isinstance(pub_key, str) else None),
            "level": level,
        }
        if track_id:
            body["trackId"] = track_id

        result = await self._request_json("POST", f"/api/game/{gid}/challenges/{challenge_id}", json=body)
        if not isinstance(result, dict):
            result = {"raw": result}

        if poll and result.get("id") is not None:
            pending_states = {"pending", "judging", "running", "queued", "processing", "evaluating"}
            polled_val: Any = None
            for poll_idx in range(8):
                polled_val = await self.poll_submission_status(gid, challenge_id, int(result["id"]))
                p_lbl = ""
                if isinstance(polled_val, str):
                    p_lbl = polled_val.strip().lower()
                elif isinstance(polled_val, dict):
                    p_lbl = str(polled_val.get("status") or polled_val.get("state") or "").strip().lower()
                if p_lbl not in pending_states or poll_idx == 7:
                    break
                await asyncio.sleep(min(1.5, 0.35 * (poll_idx + 1)))
            result["polledStatus"] = polled_val

        polled_dict = result.get("polledStatus") if isinstance(result.get("polledStatus"), dict) else {}
        returned_track = (
            result.get("trackId")
            or result.get("activeTrackId")
            or polled_dict.get("trackId")
            or polled_dict.get("activeTrackId")
            if level == 1
            else track_id
        )
        if returned_track:
            result.setdefault("resolvedTrackId", str(returned_track))

        # Detect ban indicators immediately across both immediate and polled payloads
        msg_lower = str(result.get("message") or polled_dict.get("message") or "").lower()
        if (
            result.get("bannedTrackId")
            or result.get("bannedLevel") is not None
            or polled_dict.get("bannedTrackId")
            or polled_dict.get("bannedLevel") is not None
            or "banned" in msg_lower
            or "封禁" in msg_lower
        ):
            result["banDetected"] = True
        redacted_result = redact_sensitive(result)
        st_lbl = str(
            polled_dict.get("status")
            or (result.get("polledStatus") if isinstance(result.get("polledStatus"), str) else "")
            or result.get("status")
            or result.get("message")
            or ""
        )
        accepted = st_lbl in {"Accepted", "FlagSubmitted"}
        combined_err = f"{msg_lower} {st_lbl.lower()}"
        transient_reject = (
            not accepted
            and any(
                tok in combined_err
                for tok in (
                    "cooldown",
                    "冷却",
                    "too many",
                    "rate limit",
                    "service unavailable",
                    "timeout",
                    "bad gateway",
                    "internal server error",
                )
            )
        )
        counted = not transient_reject
        if counted:
            self.db.increment_submit_attempts(finding_id, track_id=returned_track)
        self.db.record_submission(
            game_id=gid,
            challenge_id=challenge_id,
            finding_id=finding_id,
            level=level,
            answer=clean_answer,
            track_id=str(returned_track) if returned_track else track_id,
            status_label=st_lbl,
            accepted=accepted,
            counted=counted,
            response=redacted_result if isinstance(redacted_result, dict) else {"raw": redacted_result},
        )
        try:
            self.cfg.logs_dir.mkdir(parents=True, exist_ok=True)
            with (self.cfg.logs_dir / "platform_submissions.jsonl").open("a", encoding="utf-8") as fh:
                fh.write(
                    json.dumps(
                        {
                            "ts": time.time(),
                            "game_id": gid,
                            "challenge_id": challenge_id,
                            "finding_id": finding_id,
                            "level": level,
                            "answer": clean_answer,
                            "track_id": str(returned_track) if returned_track else track_id,
                            "status": st_lbl,
                            "accepted": accepted,
                            "counted": counted,
                            "response": redacted_result,
                        },
                        ensure_ascii=False,
                    )
                    + "\n"
                )
        except OSError:
            pass
        return redacted_result

    # ------------------------------------------------------------------
    # 0day Ticket Endpoints (Gated by `canSubmitZeroDay`)
    # ------------------------------------------------------------------
    async def list_zeroday_tickets(self, *, game_id: int | None = None, count: int = 100, skip: int = 0) -> Any:
        gid = game_id if game_id is not None else self.cfg.platform.game_id
        params: dict[str, Any] = {"count": count, "skip": skip}
        if gid is not None:
            params["gameId"] = gid
        data = await self._request_json("GET", "/api/ext/zeroday-tickets/mine", params=params)
        return redact_sensitive(data)

    async def create_zeroday_ticket(
        self,
        *,
        game_id: int,
        finding_id: str,
        challenge_id: int | None = None,
        description: str,
        poc_notes: str = "",
        dry_run: bool | None = None,
    ) -> dict[str, Any]:
        """Create a 0day ticket after verifying `canSubmitZeroDay` gate from `/api/game/{gameId}/details`."""
        finding = self._check_finding_guards(finding_id)
        sev_map = {"CRITICAL": "Critical", "HIGH": "High", "MEDIUM": "Medium", "LOW": "Low", "NONE": "None"}
        payload = {
            "title": finding["title"],
            "description": description,
            "gameId": game_id,
            "challengeId": challenge_id,
            "severity": sev_map.get(str(finding.get("severity_est", "MEDIUM")).upper(), "Medium"),
            "module": finding["repo"],
            "filePath": finding["file_path"],
            "lineNumber": str(finding["trigger_line"]),
            "commitHash": finding.get("intro_commit") or "",
            "cwe": finding.get("cwe_id") or "",
            "poC": poc_notes,
        }

        effective_dry_run = (not self.cfg.platform.auto_submit) if dry_run is None else dry_run
        if effective_dry_run:
            return {"dry_run": True, "endpoint": "/api/ext/zeroday-tickets", "payload": redact_sensitive(payload)}

        details = await self.get_game_details(game_id)
        if not details.get("canSubmitZeroDay"):
            raise SubmissionGuardError(
                f"0day ticket gate blocked: canSubmitZeroDay=False "
                f"(ndayScore={details.get('ndayScore')}, required={details.get('zeroDayNdayScoreRequirement')})."
            )
        res = await self._request_json("POST", "/api/ext/zeroday-tickets", json=payload)
        return redact_sensitive(res) if isinstance(res, dict) else {"raw": res}
