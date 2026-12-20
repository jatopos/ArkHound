#!/usr/bin/env python3
"""
OpenHarmony CTF (Capture The Flaw) Contestant Platform CLI.

Covers all User-role platform interactions:
  - Platform config, global posts, game notices (including launch decryption key)
  - Account registration, login/logout (cookie persistence), profile
  - Team listing, creation, invite codes, joining, updating, leaving
  - Game discovery, join-check, joining (with commitmentAccepted=true), scoreboard
  - Challenge listing, track/level inspection, submission quota & cooldown dashboard
  - Safe 3-level flag submission with pre-flight quota/cooldown/trackId validation
  - Personal submission history, submission status lookup, writeups, appeal tickets

Dependencies: Python 3.8+ standard library + `requests` (pre-installed on competition machines).
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import stat
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

try:
    import requests
except ImportError:
    sys.stderr.write("ERROR: 'requests' package is required (pip install requests).\n")
    sys.exit(2)


DEFAULT_BASE_URL = "https://thuctf.tsinghua.edu.cn/harmonyctf"
DEFAULT_SESSION_FILE = os.path.expanduser("~/.ohctf_session.json")
CST = dt.timezone(dt.timedelta(hours=8))


def fmt_ms(ts_ms: Optional[int]) -> str:
    if ts_ms is None or ts_ms == 0:
        return "-"
    try:
        return dt.datetime.fromtimestamp(ts_ms / 1000.0, tz=CST).strftime("%Y-%m-%d %H:%M:%S CST")
    except Exception:
        return str(ts_ms)


def now_ms() -> int:
    return int(time.time() * 1000)


class OhCtfClient:
    def __init__(
        self,
        base_url: Optional[str] = None,
        session_file: str = DEFAULT_SESSION_FILE,
        no_proxy: bool = False,
        timeout: int = 30,
    ) -> None:
        self.session_file = Path(session_file).expanduser()
        self.timeout = timeout
        self.session = requests.Session()
        if no_proxy:
            self.session.trust_env = False
        self.session.headers.update({"Accept": "application/json"})

        saved = self._read_session_file()
        resolved_url = (
            base_url
            or os.environ.get("OHCTF_BASE_URL")
            or (saved.get("base_url") if saved else None)
            or DEFAULT_BASE_URL
        )
        self.base_url = resolved_url.rstrip("/")
        self._load_session(saved)

    def _read_session_file(self) -> Optional[Dict[str, Any]]:
        if not self.session_file.exists():
            return None
        try:
            return json.loads(self.session_file.read_text(encoding="utf-8"))
        except Exception:
            return None

    def _load_session(self, data: Optional[Dict[str, Any]] = None) -> None:
        if not data:
            return
        try:
            saved_base = data.get("base_url")
            # Only reuse cookies matching this base_url (or if saved_base is absent)
            if saved_base and saved_base.rstrip("/") != self.base_url:
                return
            for k, v in (data.get("cookies") or {}).items():
                self.session.cookies.set(k, v)
        except Exception:
            pass

    def set_base_url(self, new_url: str) -> None:
        new_url = new_url.rstrip("/")
        if new_url != self.base_url:
            self.session.cookies.clear()
        self.base_url = new_url
        self._save_session()

    def _save_session(self) -> None:
        payload = {
            "base_url": self.base_url,
            "updated_at": dt.datetime.now(tz=CST).isoformat(),
            "cookies": requests.utils.dict_from_cookiejar(self.session.cookies),
        }
        self.session_file.parent.mkdir(parents=True, exist_ok=True)
        self.session_file.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        try:
            os.chmod(self.session_file, stat.S_IRUSR | stat.S_IWUSR)
        except OSError:
            pass

    def clear_session(self) -> None:
        self.session.cookies.clear()
        if self.session_file.exists():
            try:
                self.session_file.unlink()
            except OSError:
                pass

    def request(
        self,
        method: str,
        path: str,
        *,
        params: Optional[Dict[str, Any]] = None,
        json_body: Any = None,
        raw_body: Optional[bytes] = None,
        headers: Optional[Dict[str, str]] = None,
        files: Any = None,
        save_cookies: bool = False,
    ) -> requests.Response:
        url = f"{self.base_url}/{path.lstrip('/')}"
        req_headers = dict(headers or {})
        kwargs: Dict[str, Any] = {
            "params": params,
            "headers": req_headers,
            "timeout": self.timeout,
        }
        if files is not None:
            kwargs["files"] = files
        elif raw_body is not None:
            kwargs["data"] = raw_body
        elif json_body is not None:
            kwargs["json"] = json_body

        resp = self.session.request(method.upper(), url, **kwargs)
        if save_cookies and resp.ok:
            self._save_session()
        return resp


def parse_json_or_text(resp: requests.Response) -> Any:
    if not resp.text or not resp.text.strip():
        return None
    try:
        return resp.json()
    except ValueError:
        return resp.text


def emit_error_and_exit(resp: requests.Response, as_json: bool) -> None:
    body = parse_json_or_text(resp)
    if as_json:
        print(json.dumps({"ok": False, "status": resp.status_code, "error": body}, ensure_ascii=False, indent=2))
    else:
        sys.stderr.write(f"HTTP {resp.status_code}: ")
        if isinstance(body, dict):
            title = body.get("title") or body.get("message") or json.dumps(body, ensure_ascii=False)
            sys.stderr.write(f"{title}\n")
            if "scope" in body:
                sys.stderr.write(
                    f"  scope={body.get('scope')} used={body.get('used')}/{body.get('limit')} "
                    f"remaining={body.get('remaining')} resetsAt={fmt_ms(body.get('resetsAt'))}\n"
                )
        else:
            sys.stderr.write(f"{body}\n")
    sys.exit(1)


def print_result(data: Any, as_json: bool, pretty_fn=None) -> None:
    if as_json or pretty_fn is None:
        print(json.dumps(data, ensure_ascii=False, indent=2))
    else:
        pretty_fn(data)


# ---------- Command Handlers ----------


def cmd_set_url(client: OhCtfClient, args: argparse.Namespace) -> None:
    client.set_base_url(args.url)
    print_result(
        {"ok": True, "baseUrl": client.base_url, "sessionFile": str(client.session_file)},
        args.json,
        lambda d: print(f"Active platform URL set to: {d['baseUrl']} (saved in {d['sessionFile']})"),
    )


def cmd_config(client: OhCtfClient, args: argparse.Namespace) -> None:
    r_cfg = client.request("GET", "/api/config")
    if not r_cfg.ok:
        emit_error_and_exit(r_cfg, args.json)
    r_cap = client.request("GET", "/api/captcha")
    data = {
        "baseUrl": client.base_url,
        "config": parse_json_or_text(r_cfg),
        "captcha": parse_json_or_text(r_cap) if r_cap.ok else None,
    }
    print_result(data, args.json)


def cmd_posts(client: OhCtfClient, args: argparse.Namespace) -> None:
    r = client.request("GET", "/api/posts")
    if not r.ok:
        emit_error_and_exit(r, args.json)
    data = parse_json_or_text(r) or []

    def pretty(items: List[Dict[str, Any]]) -> None:
        if not items:
            print("(no posts)")
            return
        for p in items:
            pin = "[PIN] " if p.get("isPinned") else ""
            print(f"- {pin}{p.get('id')} | {fmt_ms(p.get('time'))} | {p.get('title')}")
            if p.get("summary"):
                print(f"  {p.get('summary')}")

    print_result(data, args.json, pretty)


def cmd_post(client: OhCtfClient, args: argparse.Namespace) -> None:
    r = client.request("GET", f"/api/posts/{args.post_id}")
    if not r.ok:
        emit_error_and_exit(r, args.json)
    data = parse_json_or_text(r)

    def pretty(p: Dict[str, Any]) -> None:
        print(f"# {p.get('title')} ({p.get('id')})")
        print(f"Time: {fmt_ms(p.get('time'))} | Author: {p.get('authorName')}")
        print("-" * 60)
        print(p.get("content") or "")

    print_result(data, args.json, pretty)


def cmd_register(client: OhCtfClient, args: argparse.Namespace) -> None:
    body = {"userName": args.username, "email": args.email, "password": args.password}
    r = client.request("POST", "/api/account/register", json_body=body, save_cookies=True)
    if not r.ok:
        emit_error_and_exit(r, args.json)
    print_result(parse_json_or_text(r), args.json)


def cmd_login(client: OhCtfClient, args: argparse.Namespace) -> None:
    password = args.password or os.environ.get("OHCTF_PASSWORD")
    if not password:
        sys.stderr.write("ERROR: --password or OHCTF_PASSWORD env var is required.\n")
        sys.exit(2)
    r = client.request(
        "POST",
        "/api/account/login",
        json_body={"userName": args.username, "password": password},
        save_cookies=True,
    )
    if not r.ok:
        emit_error_and_exit(r, args.json)
    r_prof = client.request("GET", "/api/account/profile")
    profile = parse_json_or_text(r_prof) if r_prof.ok else None
    out = {
        "ok": True,
        "sessionFile": str(client.session_file),
        "cookies": list(client.session.cookies.keys()),
        "profile": profile,
    }
    print_result(
        out,
        args.json,
        lambda d: print(
            f"Logged in as {d['profile'].get('userName')} (role={d['profile'].get('role')}); "
            f"session saved to {d['sessionFile']}"
            if d.get("profile")
            else f"Logged in; session saved to {d['sessionFile']}"
        ),
    )


def cmd_logout(client: OhCtfClient, args: argparse.Namespace) -> None:
    r = client.request("POST", "/api/account/logout")
    client.clear_session()
    if not r.ok and r.status_code not in (401, 403):
        emit_error_and_exit(r, args.json)
    print_result({"ok": True, "loggedOut": True}, args.json, lambda _: print("Logged out and cleared local session."))


def cmd_profile(client: OhCtfClient, args: argparse.Namespace) -> None:
    r = client.request("GET", "/api/account/profile")
    if not r.ok:
        emit_error_and_exit(r, args.json)
    print_result(parse_json_or_text(r), args.json)


def cmd_profile_update(client: OhCtfClient, args: argparse.Namespace) -> None:
    body: Dict[str, Any] = {}
    if args.username is not None:
        body["userName"] = args.username
    if args.bio is not None:
        body["bio"] = args.bio
    if args.phone is not None:
        body["phone"] = args.phone
    if args.real_name is not None:
        body["realName"] = args.real_name
    if args.std_number is not None:
        body["stdNumber"] = args.std_number
    r = client.request("PUT", "/api/account/update", json_body=body)
    if not r.ok:
        emit_error_and_exit(r, args.json)
    print_result({"ok": True, "updated": body}, args.json, lambda _: print("Profile updated."))


def cmd_teams(client: OhCtfClient, args: argparse.Namespace) -> None:
    r = client.request("GET", "/api/team")
    if not r.ok:
        emit_error_and_exit(r, args.json)
    data = parse_json_or_text(r) or []

    def pretty(teams: List[Dict[str, Any]]) -> None:
        if not teams:
            print("(no teams yet — create one with `team-create` or join with `team-join`)")
            return
        for t in teams:
            members = ", ".join(
                f"{m.get('userName')}{'*' if m.get('captain') else ''}" for m in (t.get("members") or [])
            )
            print(f"- Team #{t.get('id')}: {t.get('name')} (locked={t.get('locked')}) | members: [{members}]")

    print_result(data, args.json, pretty)


def cmd_team_create(client: OhCtfClient, args: argparse.Namespace) -> None:
    r = client.request("POST", "/api/team", json_body={"name": args.name, "bio": args.bio or ""})
    if not r.ok:
        emit_error_and_exit(r, args.json)
    print_result(parse_json_or_text(r), args.json)


def cmd_team_update(client: OhCtfClient, args: argparse.Namespace) -> None:
    body: Dict[str, Any] = {}
    if args.name is not None:
        body["name"] = args.name
    if args.bio is not None:
        body["bio"] = args.bio
    r = client.request("PUT", f"/api/team/{args.team_id}", json_body=body)
    if not r.ok:
        emit_error_and_exit(r, args.json)
    print_result(parse_json_or_text(r), args.json)


def cmd_team_invite(client: OhCtfClient, args: argparse.Namespace) -> None:
    method = "PUT" if args.rotate else "GET"
    r = client.request(method, f"/api/team/{args.team_id}/invite")
    if not r.ok:
        emit_error_and_exit(r, args.json)
    code = parse_json_or_text(r)
    print_result({"teamId": args.team_id, "inviteCode": code}, args.json, lambda d: print(d["inviteCode"]))


def cmd_team_join(client: OhCtfClient, args: argparse.Namespace) -> None:
    # POST /api/team/accept expects a raw JSON string literal, e.g. "TeamName:3:0123..."
    r = client.request(
        "POST",
        "/api/team/accept",
        raw_body=json.dumps(args.code).encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )
    if not r.ok:
        emit_error_and_exit(r, args.json)
    print_result({"ok": True, "joined": True}, args.json, lambda _: print("Successfully joined team."))


def cmd_team_leave(client: OhCtfClient, args: argparse.Namespace) -> None:
    r = client.request("POST", f"/api/team/{args.team_id}/leave")
    if not r.ok:
        emit_error_and_exit(r, args.json)
    print_result({"ok": True, "leftTeamId": args.team_id}, args.json, lambda d: print(f"Left team #{d['leftTeamId']}."))


def cmd_team_delete(client: OhCtfClient, args: argparse.Namespace) -> None:
    r = client.request("DELETE", f"/api/team/{args.team_id}")
    if not r.ok:
        emit_error_and_exit(r, args.json)
    print_result(parse_json_or_text(r), args.json)


def cmd_games(client: OhCtfClient, args: argparse.Namespace) -> None:
    r = client.request("GET", "/api/game", params={"count": args.count, "skip": args.skip})
    if not r.ok:
        emit_error_and_exit(r, args.json)
    data = parse_json_or_text(r)

    def pretty(payload: Dict[str, Any]) -> None:
        items = payload.get("data") or []
        print(f"Total games: {payload.get('total', len(items))}")
        for g in items:
            print(
                f"- Game #{g.get('id')}: {g.get('title')} | "
                f"{fmt_ms(g.get('start'))} -> {fmt_ms(g.get('end'))}"
            )

    print_result(data, args.json, pretty)


def cmd_game(client: OhCtfClient, args: argparse.Namespace) -> None:
    r = client.request("GET", f"/api/game/{args.game_id}")
    if not r.ok:
        emit_error_and_exit(r, args.json)
    data = parse_json_or_text(r)

    def pretty(g: Dict[str, Any]) -> None:
        print(f"Game #{g.get('id')}: {g.get('title')}")
        print(f"  Window: {fmt_ms(g.get('start'))} -> {fmt_ms(g.get('end'))}")
        print(
            f"  Status: {g.get('status')} | Team: {g.get('teamName')} | "
            f"InviteCodeRequired: {g.get('inviteCodeRequired')} | TeamsJoined: {g.get('teamCount')}"
        )
        if g.get("divisions"):
            divs = ", ".join(f"{d.get('id')}:{d.get('name')}" for d in g["divisions"])
            print(f"  Divisions: {divs}")
        if g.get("summary"):
            print(f"  Summary: {g.get('summary')}")

    print_result(data, args.json, pretty)


def cmd_game_check(client: OhCtfClient, args: argparse.Namespace) -> None:
    r = client.request("GET", f"/api/game/{args.game_id}/check")
    if not r.ok:
        emit_error_and_exit(r, args.json)
    print_result(parse_json_or_text(r), args.json)


def cmd_game_join(client: OhCtfClient, args: argparse.Namespace) -> None:
    body = {
        "teamId": args.team_id,
        "divisionId": args.division_id,
        "inviteCode": args.invite_code,
        "commitmentAccepted": True,
    }
    r = client.request("POST", f"/api/game/{args.game_id}", json_body=body)
    if not r.ok:
        emit_error_and_exit(r, args.json)
    print_result(
        {"ok": True, "gameId": args.game_id, "teamId": args.team_id},
        args.json,
        lambda d: print(f"Joined Game #{d['gameId']} with Team #{d['teamId']}."),
    )


def cmd_game_leave(client: OhCtfClient, args: argparse.Namespace) -> None:
    r = client.request("DELETE", f"/api/game/{args.game_id}")
    if not r.ok:
        emit_error_and_exit(r, args.json)
    print_result({"ok": True, "leftGameId": args.game_id}, args.json, lambda d: print(f"Left Game #{d['leftGameId']}."))


def cmd_notices(client: OhCtfClient, args: argparse.Namespace) -> None:
    r = client.request(
        "GET",
        f"/api/game/{args.game_id}/notices",
        params={"count": args.count, "skip": args.skip},
    )
    if not r.ok:
        emit_error_and_exit(r, args.json)
    data = parse_json_or_text(r) or []

    def pretty(items: List[Dict[str, Any]]) -> None:
        if not items:
            print("(no notices)")
            return
        for n in items:
            vals = " | ".join(str(v) for v in (n.get("values") or []))
            print(f"- [#{n.get('id')} {n.get('type')}] {fmt_ms(n.get('time'))}: {vals}")

    print_result(data, args.json, pretty)


def cmd_scoreboard(client: OhCtfClient, args: argparse.Namespace) -> None:
    r = client.request("GET", f"/api/game/{args.game_id}/scoreboard")
    if not r.ok:
        emit_error_and_exit(r, args.json)
    data = parse_json_or_text(r)

    def pretty(sb: Dict[str, Any]) -> None:
        print(f"Scoreboard updated: {fmt_ms(sb.get('updateTimeUtc'))} | Challenges: {sb.get('challengeCount')}")
        items = sorted(sb.get("items") or [], key=lambda x: (x.get("rank") or 999999, -(x.get("score") or 0)))
        for it in items[: args.top]:
            print(
                f"  #{it.get('rank'):>3} | {it.get('name')} (teamId={it.get('id')}) | "
                f"score={it.get('score')} | solved={it.get('solvedCount')}"
            )

    print_result(data, args.json, pretty)


def flatten_challenges(details: Dict[str, Any]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for cat, chals in (details.get("challenges") or {}).items():
        for c in chals or []:
            item = dict(c)
            item.setdefault("category", cat)
            out.append(item)
    out.sort(key=lambda x: x.get("id", 0))
    return out


def cmd_details(client: OhCtfClient, args: argparse.Namespace) -> None:
    r = client.request("GET", f"/api/game/{args.game_id}/details")
    if not r.ok:
        emit_error_and_exit(r, args.json)
    data = parse_json_or_text(r)

    def pretty(d: Dict[str, Any]) -> None:
        rank = d.get("rank") or {}
        chals = flatten_challenges(d)
        print(
            f"Team: {rank.get('name')} (id={rank.get('id')}) | Rank: {rank.get('rank')} | "
            f"Score: {rank.get('score')} | Challenges: {len(chals)}"
        )
        for c in chals:
            print(
                f"  - cid={c.get('id'):>4} | {c.get('title')} "
                f"(repo={c.get('repository')}, cat={c.get('category')}, score={c.get('score')}, solved={c.get('solved')})"
            )

    print_result(data, args.json, pretty)


def format_quota_line(sc: Optional[Dict[str, Any]], lock: Optional[Dict[str, Any]]) -> str:
    if not sc:
        return "(no submissionControl)"
    parts = []
    for key, label in [
        ("challengeTotalTeam", "chalTotal"),
        ("challengeDailyTeam", "chalDaily"),
        ("gameDailyTeam", "gameDaily"),
    ]:
        q = sc.get(key)
        if not q:
            continue
        if q.get("unlimited"):
            parts.append(f"{label}=unlimited")
        else:
            flag = " [EXCEEDED]" if q.get("exceeded") else ""
            parts.append(f"{label}={q.get('used')}/{q.get('limit')}(rem={q.get('remaining')}){flag}")
    cd = sc.get("cooldown")
    if cd:
        until = cd.get("cooldownUntil")
        cd_active = until is not None and until > now_ms()
        cd_str = f"wrong={cd.get('wrongCount')}/{cd.get('wrongAnswerLimit')}"
        if cd_active:
            cd_str += f" [COOLDOWN until {fmt_ms(until)}]"
        parts.append(cd_str)
    if lock and lock.get("isLocked"):
        parts.append(f"[LOCKED until {fmt_ms(lock.get('unlocksAt'))}: {lock.get('reason')}]")
    return " | ".join(parts)


def cmd_challenge(client: OhCtfClient, args: argparse.Namespace) -> None:
    r = client.request("GET", f"/api/game/{args.game_id}/challenges/{args.challenge_id}")
    if not r.ok:
        emit_error_and_exit(r, args.json)
    data = parse_json_or_text(r)

    def pretty(c: Dict[str, Any]) -> None:
        print(
            f"Challenge #{c.get('id')}: {c.get('title')} (repo={c.get('repository')}, "
            f"score={c.get('score')}, attempts={c.get('attempts')}, allSolved={c.get('allEnabledFlagsSolved')})"
        )
        print(f"  Quota   : {format_quota_line(c.get('submissionControl'), c.get('challengeLock'))}")
        print(f"  Active  : activeTrackId={c.get('activeTrackId')} | currentLevel={c.get('currentLevel')}")
        tracks = c.get("tracks") or []
        print(f"  Tracks ({len(tracks)}):")
        for idx, t in enumerate(tracks, 1):
            lvls = ", ".join(
                f"L{l.get('level')}({l.get('title')})={l.get('status')}[att={l.get('attemptsUsed')}]"
                for l in (t.get("levels") or [])
            )
            print(f"    {idx}. {t.get('trackId')} | {lvls}")

    print_result(data, args.json, pretty)


def cmd_quota(client: OhCtfClient, args: argparse.Namespace) -> None:
    if args.challenge_id is not None:
        r = client.request("GET", f"/api/game/{args.game_id}/challenges/{args.challenge_id}")
        if not r.ok:
            emit_error_and_exit(r, args.json)
        c = parse_json_or_text(r)
        summary = [
            {
                "challengeId": c.get("id"),
                "title": c.get("title"),
                "repository": c.get("repository"),
                "allSolved": c.get("allEnabledFlagsSolved"),
                "submissionControl": c.get("submissionControl"),
                "challengeLock": c.get("challengeLock"),
            }
        ]
    else:
        r_det = client.request("GET", f"/api/game/{args.game_id}/details")
        if not r_det.ok:
            emit_error_and_exit(r_det, args.json)
        chals = flatten_challenges(parse_json_or_text(r_det))
        summary = []
        for ch in chals:
            rc = client.request("GET", f"/api/game/{args.game_id}/challenges/{ch['id']}")
            if not rc.ok:
                continue
            c = parse_json_or_text(rc)
            summary.append(
                {
                    "challengeId": c.get("id"),
                    "title": c.get("title"),
                    "repository": c.get("repository"),
                    "allSolved": c.get("allEnabledFlagsSolved"),
                    "submissionControl": c.get("submissionControl"),
                    "challengeLock": c.get("challengeLock"),
                }
            )

    def pretty(rows: List[Dict[str, Any]]) -> None:
        if not rows:
            print("(no challenges)")
            return
        g_daily = (rows[0].get("submissionControl") or {}).get("gameDailyTeam")
        if g_daily:
            print(
                f"Game Daily Quota: {g_daily.get('used')}/{g_daily.get('limit')} "
                f"(remaining={g_daily.get('remaining')}, exceeded={g_daily.get('exceeded')}, "
                f"resetsAt={fmt_ms(g_daily.get('resetsAt'))})"
            )
        for row in rows:
            solved_tag = " [ALL SOLVED]" if row.get("allSolved") else ""
            print(
                f"  - cid={row['challengeId']:>4} {row['title']}{solved_tag}: "
                f"{format_quota_line(row.get('submissionControl'), row.get('challengeLock'))}"
            )

    print_result(summary, args.json, pretty)


def cmd_submit(client: OhCtfClient, args: argparse.Namespace) -> None:
    level = args.level
    track_id = args.track_id

    # Strict local parameter validation matching ScoringService.cs
    if level == 1 and track_id:
        sys.stderr.write("ERROR: Level 1 submission MUST NOT include --track-id (server rejects it with HTTP 400).\n")
        sys.exit(2)
    if level >= 2 and not track_id:
        sys.stderr.write(f"ERROR: Level {level} submission REQUIRES --track-id (returned by Level 1 match).\n")
        sys.exit(2)

    # Pre-flight quota / cooldown / lock check (unless --force)
    if not args.force:
        r_pre = client.request("GET", f"/api/game/{args.game_id}/challenges/{args.challenge_id}")
        if not r_pre.ok:
            emit_error_and_exit(r_pre, args.json)
        c = parse_json_or_text(r_pre)
        lock = c.get("challengeLock") or {}
        sc = c.get("submissionControl") or {}
        reasons: List[str] = []
        if lock.get("isLocked"):
            reasons.append(f"Challenge is locked until {fmt_ms(lock.get('unlocksAt'))} ({lock.get('reason')})")
        for key in ("gameDailyTeam", "challengeDailyTeam", "challengeTotalTeam"):
            q = sc.get(key) or {}
            if q.get("exceeded"):
                reasons.append(f"{key} quota exceeded ({q.get('used')}/{q.get('limit')}, resetsAt={fmt_ms(q.get('resetsAt'))})")
        cd = sc.get("cooldown") or {}
        if cd.get("cooldownUntil") and cd["cooldownUntil"] > now_ms():
            reasons.append(f"Challenge in cooldown until {fmt_ms(cd['cooldownUntil'])}")
        if level >= 2:
            matched_track = next((t for t in (c.get("tracks") or []) if t.get("trackId") == track_id), None)
            if matched_track:
                lvl_map = {l.get("level"): l.get("status") for l in (matched_track.get("levels") or [])}
                if lvl_map.get(level) == "Solved":
                    reasons.append(f"Track {track_id} Level {level} is already Solved")
                elif lvl_map.get(level - 1) != "Solved":
                    reasons.append(f"Track {track_id} Level {level - 1} is not Solved yet (status={lvl_map.get(level - 1)})")
                elif lvl_map.get(level) == "Banned":
                    reasons.append(f"Track {track_id} Level {level} is Banned")
        if reasons:
            payload = {"ok": False, "preflightBlocked": True, "reasons": reasons, "submissionControl": sc}
            if args.json:
                print(json.dumps(payload, ensure_ascii=False, indent=2))
            else:
                sys.stderr.write("PRE-FLIGHT BLOCKED (submission NOT sent; use --force to override):\n")
                for rsn in reasons:
                    sys.stderr.write(f"  - {rsn}\n")
            sys.exit(3)

    body: Dict[str, Any] = {"flag": args.flag, "level": level}
    if track_id:
        body["trackId"] = track_id

    r = client.request("POST", f"/api/game/{args.game_id}/challenges/{args.challenge_id}", json_body=body)
    if not r.ok:
        emit_error_and_exit(r, args.json)
    data = parse_json_or_text(r)

    def pretty(res: Dict[str, Any]) -> None:
        print(
            f"Submission #{res.get('id')} | Message: {res.get('message')} | "
            f"Level: {res.get('level')} | TrackId: {res.get('trackId')} | "
            f"TrackComplete: {res.get('isTrackComplete')} | SolvedTracks: {res.get('solvedCount')}"
        )
        print(f"  Quota: {format_quota_line(res.get('submissionControl'), {'isLocked': res.get('challengeLocked'), 'unlocksAt': res.get('unlocksAt')})}")

    print_result(data, args.json, pretty)


def cmd_status(client: OhCtfClient, args: argparse.Namespace) -> None:
    r = client.request(
        "GET",
        f"/api/game/{args.game_id}/challenges/{args.challenge_id}/status/{args.submit_id}",
    )
    if not r.ok:
        emit_error_and_exit(r, args.json)
    res = parse_json_or_text(r)
    print_result({"submitId": args.submit_id, "status": res}, args.json, lambda d: print(d["status"]))


def cmd_submissions(client: OhCtfClient, args: argparse.Namespace) -> None:
    params: Dict[str, Any] = {"count": args.count, "skip": args.skip}
    if args.game_id is not None:
        params["gameId"] = args.game_id
    if args.challenge_id is not None:
        params["challengeId"] = args.challenge_id
    r = client.request("GET", "/api/ext/submissions/mine", params=params)
    if not r.ok:
        emit_error_and_exit(r, args.json)
    data = parse_json_or_text(r) or []

    def pretty(items: List[Dict[str, Any]]) -> None:
        if not items:
            print("(no submission records for current user)")
            return
        for it in items:
            print(
                f"- subId={it.get('submissionId')} | {fmt_ms(it.get('createdAt'))} | "
                f"game={it.get('gameId')} cid={it.get('challengeId')} ({it.get('challengeName')}) | "
                f"L{it.get('level')} track={it.get('trackId')} | "
                f"type={it.get('submissionType')} scoreChange={it.get('scoreChange')}"
            )

    print_result(data, args.json, pretty)


def cmd_tickets(client: OhCtfClient, args: argparse.Namespace) -> None:
    params: Dict[str, Any] = {"count": args.count, "skip": args.skip}
    if args.game_id is not None:
        params["gameId"] = args.game_id
    r = client.request("GET", "/api/ext/tickets/mine", params=params)
    if not r.ok:
        emit_error_and_exit(r, args.json)
    print_result(parse_json_or_text(r), args.json)


def cmd_ticket_create(client: OhCtfClient, args: argparse.Namespace) -> None:
    body: Dict[str, Any] = {"submissionId": args.submission_id, "description": args.desc}
    if args.game_id is not None:
        body["gameId"] = args.game_id
    r = client.request("POST", "/api/ext/tickets", json_body=body)
    if not r.ok:
        emit_error_and_exit(r, args.json)
    print_result(parse_json_or_text(r), args.json)


def cmd_writeup_info(client: OhCtfClient, args: argparse.Namespace) -> None:
    r = client.request("GET", f"/api/game/{args.game_id}/writeup")
    if not r.ok:
        emit_error_and_exit(r, args.json)
    print_result(parse_json_or_text(r), args.json)


def cmd_writeup_upload(client: OhCtfClient, args: argparse.Namespace) -> None:
    p = Path(args.file)
    if not p.exists() or p.suffix.lower() != ".pdf":
        sys.stderr.write("ERROR: Writeup must be an existing .pdf file (<= 20 MB).\n")
        sys.exit(2)
    with p.open("rb") as fh:
        r = client.request(
            "POST",
            f"/api/game/{args.game_id}/writeup",
            files={"file": (p.name, fh, "application/pdf")},
        )
    if not r.ok:
        emit_error_and_exit(r, args.json)
    print_result({"ok": True, "uploaded": p.name}, args.json, lambda d: print(f"Uploaded writeup: {d['uploaded']}"))


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="OpenHarmony CTF Contestant Platform CLI")
    p.add_argument(
        "--base-url",
        default=None,
        help=f"Platform base URL (priority: --base-url > OHCTF_BASE_URL > saved session > {DEFAULT_BASE_URL})",
    )
    p.add_argument("--session-file", default=os.environ.get("OHCTF_SESSION_FILE", DEFAULT_SESSION_FILE))
    p.add_argument(
        "--no-proxy",
        action="store_true",
        default=os.environ.get("OHCTF_NO_PROXY", "").lower() in ("1", "true", "yes"),
        help="Bypass HTTP_PROXY/HTTPS_PROXY environment variables",
    )
    p.add_argument("--json", action="store_true", help="Output raw JSON")

    sub = p.add_subparsers(dest="cmd", required=True)

    sp = sub.add_parser("set-url", help="Save default platform base URL into session file")
    sp.add_argument("url", help="Platform base URL, e.g. https://thuctf.tsinghua.edu.cn/harmonyctf")
    sp.set_defaults(func=cmd_set_url)

    sub.add_parser("config", help="Show platform config and captcha status").set_defaults(func=cmd_config)
    sub.add_parser("posts", help="List site-wide posts/announcements").set_defaults(func=cmd_posts)

    sp = sub.add_parser("post", help="Read full content of a site post")
    sp.add_argument("post_id")
    sp.set_defaults(func=cmd_post)

    sp = sub.add_parser("register", help="Register a new contestant account")
    sp.add_argument("--username", required=True)
    sp.add_argument("--email", required=True)
    sp.add_argument("--password", required=True)
    sp.set_defaults(func=cmd_register)

    sp = sub.add_parser("login", help="Log in and persist session cookie")
    sp.add_argument("--username", required=True)
    sp.add_argument("--password", default=None, help="Password (or set OHCTF_PASSWORD)")
    sp.set_defaults(func=cmd_login)

    sub.add_parser("logout", help="Log out and clear saved session").set_defaults(func=cmd_logout)
    sub.add_parser("profile", help="Show current user profile").set_defaults(func=cmd_profile)

    sp = sub.add_parser("profile-update", help="Update current user profile fields")
    sp.add_argument("--username", default=None)
    sp.add_argument("--bio", default=None)
    sp.add_argument("--phone", default=None)
    sp.add_argument("--real-name", default=None)
    sp.add_argument("--std-number", default=None)
    sp.set_defaults(func=cmd_profile_update)

    sub.add_parser("teams", help="List teams you belong to").set_defaults(func=cmd_teams)

    sp = sub.add_parser("team-create", help="Create a new team")
    sp.add_argument("--name", required=True)
    sp.add_argument("--bio", default="")
    sp.set_defaults(func=cmd_team_create)

    sp = sub.add_parser("team-update", help="Update team name/bio (captain)")
    sp.add_argument("team_id", type=int)
    sp.add_argument("--name", default=None)
    sp.add_argument("--bio", default=None)
    sp.set_defaults(func=cmd_team_update)

    sp = sub.add_parser("team-invite", help="Get (or rotate) team invite code (captain)")
    sp.add_argument("team_id", type=int)
    sp.add_argument("--rotate", action="store_true", help="Generate a new invite code")
    sp.set_defaults(func=cmd_team_invite)

    sp = sub.add_parser("team-join", help="Join a team using its invite code")
    sp.add_argument("code", help="Invite code from captain (<TeamName>:<teamId>:<32-hex>)")
    sp.set_defaults(func=cmd_team_join)

    sp = sub.add_parser("team-leave", help="Leave a team")
    sp.add_argument("team_id", type=int)
    sp.set_defaults(func=cmd_team_leave)

    sp = sub.add_parser("team-delete", help="Delete a team (captain, only if unlocked)")
    sp.add_argument("team_id", type=int)
    sp.set_defaults(func=cmd_team_delete)

    sp = sub.add_parser("games", help="List contests")
    sp.add_argument("--count", type=int, default=20)
    sp.add_argument("--skip", type=int, default=0)
    sp.set_defaults(func=cmd_games)

    sp = sub.add_parser("game", help="Inspect a contest")
    sp.add_argument("game_id", type=int)
    sp.set_defaults(func=cmd_game)

    sp = sub.add_parser("game-check", help="Check joined teams and joinable divisions for a contest")
    sp.add_argument("game_id", type=int)
    sp.set_defaults(func=cmd_game_check)

    sp = sub.add_parser("game-join", help="Join a contest with your team")
    sp.add_argument("game_id", type=int)
    sp.add_argument("--team-id", type=int, required=True)
    sp.add_argument("--invite-code", default=None)
    sp.add_argument("--division-id", type=int, default=None)
    sp.set_defaults(func=cmd_game_join)

    sp = sub.add_parser("game-leave", help="Leave a contest")
    sp.add_argument("game_id", type=int)
    sp.set_defaults(func=cmd_game_leave)

    sp = sub.add_parser("notices", help="View contest announcements (e.g. decryption key)")
    sp.add_argument("game_id", type=int)
    sp.add_argument("--count", type=int, default=50)
    sp.add_argument("--skip", type=int, default=0)
    sp.set_defaults(func=cmd_notices)

    sp = sub.add_parser("scoreboard", help="View contest scoreboard")
    sp.add_argument("game_id", type=int)
    sp.add_argument("--top", type=int, default=30)
    sp.set_defaults(func=cmd_scoreboard)

    sp = sub.add_parser("details", help="List all challenges and your team rank in a contest")
    sp.add_argument("game_id", type=int)
    sp.set_defaults(func=cmd_details)

    sp = sub.add_parser("challenge", help="Inspect tracks, levels, quotas and cooldown for a challenge")
    sp.add_argument("game_id", type=int)
    sp.add_argument("challenge_id", type=int)
    sp.set_defaults(func=cmd_challenge)

    sp = sub.add_parser("quota", help="Show remaining submission quota and cooldown for one or all challenges")
    sp.add_argument("game_id", type=int)
    sp.add_argument("challenge_id", type=int, nargs="?", default=None)
    sp.set_defaults(func=cmd_quota)

    sp = sub.add_parser("submit", help="Submit a Level 1/2/3 flag with pre-flight quota & format checks")
    sp.add_argument("game_id", type=int)
    sp.add_argument("challenge_id", type=int)
    sp.add_argument("--level", type=int, choices=[1, 2, 3], required=True)
    sp.add_argument("--flag", required=True)
    sp.add_argument("--track-id", default=None, help="Required for Level 2/3; MUST NOT be set for Level 1")
    sp.add_argument("--force", action="store_true", help="Skip pre-flight quota/cooldown/prerequisite check")
    sp.set_defaults(func=cmd_submit)

    sp = sub.add_parser("status", help="Query AnswerResult for a submission ID")
    sp.add_argument("game_id", type=int)
    sp.add_argument("challenge_id", type=int)
    sp.add_argument("submit_id", type=int)
    sp.set_defaults(func=cmd_status)

    sp = sub.add_parser("submissions", help="List current user's submission history")
    sp.add_argument("--game-id", type=int, default=None)
    sp.add_argument("--challenge-id", type=int, default=None)
    sp.add_argument("--count", type=int, default=100)
    sp.add_argument("--skip", type=int, default=0)
    sp.set_defaults(func=cmd_submissions)

    sp = sub.add_parser("tickets", help="List your appeal tickets")
    sp.add_argument("--game-id", type=int, default=None)
    sp.add_argument("--count", type=int, default=50)
    sp.add_argument("--skip", type=int, default=0)
    sp.set_defaults(func=cmd_tickets)

    sp = sub.add_parser("ticket-create", help="Create an appeal ticket for a submission")
    sp.add_argument("--submission-id", type=int, required=True)
    sp.add_argument("--desc", required=True)
    sp.add_argument("--game-id", type=int, default=None)
    sp.set_defaults(func=cmd_ticket_create)

    sp = sub.add_parser("writeup-info", help="Check writeup submission status")
    sp.add_argument("game_id", type=int)
    sp.set_defaults(func=cmd_writeup_info)

    sp = sub.add_parser("writeup-upload", help="Upload a PDF writeup (<= 20 MB)")
    sp.add_argument("game_id", type=int)
    sp.add_argument("file")
    sp.set_defaults(func=cmd_writeup_upload)

    return p


def main(argv: Optional[List[str]] = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)
    client = OhCtfClient(
        base_url=args.base_url,
        session_file=args.session_file,
        no_proxy=args.no_proxy,
    )
    args.func(client, args)


if __name__ == "__main__":
    main()
