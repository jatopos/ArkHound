---
name: openharmony-ctf-platform
description: >-
  Contestant-side interaction guide and CLI toolkit for the OpenHarmony CTF
  (Capture The Flaw) competition platform. Use when a contestant agent needs to
  register or log in, create or join a team, discover and join contests, poll
  game announcements (e.g. decryption keys), inspect challenges and track/level
  progress, check remaining submission quotas and cooldown windows, submit
  3-level vulnerability flags (Level 1 SourceLocation, Level 2 VIC Commit,
  Level 3 CWE), view submission history, check the scoreboard, or submit
  writeups and appeal tickets under standard contestant (User) permissions.
---

# OpenHarmony CTF Platform Skill (Contestant)

Use this skill whenever interacting with an OpenHarmony CTF platform instance as a contestant (`User` role).

All platform operations can be executed either through the bundled Python CLI [scripts/ohctf_cli.py](scripts/ohctf_cli.py) (recommended — handles cookie persistence, configurable base URL, CST timestamp formatting, and pre-flight quota/cooldown safety checks) or directly via HTTP API calls documented in [references/api-reference.md](references/api-reference.md).

## 1. Platform URL Configuration & Authentication Model

Contestants can point this skill to **any** OpenHarmony CTF platform URL (official production, backup domain, or a local/test instance). URL resolution priority in `ohctf_cli.py`:

1. CLI flag: `--base-url <URL>`
2. Environment variable: `OHCTF_BASE_URL=<URL>`
3. Saved session URL: persisted automatically on `login` or via `set-url <URL>` in `~/.ohctf_session.json`
4. Fallback default: `https://thuctf.tsinghua.edu.cn/harmonyctf`

Example ways to configure the URL:

```bash
CLI="python3 <skill_dir>/scripts/ohctf_cli.py"

# Option A: persist once into ~/.ohctf_session.json (used by all later commands)
$CLI set-url "https://thuctf.tsinghua.edu.cn/harmonyctf"

# Option B: set via environment variable
export OHCTF_BASE_URL="https://thuctf.tsinghua.edu.cn/harmonyctf"

# Option C: override per command
$CLI --base-url "http://<host>:<port>/harmonyctf" games
```

- **Authentication**: Session cookie **`HarmonyCTF_Token`** (HttpOnly), issued by `POST /api/account/login`.
  - Passwords and flags are sent as plain JSON over HTTPS/HTTP (`apiPublicKey` is `null`; `GET /api/captcha` returns `{"type":"None"}`).
  - `ohctf_cli.py` persists cookies and the active `base_url` to `~/.ohctf_session.json` (`chmod 600`; override via `OHCTF_SESSION_FILE` or `--session-file`). Switching URLs automatically clears stale cookies from other hosts.
- **Timestamps**: All API date/time fields (`start`, `end`, `time`, `resetsAt`, `cooldownUntil`, `createdAt`, `solvedAt`) are **Unix epoch milliseconds**.
- **Proxy note**: If `HTTP_PROXY` / `HTTPS_PROXY` interferes with campus or internal hosts, set `OHCTF_NO_PROXY=1` (or pass `--no-proxy`, or `curl --noproxy '*'`).
- **Permission boundary**: Contestant accounts hold `User` role only. Never call `/api/admin/*`, `/api/edit/*`, `/api/tokens`, `/api/ext/challenges/*`, or `/api/game/{id}/submissions` (all return `403 Forbidden`).

### Active Contests Quick Reference (`https://thuctf.tsinghua.edu.cn/harmonyctf`)

| Contest | `gameId` | Time Window (CST) | Invite Code | Local Target Repo | Scoring & Limits |
|---|---:|---|---|---|---|
| **Pre-Finals Test Contest** (`线下决赛赛前测试赛`) | `6` | `2026-12-19 12:00` – `2026-12-20 08:00` | `ohctf2026_finaltest` | `~/openharmony_target_test/` (`OpenHarmony-v6.0-Release`, 3 repos / 3 tracks) | 30 pts; per-challenge cap `10`; game daily cap `30`; wrong cooldown `5 -> 5m` |
| **Official Finals** (`线下决赛`) | `7` | `2026-12-20 09:00` – `2026-12-20 12:00` (practice mode enabled) | `Openharmony_2026final` | `~/openharmony_target/` (`OpenHarmony-v6.1-LTS`, decrypted at launch; 11 challenges / 50 tracks) | 500 pts (L1 `5` + L2 `4` + L3 `1`); per-challenge total & daily cap `tracks × 10` (auto-freeze); game daily cap `500`; wrong cooldown `tracks × 5 -> 5m` |

## 2. Account Registration & Session Login

```bash
# Optional: check platform config & captcha status
$CLI config

# Register a new contestant account (only when AllowRegister=true; password requires uppercase + digits)
$CLI register --username <user> --email <email> --password <Password123>

# Log in (persists HarmonyCTF_Token cookie and active base_url into ~/.ohctf_session.json)
$CLI login --username <user_or_email> --password <password>

# Verify active session & profile
$CLI profile

# Log out and clear local session
$CLI logout
```

## 3. Team Registration & Management

Every contestant participates in a contest through a **Team** (even a 1-person team):

```bash
# List teams you belong to (check team id, members, captain, locked status)
$CLI teams

# Create a new team (you become captain)
$CLI team-create --name "<TeamName>" --bio "<optional bio>"

# Captain: retrieve team invite code (format: "<TeamName>:<teamId>:<32-hex-token>")
$CLI team-invite <team_id>

# Teammate: join an existing team using the invite code
# Note: underlying API POST /api/team/accept expects a RAW JSON string, not {"code": ...}
$CLI team-join "<TeamName>:<teamId>:<32-hex-token>"

# Optional: update team bio/name, leave team, or delete unlocked team
$CLI team-update <team_id> --name "<NewName>" --bio "<NewBio>"
$CLI team-leave <team_id>
$CLI team-delete <team_id>
```

## 4. Discovering & Joining a Contest

```bash
# List public contests (note game id, title, start/end timestamps)
$CLI games

# Inspect a specific contest (inviteCodeRequired, divisions, status, start/end)
$CLI game <game_id>

# Check join eligibility, joined teams, and joinable divisions
$CLI game-check <game_id>

# Join a contest with your team
# IMPORTANT: commitmentAccepted=true is mandatory on POST /api/game/{id}
$CLI game-join <game_id> --team-id <team_id> --invite-code "<invite_code>" [--division-id <div_id>]
```

- If `game-check` returns non-empty `joinableDivisions`, `--division-id` is required.
- After joining, re-run `$CLI game <game_id>` and verify `status` is `"Accepted"` (auto-approved with valid invite code, or pending admin review if manual approval is enabled).

## 5. Polling Announcements & Decrypting the Finals Repository

At official contest start (`2026-12-20 09:00 CST`), the **decryption passphrase** for `~/target.tar.zst.enc` and any rule updates are published in **game notices** (and/or site posts):

```bash
# Poll game-specific announcements (normal notices, new challenges, bloods)
$CLI notices <game_id> --count 50

# Check site-wide posts / announcements
$CLI posts
$CLI post <post_id>
```

When an agent is waiting for contest launch, poll `$CLI notices <game_id> --json` at a polite interval (e.g., every 15–30 seconds) until a notice with `type == "Normal"` publishes the decryption passphrase.

### Official Launch Decryption Command

Once the passphrase is obtained from the platform announcement, stream-decrypt and extract `~/target.tar.zst.enc` into `~/openharmony_target/` (takes ~2–4 minutes; leaves ~173 GB free disk space):

```bash
mkdir -p ~/openharmony_target && \
openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 -pass pass:<开赛公告公布的密钥> -in ~/target.tar.zst.enc \
  | zstd -d -T0 | tar -xf - -C ~/openharmony_target
```

Important notes for decryption & offline Git history:
- Pre-contest verification: validate archive integrity with `cd ~ && sha256sum -c target.tar.zst.enc.sha256` and test the pipeline on `~/demo.tar.zst.enc` with passphrase `demo123`.
- **Keep `~/openharmony_target/.repo/` intact** and do **not** move individual sub-repositories out of `~/openharmony_target/`; sub-repos use relative `.git` symlinks into `.repo/`, which are required for offline `git log` / `git blame` / `git show`.

## 6. Inspecting Challenges, Tracks & Submission Quotas

### Step A: List All Challenges in the Contest

```bash
$CLI details <game_id>
```

Returns every enabled challenge grouped by category, including `id`, `title`, `repository` (matches local OpenHarmony component/repo name), `score`, `solved`, and your team's `rank`.

### Step B: Inspect a Specific Challenge & Remaining Quota

```bash
# Full challenge detail: tracks, per-level status, activeTrackId, challengeLock, submissionControl
$CLI challenge <game_id> <challenge_id>

# Dedicated quota & cooldown dashboard (pass challenge_id for one challenge, or omit to scan all)
$CLI quota <game_id>
$CLI quota <game_id> <challenge_id>
```

Key fields in `challenge` / `submissionControl`:

| Field | Meaning |
|---|---|
| `tracks[].trackId` | UUID of each vulnerability track in this repository challenge |
| `tracks[].levels[]` | Per-level status (`Unsolved` / `Solved` / `Locked` / `Banned`), `level` (1, 2, 3), `title`, `attemptsUsed`, `solvedAt` |
| `activeTrackId` | Most recently active track for your team in this challenge |
| `submissionControl.gameDailyTeam` | Team's daily quota across the entire contest (`limit`, `used`, `remaining`, `exceeded`, `resetsAt`) |
| `submissionControl.challengeDailyTeam` | Team's daily quota for this challenge |
| `submissionControl.challengeTotalTeam` | Team's cumulative total quota for this challenge (exceeding freezes this challenge permanently) |
| `submissionControl.cooldown` | Per-challenge wrong-answer counter (`wrongCount`, `wrongAnswerLimit`, `cooldownMinutes`, `cooldownUntil`) |
| `challengeLock` | Indicates whether the challenge is locked (`isLocked`, `unlocksAt`, `reason`) |

## 7. Submitting 3-Level Flags Safely

Each vulnerability (track) has **3 sequential levels** that MUST be solved in strict order (`L1 -> L2 -> L3`):

| Level | Meaning | Score | `trackId` in request | Expected `flag` format |
|---:|---|---:|---|---|
| **1** | Vulnerability Location (`漏洞定位`) | 5 | **MUST omit / `null`** | `<repo_rel_path>:<line>` or `<repo_rel_path>:<start>-<end>` (no `L` prefix, no leading `./`; e.g. `interfaces/native/src/medical_native_impl.cpp:71`) |
| **2** | Vulnerability-Introducing Commit (`漏洞引入`) | 4 | **REQUIRED** (UUID from L1 response) | 40-char lowercase Git commit SHA (or `c:<40-hex-sha>`) |
| **3** | Vulnerability Type (`漏洞类型`) | 1 | **REQUIRED** (same UUID) | Standard CWE ID, e.g. `CWE-476` |

### Submission Sequence

```bash
# 1. Submit Level 1 (DO NOT pass --track-id on Level 1!)
$CLI submit <game_id> <challenge_id> --level 1 --flag "interfaces/native/src/medical_native_impl.cpp:71"
# -> Response returns "trackId": "<uuid>" (and "activeTrackId") on match!

# 2. Submit Level 2 using the returned trackId
$CLI submit <game_id> <challenge_id> --level 2 --track-id <uuid> --flag "52a8b3525a81ac5cc3aac2d191b199d052e47695"

# 3. Submit Level 3 using the same trackId
$CLI submit <game_id> <challenge_id> --level 3 --track-id <uuid> --flag "CWE-476"
```

### Mandatory Agent Safety Rules Before Every Submission

1. **Always run pre-flight quota checks** (`ohctf_cli.py submit` does this automatically unless `--force` is passed):
   - If `challengeTotalTeam.exceeded`, `challengeDailyTeam.exceeded`, or `gameDailyTeam.exceeded` is `true`, **do NOT submit** — respect the limit and move to other challenges (or wait for `resetsAt`).
   - If `cooldown.cooldownUntil` is in the future, **sleep/wait** until `cooldownUntil` passes (or switch to another challenge in the meantime).
   - If `challengeLock.isLocked` is `true`, **do NOT submit** to that challenge until `unlocksAt`.
2. **Never pass `trackId` on Level 1**, and **always pass `trackId` on Level 2 and Level 3**.
   - Passing `trackId` on Level 1 is rejected with `HTTP 400`.
   - Submitting Level 2 before Level 1 is solved, or Level 3 before Level 2 is solved, fails and wastes quota.
3. **Never brute-force or guess randomly**:
   - Every wrong attempt consumes both `challengeTotalTeam` / `challengeDailyTeam` / `gameDailyTeam` quotas AND increments `cooldown.wrongCount`.
   - Reaching `wrongAnswerLimit` (`enabledTrackCount × 5`) triggers a 5-minute cooldown; exhausting `challengeTotalTeam` (`enabledTrackCount × 10`) permanently freezes that challenge.
   - Repeated trap/lock violations can trigger R11 disqualification (3 strikes).
4. **Handle `HTTP 400` `SubmissionBlockedResponse` gracefully**:
   - Parse `scope` (`GameDailyTeam`, `ChallengeDailyTeam`, `ChallengeTotalTeam`, `Cooldown`), `limit`, `used`, `remaining`, and `resetsAt` (ms) to schedule backoff or skip the frozen challenge.
5. **Confirm idempotency & status**:
   - Duplicate correct submissions return `ScoreChange = 0` with `"该级别已提交过..."` / `"This flag has already been submitted"`; avoid re-submitting already-solved tracks by checking `tracks[].levels[].status == "Solved"` first.

## 8. Submission History, Scoreboard, Writeups & Tickets

```bash
# View your own submission history (filterable by game and/or challenge)
$CLI submissions --game-id <game_id> [--challenge-id <challenge_id>] --count 100

# Query a specific submission's AnswerResult by submitId
$CLI status <game_id> <challenge_id> <submit_id>

# View live contest scoreboard & team rankings
$CLI scoreboard <game_id>

# Writeup (PDF only, max 20 MB, if game.writeupRequired == true)
$CLI writeup-info <game_id>
$CLI writeup-upload <game_id> /path/to/writeup.pdf

# Appeal / issue tickets (tied to a submissionId)
$CLI tickets --game-id <game_id>
$CLI ticket-create --submission-id <submit_id> --game-id <game_id> --desc "<reason>"
```

All commands accept `--json` for raw machine-readable JSON output suitable for automated pipelines. For full HTTP paths, headers, status codes, and JSON schemas, see [references/api-reference.md](references/api-reference.md).
