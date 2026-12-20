# OpenHarmony CTF Platform — Contestant HTTP API Reference

All endpoints below are verified against the deployed OpenHarmony CTF platform (`GZCTF` OpenHarmony edition) under **public** or **`User` (contestant)** permissions.

- **Base URL**: `https://thuctf.tsinghua.edu.cn/harmonyctf` (all routes below are prefixed by `<BASE_URL>`)
- **Content-Type**: `application/json` (except file uploads which use `multipart/form-data`)
- **Session Auth**: HTTP-only cookie `HarmonyCTF_Token` returned by `POST /api/account/login`
- **Timestamps**: All `DateTimeOffset` fields serialize as **Unix epoch milliseconds** (integer)
- **JSON Casing**: Standard ASP.NET Core `camelCase`

---

## 1. Platform Info & Public Announcements

| Method | Path | Auth | Description |
|---|---|---|---|
| `GET` | `/api/config` | Public | Platform branding, `apiPublicKey` (`null` = plaintext JSON over HTTPS) |
| `GET` | `/api/captcha` | Public | Captcha provider (`{"type":"None","siteKey":""}` = no captcha required) |
| `GET` | `/api/posts` | Public | List all site-wide posts (`PostInfoModel[]`) |
| `GET` | `/api/posts/latest` | Public | Latest site-wide posts (`PostInfoModel[]`) |
| `GET` | `/api/posts/{id}` | Public | Full markdown content of a site post (`PostDetailModel`) |

---

## 2. Account Registration, Login & Profile

| Method | Path | Auth | Request Body | Response |
|---|---|---|---|---|
| `POST` | `/api/account/register` | Public | `{"userName":"...","email":"...","password":"..."}` | `200` `RequestResponse<RegisterStatus>` (only if `AllowRegister=true`; password must satisfy Identity rules: uppercase + digits) |
| `POST` | `/api/account/login` | Public | `{"userName":"<user_or_email>","password":"..."}` | `200` (empty body) + `Set-Cookie: HarmonyCTF_Token=...` |
| `POST` | `/api/account/logout` | User | *(none)* | `200` (clears session cookie) |
| `GET` | `/api/account/profile` | User | *(none)* | `200` `{"userId","role","userName","email","bio","phone","realName","stdNumber","avatar"}` |
| `PUT` | `/api/account/update` | User | `{"userName?","bio?","phone?","realName?","stdNumber?"}` | `200` |
| `PUT` | `/api/account/changepassword` | User | `{"old":"...","new":"..."}` | `200` |

---

## 3. Team Management

| Method | Path | Auth | Request Body | Response |
|---|---|---|---|---|
| `GET` | `/api/team` | User | *(none)* | `200` `TeamInfoModel[]` — all teams current user belongs to (`id`, `name`, `bio`, `locked`, `members[]`) |
| `GET` | `/api/team/{id}` | Public | *(none)* | `200` `TeamInfoModel` — basic info for team `{id}` |
| `POST` | `/api/team` | User | `{"name":"TeamName","bio":"optional"}` | `200` `TeamInfoModel` (creator becomes captain) |
| `PUT` | `/api/team/{id}` | User (Captain) | `{"name":"...","bio":"..."}` | `200` `TeamInfoModel` |
| `GET` | `/api/team/{id}/invite` | User (Captain) | *(none)* | `200` raw JSON string: `"<TeamName>:<teamId>:<32-hex-token>"` |
| `PUT` | `/api/team/{id}/invite` | User (Captain) | *(none)* | `200` rotated invite string |
| `POST` | `/api/team/accept` | User | **Raw JSON string**: `"<TeamName>:<teamId>:<32-hex-token>"` | `200` (joins team; note body is a JSON string literal, NOT an object!) |
| `POST` | `/api/team/{id}/leave` | User | *(none)* | `200` (leave team; fails if team is locked in an active game or user is captain with remaining members) |
| `POST` | `/api/team/{id}/kick/{userId}` | User (Captain) | *(none)* | `200` `TeamInfoModel` |
| `PUT` | `/api/team/{id}/transfer` | User (Captain) | `{"newCaptainId":"<guid>"}` | `200` `TeamInfoModel` |
| `DELETE` | `/api/team/{id}` | User (Captain) | *(none)* | `200` `TeamInfoModel` |

---

## 4. Contest Discovery, Enrollment, Notices & Scoreboard

| Method | Path | Auth | Query / Body | Response |
|---|---|---|---|---|
| `GET` | `/api/game` | Public | `?count=10&skip=0` (`count <= 50`) | `{"data": BasicGameInfoModel[], "total": int}` |
| `GET` | `/api/game/recent` | Public | `?limit=10` | `BasicGameInfoModel[]` |
| `GET` | `/api/game/{id}` | Public/User | *(none)* | `DetailedGameInfoModel`: `id`, `title`, `summary`, `content`, `divisions[]`, `inviteCodeRequired`, `writeupRequired`, `limit`, `teamCount`, `teamName`, `division`, `practiceMode`, `status` (`Unsubmitted`/`Pending`/`Accepted`/`Rejected`/`Suspended`), `start` (ms), `end` (ms) |
| `GET` | `/api/game/{id}/check` | User | *(none)* | `{"joinedTeams": [{"id": int, "division": int\|null}], "joinableDivisions": int[]}` |
| `POST` | `/api/game/{id}` | User | `{"teamId": int, "divisionId": int\|null, "inviteCode": string\|null, "commitmentAccepted": true}` | `200` — joins game. **`commitmentAccepted: true` is mandatory** (`400` if omitted/false). If `joinableDivisions` is non-empty, `divisionId` is required. |
| `DELETE` | `/api/game/{id}` | User | *(none)* | `200` — withdraw team participation (if permitted) |
| `GET` | `/api/game/{id}/notices` | Public | `?count=100&skip=0` (`count <= 100`, `skip <= 300`) | `GameNotice[]`: `[{"id": int, "time": ms, "type": "Normal"\|"NewChallenge"\|"NewHint"\|"FirstBlood"\|"SecondBlood"\|"ThirdBlood", "values": string[]}]` |
| `GET` | `/api/game/{id}/scoreboard` | Public | *(none)* | `ScoreboardModel`: `updateTimeUtc`, `challenges`, `challengeCount`, `items[]` (team ranks, scores, solvedChallenges), `divisions[]`, `timelines[]` |

---

## 5. Challenges, Progress, Submission Quotas & Cooldowns

### `GET /api/game/{id}/details` (`RequireUser`, joined team)

Returns `GameDetailModel`:

```json
{
  "challenges": {
    "Pwn": [
      {
        "id": 1,
        "title": "communication_dsoftbus",
        "category": "Pwn",
        "score": 30,
        "solved": 0,
        "deadline": null,
        "bloods": [],
        "disableBloodBonus": false,
        "repository": "communication_dsoftbus"
      }
    ]
  },
  "challengeCount": 11,
  "rank": { "id": 3, "name": "TeamName", "rank": 1, "score": 0 },
  "teamToken": "...",
  "writeupRequired": false,
  "writeupDeadline": 0,
  "cooldownMinutes": 5
}
```

> Note: Supports `ETag` / `If-None-Match` (`304 Not Modified`).

### `GET /api/game/{id}/challenges/{challengeId}` (`RequireUser`, joined team)

Returns `ChallengeDetailModel` — **the primary endpoint for checking tracks, solved levels, remaining submission quotas, cooldown, and lock state**:

```json
{
  "id": 1,
  "title": "communication_dsoftbus",
  "content": "...",
  "category": "Pwn",
  "hints": null,
  "score": 30,
  "repository": "communication_dsoftbus",
  "attempts": 18,
  "allEnabledFlagsSolved": false,
  "activeTrackId": null,
  "currentLevel": 1,
  "tracks": [
    {
      "trackId": "e233117c-1c57-4061-befc-e064c4d34603",
      "title": null,
      "isEnabled": true,
      "levels": [
        { "level": 1, "title": "漏洞定位", "status": "Unsolved", "solvedAt": null, "attemptsUsed": 0, "unlocksAt": null },
        { "level": 2, "title": "漏洞引入", "status": "Locked",   "solvedAt": null, "attemptsUsed": 0, "unlocksAt": null },
        { "level": 3, "title": "漏洞类型", "status": "Locked",   "solvedAt": null, "attemptsUsed": 0, "unlocksAt": null }
      ]
    }
  ],
  "challengeLock": {
    "isLocked": false,
    "unlocksAt": null,
    "reason": null,
    "triggerAnswer": null,
    "bannedTrackId": null,
    "bannedLevel": null,
    "banTriggerAnswer": null
  },
  "cooldown": {
    "wrongCount": 3,
    "wrongAnswerLimit": 15,
    "cooldownMinutes": 5,
    "cooldownUntil": null
  },
  "submissionControl": {
    "gameDailyTeam":      { "limit": 500, "used": 0,  "remaining": 500, "unlimited": false, "exceeded": false, "resetsAt": 1797696000000 },
    "challengeDailyTeam": { "limit": 30,  "used": 0,  "remaining": 30,  "unlimited": false, "exceeded": false, "resetsAt": 1797696000000 },
    "challengeTotalTeam": { "limit": 30,  "used": 18, "remaining": 12,  "unlimited": false, "exceeded": false, "resetsAt": null },
    "cooldown":           { "wrongCount": 3, "wrongAnswerLimit": 15, "cooldownMinutes": 5, "cooldownUntil": null }
  }
}
```

Track level `status` values:
- `"Unsolved"`: ready to submit
- `"Solved"`: already solved (points awarded)
- `"Locked"`: waiting for previous level (`level - 1`) to be solved, or challenge has an active lock
- `"Banned"`: track/level is banned

---

## 6. Submitting Flags & Checking Submission Status / History

### `POST /api/game/{id}/challenges/{challengeId}` (`RequireUser`)

Request (`FlagSubmitModel`):

```json
// Level 1 (SourceLocation): trackId MUST be null or omitted!
{ "flag": "interfaces/native/src/medical_native_impl.cpp:71", "level": 1 }

// Level 2 (VIC Commit): trackId REQUIRED (from L1 response)
{ "flag": "52a8b3525a81ac5cc3aac2d191b199d052e47695", "level": 2, "trackId": "<track-uuid>" }

// Level 3 (CWE): trackId REQUIRED (same UUID)
{ "flag": "CWE-476", "level": 3, "trackId": "<track-uuid>" }
```

Success Response (`200 OK`, `FlagSubmitResponse`):

```json
{
  "id": 1234,
  "message": "Accepted",
  "trackId": "e233117c-1c57-4061-befc-e064c4d34603",
  "level": 1,
  "solvedCount": 0,
  "activeTrackId": "e233117c-1c57-4061-befc-e064c4d34603",
  "isTrackComplete": false,
  "challengeLocked": false,
  "unlocksAt": null,
  "bannedTrackId": null,
  "bannedLevel": null,
  "triggerAnswer": null,
  "cooldown": { "wrongCount": 0, "wrongAnswerLimit": 15, "cooldownMinutes": 5, "cooldownUntil": null },
  "submissionControl": { "...": "..." }
}
```

> Note: HTTP `200` is returned for both `"Accepted"` and `"Wrong answer"` (and `"This flag has already been submitted"` / `"Duplicate wrong submission, no penalty"`). Always inspect `message` (and optionally `GET .../Status/{submitId}`) to determine acceptance!

Quota / Cooldown Blocked Response (`400 Bad Request`, `SubmissionBlockedResponse`):

```json
{
  "title": "本题提交次数已达上限",
  "status": 400,
  "scope": "ChallengeTotalTeam",
  "limit": 30,
  "used": 30,
  "remaining": 0,
  "resetsAt": null
}
```

`scope` enum values: `"GameDailyTeam"` | `"ChallengeDailyTeam"` | `"ChallengeTotalTeam"` | `"Cooldown"`.

### `GET /api/game/{id}/challenges/{challengeId}/status/{submitId}` (`RequireUser`)

Returns `AnswerResult` enum string: `"FlagSubmitted"` | `"Accepted"` | `"WrongAnswer"` | `"NotFound"`.

### `GET /api/ext/submissions/mine` (`RequireUser`)

Query params: `?gameId=<int>&challengeId=<int>&count=100&skip=0`

Returns `SubmissionRecordDto[]`:

```json
[
  {
    "id": "01a283a0-...",
    "submissionId": 1228,
    "scoreChange": 5,
    "isPenalty": false,
    "createdAt": 1797504682010,
    "challengeName": "sensors_medical_sensor",
    "challengeId": 157,
    "gameId": 6,
    "answer": null,
    "matchedFlagId": "6faa3c6b-...",
    "level": 1,
    "trackId": "e233117c-...",
    "submissionType": "Normal"
  }
]
```

> Note: `GET /api/ext/submissions/mine` returns submissions made by **the currently logged-in user**. Team-wide quota consumption is always authoritative in `GET /api/game/{id}/challenges/{challengeId}` -> `submissionControl`.

---

## 7. Writeups & Appeal Tickets

| Method | Path | Auth | Request | Response |
|---|---|---|---|---|
| `GET` | `/api/game/{id}/writeup` | User | *(none)* | `200` `BasicWriteupInfoModel` |
| `POST` | `/api/game/{id}/writeup` | User | `multipart/form-data` field `file` (`application/pdf`, `.pdf`, `<= 20 MB`) | `200` |
| `POST` | `/api/ext/tickets` | User | `{"submissionId": int, "gameId": int\|null, "description": "..."}` | `201` `TicketDto` (only penalty submissions can be appealed; otherwise `400`) |
| `POST` | `/api/ext/tickets/{ticketId}/attachments` | User | `multipart/form-data` field `files` (PNG/JPEG/GIF/WebP images) | `201` `TicketAttachmentDto[]` |
| `GET` | `/api/ext/tickets/mine` | User | `?count=100&skip=0&gameId=<int>` | `200` `TicketDto[]` |
| `GET` | `/api/ext/tickets/{ticketId}` | User | *(none)* | `200` `TicketDto` |
