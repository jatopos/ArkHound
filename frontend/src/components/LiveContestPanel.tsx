import React, { useMemo, useState } from 'react';
import {
  Activity,
  Award,
  CheckCircle2,
  Clock,
  Flame,
  Lock,
  Play,
  RefreshCw,
  Search,
  Settings,
  TrendingUp,
  Trophy,
} from 'lucide-react';
import { fmtAgo } from '../api';
import { useI18n } from '../i18n';
import type { LiveChallengeStatusRow, LiveContestOverview, ScoreTimelineSeries } from '../types';

interface Props {
  data: LiveContestOverview | null;
  loading: boolean;
  hydratingTracks: boolean;
  selectedGameId: number | null;
  onSelectGame: (gid: number) => void;
  onRefresh: () => void;
  onSyncTracks: () => void;
  onDeployChallenge: (ch: LiveChallengeStatusRow, gameId: number) => void;
  onGoSettings: () => void;
}

const LINE_PALETTE = [
  '#0f665d', // kiln celadon teal
  '#1d4f8a', // blueprint indigo
  '#147a57', // archival pine
  '#a36114', // warm ochre
  '#6d28d9', // deep violet
  '#0f766e', // slate teal
  '#7c2d12', // burnt umber
  '#495b58', // stone ink
];

function ScoreTrajectorySvg({ series }: { series: ScoreTimelineSeries[] }) {
  const [hoveredId, setHoveredId] = useState<number | null>(null);

  const layout = useMemo(() => {
    const valid = series.filter((s) => s.points.length > 0);
    if (!valid.length) return null;
    let minT = Infinity;
    let maxT = -Infinity;
    let maxS = 10;
    for (const s of valid) {
      for (const p of s.points) {
        if (p.time > 0) {
          if (p.time < minT) minT = p.time;
          if (p.time > maxT) maxT = p.time;
        }
        if (p.score > maxS) maxS = p.score;
      }
    }
    if (!Number.isFinite(minT) || maxT <= minT) {
      minT = 0;
      maxT = 1;
    }
    const niceMaxS = Math.ceil(maxS / 50) * 50;
    const W = 460;
    const H = 132;
    const padL = 34;
    const padR = 10;
    const padT = 10;
    const padB = 18;
    const innerW = W - padL - padR;
    const innerH = H - padT - padB;

    const toX = (t: number) => padL + ((t - minT) / (maxT - minT)) * innerW;
    const toY = (sc: number) => padT + innerH - (sc / niceMaxS) * innerH;

    const paths = valid.slice(0, 6).map((s, idx) => {
      const pts = [...s.points].sort((a, b) => a.time - b.time);
      // Step-after curve matches real CTF score jumps cleanly
      const segs: string[] = [];
      pts.forEach((p, i) => {
        const x = toX(p.time);
        const y = toY(p.score);
        if (i === 0) {
          segs.push(`M ${x.toFixed(1)} ${y.toFixed(1)}`);
        } else {
          const prevY = toY(pts[i - 1].score);
          segs.push(`L ${x.toFixed(1)} ${prevY.toFixed(1)} L ${x.toFixed(1)} ${y.toFixed(1)}`);
        }
      });
      const last = pts[pts.length - 1];
      return {
        id: s.id ?? idx,
        name: s.name,
        isMe: s.is_me,
        color: LINE_PALETTE[idx % LINE_PALETTE.length],
        d: segs.join(' '),
        endX: toX(last.time),
        endY: toY(last.score),
        lastScore: last.score,
      };
    });

    const fmtDate = (tsSec: number) => {
      if (!tsSec) return '';
      const d = new Date(tsSec * 1000);
      return `${d.getMonth() + 1}/${d.getDate()}`;
    };

    return {
      W,
      H,
      padL,
      padR,
      padT,
      padB,
      innerW,
      innerH,
      niceMaxS,
      yTicks: [0, Math.round(niceMaxS / 2), niceMaxS],
      xStart: fmtDate(minT),
      xMid: fmtDate((minT + maxT) / 2),
      xEnd: fmtDate(maxT),
      toY,
      paths,
    };
  }, [series]);

  if (!layout) return null;

  return (
    <div className="border-b border-[#d5dfdc] bg-[#f8fafa] px-3.5 py-2.5">
      <svg viewBox={`0 0 ${layout.W} ${layout.H}`} className="h-[126px] w-full select-none">
        {layout.yTicks.map((tick) => {
          const y = layout.toY(tick);
          return (
            <g key={tick}>
              <line
                x1={layout.padL}
                x2={layout.W - layout.padR}
                y1={y}
                y2={y}
                stroke="#d5dfdc"
                strokeDasharray={tick === 0 ? undefined : '2 3'}
                strokeWidth="1"
              />
              <text
                x={layout.padL - 5}
                y={y + 3}
                textAnchor="end"
                className="fill-[#7b8e8a] font-mono text-[8.5px]"
              >
                {tick}
              </text>
            </g>
          );
        })}

        {layout.paths.map((p) => {
          const dimmed = hoveredId !== null && hoveredId !== p.id;
          return (
            <g key={p.id} opacity={dimmed ? 0.18 : 1}>
              <path
                d={p.d}
                fill="none"
                stroke={p.color}
                strokeWidth={hoveredId === p.id || p.isMe ? 2.1 : 1.35}
                strokeLinejoin="round"
              />
              <circle cx={p.endX} cy={p.endY} r={hoveredId === p.id ? 3 : 2} fill={p.color} />
            </g>
          );
        })}

        <text x={layout.padL} y={layout.H - 3} className="fill-[#7b8e8a] font-mono text-[8.5px]">
          {layout.xStart}
        </text>
        <text
          x={layout.padL + layout.innerW / 2}
          y={layout.H - 3}
          textAnchor="middle"
          className="fill-[#7b8e8a] font-mono text-[8.5px]"
        >
          {layout.xMid}
        </text>
        <text
          x={layout.W - layout.padR}
          y={layout.H - 3}
          textAnchor="end"
          className="fill-[#7b8e8a] font-mono text-[8.5px]"
        >
          {layout.xEnd}
        </text>
      </svg>

      <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1">
        {layout.paths.map((p) => (
          <button
            key={p.id}
            type="button"
            onMouseEnter={() => setHoveredId(p.id)}
            onMouseLeave={() => setHoveredId(null)}
            className={`inline-flex items-center gap-1 font-mono text-[10px] transition ${
              hoveredId === p.id ? 'font-bold text-[#121b1a]' : 'text-[#495b58]'
            }`}
          >
            <span className="h-2 w-2 rounded-full" style={{ backgroundColor: p.color }} />
            <span className="max-w-[92px] truncate">{p.name}</span>
            <span className="text-[#7b8e8a]">{p.lastScore}</span>
          </button>
        ))}
      </div>
    </div>
  );
}

export function LiveContestPanel({
  data,
  loading,
  hydratingTracks,
  selectedGameId,
  onSelectGame,
  onRefresh,
  onSyncTracks,
  onDeployChallenge,
  onGoSettings,
}: Props) {
  const { lang, t } = useI18n();
  const isZh = lang === 'zh';

  const [chFilter, setChFilter] = useState<'all' | 'remaining' | 'cleared' | 'unsolved'>('all');
  const [chSort, setChSort] = useState<'remaining' | 'solved'>('remaining');
  const [lbLimit, setLbLimit] = useState<15 | 30>(15);
  const [lbQuery, setLbQuery] = useState('');
  const [showCurve, setShowCurve] = useState(true);

  const challenges = data?.challenges || [];

  const challengeStats = useMemo(() => {
    let remaining = 0;
    let cleared = 0;
    let unsolved = 0;
    for (const c of challenges) {
      if (!c.my_solved) {
        unsolved += 1;
        remaining += 1;
      } else if (c.tracks_loaded && c.tracks_total > 0) {
        if (c.tracks_solved >= c.tracks_total) cleared += 1;
        else remaining += 1;
      } else {
        cleared += 1;
      }
    }
    return { remaining, cleared, unsolved };
  }, [challenges]);

  const filteredChallenges = useMemo(() => {
    const gapOf = (c: LiveChallengeStatusRow) => {
      if (!c.my_solved) return c.score || 10;
      if (c.tracks_loaded && c.earned_score !== null) return Math.max(0, c.score - c.earned_score);
      return 0;
    };

    const list = challenges.filter((c) => {
      if (chFilter === 'unsolved') return !c.my_solved;
      if (chFilter === 'remaining') return gapOf(c) > 0;
      if (chFilter === 'cleared') return c.my_solved && gapOf(c) === 0;
      return true;
    });

    return [...list].sort((a, b) => {
      if (chSort === 'remaining') {
        const ga = gapOf(a);
        const gb = gapOf(b);
        if (ga !== gb) return gb - ga;
        return b.global_solved - a.global_solved;
      }
      return b.global_solved - a.global_solved;
    });
  }, [challenges, chFilter, chSort]);

  const leaderboardRows = useMemo(() => {
    const rows = data?.leaderboard || [];
    const q = lbQuery.trim().toLowerCase();
    if (q) {
      return rows.filter((r) => r.name.toLowerCase().includes(q));
    }
    const topSlice = rows.slice(0, lbLimit);
    const hasMe = topSlice.some((r) => r.is_me);
    const meRow = !hasMe ? rows.find((r) => r.is_me) : undefined;
    return meRow ? [...topSlice, meRow] : topSlice;
  }, [data?.leaderboard, lbLimit, lbQuery]);

  // Initial loading skeleton
  if (!data && loading) {
    return (
      <div className="studio-card flex items-center justify-between px-4 py-3.5 text-xs text-[#5f726e]">
        <span className="inline-flex items-center gap-2 font-mono">
          <RefreshCw className="h-3.5 w-3.5 animate-spin text-[#0f665d]" />
          {isZh ? '正在拉取竞赛平台实时解题情况与排行榜...' : 'Syncing live contest standings & leaderboard...'}
        </span>
      </div>
    );
  }

  // Unauthenticated / Offline graceful banner
  if (!data || !data.authenticated) {
    return (
      <div className="studio-card flex flex-wrap items-center justify-between gap-3 border-l-2 border-l-[#a36114] bg-[#f8fafa] px-4 py-3">
        <div className="min-w-0">
          <div className="flex items-center gap-2 text-xs font-bold text-[#121b1a]">
            <Trophy className="h-3.5 w-3.5 text-[#a36114]" />
            <span>{t('liveContestTitle')}</span>
            <span className="rounded border border-[#e8cfa3] bg-white px-1.5 py-0.5 font-mono text-[10px] text-[#a36114]">
              OFFLINE
            </span>
          </div>
          <p className="mt-0.5 text-[11.5px] text-[#495b58]">{t('liveNotConnected')}</p>
        </div>
        <div className="flex items-center gap-2">
          <button
            onClick={onRefresh}
            className="inline-flex items-center gap-1 rounded-md border border-[#c4d2ce] bg-white px-2.5 py-1.5 text-xs font-medium text-[#121b1a] hover:border-[#121b1a]"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
            {t('syncBtn')}
          </button>
          <button
            onClick={onGoSettings}
            className="inline-flex items-center gap-1 rounded-md bg-[#121b1a] px-3 py-1.5 text-xs font-semibold text-white hover:bg-[#1b2e2c]"
          >
            <Settings className="h-3.5 w-3.5" /> {t('goSettings')}
          </button>
        </div>
      </div>
    );
  }

  const me = data.my_team;
  const maxNday = me?.max_nday_score || 0;
  const remainingPts = maxNday > 0 ? Math.max(0, maxNday - (me?.nday_score || 0)) : 0;
  const scorePct = maxNday > 0 ? Math.min(100, Math.round(((me?.nday_score || 0) / maxNday) * 100)) : 0;
  const trSummary = data.track_summary;
  const activeGid = data.game_id ?? selectedGameId ?? 2;

  return (
    <section className="space-y-4">
      {/* Live Team Standing Command Strip */}
      <div className="studio-card overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#d5dfdc] bg-[#f8fafa] px-4 py-2.5">
          <div className="flex flex-wrap items-center gap-2.5">
            <span className="inline-flex items-center gap-1.5 text-xs font-bold text-[#121b1a]">
              <span className="h-2 w-2 rounded-full bg-[#147a57] animate-pulse" />
              {t('liveContestTitle')}
            </span>
            {data.games.length > 0 && (
              <select
                value={activeGid}
                onChange={(e) => onSelectGame(Number(e.target.value))}
                className="max-w-[320px] truncate rounded border border-[#c4d2ce] bg-white px-2 py-0.5 font-mono text-[11px] text-[#121b1a]"
              >
                {data.games.map((g) => (
                  <option key={g.id} value={g.id}>
                    #{g.id} · {g.title}
                  </option>
                ))}
              </select>
            )}
            {data.game_state && (
              <span
                className={`rounded border px-1.5 py-0.5 font-mono text-[10px] uppercase ${
                  data.game_state === 'running'
                    ? 'border-[#a7dfc8] bg-[#e2f4ec] text-[#0f664b]'
                    : 'border-[#c4d2ce] bg-white text-[#5f726e]'
                }`}
              >
                {data.game_state}
              </span>
            )}
            {me?.name && (
              <span className="rounded border border-[#9ed2cb] bg-[#e2f2f0] px-2 py-0.5 font-mono text-[10.5px] font-semibold text-[#0f665d]">
                {me.name}
              </span>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-2 font-mono text-[10.5px] text-[#5f726e]">
            {data.updated_at && (
              <span>
                {isZh ? '更新于' : 'Synced'} {fmtAgo(data.updated_at)} {isZh ? '前' : 'ago'} · 30s auto
              </span>
            )}
            <button
              onClick={onSyncTracks}
              disabled={hydratingTracks}
              className="inline-flex items-center gap-1 rounded border border-[#c4d2ce] bg-white px-2 py-1 font-sans text-[11px] font-medium text-[#121b1a] hover:border-[#121b1a] disabled:opacity-60"
            >
              <Activity className={`h-3 w-3 text-[#1d4f8a] ${hydratingTracks ? 'animate-spin' : ''}`} />
              {hydratingTracks ? t('liveSyncingTracks') : t('liveSyncTracks')}
            </button>
            <button
              onClick={onRefresh}
              disabled={loading}
              className="inline-flex items-center gap-1 rounded border border-[#c4d2ce] bg-white px-2 py-1 font-sans text-[11px] font-medium text-[#121b1a] hover:border-[#121b1a] disabled:opacity-60"
            >
              <RefreshCw className={`h-3 w-3 ${loading ? 'animate-spin text-[#0f665d]' : 'text-[#495b58]'}`} />
              {t('syncBtn')}
            </button>
          </div>
        </div>

        {/* 4 Team Standing KPIs */}
        {me && (
          <div className="grid grid-cols-2 divide-y divide-[#d5dfdc] lg:grid-cols-4 lg:divide-x lg:divide-y-0">
            <div className="p-3.5">
              <div className="text-[11px] font-medium text-[#5f726e]">{t('liveRank')}</div>
              <div className="mt-1 flex items-baseline gap-1.5">
                <span className="font-mono text-2xl font-bold text-[#0f665d]">
                  {me.rank ? `#${me.rank}` : '—'}
                </span>
                <span className="font-mono text-xs text-[#5f726e]">/ {me.total_teams || '—'}</span>
              </div>
              <div className="mt-1 truncate font-mono text-[10.5px] text-[#495b58]">
                {me.gap_to_prev !== null && me.prev_team_name
                  ? isZh
                    ? `距前一名 (${me.prev_team_name}) 差 ${me.gap_to_prev} pts`
                    : `${me.gap_to_prev} pts behind ${me.prev_team_name}`
                  : me.rank === 1
                  ? isZh
                    ? '当前榜首领跑'
                    : 'Leading #1 overall'
                  : '—'}
              </div>
            </div>

            <div className="p-3.5">
              <div className="flex items-center justify-between text-[11px] font-medium text-[#5f726e]">
                <span>{t('liveScore')}</span>
                {me.can_submit_zeroday && (
                  <span className="rounded border border-[#a7dfc8] bg-[#e2f4ec] px-1.5 py-0.2 font-mono text-[9.5px] font-semibold text-[#0f664b]">
                    0day ✓
                  </span>
                )}
              </div>
              <div className="mt-1 flex items-baseline gap-2">
                <span className="font-mono text-2xl font-bold text-[#121b1a]">{me.score}</span>
                <span className="font-mono text-xs text-[#5f726e]">
                  Nday {me.nday_score}/{maxNday}
                </span>
                {me.zero_day_score > 0 && (
                  <span className="rounded bg-[#fdf0ee] px-1.5 py-0.5 font-mono text-[10px] font-semibold text-[#c23b2b]">
                    +{me.zero_day_score} 0day
                  </span>
                )}
              </div>
              <div className="mt-1.5 h-1.5 w-full overflow-hidden rounded-full bg-[#e9efed]">
                <div className="h-full bg-[#121b1a] transition-all" style={{ width: `${scorePct}%` }} />
              </div>
            </div>

            <div className="p-3.5">
              <div className="text-[11px] font-medium text-[#5f726e]">{t('liveSolvedProgress')}</div>
              <div className="mt-1 flex items-baseline gap-2">
                {trSummary && trSummary.tracks_total > 0 ? (
                  <>
                    <span className="font-mono text-2xl font-bold text-[#147a57]">
                      {trSummary.tracks_solved}
                    </span>
                    <span className="font-mono text-xs text-[#5f726e]">
                      / {trSummary.tracks_total} Tracks
                    </span>
                    {trSummary.tracks_partial > 0 && (
                      <span className="font-mono text-[10.5px] text-[#a36114]">
                        (+{trSummary.tracks_partial} {isZh ? '进行中' : 'partial'})
                      </span>
                    )}
                  </>
                ) : (
                  <>
                    <span className="font-mono text-2xl font-bold text-[#147a57]">
                      {me.solved_challenges}
                    </span>
                    <span className="font-mono text-xs text-[#5f726e]">
                      / {me.total_challenges} {isZh ? '题参与' : 'challenges'}
                    </span>
                  </>
                )}
              </div>
              <div className="mt-1 font-mono text-[10.5px] text-[#495b58]">
                {trSummary && trSummary.levels_total > 0
                  ? `${trSummary.levels_solved}/${trSummary.levels_total} Levels · ${me.solved_challenges}/${me.total_challenges} ${
                      isZh ? '题命中' : 'touched'
                    }`
                  : hydratingTracks
                  ? isZh
                    ? '正在细粒度加载各题 Track 进度...'
                    : 'Hydrating per-challenge tracks...'
                  : isZh
                  ? '点击右上角「同步各题 Track」查看细粒度余分'
                  : 'Click Sync Tracks for exact per-track progress'}
              </div>
            </div>

            <div className="p-3.5">
              <div className="text-[11px] font-medium text-[#5f726e]">{t('liveRemainingPts')}</div>
              <div className="mt-1 flex items-baseline justify-between gap-2">
                <div className="flex items-baseline gap-1.5">
                  <span
                    className={`font-mono text-2xl font-bold ${
                      remainingPts > 0 ? 'text-[#1d4f8a]' : 'text-[#147a57]'
                    }`}
                  >
                    {remainingPts}
                  </span>
                  <span className="font-mono text-xs text-[#5f726e]">pts</span>
                </div>
                <div className="flex items-center gap-1.5 font-mono text-[11px] text-[#495b58]">
                  <span title="First Blood" className="rounded bg-[#fef3c7] px-1.5 py-0.5 text-[#92400e]">
                    1B:{me.bloods.first}
                  </span>
                  <span title="Second Blood" className="rounded bg-[#f1f5f9] px-1.5 py-0.5 text-[#475569]">
                    2B:{me.bloods.second}
                  </span>
                  <span title="Third Blood" className="rounded bg-[#ffedd5] px-1.5 py-0.5 text-[#9a3412]">
                    3B:{me.bloods.third}
                  </span>
                </div>
              </div>
              <div className="mt-1 truncate font-mono text-[10.5px] text-[#495b58]">
                {me.gap_to_first !== null && me.first_team_name
                  ? isZh
                    ? `距榜首 (${me.first_team_name}) 差 ${me.gap_to_first} pts`
                    : `${me.gap_to_first} pts from #1 (${me.first_team_name})`
                  : '—'}
              </div>
            </div>
          </div>
        )}
      </div>

      {/* Main Live Contest Split: Solve Matrix (7 cols) + Leaderboard & Score Curve (5 cols) */}
      <div className="grid grid-cols-1 gap-5 xl:grid-cols-12">
        {/* Left: Live Challenge Solve Matrix */}
        <div className="studio-card overflow-hidden xl:col-span-7">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#d5dfdc] bg-[#f8fafa] px-4 py-2.5">
            <div className="flex items-center gap-2">
              <Award className="h-3.5 w-3.5 text-[#1d4f8a]" />
              <span className="text-xs font-bold text-[#121b1a]">{t('liveSolveMatrix')}</span>
              <span className="font-mono text-[11px] text-[#5f726e]">({filteredChallenges.length})</span>
            </div>

            <div className="flex flex-wrap items-center gap-1.5">
              {(
                [
                  ['all', `${t('filterAll')} (${challenges.length})`],
                  ['remaining', `${t('filterRemaining')} (${challengeStats.remaining})`],
                  ['cleared', `${t('filterCleared')} (${challengeStats.cleared})`],
                  ['unsolved', `${t('filterUnsolved')} (${challengeStats.unsolved})`],
                ] as const
              ).map(([k, lbl]) => (
                <button
                  key={k}
                  onClick={() => setChFilter(k)}
                  className={`rounded px-2 py-0.5 text-[11px] font-medium transition ${
                    chFilter === k
                      ? 'bg-[#121b1a] text-white'
                      : 'border border-[#c4d2ce] bg-white text-[#495b58] hover:border-[#121b1a]'
                  }`}
                >
                  {lbl}
                </button>
              ))}
              <button
                onClick={() => setChSort((s) => (s === 'remaining' ? 'solved' : 'remaining'))}
                className="ml-1 rounded border border-[#c4d2ce] bg-white px-2 py-0.5 font-mono text-[10.5px] text-[#495b58] hover:border-[#121b1a]"
              >
                {chSort === 'remaining' ? t('sortRemainingFirst') : t('sortGlobalSolved')}
              </button>
            </div>
          </div>

          <div className="max-h-[485px] divide-y divide-[#e9efed] overflow-y-auto">
            {filteredChallenges.length === 0 ? (
              <div className="p-8 text-center text-xs text-[#5f726e]">
                {isZh ? '当前筛选条件下没有题目。' : 'No challenges match this filter.'}
              </div>
            ) : (
              filteredChallenges.map((ch) => {
                const earned = ch.tracks_loaded && ch.earned_score !== null ? ch.earned_score : null;
                const gap = earned !== null ? Math.max(0, ch.score - earned) : ch.my_solved ? 0 : ch.score;
                const isFullClear = ch.my_solved && gap === 0;
                const pct =
                  ch.tracks_loaded && ch.tracks_total > 0
                    ? Math.round((ch.levels_solved / Math.max(1, ch.levels_total)) * 100)
                    : ch.my_solved
                    ? 100
                    : 0;

                return (
                  <div
                    key={ch.id}
                    className={`flex flex-wrap items-center justify-between gap-2.5 px-4 py-2.5 text-xs transition hover:bg-[#f8fafa] ${
                      gap > 0 && ch.tracks_loaded ? 'bg-[#f8fafa]' : ''
                    }`}
                  >
                    {/* Title & Metadata */}
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="font-mono text-[10.5px] text-[#7b8e8a]">#{ch.id}</span>
                        <span className="truncate font-semibold text-[#121b1a]">{ch.title}</span>
                        {ch.repository && ch.repository !== ch.title && (
                          <span className="rounded border border-[#d5dfdc] bg-[#f8fafa] px-1.5 py-0.2 font-mono text-[10px] text-[#495b58]">
                            {ch.repository}
                          </span>
                        )}
                        {ch.my_blood_type && ch.my_blood_type !== 'Normal' && (
                          <span className="rounded bg-[#fef3c7] px-1.5 py-0.2 font-mono text-[9.5px] font-bold text-[#92400e]">
                            {ch.my_blood_type}
                          </span>
                        )}
                        {ch.cooldown_active && (
                          <span className="inline-flex items-center gap-0.5 rounded bg-[#fef3c7] px-1.5 py-0.2 font-mono text-[9.5px] font-semibold text-[#a36114]">
                            <Clock className="h-2.5 w-2.5" /> CD
                          </span>
                        )}
                        {ch.locked && (
                          <span className="inline-flex items-center gap-0.5 rounded bg-[#fceae8] px-1.5 py-0.2 font-mono text-[9.5px] font-semibold text-[#a42f22]">
                            <Lock className="h-2.5 w-2.5" /> LOCK
                          </span>
                        )}
                      </div>

                      <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-0.5 font-mono text-[10.5px] text-[#5f726e]">
                        <span>
                          {ch.global_solved} {isZh ? '队解' : 'solves'}
                        </span>
                        {ch.first_blood_team && (
                          <span className="truncate">
                            1B: <span className="text-[#a36114]">{ch.first_blood_team}</span>
                          </span>
                        )}
                        {ch.local_source_ready && (
                          <span className="text-[#147a57]">● {isZh ? '源码就绪' : 'src ready'}</span>
                        )}
                      </div>
                    </div>

                    {/* Track Progress + Points */}
                    <div className="flex shrink-0 items-center gap-3">
                      <div className="w-[126px]">
                        <div className="flex items-center justify-between font-mono text-[10.5px]">
                          {ch.tracks_loaded && ch.tracks_total > 0 ? (
                            <span className={isFullClear ? 'font-semibold text-[#147a57]' : 'font-semibold text-[#a36114]'}>
                              {ch.tracks_solved}/{ch.tracks_total}T · {ch.levels_solved}/{ch.levels_total}L
                            </span>
                          ) : ch.my_solved ? (
                            <span className="inline-flex items-center gap-1 font-medium text-[#147a57]">
                              <CheckCircle2 className="h-3 w-3" /> {isZh ? '已命中' : 'Touched'}
                            </span>
                          ) : (
                            <span className="text-[#7b8e8a]">{isZh ? '未解' : 'Unsolved'}</span>
                          )}
                          <span className={`font-bold ${gap > 0 ? 'text-[#c23b2b]' : 'text-[#121b1a]'}`}>
                            {earned !== null ? `${earned}/${ch.score}` : `${ch.score}p`}
                          </span>
                        </div>
                        <div className="mt-1 h-1.5 w-full overflow-hidden rounded-full bg-[#e9efed]">
                          <div
                            className={`h-full transition-all ${
                              isFullClear ? 'bg-[#147a57]' : ch.my_solved ? 'bg-[#d97706]' : 'bg-[#c4d2ce]'
                            }`}
                            style={{ width: `${pct}%` }}
                          />
                        </div>
                      </div>

                      <button
                        onClick={() => onDeployChallenge(ch, activeGid)}
                        disabled={!ch.local_repo && !ch.repository}
                        title={isZh ? '以此赛题参数发起作战任务' : 'Deploy contest task for this challenge'}
                        className={`inline-flex items-center gap-1 rounded-md px-2.5 py-1 text-[11px] font-semibold transition disabled:opacity-35 ${
                          gap > 0
                            ? 'bg-[#121b1a] text-white hover:bg-[#1b2e2c]'
                            : 'border border-[#c4d2ce] bg-white text-[#495b58] hover:border-[#121b1a] hover:text-[#121b1a]'
                        }`}
                      >
                        <Play className="h-3 w-3" /> {t('btnAttack')}
                      </button>
                    </div>
                  </div>
                );
              })
            )}
          </div>
        </div>

        {/* Right: Live Leaderboard + Score Trajectory */}
        <div className="studio-card overflow-hidden xl:col-span-5">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#d5dfdc] bg-[#f8fafa] px-4 py-2.5">
            <div className="flex items-center gap-2">
              <Trophy className="h-3.5 w-3.5 text-[#0f665d]" />
              <span className="text-xs font-bold text-[#121b1a]">{t('liveLeaderboard')}</span>
            </div>
            <div className="flex items-center gap-1.5">
              {data.timelines.length > 0 && (
                <button
                  onClick={() => setShowCurve((v) => !v)}
                  className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 font-mono text-[10.5px] transition ${
                    showCurve
                      ? 'border-[#121b1a] bg-[#121b1a] text-white'
                      : 'border-[#c4d2ce] bg-white text-[#495b58]'
                  }`}
                >
                  <TrendingUp className="h-3 w-3" /> {isZh ? '走势' : 'Curve'}
                </button>
              )}
              <div className="inline-flex rounded border border-[#c4d2ce] bg-white p-0.5 font-mono text-[10px]">
                <button
                  onClick={() => setLbLimit(15)}
                  className={`rounded px-1.5 py-0.5 ${lbLimit === 15 ? 'bg-[#121b1a] text-white' : 'text-[#495b58]'}`}
                >
                  Top 15
                </button>
                <button
                  onClick={() => setLbLimit(30)}
                  className={`rounded px-1.5 py-0.5 ${lbLimit === 30 ? 'bg-[#121b1a] text-white' : 'text-[#495b58]'}`}
                >
                  Top 30
                </button>
              </div>
            </div>
          </div>

          {showCurve && data.timelines.length > 0 && <ScoreTrajectorySvg series={data.timelines} />}

          {/* Search box */}
          <div className="border-b border-[#e9efed] bg-white px-3.5 py-2">
            <div className="relative">
              <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-[#7b8e8a]" />
              <input
                value={lbQuery}
                onChange={(e) => setLbQuery(e.target.value)}
                placeholder={isZh ? '筛选战队名称...' : 'Filter team name...'}
                className="w-full rounded-md border border-[#d5dfdc] bg-[#f8fafa] py-1 pl-8 pr-2.5 text-xs text-[#121b1a] placeholder:text-[#7b8e8a] focus:border-[#121b1a] focus:bg-white focus:outline-none"
              />
            </div>
          </div>

          {/* Leaderboard Table */}
          <div className={`${showCurve ? 'max-h-[296px]' : 'max-h-[445px]'} overflow-y-auto`}>
            <table className="w-full text-left text-xs">
              <thead className="sticky top-0 border-b border-[#d5dfdc] bg-[#f8fafa] font-mono text-[10px] uppercase text-[#5f726e]">
                <tr>
                  <th className="w-11 px-3 py-2">#</th>
                  <th className="px-2 py-2">{t('colTeam')}</th>
                  <th className="w-14 px-2 py-2 text-right">{t('colSolved')}</th>
                  <th className="w-16 px-2 py-2 text-right">{t('colBloods')}</th>
                  <th className="w-20 px-3 py-2 text-right">{t('colPoints')}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#e9efed]">
                {leaderboardRows.map((row, idx) => {
                  const isPinnedFooter =
                    !lbQuery && idx === leaderboardRows.length - 1 && row.is_me && row.rank > lbLimit;
                  const rankBadge =
                    row.rank === 1
                      ? 'bg-[#fef3c7] text-[#92400e] border-[#f5d08a]'
                      : row.rank === 2
                      ? 'bg-[#f1f5f9] text-[#334155] border-[#cbd5e1]'
                      : row.rank === 3
                      ? 'bg-[#ffedd5] text-[#9a3412] border-[#fdba74]'
                      : 'bg-transparent text-[#5f726e] border-transparent';

                  return (
                    <tr
                      key={`${row.rank}-${row.id ?? row.name}`}
                      className={`${
                        row.is_me
                          ? 'border-l-2 border-l-[#0f665d] bg-[#e2f2f0]/75 font-semibold'
                          : 'hover:bg-[#f8fafa]'
                      } ${isPinnedFooter ? 'border-t-2 border-t-[#c4d2ce]' : ''}`}
                    >
                      <td className="px-3 py-2 font-mono">
                        <span
                          className={`inline-flex min-w-[24px] justify-center rounded border px-1 py-0.2 text-[10.5px] font-bold ${rankBadge}`}
                        >
                          {row.rank}
                        </span>
                      </td>
                      <td className="max-w-[140px] truncate px-2 py-2">
                        <div className="flex items-center gap-1.5">
                          <span className="truncate text-[#121b1a]">{row.name}</span>
                          {row.is_me && (
                            <span className="shrink-0 rounded bg-[#0f665d] px-1 py-0.2 font-mono text-[9px] font-bold text-white">
                              ME
                            </span>
                          )}
                        </div>
                      </td>
                      <td className="px-2 py-2 text-right font-mono text-[11px] text-[#495b58]">
                        {row.solved_count}/{me?.total_challenges || challenges.length || '-'}
                      </td>
                      <td className="px-2 py-2 text-right font-mono text-[10.5px]">
                        {row.first_bloods + row.second_bloods + row.third_bloods > 0 ? (
                          <span className="inline-flex items-center gap-0.5 text-[#a36114]">
                            <Flame className="h-3 w-3 text-[#c23b2b]" />
                            {row.first_bloods}/{row.second_bloods}/{row.third_bloods}
                          </span>
                        ) : (
                          <span className="text-[#b3c3be]">—</span>
                        )}
                      </td>
                      <td className="px-3 py-2 text-right font-mono">
                        <span className={`font-bold ${row.is_me ? 'text-[#0f665d]' : 'text-[#121b1a]'}`}>
                          {row.score}
                        </span>
                        {row.zero_day_score > 0 && (
                          <span className="ml-1 text-[9.5px] text-[#147a57]">+{row.zero_day_score}</span>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </section>
  );
}
