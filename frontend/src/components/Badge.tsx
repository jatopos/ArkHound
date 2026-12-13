import React from 'react';

export function VerdictBadge({ verdict }: { verdict: string }) {
  const v = (verdict || 'PENDING').toUpperCase();
  const styles: Record<string, string> = {
    SURVIVED: 'bg-emerald-500/15 text-emerald-300 border-emerald-400/35 shadow-[0_0_12px_rgba(52,211,153,0.16)]',
    KILLED_FP: 'bg-rose-500/15 text-rose-300 border-rose-400/35',
    NEEDS_CONTEXT: 'bg-amber-500/15 text-amber-300 border-amber-400/35',
    PENDING: 'bg-slate-500/15 text-slate-300 border-slate-500/35',
  };
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded border px-2 py-0.5 font-mono text-[10.5px] font-semibold tracking-wider uppercase ${
        styles[v] || styles.PENDING
      }`}
    >
      <span
        className={`h-1.5 w-1.5 rounded-full ${
          v === 'SURVIVED'
            ? 'bg-emerald-400'
            : v === 'KILLED_FP'
            ? 'bg-rose-400'
            : v === 'NEEDS_CONTEXT'
            ? 'bg-amber-400'
            : 'bg-slate-400'
        }`}
      />
      {v}
    </span>
  );
}

export function SeverityBadge({ severity }: { severity: string }) {
  const s = (severity || 'MEDIUM').toUpperCase();
  const styles: Record<string, string> = {
    CRITICAL: 'bg-rose-500/20 text-rose-200 border-rose-500/50',
    HIGH: 'bg-amber-500/20 text-amber-200 border-amber-500/45',
    MEDIUM: 'bg-sky-500/15 text-sky-200 border-sky-400/35',
    LOW: 'bg-slate-600/20 text-slate-300 border-slate-500/35',
  };
  return (
    <span
      className={`inline-flex items-center rounded border px-1.5 py-0.5 font-mono text-[10px] font-bold tracking-wider uppercase ${
        styles[s] || styles.MEDIUM
      }`}
    >
      {s}
    </span>
  );
}

export function NodeStatusBadge({ status }: { status: string }) {
  const s = (status || 'UNVISITED').toUpperCase();
  const styles: Record<string, string> = {
    CONFIRMED: 'bg-emerald-500/15 text-emerald-300 border-emerald-400/35',
    CANDIDATE: 'bg-amber-500/15 text-amber-300 border-amber-400/35',
    FALSIFIED: 'bg-rose-500/15 text-rose-300 border-rose-400/30',
    AUDITED_CLEAN: 'bg-teal-500/10 text-teal-300/80 border-teal-500/25',
    TRIAGED: 'bg-sky-500/10 text-sky-300 border-sky-400/25',
    UNVISITED: 'bg-slate-700/25 text-slate-400 border-slate-600/30',
  };
  return (
    <span
      className={`inline-flex items-center rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold tracking-wide uppercase ${
        styles[s] || styles.UNVISITED
      }`}
    >
      {s}
    </span>
  );
}

export function ArchetypePill({ archetype }: { archetype: string }) {
  const map: Record<string, string> = {
    SA_IPC: 'text-teal-300 border-teal-400/30 bg-teal-500/10',
    ENGINE_SUBDIR: 'text-indigo-300 border-indigo-400/30 bg-indigo-500/10',
    NATIVE_SINK: 'text-amber-300 border-amber-400/30 bg-amber-500/10',
    DSOFTBUS_NET: 'text-sky-300 border-sky-400/30 bg-sky-500/10',
    MEDIA_PARSER: 'text-fuchsia-300 border-fuchsia-400/30 bg-fuchsia-500/10',
  };
  return (
    <span
      className={`inline-flex items-center rounded border px-1.5 py-0.5 font-mono text-[10px] font-medium ${
        map[archetype] || 'text-slate-300 border-slate-600/40 bg-slate-800/60'
      }`}
    >
      {archetype || 'UNKNOWN'}
    </span>
  );
}
