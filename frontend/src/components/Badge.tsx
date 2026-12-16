import React from 'react';

export function VerdictBadge({ verdict }: { verdict: string }) {
  const v = (verdict || 'PENDING').toUpperCase();
  const styles: Record<string, string> = {
    SURVIVED: 'bg-[#e2f4ec] text-[#0f664b] border-[#a7dfc8]',
    KILLED_FP: 'bg-[#fceae8] text-[#a42f22] border-[#edb9b3]',
    NEEDS_CONTEXT: 'bg-[#fbf1e1] text-[#925510] border-[#e8cfa3]',
    PENDING: 'bg-[#e9efed] text-[#495b58] border-[#c4d2ce]',
  };
  const dot: Record<string, string> = {
    SURVIVED: 'bg-[#147a57]',
    KILLED_FP: 'bg-[#c23b2b]',
    NEEDS_CONTEXT: 'bg-[#b45309]',
    PENDING: 'bg-[#7b8e8a]',
  };
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded border px-2 py-0.5 font-mono text-[10.5px] font-semibold tracking-wide uppercase ${
        styles[v] || styles.PENDING
      }`}
    >
      <span className={`h-1.5 w-1.5 rounded-full ${dot[v] || dot.PENDING}`} />
      {v}
    </span>
  );
}

export function SeverityBadge({ severity }: { severity: string }) {
  const s = (severity || 'MEDIUM').toUpperCase();
  const styles: Record<string, string> = {
    CRITICAL: 'bg-[#c23b2b] text-white border-[#93271c]',
    HIGH: 'bg-[#fceae8] text-[#a42f22] border-[#e8aba4]',
    MEDIUM: 'bg-[#e6eff9] text-[#1d4f8a] border-[#b3cdee]',
    LOW: 'bg-[#e9efed] text-[#495b58] border-[#c4d2ce]',
  };
  return (
    <span
      className={`inline-flex items-center rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold tracking-wider uppercase ${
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
    CONFIRMED: 'bg-[#e2f4ec] text-[#0f664b] border-[#a7dfc8]',
    CANDIDATE: 'bg-[#fbf1e1] text-[#925510] border-[#e8cfa3]',
    FALSIFIED: 'bg-[#fceae8] text-[#a42f22] border-[#edb9b3]',
    AUDITED_CLEAN: 'bg-[#edf5f5] text-[#285e61] border-[#c2dddd]',
    TRIAGED: 'bg-[#e6eff9] text-[#1d4f8a] border-[#b3cdee]',
    UNVISITED: 'bg-[#f2f5f4] text-[#5f726e] border-[#d5dfdc]',
  };
  return (
    <span
      className={`inline-flex items-center rounded border px-1.5 py-0.5 font-mono text-[10px] font-medium uppercase ${
        styles[s] || styles.UNVISITED
      }`}
    >
      {s}
    </span>
  );
}

export function ArchetypePill({ archetype }: { archetype: string }) {
  const map: Record<string, string> = {
    SA_IPC: 'bg-[#e6eff9] text-[#174072] border-[#b3cdee]',
    ENGINE_SUBDIR: 'bg-[#f3eef9] text-[#5b21b6] border-[#d8c7ee]',
    NATIVE_SINK: 'bg-[#fbf1e1] text-[#854c0d] border-[#e8cfa3]',
    DSOFTBUS_NET: 'bg-[#eaf5f5] text-[#115e59] border-[#bce0de]',
    MEDIA_PARSER: 'bg-[#faedf3] text-[#831843] border-[#e8bfd0]',
  };
  return (
    <span
      className={`inline-flex items-center rounded border px-1.5 py-0.5 font-mono text-[10px] font-medium ${
        map[archetype] || 'bg-[#e9efed] text-[#495b58] border-[#c4d2ce]'
      }`}
    >
      {archetype || 'UNKNOWN'}
    </span>
  );
}
