import React from 'react';

export function VerdictBadge({ verdict }: { verdict: string }) {
  const v = (verdict || 'PENDING').toUpperCase();
  const styles: Record<string, string> = {
    SURVIVED: 'bg-[#e8f5ee] text-[#156a49] border-[#b7dfc8]',
    KILLED_FP: 'bg-[#fbece8] text-[#a6341f] border-[#ecc3b8]',
    NEEDS_CONTEXT: 'bg-[#fdf4e3] text-[#945611] border-[#ecd5a7]',
    PENDING: 'bg-[#f1efe9] text-[#57534e] border-[#dcd7cb]',
  };
  const dot: Record<string, string> = {
    SURVIVED: 'bg-[#157a54]',
    KILLED_FP: 'bg-[#b83b24]',
    NEEDS_CONTEXT: 'bg-[#b45309]',
    PENDING: 'bg-[#8c857b]',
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
    CRITICAL: 'bg-[#b83b24] text-white border-[#992d19]',
    HIGH: 'bg-[#fbece8] text-[#9f2e1a] border-[#e6b8ab]',
    MEDIUM: 'bg-[#eef2fb] text-[#1e40af] border-[#c7d4f2]',
    LOW: 'bg-[#f1efe9] text-[#57534e] border-[#d9d3c6]',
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
    CONFIRMED: 'bg-[#e8f5ee] text-[#156a49] border-[#b7dfc8]',
    CANDIDATE: 'bg-[#fdf4e3] text-[#945611] border-[#ecd5a7]',
    FALSIFIED: 'bg-[#fbece8] text-[#a6341f] border-[#ecc3b8]',
    AUDITED_CLEAN: 'bg-[#edf5f5] text-[#285e61] border-[#c2dddd]',
    TRIAGED: 'bg-[#eef2fb] text-[#1e40af] border-[#c7d4f2]',
    UNVISITED: 'bg-[#f4f2ec] text-[#78716c] border-[#e2ddd3]',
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
    SA_IPC: 'bg-[#eef2fb] text-[#1e3a8a] border-[#ccd6ef]',
    ENGINE_SUBDIR: 'bg-[#f3eef9] text-[#5b21b6] border-[#d8c7ee]',
    NATIVE_SINK: 'bg-[#fdf4e3] text-[#8a4d0e] border-[#ead2a2]',
    DSOFTBUS_NET: 'bg-[#eaf5f5] text-[#115e59] border-[#bce0de]',
    MEDIA_PARSER: 'bg-[#faedf3] text-[#831843] border-[#e8bfd0]',
  };
  return (
    <span
      className={`inline-flex items-center rounded border px-1.5 py-0.5 font-mono text-[10px] font-medium ${
        map[archetype] || 'bg-[#f1efe9] text-[#57534e] border-[#dcd7cb]'
      }`}
    >
      {archetype || 'UNKNOWN'}
    </span>
  );
}
