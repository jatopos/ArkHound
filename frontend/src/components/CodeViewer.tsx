import React, { useState } from 'react';
import { Check, Copy, FileCode2 } from 'lucide-react';
import type { SourceSnippet } from '../types';

const CPP_KEYWORDS = new Set([
  'if', 'else', 'for', 'while', 'switch', 'case', 'default', 'return', 'break', 'continue',
  'class', 'struct', 'enum', 'namespace', 'using', 'typedef', 'template', 'typename',
  'public', 'private', 'protected', 'virtual', 'override', 'const', 'constexpr', 'static',
  'inline', 'extern', 'auto', 'void', 'bool', 'char', 'short', 'int', 'long', 'float',
  'double', 'unsigned', 'signed', 'size_t', 'uint8_t', 'uint16_t', 'uint32_t', 'uint64_t',
  'int32_t', 'int64_t', 'nullptr', 'true', 'false', 'new', 'delete', 'try', 'catch', 'throw',
  'std', 'sptr', 'wptr', 'shared_ptr', 'unique_ptr', 'lock_guard', 'unique_lock', 'mutex',
]);

function highlightCppLine(line: string): React.ReactNode[] {
  const commentIdx = line.indexOf('//');
  const codePart = commentIdx >= 0 ? line.slice(0, commentIdx) : line;
  const commentPart = commentIdx >= 0 ? line.slice(commentIdx) : '';

  const tokens = codePart.split(/(\s+|"[^"]*"|'[^']*'|\b[A-Za-z_][A-Za-z0-9_]*\b|\b0x[0-9a-fA-F]+\b|\b\d+\b)/g);
  const out: React.ReactNode[] = [];

  tokens.forEach((tok, idx) => {
    if (!tok) return;
    if (tok.startsWith('"') || tok.startsWith("'")) {
      out.push(
        <span key={idx} className="text-emerald-300/90">
          {tok}
        </span>
      );
    } else if (CPP_KEYWORDS.has(tok)) {
      out.push(
        <span key={idx} className="text-sky-300 font-medium">
          {tok}
        </span>
      );
    } else if (/^(0x[0-9a-fA-F]+|\d+)$/.test(tok)) {
      out.push(
        <span key={idx} className="text-amber-300/90">
          {tok}
        </span>
      );
    } else if (/^#[a-zA-Z]+/.test(tok.trim())) {
      out.push(
        <span key={idx} className="text-violet-300">
          {tok}
        </span>
      );
    } else {
      out.push(<React.Fragment key={idx}>{tok}</React.Fragment>);
    }
  });

  if (commentPart) {
    out.push(
      <span key="cmt" className="text-slate-500 italic">
        {commentPart}
      </span>
    );
  }
  return out;
}

export function CodeViewer({
  snippet,
  verdict,
}: {
  snippet: SourceSnippet | null;
  verdict?: string;
}) {
  const [copied, setCopied] = useState(false);

  if (!snippet) {
    return (
      <div className="rounded-lg border border-slate-800/80 bg-[#060a13] p-4 font-mono text-xs text-slate-500">
        Baseline source file not mounted locally (configure <code className="text-slate-300">ohos_source_root</code> in{' '}
        <code className="text-slate-300">config.yaml</code> to inspect live C/C++ lines).
      </div>
    );
  }

  const loc = `${snippet.rel_path}:${snippet.trigger_line}`;
  const isKilled = verdict === 'KILLED_FP';

  const handleCopy = () => {
    navigator.clipboard.writeText(loc).catch(() => {});
    setCopied(true);
    setTimeout(() => setCopied(false), 1600);
  };

  return (
    <div className="overflow-hidden rounded-lg border border-slate-800/90 bg-[#050810]">
      <div className="flex items-center justify-between border-b border-slate-800/80 bg-[#090f1d] px-3 py-2">
        <div className="flex items-center gap-2 min-w-0">
          <FileCode2 className="h-3.5 w-3.5 shrink-0 text-teal-400" />
          <span className="truncate font-mono text-[11.5px] text-slate-200">{snippet.rel_path}</span>
          <span className="rounded bg-teal-500/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-teal-300">
            L{snippet.trigger_line}
          </span>
        </div>
        <button
          onClick={handleCopy}
          className="inline-flex items-center gap-1 rounded border border-slate-700/70 bg-slate-900/80 px-2 py-1 font-mono text-[10px] text-slate-300 hover:border-teal-400/50 hover:text-teal-200 transition"
        >
          {copied ? <Check className="h-3 w-3 text-emerald-400" /> : <Copy className="h-3 w-3" />}
          {copied ? 'COPIED' : 'COPY L1'}
        </button>
      </div>
      <div className="max-h-[360px] overflow-auto py-1.5 font-mono text-[11.5px] leading-[1.6]">
        {snippet.lines.map((row) => (
          <div
            key={row.num}
            className={`flex px-2 ${
              row.is_trigger
                ? isKilled
                  ? 'bg-rose-500/16 border-l-2 border-rose-400'
                  : 'bg-emerald-500/16 border-l-2 border-emerald-400 shadow-[inset_0_0_24px_rgba(52,211,153,0.08)]'
                : 'border-l-2 border-transparent hover:bg-slate-800/35'
            }`}
          >
            <span
              className={`w-12 shrink-0 select-none pr-3 text-right ${
                row.is_trigger
                  ? isKilled
                    ? 'font-bold text-rose-300'
                    : 'font-bold text-emerald-300'
                  : 'text-slate-600'
              }`}
            >
              {row.num}
            </span>
            <pre className="whitespace-pre text-slate-200/95">{highlightCppLine(row.text)}</pre>
          </div>
        ))}
      </div>
    </div>
  );
}
