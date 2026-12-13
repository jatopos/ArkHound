import React, { useState } from 'react';
import { Check, Copy, FileCode2 } from 'lucide-react';
import { useI18n } from '../i18n';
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
        <span key={idx} className="text-[#93d3a6]">
          {tok}
        </span>
      );
    } else if (CPP_KEYWORDS.has(tok)) {
      out.push(
        <span key={idx} className="text-[#8cb4f5] font-medium">
          {tok}
        </span>
      );
    } else if (/^(0x[0-9a-fA-F]+|\d+)$/.test(tok)) {
      out.push(
        <span key={idx} className="text-[#e8b878]">
          {tok}
        </span>
      );
    } else if (/^#[a-zA-Z]+/.test(tok.trim())) {
      out.push(
        <span key={idx} className="text-[#d4a5e8]">
          {tok}
        </span>
      );
    } else {
      out.push(<React.Fragment key={idx}>{tok}</React.Fragment>);
    }
  });

  if (commentPart) {
    out.push(
      <span key="cmt" className="text-[#7c776f] italic">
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
  const { t } = useI18n();
  const [copied, setCopied] = useState(false);

  if (!snippet) {
    return (
      <div className="rounded-lg border border-[#e2ddd3] bg-[#faf9f5] p-4 font-mono text-xs text-[#78716c]">
        {t('sourceNotMounted')}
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
    <div className="overflow-hidden rounded-lg border border-[#2e2c28] bg-[#1b1a18] shadow-xs">
      <div className="flex items-center justify-between border-b border-[#2e2c28] bg-[#24221f] px-3.5 py-2">
        <div className="flex items-center gap-2 min-w-0">
          <FileCode2 className="h-3.5 w-3.5 shrink-0 text-[#d6cec0]" />
          <span className="truncate font-mono text-[11.5px] text-[#f2eee7]">{snippet.rel_path}</span>
          <span className="rounded bg-[#b83b24]/90 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-white">
            L{snippet.trigger_line}
          </span>
        </div>
        <button
          onClick={handleCopy}
          className="inline-flex items-center gap-1 rounded border border-[#3e3b35] bg-[#1b1a18] px-2.5 py-1 font-mono text-[10px] text-[#e2dcd0] hover:border-[#6e685d] transition"
        >
          {copied ? <Check className="h-3 w-3 text-[#6ee7b7]" /> : <Copy className="h-3 w-3" />}
          {copied ? t('copied') : t('copyL1')}
        </button>
      </div>
      <div className="max-h-[360px] overflow-auto py-2 font-mono text-[11.5px] leading-[1.65]">
        {snippet.lines.map((row) => (
          <div
            key={row.num}
            className={`flex px-2.5 ${
              row.is_trigger
                ? isKilled
                  ? 'bg-[#b83b24]/25 border-l-2 border-[#e0634c]'
                  : 'bg-[#157a54]/28 border-l-2 border-[#4ade80]'
                : 'border-l-2 border-transparent hover:bg-white/[0.03]'
            }`}
          >
            <span
              className={`w-12 shrink-0 select-none pr-3 text-right ${
                row.is_trigger
                  ? isKilled
                    ? 'font-bold text-[#fca5a5]'
                    : 'font-bold text-[#86efac]'
                  : 'text-[#6c675e]'
              }`}
            >
              {row.num}
            </span>
            <pre className="whitespace-pre text-[#ece8df]">{highlightCppLine(row.text)}</pre>
          </div>
        ))}
      </div>
    </div>
  );
}
