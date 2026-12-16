import React, { useState } from 'react';
import ReactMarkdown from 'react-markdown';
import remarkGfm from 'remark-gfm';
import { Check, Copy } from 'lucide-react';

function CodeBlock({
  className,
  children,
}: {
  className?: string;
  children: React.ReactNode;
}) {
  const [copied, setCopied] = useState(false);
  const langMatch = /language-([A-Za-z0-9_+-]+)/.exec(className || '');
  const langLabel = langMatch ? langMatch[1] : '';
  const rawText = String(children).replace(/\n$/, '');

  const handleCopy = () => {
    navigator.clipboard?.writeText(rawText).catch(() => {});
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1400);
  };

  return (
    <div className="my-2.5 overflow-hidden rounded-md border border-[#1b2e2c] bg-[#131b1a]">
      <div className="flex items-center justify-between border-b border-[#1b2e2c] bg-[#182423] px-3 py-1 text-[10.5px] font-mono text-[#8fa29e]">
        <span>{langLabel || 'code'}</span>
        <button
          type="button"
          onClick={handleCopy}
          className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[10px] text-[#c4d2ce] hover:bg-white/10 hover:text-white transition"
        >
          {copied ? <Check className="h-3 w-3 text-[#6ee7b7]" /> : <Copy className="h-3 w-3" />}
          {copied ? '已复制' : '复制'}
        </button>
      </div>
      <pre className="overflow-x-auto p-3 font-mono text-[11.5px] leading-relaxed text-[#edf2f0]">
        <code>{rawText}</code>
      </pre>
    </div>
  );
}

export function MarkdownContent({
  content,
  className = '',
}: {
  content: string;
  className?: string;
}) {
  return (
    <div className={`min-w-0 break-words text-[13px] leading-relaxed text-[#1b2e2c] ${className}`}>
      <ReactMarkdown
        remarkPlugins={[remarkGfm]}
        components={{
          h1: ({ children }) => (
            <h1 className="mt-3 mb-2 border-b border-[#e9efed] pb-1 text-[15px] font-bold text-[#121b1a] first:mt-0">
              {children}
            </h1>
          ),
          h2: ({ children }) => (
            <h2 className="mt-3 mb-1.5 border-b border-[#e9efed] pb-1 text-[14px] font-bold text-[#121b1a] first:mt-0">
              {children}
            </h2>
          ),
          h3: ({ children }) => (
            <h3 className="mt-2.5 mb-1 text-[13px] font-bold text-[#121b1a] first:mt-0">{children}</h3>
          ),
          h4: ({ children }) => (
            <h4 className="mt-2 mb-1 text-[12.5px] font-semibold text-[#121b1a] first:mt-0">{children}</h4>
          ),
          p: ({ children }) => <p className="my-1.5 first:mt-0 last:mb-0">{children}</p>,
          ul: ({ children }) => (
            <ul className="my-1.5 list-disc space-y-1 pl-5 first:mt-0 last:mb-0">{children}</ul>
          ),
          ol: ({ children }) => (
            <ol className="my-1.5 list-decimal space-y-1 pl-5 first:mt-0 last:mb-0">{children}</ol>
          ),
          li: ({ children }) => <li className="leading-relaxed [&>p]:my-0.5">{children}</li>,
          blockquote: ({ children }) => (
            <blockquote className="my-2 border-l-2 border-[#0f665d] bg-[#f4f8f7] px-3 py-1.5 text-[12.5px] text-[#495b58] rounded-r">
              {children}
            </blockquote>
          ),
          hr: () => <hr className="my-3 border-[#d5dfdc]" />,
          a: ({ href, children }) => (
            <a
              href={href}
              target="_blank"
              rel="noreferrer"
              className="font-medium text-[#1d4f8a] underline decoration-[#93c5fd] underline-offset-2 hover:text-[#174072]"
            >
              {children}
            </a>
          ),
          strong: ({ children }) => <strong className="font-semibold text-[#121b1a]">{children}</strong>,
          em: ({ children }) => <em className="italic text-[#374744]">{children}</em>,
          del: ({ children }) => <del className="text-[#7b8e8a] line-through">{children}</del>,
          table: ({ children }) => (
            <div className="my-2.5 overflow-x-auto rounded-md border border-[#d5dfdc]">
              <table className="w-full border-collapse text-left text-[12px]">{children}</table>
            </div>
          ),
          thead: ({ children }) => (
            <thead className="border-b border-[#d5dfdc] bg-[#f8fafa] text-[11px] font-semibold text-[#495b58]">
              {children}
            </thead>
          ),
          tbody: ({ children }) => <tbody className="divide-y divide-[#e9efed] bg-white">{children}</tbody>,
          tr: ({ children }) => <tr className="hover:bg-[#f8fafa]/70 transition">{children}</tr>,
          th: ({ children }) => <th className="px-3 py-2 font-semibold whitespace-nowrap">{children}</th>,
          td: ({ children }) => <td className="px-3 py-1.5 align-top text-[#1b2e2c]">{children}</td>,
          pre: ({ children }) => <>{children}</>,
          code: ({ className: codeCls, children, node }) => {
            const raw = String(children);
            const isBlock = Boolean(codeCls) || raw.includes('\n') || (node?.position && node.position.end.line > node.position.start.line);
            if (isBlock) {
              return <CodeBlock className={codeCls}>{children}</CodeBlock>;
            }
            return (
              <code className="rounded bg-[#e9efed] px-1.5 py-0.5 font-mono text-[11.5px] text-[#9a3412] break-all">
                {children}
              </code>
            );
          },
        }}
      >
        {content}
      </ReactMarkdown>
    </div>
  );
}
