import React, { useEffect, useState } from 'react';
import { Check, Copy, Download, FileCode2 } from 'lucide-react';
import type { Translations } from '../i18n/translations';
import {
  fetchNativeSourceCatalog,
  fetchNativeSourceContent,
  type NativeSourceEntry,
} from '../services/api';

interface NativeSourcesViewProps {
  t: Translations;
}

export const NativeSourcesView: React.FC<NativeSourcesViewProps> = ({ t }) => {
  const [files, setFiles] = useState<NativeSourceEntry[]>([]);
  const [platformFilter, setPlatformFilter] = useState<string>('all');
  const [selectedId, setSelectedId] = useState<string>('win-guide-md');
  const [activeFile, setActiveFile] = useState<NativeSourceEntry | null>(null);
  const [loading, setLoading] = useState(true);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    fetchNativeSourceCatalog()
      .then((list) => {
        setFiles(list);
        if (list.length > 0) {
          setSelectedId(list[0].id);
        }
      })
      .finally(() => setLoading(false));
  }, []);

  useEffect(() => {
    if (!selectedId) return;
    setLoading(true);
    fetchNativeSourceContent(selectedId)
      .then((file) => setActiveFile(file))
      .finally(() => setLoading(false));
  }, [selectedId]);

  const filteredFiles =
    platformFilter === 'all'
      ? files
      : files.filter((f) => f.platform === platformFilter);

  const handleCopy = async () => {
    if (!activeFile?.content) return;
    await navigator.clipboard.writeText(activeFile.content);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  const handleDownload = () => {
    if (!activeFile?.content) return;
    const filename = activeFile.relativePath.split('/').pop() ?? 'familyguard-source.txt';
    const blob = new Blob([activeFile.content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  };

  const platforms = ['all', 'Windows (.NET 10)', 'Shared Protocol', 'Android (Kotlin)', 'iOS (SwiftUI)'];

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-3 lg:flex-row lg:items-end lg:justify-between">
        <div className="space-y-1">
          <h1 className="text-2xl font-bold tracking-tight text-white">{t.sources.title}</h1>
          <p className="text-sm text-[#94A3B8]">{t.sources.subtitle}</p>
        </div>
        <div className="flex flex-wrap items-center gap-1 p-1 bg-[#111827] rounded-lg border border-[#1F293B] w-fit">
          {platforms.map((p) => (
            <button
              key={p}
              type="button"
              onClick={() => {
                setPlatformFilter(p);
                const nextList = p === 'all' ? files : files.filter((f) => f.platform === p);
                if (nextList.length > 0 && !nextList.some((item) => item.id === selectedId)) {
                  setSelectedId(nextList[0].id);
                }
              }}
              className={`px-2.5 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                platformFilter === p
                  ? 'bg-[#2563EB] text-white'
                  : 'text-[#94A3B8] hover:text-white'
              }`}
            >
              {p === 'all' ? `All (${files.length})` : p}
            </button>
          ))}
        </div>
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12 items-start">
        <nav
          aria-label="Native Stage 1 and Stage 2 source files"
          className="lg:col-span-4 rounded-xl bg-[#111827] border border-[#1F293B] divide-y divide-[#1F293B] overflow-y-auto max-h-[680px]"
        >
          {filteredFiles.map((item) => {
            const active = item.id === selectedId;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setSelectedId(item.id)}
                className={`w-full text-left px-4 py-3 transition-colors cursor-pointer ${
                  active ? 'bg-[#1B263B] text-white' : 'text-[#CBD5E1] hover:bg-[#161F30]'
                }`}
              >
                <div className="flex items-center gap-2 text-xs font-medium">
                  <FileCode2
                    className={`w-4 h-4 shrink-0 ${active ? 'text-[#60A5FA]' : 'text-[#64748B]'}`}
                    aria-hidden="true"
                  />
                  <span className="truncate">{item.title}</span>
                </div>
                <div className="mt-1 pl-6 text-[11px] font-mono text-[#94A3B8] truncate">
                  {item.platform} · /native/{item.relativePath}
                </div>
              </button>
            );
          })}
        </nav>

        <section className="lg:col-span-8 rounded-xl bg-[#111827] border border-[#1F293B] overflow-hidden">
          <div className="px-5 py-3.5 border-b border-[#1F293B] flex flex-wrap items-center justify-between gap-3">
            <div className="min-w-0">
              <div className="text-sm font-semibold text-white truncate">
                {activeFile?.title ?? 'Loading...'}
              </div>
              <div className="text-xs font-mono text-[#94A3B8] truncate">
                {activeFile ? `/native/${activeFile.relativePath}` : ''}
              </div>
            </div>
            <div className="flex items-center gap-2 shrink-0">
              <button
                type="button"
                onClick={handleCopy}
                disabled={!activeFile?.content}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-[#CBD5E1] bg-[#161F30] hover:bg-[#1E293B] border border-[#263248] rounded-lg transition-colors cursor-pointer whitespace-nowrap"
              >
                {copied ? (
                  <Check className="w-3.5 h-3.5 text-[#22C55E]" aria-hidden="true" />
                ) : (
                  <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                )}
                <span>{copied ? t.sources.copied : t.sources.copy}</span>
              </button>
              <button
                type="button"
                onClick={handleDownload}
                disabled={!activeFile?.content}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-white bg-[#2563EB] hover:bg-[#1D4ED8] rounded-lg transition-colors cursor-pointer whitespace-nowrap"
              >
                <Download className="w-3.5 h-3.5" aria-hidden="true" />
                <span>{t.sources.download}</span>
              </button>
            </div>
          </div>

          <div className="p-5 bg-[#0B0F17] overflow-x-auto max-h-[620px]">
            {loading ? (
              <div className="space-y-2 animate-pulse">
                <div className="h-4 bg-[#1E293B] rounded w-2/3" />
                <div className="h-4 bg-[#1E293B] rounded w-5/6" />
                <div className="h-4 bg-[#1E293B] rounded w-1/2" />
              </div>
            ) : (
              <pre className="text-xs font-mono text-[#E2E8F0] leading-relaxed">
                <code>{activeFile?.content ?? ''}</code>
              </pre>
            )}
          </div>
        </section>
      </div>
    </div>
  );
};
