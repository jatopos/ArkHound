import React from 'react';
import {
  FileCheck2,
  FolderGit2,
  LayoutDashboard,
  ListTodo,
  MessageSquare,
  Plus,
  Settings,
  Swords,
} from 'lucide-react';
import { useI18n } from '../i18n';
import type { DashboardData, HealthInfo, ViewTab } from '../types';

interface Props {
  activeTab: ViewTab;
  onSelectTab: (tab: ViewTab) => void;
  health: HealthInfo | null;
  dashboard: DashboardData | null;
  onNewTask: () => void;
}

export function Sidebar({ activeTab, onSelectTab, health, dashboard, onNewTask }: Props) {
  const { t } = useI18n();

  const runningCount = dashboard?.stats.running_tasks || 0;
  const pendingApprovals = dashboard?.stats.pending_approvals || 0;
  const repoCount = dashboard?.readiness.configured_repos || health?.configured_repos?.length || 0;

  const navItems: {
    id: ViewTab;
    label: string;
    sub: string;
    icon: React.ReactNode;
    badge?: number | string;
    badgeTone?: 'alert' | 'live' | 'neutral';
  }[] = [
    {
      id: 'dashboard',
      label: t('navDashboard'),
      sub: t('navDashboardSub'),
      icon: <LayoutDashboard className="h-4 w-4" />,
    },
    {
      id: 'chat',
      label: t('navChat'),
      sub: t('navChatSub'),
      icon: <MessageSquare className="h-4 w-4" />,
    },
    {
      id: 'tasks',
      label: t('navTasks'),
      sub: t('navTasksSub'),
      icon: <ListTodo className="h-4 w-4" />,
      badge: runningCount > 0 ? `${runningCount} LIVE` : dashboard?.stats.total_campaigns,
      badgeTone: runningCount > 0 ? 'live' : 'neutral',
    },
    {
      id: 'contest',
      label: t('navContest'),
      sub: t('navContestSub'),
      icon: <Swords className="h-4 w-4" />,
      badge: pendingApprovals > 0 ? pendingApprovals : undefined,
      badgeTone: pendingApprovals > 0 ? 'alert' : 'neutral',
    },
    {
      id: 'repos',
      label: t('navRepos'),
      sub: t('navReposSub'),
      icon: <FolderGit2 className="h-4 w-4" />,
      badge: repoCount || undefined,
      badgeTone: 'neutral',
    },
    {
      id: 'findings',
      label: t('navFindings'),
      sub: t('navFindingsSub'),
      icon: <FileCheck2 className="h-4 w-4" />,
      badge: dashboard?.stats.total_survived,
      badgeTone: 'neutral',
    },
    {
      id: 'settings',
      label: t('navSettings'),
      sub: t('navSettingsSub'),
      icon: <Settings className="h-4 w-4" />,
    },
  ];

  const primaryModel = dashboard?.readiness.model || health?.models?.tier2?.model || 'GLM-5.3-Flash';
  const apiReady = dashboard?.readiness.api_key_ready ?? true;

  return (
    <aside className="sticky top-0 flex h-screen w-64 shrink-0 flex-col border-r border-[#d5dfdc] bg-[#f8fafa]">
      {/* Brand Lockup */}
      <div className="flex items-center gap-3 border-b border-[#d5dfdc] px-4 py-4">
        <img
          src="/arkhound_icon.svg?v=1.0.0-celadon"
          alt="ArkHound"
          className="h-9 w-9 rounded-lg border border-[#c4d2ce]"
        />
        <div className="min-w-0">
          <div className="flex items-center gap-2">
            <span className="font-editorial text-lg font-bold tracking-tight text-[#121b1a]">
              ArkHound
            </span>
            <span className="rounded bg-[#e2f2f0] px-1.5 py-0.5 font-mono text-[10px] font-semibold text-[#0f665d]">
              v{health?.version || '1.0.0'}
            </span>
          </div>
          <div className="truncate text-[11px] text-[#5f726e]">{t('brandSub')}</div>
        </div>
      </div>

      {/* Primary CTA */}
      <div className="border-b border-[#d5dfdc] p-3">
        <button
          onClick={onNewTask}
          className="flex w-full items-center justify-center gap-1.5 rounded-lg bg-[#122220] px-3 py-2.5 text-xs font-semibold text-[#f4f8f7] hover:bg-[#1b322f] transition"
        >
          <Plus className="h-4 w-4" />
          <span>{t('newTaskBtn')}</span>
        </button>
      </div>

      {/* 6 Operational Modules */}
      <nav className="flex-1 space-y-0.5 overflow-y-auto px-2.5 py-3">
        {navItems.map((item) => {
          const active = activeTab === item.id;
          return (
            <button
              key={item.id}
              onClick={() => onSelectTab(item.id)}
              className={`group flex w-full items-center justify-between rounded-lg px-3 py-2.5 text-left transition ${
                active
                  ? 'bg-[#e2f2f0] text-[#0f665d] border border-[#9ed2cb] shadow-2xs'
                  : 'border border-transparent text-[#495b58] hover:bg-[#e9efed] hover:text-[#121b1a]'
              }`}
            >
              <div className="flex items-center gap-2.5 min-w-0">
                <span className={active ? 'text-[#0f665d]' : 'text-[#7b8e8a] group-hover:text-[#495b58]'}>
                  {item.icon}
                </span>
                <div className="min-w-0">
                  <div className="text-[13px] font-semibold leading-tight">{item.label}</div>
                  <div className={`truncate text-[10.5px] ${active ? 'text-[#396e67]' : 'text-[#7b8e8a]'}`}>{item.sub}</div>
                </div>
              </div>
              {item.badge !== undefined && (
                <span
                  className={`rounded px-1.5 py-0.5 font-mono text-[10px] font-semibold ${
                    item.badgeTone === 'alert'
                      ? 'bg-[#c23b2b] text-white'
                      : item.badgeTone === 'live'
                      ? 'bg-[#147a57] text-white'
                      : active
                      ? 'bg-[#0f665d] text-white'
                      : 'bg-[#e9efed] text-[#5f726e]'
                  }`}
                >
                  {item.badge}
                </span>
              )}
            </button>
          );
        })}
      </nav>

      {/* Bottom Readiness Strip */}
      <div className="border-t border-[#d5dfdc] p-3">
        <div className="rounded-md border border-[#d5dfdc] bg-white px-3 py-2.5 font-mono text-[10.5px]">
          <div className="flex items-center justify-between">
            <span className="text-[#5f726e]">ENGINE</span>
            <span className={`inline-flex items-center gap-1 font-semibold ${apiReady ? 'text-[#147a57]' : 'text-[#c23b2b]'}`}>
              <span className={`h-1.5 w-1.5 rounded-full ${apiReady ? 'bg-[#147a57]' : 'bg-[#c23b2b]'}`} />
              {apiReady ? 'READY' : 'NO KEY'}
            </span>
          </div>
          <div className="mt-1 truncate font-semibold text-[#121b1a]">{primaryModel}</div>
          <div className="mt-0.5 flex items-center justify-between text-[10px] text-[#7b8e8a]">
            <span>src {dashboard?.readiness.source_root_ready ? '✓' : '✗'}</span>
            <span>se {dashboard?.readiness.sepolicy_ready ? '✓' : '✗'}</span>
            <span>ctf {dashboard?.readiness.cookie_ready ? '✓' : '✗'}</span>
          </div>
        </div>
      </div>
    </aside>
  );
}
