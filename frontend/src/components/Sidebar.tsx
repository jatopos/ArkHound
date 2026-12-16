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
    <aside className="sticky top-0 flex h-screen w-64 shrink-0 flex-col border-r border-[#e2ddd3] bg-[#faf8f4]">
      {/* Brand Lockup */}
      <div className="flex items-center gap-3 border-b border-[#e2ddd3] px-4 py-4">
        <img
          src="/arkhound_icon.svg"
          alt="ArkHound"
          className="h-9 w-9 rounded-lg border border-[#d6d0c4]"
        />
        <div className="min-w-0">
          <div className="flex items-center gap-2">
            <span className="font-editorial text-lg font-bold tracking-tight text-[#18181b]">
              ArkHound
            </span>
            <span className="rounded bg-[#b83b24]/10 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-[#b83b24]">
              v{health?.version || '1.0.0'}
            </span>
          </div>
          <div className="truncate text-[11px] text-[#78716c]">{t('brandSub')}</div>
        </div>
      </div>

      {/* Primary CTA */}
      <div className="border-b border-[#e2ddd3] p-3">
        <button
          onClick={onNewTask}
          className="flex w-full items-center justify-center gap-1.5 rounded-lg bg-[#18181b] px-3 py-2.5 text-xs font-semibold text-[#faf8f4] hover:bg-[#2c2a27] transition"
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
                  ? 'bg-white text-[#18181b] border border-[#dcd7cb] shadow-2xs'
                  : 'border border-transparent text-[#57534e] hover:bg-[#efece4] hover:text-[#18181b]'
              }`}
            >
              <div className="flex items-center gap-2.5 min-w-0">
                <span className={active ? 'text-[#b83b24]' : 'text-[#8c857b] group-hover:text-[#57534e]'}>
                  {item.icon}
                </span>
                <div className="min-w-0">
                  <div className="text-[13px] font-semibold leading-tight">{item.label}</div>
                  <div className="truncate text-[10.5px] text-[#8c857b]">{item.sub}</div>
                </div>
              </div>
              {item.badge !== undefined && (
                <span
                  className={`rounded px-1.5 py-0.5 font-mono text-[10px] font-semibold ${
                    item.badgeTone === 'alert'
                      ? 'bg-[#b83b24] text-white'
                      : item.badgeTone === 'live'
                      ? 'bg-[#157a54] text-white'
                      : active
                      ? 'bg-[#f4f2ec] text-[#18181b]'
                      : 'bg-[#efece4] text-[#78716c]'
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
      <div className="border-t border-[#e2ddd3] p-3">
        <div className="rounded-md border border-[#e2ddd3] bg-white px-3 py-2.5 font-mono text-[10.5px]">
          <div className="flex items-center justify-between">
            <span className="text-[#78716c]">ENGINE</span>
            <span className={`inline-flex items-center gap-1 font-semibold ${apiReady ? 'text-[#157a54]' : 'text-[#b83b24]'}`}>
              <span className={`h-1.5 w-1.5 rounded-full ${apiReady ? 'bg-[#157a54]' : 'bg-[#b83b24]'}`} />
              {apiReady ? 'READY' : 'NO KEY'}
            </span>
          </div>
          <div className="mt-1 truncate font-semibold text-[#18181b]">{primaryModel}</div>
          <div className="mt-0.5 flex items-center justify-between text-[10px] text-[#8c857b]">
            <span>src {dashboard?.readiness.source_root_ready ? '✓' : '✗'}</span>
            <span>se {dashboard?.readiness.sepolicy_ready ? '✓' : '✗'}</span>
            <span>ctf {dashboard?.readiness.cookie_ready ? '✓' : '✗'}</span>
          </div>
        </div>
      </div>
    </aside>
  );
}
