import React, { useEffect, useState } from 'react';
import { CheckCircle2, KeyRound, Plus, RefreshCw, Save, Trash2, XCircle } from 'lucide-react';
import { api } from '../api';
import { useI18n } from '../i18n';
import type { PlatformStatus, SettingsData, TierSetting } from '../types';

interface Props {
  onSettingsSaved: () => void;
}

export function SettingsView({ onSettingsSaved }: Props) {
  const { t } = useI18n();
  const [settings, setSettings] = useState<SettingsData | null>(null);
  const [envDraft, setEnvDraft] = useState<Record<string, string>>({});
  const [saving, setSaving] = useState(false);
  const [savedMsg, setSavedMsg] = useState<string | null>(null);
  const [errMsg, setErrMsg] = useState<string | null>(null);
  const [platStatus, setPlatStatus] = useState<PlatformStatus | null>(null);
  const [checkingPlat, setCheckingPlat] = useState(false);

  useEffect(() => {
    api
      .getSettings()
      .then((s) => setSettings(s))
      .catch((e) => setErrMsg(String(e)));
  }, []);

  if (!settings) {
    return (
      <div className="studio-card flex h-72 items-center justify-center font-mono text-xs text-[#78716c]">
        {errMsg || 'Loading settings...'}
      </div>
    );
  }

  const updateTier = (tierKey: 'tier1' | 'tier2' | 'tier3', patch: Partial<TierSetting>) => {
    setSettings((prev) =>
      prev
        ? {
            ...prev,
            models: {
              ...prev.models,
              [tierKey]: { ...prev.models[tierKey], ...patch },
            },
          }
        : prev
    );
  };

  const uniqueEnvNames = Array.from(
    new Set([
      ...settings.models.tier1.api_key_envs,
      ...settings.models.tier2.api_key_envs,
      ...settings.models.tier3.api_key_envs,
      'GLM_API_KEY',
      'DEEPSEEK_API_KEY',
      'ANTHROPIC_API_KEY',
    ])
  );

  const configuredEnvs = new Set([
    ...(settings.models.tier1.configured_env_names || []),
    ...(settings.models.tier2.configured_env_names || []),
    ...(settings.models.tier3.configured_env_names || []),
  ]);

  const handleSave = async () => {
    setSaving(true);
    setSavedMsg(null);
    setErrMsg(null);
    try {
      const payload = {
        workspace_root: settings.workspace_root,
        ohos_source_root: settings.ohos_source_root,
        sepolicy_root: settings.sepolicy_root,
        release_tag: settings.release_tag,
        upstream_ref: settings.upstream_ref,
        models: settings.models,
        budget: settings.budget,
        platform: settings.platform,
        sanitizer: settings.sanitizer,
        repos: settings.repos,
        env_updates: envDraft,
      };
      const res = await api.saveSettings(payload);
      setSettings(res.settings);
      setEnvDraft({});
      setSavedMsg(t('savedOk'));
      onSettingsSaved();
    } catch (e) {
      setErrMsg(String(e));
    } finally {
      setSaving(false);
    }
  };

  const handleCheckPlatform = async () => {
    setCheckingPlat(true);
    try {
      const st = await api.platformStatus();
      setPlatStatus(st);
    } catch (e) {
      setPlatStatus({ logged_in: false, error: String(e) });
    } finally {
      setCheckingPlat(false);
    }
  };

  return (
    <div className="max-w-5xl space-y-5">
      {/* Top Action Bar */}
      <div className="studio-card flex flex-wrap items-center justify-between gap-3 p-4">
        <div>
          <div className="text-sm font-semibold text-[#18181b]">{t('setTitle')}</div>
          <div className="font-mono text-[11px] text-[#78716c]">config: {settings.config_file}</div>
        </div>
        <div className="flex items-center gap-3">
          {savedMsg && <span className="text-xs font-medium text-[#157a54]">{savedMsg}</span>}
          {errMsg && <span className="text-xs font-medium text-[#b83b24]">{errMsg}</span>}
          <button
            onClick={handleSave}
            disabled={saving}
            className="inline-flex items-center gap-1.5 rounded-lg bg-[#18181b] px-4 py-2 text-xs font-semibold text-[#faf8f4] hover:bg-[#2c2a27] disabled:opacity-50 transition"
          >
            <Save className="h-3.5 w-3.5" />
            {saving ? t('saving') : t('saveSettings')}
          </button>
        </div>
      </div>

      {/* 1. Model Routing (VOI-Router) */}
      <section className="studio-card p-5 space-y-4">
        <div>
          <h3 className="text-sm font-semibold text-[#18181b]">{t('secModels')}</h3>
          <p className="mt-0.5 text-xs text-[#78716c]">{t('secModelsDesc')}</p>
        </div>
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
          {(
            [
              ['tier1', 'Tier 1 · Batch Triage'],
              ['tier2', 'Tier 2 · Deep Audit'],
              ['tier3', 'Tier 3 · Cold-Start Falsifier'],
            ] as const
          ).map(([key, title]) => {
            const tc = settings.models[key];
            return (
              <div key={key} className="rounded-lg border border-[#e2ddd3] bg-[#faf8f4] p-3.5 space-y-2.5">
                <div className="flex items-center justify-between">
                  <span className="font-mono text-[11px] font-bold text-[#18181b]">{title}</span>
                  <span
                    className={`rounded px-1.5 py-0.5 font-mono text-[10px] font-medium ${
                      tc.api_key_configured
                        ? 'bg-[#e8f5ee] text-[#156a49]'
                        : 'bg-[#fbece8] text-[#a6341f]'
                    }`}
                  >
                    {tc.api_key_configured ? t('envConfigured') : t('envMissing')}
                  </span>
                </div>

                <div className="space-y-2 text-xs">
                  <label className="block">
                    <span className="text-[10.5px] text-[#78716c]">Provider</span>
                    <select
                      value={tc.provider}
                      onChange={(e) =>
                        updateTier(key, {
                          provider: e.target.value as TierSetting['provider'],
                        })
                      }
                      className="mt-0.5 w-full rounded border border-[#d6d0c4] bg-white px-2 py-1.5 font-mono text-xs text-[#18181b]"
                    >
                      <option value="anthropic">anthropic</option>
                      <option value="openai_compat">openai_compat</option>
                      <option value="gemini">gemini</option>
                    </select>
                  </label>

                  <label className="block">
                    <span className="text-[10.5px] text-[#78716c]">Model</span>
                    <input
                      value={tc.model}
                      onChange={(e) => updateTier(key, { model: e.target.value })}
                      className="mt-0.5 w-full rounded border border-[#d6d0c4] bg-white px-2 py-1.5 font-mono text-xs text-[#18181b]"
                    />
                  </label>

                  <label className="block">
                    <span className="text-[10.5px] text-[#78716c]">Base URL</span>
                    <input
                      value={tc.base_url}
                      onChange={(e) => updateTier(key, { base_url: e.target.value })}
                      className="mt-0.5 w-full rounded border border-[#d6d0c4] bg-white px-2 py-1.5 font-mono text-[11px] text-[#18181b]"
                    />
                  </label>

                  <div className="grid grid-cols-2 gap-2">
                    <label className="block">
                      <span className="text-[10.5px] text-[#78716c]">Thinking</span>
                      <select
                        value={tc.thinking}
                        onChange={(e) =>
                          updateTier(key, {
                            thinking: e.target.value as TierSetting['thinking'],
                          })
                        }
                        className="mt-0.5 w-full rounded border border-[#d6d0c4] bg-white px-2 py-1.5 font-mono text-xs text-[#18181b]"
                      >
                        <option value="disabled">disabled</option>
                        <option value="hybrid">hybrid</option>
                        <option value="auto">auto</option>
                        <option value="enabled">enabled</option>
                      </select>
                    </label>
                    <label className="block">
                      <span className="text-[10.5px] text-[#78716c]">Temp</span>
                      <input
                        type="number"
                        step="0.05"
                        value={tc.temperature}
                        onChange={(e) => updateTier(key, { temperature: Number(e.target.value) })}
                        className="mt-0.5 w-full rounded border border-[#d6d0c4] bg-white px-2 py-1.5 font-mono text-xs text-[#18181b]"
                      />
                    </label>
                  </div>

                  <div className="grid grid-cols-2 gap-2">
                    <label className="block">
                      <span className="text-[10.5px] text-[#78716c]">Max Tokens</span>
                      <input
                        type="number"
                        value={tc.max_tokens}
                        onChange={(e) => updateTier(key, { max_tokens: Number(e.target.value) })}
                        className="mt-0.5 w-full rounded border border-[#d6d0c4] bg-white px-2 py-1.5 font-mono text-xs text-[#18181b]"
                      />
                    </label>
                    <label className="block">
                      <span className="text-[10.5px] text-[#78716c]">Timeout (s)</span>
                      <input
                        type="number"
                        value={tc.timeout_s}
                        onChange={(e) => updateTier(key, { timeout_s: Number(e.target.value) })}
                        className="mt-0.5 w-full rounded border border-[#d6d0c4] bg-white px-2 py-1.5 font-mono text-xs text-[#18181b]"
                      />
                    </label>
                  </div>
                </div>
              </div>
            );
          })}
        </div>

        {/* Local .env API Keys */}
        <div className="border-t border-[#ece8df] pt-4">
          <div className="mb-2.5 flex items-center gap-2 text-xs font-semibold text-[#18181b]">
            <KeyRound className="h-3.5 w-3.5 text-[#9a5b13]" />
            <span>{t('secApiKeys')}</span>
          </div>
          <div className="grid grid-cols-1 gap-2.5 md:grid-cols-3">
            {uniqueEnvNames.slice(0, 6).map((envKey) => (
              <div key={envKey} className="rounded-md border border-[#e6e2d8] bg-[#faf8f4] p-2.5">
                <div className="mb-1 flex items-center justify-between font-mono text-[10.5px]">
                  <span className="font-semibold text-[#18181b]">{envKey}</span>
                  <span className={configuredEnvs.has(envKey) ? 'text-[#157a54]' : 'text-[#8c857b]'}>
                    {configuredEnvs.has(envKey) ? `● ${t('envConfigured')}` : `○ ${t('envMissing')}`}
                  </span>
                </div>
                <input
                  type="password"
                  value={envDraft[envKey] || ''}
                  onChange={(e) => setEnvDraft((d) => ({ ...d, [envKey]: e.target.value }))}
                  placeholder={t('envPlaceholder')}
                  className="w-full rounded border border-[#d6d0c4] bg-white px-2 py-1 font-mono text-[11px] text-[#18181b] placeholder:text-[#a8a29e]"
                />
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* 2. Budget & Concurrency + Source Baselines */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        <section className="studio-card p-5 space-y-3">
          <h3 className="text-sm font-semibold text-[#18181b]">{t('secBudget')}</h3>
          <div className="grid grid-cols-2 gap-3 text-xs">
            <label className="block">
              <span className="text-[11px] text-[#78716c]">max_total_usd ($)</span>
              <input
                type="number"
                step="1"
                value={settings.budget.max_total_usd}
                onChange={(e) =>
                  setSettings({
                    ...settings,
                    budget: { ...settings.budget, max_total_usd: Number(e.target.value) },
                  })
                }
                className="mt-1 w-full rounded border border-[#d6d0c4] bg-white px-2.5 py-1.5 font-mono text-xs"
              />
            </label>
            <label className="block">
              <span className="text-[11px] text-[#78716c]">max_concurrency</span>
              <input
                type="number"
                value={settings.budget.max_concurrency}
                onChange={(e) =>
                  setSettings({
                    ...settings,
                    budget: { ...settings.budget, max_concurrency: Number(e.target.value) },
                  })
                }
                className="mt-1 w-full rounded border border-[#d6d0c4] bg-white px-2.5 py-1.5 font-mono text-xs"
              />
            </label>
            <label className="block">
              <span className="text-[11px] text-[#78716c]">max_worker_turns</span>
              <input
                type="number"
                value={settings.budget.max_worker_turns}
                onChange={(e) =>
                  setSettings({
                    ...settings,
                    budget: { ...settings.budget, max_worker_turns: Number(e.target.value) },
                  })
                }
                className="mt-1 w-full rounded border border-[#d6d0c4] bg-white px-2.5 py-1.5 font-mono text-xs"
              />
            </label>
            <label className="block">
              <span className="text-[11px] text-[#78716c]">max_context_chars</span>
              <input
                type="number"
                step="5000"
                value={settings.budget.max_context_chars}
                onChange={(e) =>
                  setSettings({
                    ...settings,
                    budget: { ...settings.budget, max_context_chars: Number(e.target.value) },
                  })
                }
                className="mt-1 w-full rounded border border-[#d6d0c4] bg-white px-2.5 py-1.5 font-mono text-xs"
              />
            </label>
          </div>
        </section>

        <section className="studio-card p-5 space-y-3">
          <h3 className="text-sm font-semibold text-[#18181b]">{t('secPaths')}</h3>
          <div className="space-y-2.5 text-xs">
            <label className="block">
              <div className="flex items-center justify-between">
                <span className="text-[11px] text-[#78716c]">ohos_source_root</span>
                <span
                  className={`inline-flex items-center gap-1 font-mono text-[10px] ${
                    settings.ohos_source_exists ? 'text-[#157a54]' : 'text-[#b83b24]'
                  }`}
                >
                  {settings.ohos_source_exists ? (
                    <CheckCircle2 className="h-3 w-3" />
                  ) : (
                    <XCircle className="h-3 w-3" />
                  )}
                  {settings.ohos_source_exists ? t('pathOk') : t('pathMissing')}
                </span>
              </div>
              <input
                value={settings.ohos_source_root}
                onChange={(e) => setSettings({ ...settings, ohos_source_root: e.target.value })}
                className="mt-1 w-full rounded border border-[#d6d0c4] bg-white px-2.5 py-1.5 font-mono text-[11px]"
              />
            </label>

            <label className="block">
              <div className="flex items-center justify-between">
                <span className="text-[11px] text-[#78716c]">sepolicy_root</span>
                <span
                  className={`font-mono text-[10px] ${
                    settings.sepolicy_exists ? 'text-[#157a54]' : 'text-[#b83b24]'
                  }`}
                >
                  {settings.sepolicy_exists ? t('pathOk') : t('pathMissing')}
                </span>
              </div>
              <input
                value={settings.sepolicy_root}
                onChange={(e) => setSettings({ ...settings, sepolicy_root: e.target.value })}
                className="mt-1 w-full rounded border border-[#d6d0c4] bg-white px-2.5 py-1.5 font-mono text-[11px]"
              />
            </label>

            <div className="grid grid-cols-2 gap-2.5">
              <label className="block">
                <span className="text-[11px] text-[#78716c]">release_tag</span>
                <input
                  value={settings.release_tag}
                  onChange={(e) => setSettings({ ...settings, release_tag: e.target.value })}
                  className="mt-1 w-full rounded border border-[#d6d0c4] bg-white px-2.5 py-1.5 font-mono text-[11px]"
                />
              </label>
              <label className="block">
                <span className="text-[11px] text-[#78716c]">workspace_root</span>
                <input
                  value={settings.workspace_root}
                  onChange={(e) => setSettings({ ...settings, workspace_root: e.target.value })}
                  className="mt-1 w-full rounded border border-[#d6d0c4] bg-white px-2.5 py-1.5 font-mono text-[11px]"
                />
              </label>
            </div>
          </div>
        </section>
      </div>

      {/* 3. Competition Platform + PII Sanitizer */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        <section className="studio-card p-5 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-[#18181b]">{t('secPlatform')}</h3>
            <button
              onClick={handleCheckPlatform}
              disabled={checkingPlat}
              className="inline-flex items-center gap-1.5 rounded border border-[#d6d0c4] bg-[#faf8f4] px-2.5 py-1 font-mono text-[11px] text-[#18181b] hover:bg-white"
            >
              <RefreshCw className={`h-3 w-3 ${checkingPlat ? 'animate-spin' : ''}`} />
              {checkingPlat ? t('checking') : t('checkSession')}
            </button>
          </div>

          {platStatus && (
            <div
              className={`rounded-md border px-3 py-2 font-mono text-[11px] ${
                platStatus.logged_in
                  ? 'border-[#b7dfc8] bg-[#e8f5ee] text-[#156a49]'
                  : 'border-[#ecc3b8] bg-[#fbece8] text-[#a6341f]'
              }`}
            >
              {platStatus.logged_in
                ? `Authenticated: ${platStatus.profile?.userName || 'OK'}`
                : platStatus.error || 'Not logged in'}
            </div>
          )}

          <div className="space-y-2.5 text-xs">
            <label className="block">
              <span className="text-[11px] text-[#78716c]">base_url</span>
              <input
                value={settings.platform.base_url}
                onChange={(e) =>
                  setSettings({
                    ...settings,
                    platform: { ...settings.platform, base_url: e.target.value },
                  })
                }
                className="mt-1 w-full rounded border border-[#d6d0c4] bg-white px-2.5 py-1.5 font-mono text-[11px]"
              />
            </label>
            <label className="block">
              <div className="flex items-center justify-between">
                <span className="text-[11px] text-[#78716c]">cookie_jar</span>
                <span
                  className={`font-mono text-[10px] ${
                    settings.platform.cookie_jar_exists ? 'text-[#157a54]' : 'text-[#8c857b]'
                  }`}
                >
                  {settings.platform.cookie_jar_exists ? t('cookieFound') : t('cookieMissing')}
                </span>
              </div>
              <input
                value={settings.platform.cookie_jar}
                onChange={(e) =>
                  setSettings({
                    ...settings,
                    platform: { ...settings.platform, cookie_jar: e.target.value },
                  })
                }
                className="mt-1 w-full rounded border border-[#d6d0c4] bg-white px-2.5 py-1.5 font-mono text-[11px]"
              />
            </label>
            <div className="grid grid-cols-3 gap-2">
              <label className="block">
                <span className="text-[11px] text-[#78716c]">game_id</span>
                <input
                  type="number"
                  value={settings.platform.game_id ?? ''}
                  onChange={(e) =>
                    setSettings({
                      ...settings,
                      platform: {
                        ...settings.platform,
                        game_id: e.target.value ? Number(e.target.value) : null,
                      },
                    })
                  }
                  className="mt-1 w-full rounded border border-[#d6d0c4] bg-white px-2 py-1.5 font-mono text-xs"
                />
              </label>
              <label className="block">
                <span className="text-[11px] text-[#78716c]">safe_cap</span>
                <input
                  type="number"
                  value={settings.platform.safe_attempt_cap}
                  onChange={(e) =>
                    setSettings({
                      ...settings,
                      platform: { ...settings.platform, safe_attempt_cap: Number(e.target.value) },
                    })
                  }
                  className="mt-1 w-full rounded border border-[#d6d0c4] bg-white px-2 py-1.5 font-mono text-xs"
                />
              </label>
              <label className="flex items-end gap-2 pb-1.5 cursor-pointer">
                <input
                  type="checkbox"
                  checked={settings.platform.auto_submit}
                  onChange={(e) =>
                    setSettings({
                      ...settings,
                      platform: { ...settings.platform, auto_submit: e.target.checked },
                    })
                  }
                  className="accent-[#b83b24]"
                />
                <span className="font-mono text-[11px] text-[#18181b]">auto_submit</span>
              </label>
            </div>
          </div>
        </section>

        <section className="studio-card p-5 space-y-3">
          <h3 className="text-sm font-semibold text-[#18181b]">{t('secSanitizer')}</h3>
          <label className="block text-xs">
            <span className="text-[11px] text-[#78716c]">forbidden_terms (comma-separated)</span>
            <input
              value={settings.sanitizer.forbidden_terms.join(', ')}
              onChange={(e) =>
                setSettings({
                  ...settings,
                  sanitizer: {
                    ...settings.sanitizer,
                    forbidden_terms: e.target.value
                      .split(',')
                      .map((x) => x.trim())
                      .filter(Boolean),
                  },
                })
              }
              className="mt-1 w-full rounded border border-[#d6d0c4] bg-white px-2.5 py-1.5 font-mono text-xs"
            />
          </label>
          <div className="space-y-2 pt-1 font-mono text-xs">
            <label className="flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={settings.sanitizer.strip_absolute_paths}
                onChange={(e) =>
                  setSettings({
                    ...settings,
                    sanitizer: { ...settings.sanitizer, strip_absolute_paths: e.target.checked },
                  })
                }
                className="accent-[#18181b]"
              />
              <span>strip_absolute_paths</span>
            </label>
            <label className="flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={settings.sanitizer.strip_emails_and_phones}
                onChange={(e) =>
                  setSettings({
                    ...settings,
                    sanitizer: { ...settings.sanitizer, strip_emails_and_phones: e.target.checked },
                  })
                }
                className="accent-[#18181b]"
              />
              <span>strip_emails_and_phones</span>
            </label>
          </div>
        </section>
      </div>

      {/* 4. Target Repositories */}
      <section className="studio-card p-5 space-y-3">
        <div className="flex items-center justify-between">
          <h3 className="text-sm font-semibold text-[#18181b]">
            {t('secRepos')} ({settings.repos.length})
          </h3>
          <button
            onClick={() =>
              setSettings({
                ...settings,
                repos: [...settings.repos, { name: 'new_repo', rel_path: 'foundation/new_repo', archetype: 'SA_IPC' }],
              })
            }
            className="inline-flex items-center gap-1 rounded border border-[#d6d0c4] bg-[#faf8f4] px-2.5 py-1 text-xs font-medium text-[#18181b] hover:bg-white"
          >
            <Plus className="h-3.5 w-3.5" /> {t('addRepo')}
          </button>
        </div>

        <div className="space-y-2">
          {settings.repos.map((r, idx) => (
            <div key={idx} className="grid grid-cols-1 gap-2 sm:grid-cols-12 items-center font-mono text-xs">
              <input
                value={r.name}
                onChange={(e) => {
                  const next = [...settings.repos];
                  next[idx] = { ...r, name: e.target.value };
                  setSettings({ ...settings, repos: next });
                }}
                className="sm:col-span-4 rounded border border-[#d6d0c4] bg-white px-2.5 py-1.5"
              />
              <input
                value={r.rel_path}
                onChange={(e) => {
                  const next = [...settings.repos];
                  next[idx] = { ...r, rel_path: e.target.value };
                  setSettings({ ...settings, repos: next });
                }}
                className="sm:col-span-5 rounded border border-[#d6d0c4] bg-white px-2.5 py-1.5"
              />
              <select
                value={r.archetype}
                onChange={(e) => {
                  const next = [...settings.repos];
                  next[idx] = { ...r, archetype: e.target.value };
                  setSettings({ ...settings, repos: next });
                }}
                className="sm:col-span-2 rounded border border-[#d6d0c4] bg-white px-2 py-1.5"
              >
                {['SA_IPC', 'DSOFTBUS_NET', 'MEDIA_PARSER', 'ENGINE_SUBDIR'].map((a) => (
                  <option key={a} value={a}>
                    {a}
                  </option>
                ))}
              </select>
              <button
                onClick={() =>
                  setSettings({
                    ...settings,
                    repos: settings.repos.filter((_, i) => i !== idx),
                  })
                }
                className="sm:col-span-1 flex items-center justify-center rounded border border-[#e6e2d8] p-1.5 text-[#8c857b] hover:border-[#b83b24] hover:text-[#b83b24]"
              >
                <Trash2 className="h-3.5 w-3.5" />
              </button>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
