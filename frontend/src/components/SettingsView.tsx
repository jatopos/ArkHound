import React, { useEffect, useState } from 'react';
import {
  CheckCircle2,
  KeyRound,
  Plus,
  Radio,
  RefreshCw,
  Save,
  Trash2,
  XCircle,
} from 'lucide-react';
import { api } from '../api';
import { useI18n } from '../i18n';
import type { ModelPingResult, PlatformStatus, SettingsData, TierSetting } from '../types';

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
  const [cookieInput, setCookieInput] = useState('');
  const [cookieSavedMsg, setCookieSavedMsg] = useState<string | null>(null);

  const [pingLoading, setPingLoading] = useState<number | null>(null);
  const [pingRes, setPingRes] = useState<Record<number, ModelPingResult>>({});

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
      const res = await api.saveSettings({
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
      });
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

  const handlePingTier = async (tier: number) => {
    setPingLoading(tier);
    try {
      const res = await api.testModel(tier);
      setPingRes((prev) => ({ ...prev, [tier]: res }));
    } catch (e) {
      setPingRes((prev) => ({
        ...prev,
        [tier]: { ok: false, tier, provider: '', model: '', latency_ms: 0, error: String(e) },
      }));
    } finally {
      setPingLoading(null);
    }
  };

  const handleCheckPlatform = async () => {
    setCheckingPlat(true);
    try {
      setPlatStatus(await api.platformStatus());
    } catch (e) {
      setPlatStatus({ logged_in: false, error: String(e) });
    } finally {
      setCheckingPlat(false);
    }
  };

  const handleSaveCookie = async () => {
    if (!cookieInput.trim()) return;
    setCookieSavedMsg(null);
    try {
      const res = await api.updateCookie(cookieInput.trim());
      setCookieInput('');
      setCookieSavedMsg(`Saved cookie for ${res.host}`);
      setSettings((s) =>
        s ? { ...s, platform: { ...s.platform, cookie_jar_exists: res.cookie_jar_exists } } : s
      );
      onSettingsSaved();
    } catch (e) {
      setCookieSavedMsg(`Error: ${String(e)}`);
    }
  };

  return (
    <div className="max-w-5xl space-y-5">
      {/* Top Save Bar */}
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
            className="inline-flex items-center gap-1.5 rounded-lg bg-[#18181b] px-4 py-2 text-xs font-semibold text-[#faf8f4] hover:bg-[#2c2a27] disabled:opacity-50"
          >
            <Save className="h-3.5 w-3.5" />
            {saving ? t('saving') : t('saveSettings')}
          </button>
        </div>
      </div>

      {/* 1. Model Routing + Live Connectivity Ping */}
      <section className="studio-card p-5 space-y-4">
        <div>
          <h3 className="text-sm font-semibold text-[#18181b]">{t('secModels')}</h3>
          <p className="mt-0.5 text-xs text-[#78716c]">{t('secModelsDesc')}</p>
        </div>
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
          {(
            [
              ['tier1', 1, 'Tier 1 · Batch Triage'],
              ['tier2', 2, 'Tier 2 · Deep Audit'],
              ['tier3', 3, 'Tier 3 · Cold-Start Falsifier'],
            ] as const
          ).map(([key, tierNum, title]) => {
            const tc = settings.models[key];
            const pr = pingRes[tierNum];
            return (
              <div key={key} className="rounded-lg border border-[#e2ddd3] bg-[#faf8f4] p-3.5 space-y-2.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-[11px] font-bold text-[#18181b]">{title}</span>
                  <button
                    type="button"
                    disabled={pingLoading === tierNum}
                    onClick={() => handlePingTier(tierNum)}
                    className="inline-flex items-center gap-1 rounded border border-[#d6d0c4] bg-white px-2 py-0.5 font-mono text-[10px] font-medium text-[#18181b] hover:border-[#18181b] disabled:opacity-50"
                  >
                    <Radio className={`h-2.5 w-2.5 ${pingLoading === tierNum ? 'animate-spin text-[#b83b24]' : 'text-[#157a54]'}`} />
                    {pingLoading === tierNum ? t('testing') : t('testPing')}
                  </button>
                </div>

                {pr && (
                  <div
                    className={`rounded border px-2 py-1 font-mono text-[10px] ${
                      pr.ok
                        ? 'border-[#b7dfc8] bg-[#e8f5ee] text-[#156a49]'
                        : 'border-[#ecc3b8] bg-[#fbece8] text-[#a6341f]'
                    }`}
                  >
                    {pr.ok ? `OK · ${pr.latency_ms}ms · "${pr.preview}"` : `FAIL: ${pr.error}`}
                  </div>
                )}

                <div className="space-y-2 text-xs">
                  <label className="block">
                    <span className="text-[10.5px] text-[#78716c]">Provider</span>
                    <select
                      value={tc.provider}
                      onChange={(e) => updateTier(key, { provider: e.target.value as TierSetting['provider'] })}
                      className="mt-0.5 w-full rounded border border-[#d6d0c4] bg-white px-2 py-1.5 font-mono text-xs"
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
                      className="mt-0.5 w-full rounded border border-[#d6d0c4] bg-white px-2 py-1.5 font-mono text-xs"
                    />
                  </label>
                  <label className="block">
                    <span className="text-[10.5px] text-[#78716c]">Base URL</span>
                    <input
                      value={tc.base_url}
                      onChange={(e) => updateTier(key, { base_url: e.target.value })}
                      className="mt-0.5 w-full rounded border border-[#d6d0c4] bg-white px-2 py-1.5 font-mono text-[11px]"
                    />
                  </label>
                  <div className="grid grid-cols-2 gap-2">
                    <label className="block">
                      <span className="text-[10.5px] text-[#78716c]">Thinking</span>
                      <select
                        value={tc.thinking}
                        onChange={(e) => updateTier(key, { thinking: e.target.value as TierSetting['thinking'] })}
                        className="mt-0.5 w-full rounded border border-[#d6d0c4] bg-white px-2 py-1.5 font-mono text-xs"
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
                        className="mt-0.5 w-full rounded border border-[#d6d0c4] bg-white px-2 py-1.5 font-mono text-xs"
                      />
                    </label>
                  </div>
                </div>
              </div>
            );
          })}
        </div>

        {/* .env API Keys */}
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
                  className="w-full rounded border border-[#d6d0c4] bg-white px-2 py-1 font-mono text-[11px]"
                />
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* 2. Platform + Cookie Injection & Baselines */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        <section className="studio-card p-5 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-[#18181b]">{t('secPlatform')}</h3>
            <button
              onClick={handleCheckPlatform}
              disabled={checkingPlat}
              className="inline-flex items-center gap-1.5 rounded border border-[#d6d0c4] bg-[#faf8f4] px-2.5 py-1 font-mono text-[11px] hover:bg-white"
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
                  setSettings({ ...settings, platform: { ...settings.platform, base_url: e.target.value } })
                }
                className="mt-1 w-full rounded border border-[#d6d0c4] bg-white px-2.5 py-1.5 font-mono text-[11px]"
              />
            </label>

            <div className="rounded-md border border-[#e6e2d8] bg-[#faf8f4] p-2.5 space-y-2">
              <div className="flex items-center justify-between text-[10.5px]">
                <span className="font-medium text-[#57534e]">{t('cookiePasteLabel')}</span>
                <span className={`font-mono ${settings.platform.cookie_jar_exists ? 'text-[#157a54]' : 'text-[#8c857b]'}`}>
                  {settings.platform.cookie_jar_exists ? t('cookieFound') : t('cookieMissing')}
                </span>
              </div>
              <div className="flex gap-2">
                <input
                  type="password"
                  value={cookieInput}
                  onChange={(e) => setCookieInput(e.target.value)}
                  placeholder="Paste HarmonyCTF_Token value..."
                  className="flex-1 rounded border border-[#d6d0c4] bg-white px-2 py-1 font-mono text-[11px]"
                />
                <button
                  type="button"
                  onClick={handleSaveCookie}
                  className="rounded bg-[#18181b] px-3 py-1 text-[11px] font-semibold text-white"
                >
                  {t('cookieUpdateBtn')}
                </button>
              </div>
              {cookieSavedMsg && <div className="font-mono text-[10.5px] text-[#157a54]">{cookieSavedMsg}</div>}
            </div>

            <div className="grid grid-cols-3 gap-2">
              <label className="block">
                <span className="text-[11px] text-[#78716c]">game_id</span>
                <input
                  type="number"
                  value={settings.platform.game_id ?? ''}
                  onChange={(e) =>
                    setSettings({
                      ...settings,
                      platform: { ...settings.platform, game_id: e.target.value ? Number(e.target.value) : null },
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
                    setSettings({ ...settings, platform: { ...settings.platform, auto_submit: e.target.checked } })
                  }
                  className="accent-[#b83b24]"
                />
                <span className="font-mono text-[11px]">auto_submit</span>
              </label>
            </div>
          </div>
        </section>

        <section className="studio-card p-5 space-y-3">
          <h3 className="text-sm font-semibold text-[#18181b]">{t('secPaths')}</h3>
          <div className="space-y-2.5 text-xs">
            <label className="block">
              <div className="flex items-center justify-between">
                <span className="text-[11px] text-[#78716c]">ohos_source_root</span>
                <span className={`inline-flex items-center gap-1 font-mono text-[10px] ${settings.ohos_source_exists ? 'text-[#157a54]' : 'text-[#b83b24]'}`}>
                  {settings.ohos_source_exists ? <CheckCircle2 className="h-3 w-3" /> : <XCircle className="h-3 w-3" />}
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
                <span className={`font-mono text-[10px] ${settings.sepolicy_exists ? 'text-[#157a54]' : 'text-[#b83b24]'}`}>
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
                <span className="text-[11px] text-[#78716c]">max_total_usd / concurrency</span>
                <div className="mt-1 grid grid-cols-2 gap-1.5">
                  <input
                    type="number"
                    value={settings.budget.max_total_usd}
                    onChange={(e) =>
                      setSettings({ ...settings, budget: { ...settings.budget, max_total_usd: Number(e.target.value) } })
                    }
                    className="w-full rounded border border-[#d6d0c4] bg-white px-2 py-1.5 font-mono text-xs"
                  />
                  <input
                    type="number"
                    value={settings.budget.max_concurrency}
                    onChange={(e) =>
                      setSettings({
                        ...settings,
                        budget: { ...settings.budget, max_concurrency: Number(e.target.value) },
                      })
                    }
                    className="w-full rounded border border-[#d6d0c4] bg-white px-2 py-1.5 font-mono text-xs"
                  />
                </div>
              </label>
            </div>
          </div>
        </section>
      </div>

      {/* 3. Sanitizer & Target Repos */}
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
            className="inline-flex items-center gap-1 rounded border border-[#d6d0c4] bg-[#faf8f4] px-2.5 py-1 text-xs font-medium hover:bg-white"
          >
            <Plus className="h-3.5 w-3.5" /> {t('addRepo')}
          </button>
        </div>

        <div className="space-y-2">
          {settings.repos.map((r, idx) => (
            <div key={idx} className="grid grid-cols-1 items-center gap-2 font-mono text-xs sm:grid-cols-12">
              <input
                value={r.name}
                onChange={(e) => {
                  const next = [...settings.repos];
                  next[idx] = { ...r, name: e.target.value };
                  setSettings({ ...settings, repos: next });
                }}
                className="rounded border border-[#d6d0c4] bg-white px-2.5 py-1.5 sm:col-span-4"
              />
              <input
                value={r.rel_path}
                onChange={(e) => {
                  const next = [...settings.repos];
                  next[idx] = { ...r, rel_path: e.target.value };
                  setSettings({ ...settings, repos: next });
                }}
                className="rounded border border-[#d6d0c4] bg-white px-2.5 py-1.5 sm:col-span-5"
              />
              <select
                value={r.archetype}
                onChange={(e) => {
                  const next = [...settings.repos];
                  next[idx] = { ...r, archetype: e.target.value };
                  setSettings({ ...settings, repos: next });
                }}
                className="rounded border border-[#d6d0c4] bg-white px-2 py-1.5 sm:col-span-2"
              >
                {['SA_IPC', 'DSOFTBUS_NET', 'MEDIA_PARSER', 'ENGINE_SUBDIR'].map((a) => (
                  <option key={a} value={a}>
                    {a}
                  </option>
                ))}
              </select>
              <button
                onClick={() => setSettings({ ...settings, repos: settings.repos.filter((_, i) => i !== idx) })}
                className="flex items-center justify-center rounded border border-[#e6e2d8] p-1.5 text-[#8c857b] hover:border-[#b83b24] hover:text-[#b83b24] sm:col-span-1"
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
