import React, { useEffect, useState } from 'react';
import {
  Box,
  Check,
  CheckCircle2,
  Eye,
  EyeOff,
  Loader2,
  Plus,
  Radio,
  RefreshCw,
  Save,
  Sparkles,
  Trash2,
  X,
  XCircle,
} from 'lucide-react';
import { api } from '../api';
import { useI18n } from '../i18n';
import type { ModelPingResult, PlatformStatus, SettingsData, TierSetting } from '../types';

interface Props {
  onSettingsSaved: () => void;
}

const API_FORMAT_OPTIONS: Array<{ value: TierSetting['provider']; label: string; defaultEnv: string }> = [
  { value: 'anthropic', label: 'Anthropic Messages (/v1/messages)', defaultEnv: 'GLM_API_KEY' },
  { value: 'openai_compat', label: 'OpenAI Chat Completions (/v1/chat/completions)', defaultEnv: 'OPENAI_API_KEY' },
  { value: 'gemini', label: 'Google Gemini (generateContent)', defaultEnv: 'GEMINI_API_KEY' },
];

export function SettingsView({ onSettingsSaved }: Props) {
  const { t, lang } = useI18n();
  const isZh = lang === 'zh';

  const [settings, setSettings] = useState<SettingsData | null>(null);
  const [envDraft, setEnvDraft] = useState<Record<string, string>>({});
  const [saving, setSaving] = useState(false);
  const [savedMsg, setSavedMsg] = useState<string | null>(null);
  const [errMsg, setErrMsg] = useState<string | null>(null);

  // VOI-Router unified vs split configuration state
  const [routeMode, setRouteMode] = useState<'unified' | 'split'>('unified');
  const [providerEnabled, setProviderEnabled] = useState(true);
  const [showKey, setShowKey] = useState<Record<string, boolean>>({});
  const [modelPool, setModelPool] = useState<string[]>([]);
  const [addingModel, setAddingModel] = useState(false);
  const [newModelInput, setNewModelInput] = useState('');
  const [discovering, setDiscovering] = useState(false);
  const [discoverMsg, setDiscoverMsg] = useState<{ ok: boolean; text: string } | null>(null);

  const [platStatus, setPlatStatus] = useState<PlatformStatus | null>(null);
  const [checkingPlat, setCheckingPlat] = useState(false);
  const [cookieInput, setCookieInput] = useState('');
  const [cookieSavedMsg, setCookieSavedMsg] = useState<string | null>(null);

  const [pingLoading, setPingLoading] = useState<number | null>(null);
  const [pingRes, setPingRes] = useState<Record<number, ModelPingResult>>({});

  useEffect(() => {
    api
      .getSettings()
      .then((s) => {
        setSettings(s);
        const t1 = s.models.tier1;
        const t2 = s.models.tier2;
        const t3 = s.models.tier3;
        const sameAll =
          t1.provider === t2.provider &&
          t2.provider === t3.provider &&
          t1.model === t2.model &&
          t2.model === t3.model &&
          t1.base_url === t2.base_url &&
          t2.base_url === t3.base_url;
        setRouteMode(sameAll ? 'unified' : 'split');
        const initialModels = Array.from(new Set([t1.model, t2.model, t3.model].filter(Boolean)));
        setModelPool(initialModels);
      })
      .catch((e) => setErrMsg(String(e)));
  }, []);

  if (!settings) {
    return (
      <div className="studio-card flex h-72 items-center justify-center font-mono text-xs text-[#78716c]">
        {errMsg || (isZh ? '正在加载系统配置...' : 'Loading settings...')}
      </div>
    );
  }

  const primaryTier = settings.models.tier2;
  const primaryEnvKey =
    primaryTier.api_key_envs?.[0] ||
    API_FORMAT_OPTIONS.find((o) => o.value === primaryTier.provider)?.defaultEnv ||
    'GLM_API_KEY';

  const configuredEnvs = new Set([
    ...(settings.models.tier1.configured_env_names || []),
    ...(settings.models.tier2.configured_env_names || []),
    ...(settings.models.tier3.configured_env_names || []),
  ]);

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

  const updateAllTiers = (patch: Partial<TierSetting>) => {
    setSettings((prev) =>
      prev
        ? {
            ...prev,
            models: {
              tier1: { ...prev.models.tier1, ...patch },
              tier2: { ...prev.models.tier2, ...patch },
              tier3: { ...prev.models.tier3, ...patch },
            },
          }
        : prev
    );
  };

  const handleSelectModelUnified = (modelId: string) => {
    updateAllTiers({ model: modelId });
  };

  const handleAddManualModel = () => {
    const m = newModelInput.trim();
    if (!m) return;
    setModelPool((prev) => (prev.includes(m) ? prev : [...prev, m]));
    if (routeMode === 'unified') {
      updateAllTiers({ model: m });
    }
    setNewModelInput('');
    setAddingModel(false);
  };

  const handleDiscoverModels = async () => {
    if (!primaryTier.base_url.trim()) {
      setDiscoverMsg({ ok: false, text: isZh ? '请先填写 Base URL' : 'Enter Base URL first' });
      return;
    }
    setDiscovering(true);
    setDiscoverMsg(null);
    try {
      const res = await api.discoverModels({
        provider: primaryTier.provider,
        base_url: primaryTier.base_url,
        api_key: envDraft[primaryEnvKey] || undefined,
        api_key_env: primaryEnvKey,
      });
      if (res.ok && res.models.length > 0) {
        setModelPool((prev) => Array.from(new Set([...res.models, ...prev])));
        setDiscoverMsg({
          ok: true,
          text: isZh ? `已自动加载 ${res.models.length} 个可用模型` : `Loaded ${res.models.length} models`,
        });
      } else {
        setDiscoverMsg({
          ok: false,
          text: res.error || (isZh ? '该供应商暂不支持 /models 自动拉取，请点击「+ 添加模型」手动录入' : 'Auto-discovery unsupported; add manually'),
        });
      }
    } catch (e) {
      setDiscoverMsg({ ok: false, text: String(e) });
    } finally {
      setDiscovering(false);
    }
  };

  const handleSave = async () => {
    setSaving(true);
    setSavedMsg(null);
    setErrMsg(null);
    try {
      // Ensure unified mode syncs tier1/tier2/tier3 cleanly before saving
      const modelsPayload =
        routeMode === 'unified'
          ? {
              tier1: { ...settings.models.tier1, provider: primaryTier.provider, model: primaryTier.model, base_url: primaryTier.base_url, api_key_envs: [primaryEnvKey] },
              tier2: { ...primaryTier, api_key_envs: [primaryEnvKey] },
              tier3: { ...settings.models.tier3, provider: primaryTier.provider, model: primaryTier.model, base_url: primaryTier.base_url, api_key_envs: [primaryEnvKey] },
            }
          : settings.models;

      const res = await api.saveSettings({
        workspace_root: settings.workspace_root,
        ohos_source_root: settings.ohos_source_root,
        sepolicy_root: settings.sepolicy_root,
        release_tag: settings.release_tag,
        upstream_ref: settings.upstream_ref,
        models: modelsPayload,
        budget: settings.budget,
        platform: settings.platform,
        sanitizer: settings.sanitizer,
        repos: settings.repos,
        env_updates: envDraft,
      });
      setSettings(res.settings);
      setEnvDraft({});
      setSavedMsg(isZh ? '配置已保存并立即生效 ✓' : t('savedOk'));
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
      setCookieSavedMsg(isZh ? `已保存 ${res.host} 会话 Cookie` : `Saved cookie for ${res.host}`);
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
            {saving ? t('saving') : isZh ? '保存全部配置' : t('saveSettings')}
          </button>
        </div>
      </div>

      {/* 1. Model Routing Configuration (VOI-Router: Unified Single-Model OR Split 3-Tier) */}
      <section className="studio-card p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#ece8df] pb-3.5">
          <div>
            <h3 className="text-sm font-bold text-[#18181b]">
              {isZh ? '模型路由配置 (VOI-Router)' : t('secModels')}
            </h3>
            <p className="mt-0.5 text-xs text-[#78716c]">
              {isZh
                ? '支持一个主模型统一驱动三个 Tier，也可切为分开配置；API Key 内置保存至本地加密权限 .env'
                : t('secModelsDesc')}
            </p>
          </div>

          {/* Unified vs Split Mode Switch */}
          <div className="flex items-center gap-1 rounded-lg border border-[#dcd7cb] bg-[#f4f2ec] p-0.5 text-xs">
            <button
              type="button"
              onClick={() => setRouteMode('unified')}
              className={`rounded-md px-3 py-1.5 font-semibold transition ${
                routeMode === 'unified'
                  ? 'bg-white text-[#18181b] shadow-2xs'
                  : 'text-[#78716c] hover:text-[#18181b]'
              }`}
            >
              {isZh ? '统一总配置（一模三用）' : 'Unified (All 3 Tiers)'}
            </button>
            <button
              type="button"
              onClick={() => setRouteMode('split')}
              className={`rounded-md px-3 py-1.5 font-semibold transition ${
                routeMode === 'split'
                  ? 'bg-white text-[#18181b] shadow-2xs'
                  : 'text-[#78716c] hover:text-[#18181b]'
              }`}
            >
              {isZh ? '分 Tier 独立配置' : 'Per-Tier Split'}
            </button>
          </div>
        </div>

        {/* Unified Provider Card (matches reference fields cleanly) */}
        {routeMode === 'unified' ? (
          <div className="rounded-xl border border-[#dfd9cc] bg-[#faf8f4] p-4 space-y-4">
            {/* Provider Header Row */}
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Box className="h-4 w-4 text-[#18181b]" />
                <span className="text-sm font-bold text-[#18181b]">
                  {isZh ? '统一模型供应商（自动同步至 Tier 1 / Tier 2 / Tier 3）' : 'Unified Provider (Tier 1 / 2 / 3)'}
                </span>
                <span className="rounded border border-[#b7dfc8] bg-[#eef8f2] px-1.5 py-0.5 font-mono text-[10px] font-semibold text-[#156a49]">
                  {primaryTier.model || '未选择模型'}
                </span>
              </div>

              <div className="flex items-center gap-2">
                <button
                  type="button"
                  role="switch"
                  aria-checked={providerEnabled}
                  onClick={() => setProviderEnabled((v) => !v)}
                  className={`relative inline-flex h-5 w-9 items-center rounded-full transition ${
                    providerEnabled ? 'bg-[#18181b]' : 'bg-[#d6d0c4]'
                  }`}
                >
                  <span
                    className={`inline-block h-3.5 w-3.5 transform rounded-full bg-white transition ${
                      providerEnabled ? 'translate-x-4.5' : 'translate-x-1'
                    }`}
                  />
                </button>
                <button
                  type="button"
                  disabled={pingLoading === 2}
                  onClick={() => handlePingTier(2)}
                  className="inline-flex items-center gap-1 rounded-md border border-[#d6d0c4] bg-white px-2.5 py-1 font-mono text-[11px] font-semibold text-[#18181b] hover:border-[#18181b] disabled:opacity-50"
                >
                  <Radio className={`h-3 w-3 ${pingLoading === 2 ? 'animate-spin text-[#b83b24]' : 'text-[#157a54]'}`} />
                  {pingLoading === 2 ? (isZh ? '测试中...' : 'Testing...') : isZh ? '测试连通' : 'Ping'}
                </button>
                <button
                  type="button"
                  disabled={saving}
                  onClick={handleSave}
                  className="inline-flex items-center gap-1 rounded-md bg-[#18181b] px-3 py-1 text-[11px] font-semibold text-white hover:bg-[#2c2a27] disabled:opacity-50"
                >
                  <Save className="h-3 w-3" />
                  {isZh ? '保存模型配置' : 'Save Model'}
                </button>
              </div>
            </div>

            {pingRes[2] && (
              <div
                className={`rounded-md border px-3 py-1.5 font-mono text-[11px] ${
                  pingRes[2].ok
                    ? 'border-[#b7dfc8] bg-[#eef8f2] text-[#156a49]'
                    : 'border-[#ecc3b8] bg-[#fbece8] text-[#a6341f]'
                }`}
              >
                {pingRes[2].ok
                  ? `连通正常 ✓ · ${pingRes[2].model} · ${pingRes[2].latency_ms}ms · "${pingRes[2].preview}"`
                  : `连通失败：${pingRes[2].error}`}
              </div>
            )}

            {/* Base URL */}
            <label className="block space-y-1">
              <span className="text-xs font-medium text-[#57534e]">Base URL</span>
              <input
                value={primaryTier.base_url}
                onChange={(e) => updateAllTiers({ base_url: e.target.value })}
                placeholder="https://api.example.com/v1"
                className="w-full rounded-lg border border-[#d6d0c4] bg-white px-3 py-2 font-mono text-xs text-[#18181b] focus:border-[#18181b] focus:outline-none"
              />
            </label>

            {/* API Format */}
            <label className="block space-y-1">
              <span className="text-xs font-medium text-[#57534e]">{isZh ? 'API 格式' : 'API Format'}</span>
              <select
                value={primaryTier.provider}
                onChange={(e) => {
                  const prov = e.target.value as TierSetting['provider'];
                  const defEnv = API_FORMAT_OPTIONS.find((o) => o.value === prov)?.defaultEnv || primaryEnvKey;
                  updateAllTiers({ provider: prov, api_key_envs: [defEnv] });
                }}
                className="w-full rounded-lg border border-[#d6d0c4] bg-white px-3 py-2 font-mono text-xs text-[#18181b] focus:border-[#18181b] focus:outline-none"
              >
                {API_FORMAT_OPTIONS.map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    {opt.label}
                  </option>
                ))}
              </select>
            </label>

            {/* Inline API Key with Show/Hide Eye Toggle */}
            <div className="space-y-1">
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-[#57534e]">
                  API Key <span className="font-mono text-[10.5px] text-[#8c857b]">({primaryEnvKey})</span>
                </span>
                <span
                  className={`font-mono text-[10.5px] font-semibold ${
                    configuredEnvs.has(primaryEnvKey) || envDraft[primaryEnvKey]
                      ? 'text-[#157a54]'
                      : 'text-[#9a5b13]'
                  }`}
                >
                  {envDraft[primaryEnvKey]
                    ? isZh
                      ? '待保存新密钥'
                      : 'Unsaved key'
                    : configuredEnvs.has(primaryEnvKey)
                    ? isZh
                      ? '● 已配置密钥（留空则保持不变）'
                      : '● Configured (leave blank to keep)'
                    : isZh
                    ? '○ 未配置'
                    : '○ Missing'}
                </span>
              </div>
              <div className="relative">
                <input
                  type={showKey['unified'] ? 'text' : 'password'}
                  value={envDraft[primaryEnvKey] || ''}
                  onChange={(e) => setEnvDraft((d) => ({ ...d, [primaryEnvKey]: e.target.value }))}
                  placeholder={
                    configuredEnvs.has(primaryEnvKey)
                      ? isZh
                        ? '已安全保存在 .env，如需更换请直接输入新 API Key'
                        : 'Saved in .env; paste new API key to replace'
                      : isZh
                      ? '输入 API Key'
                      : 'Enter API Key'
                  }
                  className="w-full rounded-lg border border-[#d6d0c4] bg-white py-2 pl-3 pr-10 font-mono text-xs text-[#18181b] focus:border-[#18181b] focus:outline-none"
                />
                <button
                  type="button"
                  onClick={() => setShowKey((s) => ({ ...s, unified: !s.unified }))}
                  className="absolute right-2.5 top-2 text-[#78716c] hover:text-[#18181b]"
                >
                  {showKey['unified'] ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                </button>
              </div>
            </div>

            {/* Model List with Auto-Discover & + Add Model */}
            <div className="space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-xs font-medium text-[#57534e]">
                  {isZh ? '模型列表（点击选中为当前生效模型）' : 'Model List (click to activate)'}
                </span>
                <div className="flex items-center gap-1.5">
                  <button
                    type="button"
                    disabled={discovering}
                    onClick={handleDiscoverModels}
                    className="inline-flex items-center gap-1 rounded-md border border-[#1e40af] bg-[#eef2fb] px-2.5 py-1 text-[11px] font-semibold text-[#1e40af] hover:bg-[#dfe7f9] disabled:opacity-50"
                  >
                    {discovering ? (
                      <Loader2 className="h-3 w-3 animate-spin" />
                    ) : (
                      <Sparkles className="h-3 w-3" />
                    )}
                    {discovering ? (isZh ? '加载中...' : 'Loading...') : isZh ? '自动加载模型' : 'Auto Load Models'}
                  </button>
                  <button
                    type="button"
                    onClick={() => setAddingModel((v) => !v)}
                    className="inline-flex items-center gap-1 rounded-md border border-[#d6d0c4] bg-white px-2.5 py-1 text-[11px] font-semibold text-[#18181b] hover:border-[#18181b]"
                  >
                    <Plus className="h-3 w-3" />
                    {isZh ? '添加模型' : 'Add Model'}
                  </button>
                </div>
              </div>

              {addingModel && (
                <div className="flex items-center gap-2">
                  <input
                    type="text"
                    value={newModelInput}
                    onChange={(e) => setNewModelInput(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter') {
                        e.preventDefault();
                        handleAddManualModel();
                      }
                    }}
                    placeholder={isZh ? '输入模型 ID，如 GLM-5.3-Flash / claude-sonnet-4' : 'Enter model ID...'}
                    className="flex-1 rounded-md border border-[#d6d0c4] bg-white px-3 py-1.5 font-mono text-xs"
                  />
                  <button
                    type="button"
                    onClick={handleAddManualModel}
                    className="rounded-md bg-[#18181b] px-3 py-1.5 text-xs font-semibold text-white"
                  >
                    {isZh ? '确认添加' : 'Add'}
                  </button>
                </div>
              )}

              {discoverMsg && (
                <div
                  className={`rounded-md border px-2.5 py-1.5 font-mono text-[11px] ${
                    discoverMsg.ok
                      ? 'border-[#b7dfc8] bg-[#eef8f2] text-[#156a49]'
                      : 'border-[#ecd5a7] bg-[#fdf4e3] text-[#945611]'
                  }`}
                >
                  {discoverMsg.text}
                </div>
              )}

              {modelPool.length === 0 ? (
                <div className="rounded-lg border border-dashed border-[#d6d0c4] bg-white px-4 py-4 text-center text-xs text-[#8c857b]">
                  {isZh
                    ? '当前没有配置模型，请点击「自动加载模型」或「+ 添加模型」后选中启用。'
                    : 'No models configured. Click Auto Load or + Add Model.'}
                </div>
              ) : (
                <div className="flex flex-wrap gap-2 rounded-lg border border-[#e6e2d8] bg-white p-3">
                  {modelPool.map((mid) => {
                    const active = primaryTier.model === mid;
                    return (
                      <div
                        key={mid}
                        className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 font-mono text-xs transition ${
                          active
                            ? 'border-[#18181b] bg-[#18181b] font-semibold text-white'
                            : 'border-[#dcd7cb] bg-[#faf8f4] text-[#18181b] hover:border-[#18181b]'
                        }`}
                      >
                        <button
                          type="button"
                          onClick={() => handleSelectModelUnified(mid)}
                          className="inline-flex items-center gap-1"
                        >
                          {active && <Check className="h-3 w-3 text-[#6ee7b7]" />}
                          <span>{mid}</span>
                        </button>
                        {!active && (
                          <button
                            type="button"
                            onClick={() => setModelPool((prev) => prev.filter((x) => x !== mid))}
                            className="text-[#8c857b] hover:text-[#b83b24]"
                          >
                            <X className="h-3 w-3" />
                          </button>
                        )}
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          </div>
        ) : (
          /* Split 3-Tier Independent Configuration Mode */
          <div className="space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-xs text-[#78716c]">
                {isZh ? '可为 Tier 1 / 2 / 3 分别指定不同供应商、模型、Base URL 与 API Key' : 'Configure each tier independently'}
              </span>
              <button
                type="button"
                disabled={saving}
                onClick={handleSave}
                className="inline-flex items-center gap-1 rounded-md bg-[#18181b] px-3 py-1.5 text-xs font-semibold text-white hover:bg-[#2c2a27] disabled:opacity-50"
              >
                <Save className="h-3.5 w-3.5" />
                {isZh ? '保存模型配置' : 'Save Models'}
              </button>
            </div>
            <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
              {(
                [
                  ['tier1', 1, isZh ? 'Tier 1 · 快速批筛' : 'Tier 1 · Batch Triage'],
                  ['tier2', 2, isZh ? 'Tier 2 · 深度审计' : 'Tier 2 · Deep Audit'],
                  ['tier3', 3, isZh ? 'Tier 3 · 冷启动反证' : 'Tier 3 · Falsifier'],
                ] as const
              ).map(([key, tierNum, title]) => {
                const tc = settings.models[key];
                const pr = pingRes[tierNum];
                const envKey =
                  tc.api_key_envs?.[0] ||
                  API_FORMAT_OPTIONS.find((o) => o.value === tc.provider)?.defaultEnv ||
                  `TIER${tierNum}_API_KEY`;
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
                        <span className="text-[10.5px] text-[#78716c]">{isZh ? 'API 格式' : 'API Format'}</span>
                        <select
                          value={tc.provider}
                          onChange={(e) => updateTier(key, { provider: e.target.value as TierSetting['provider'] })}
                          className="mt-0.5 w-full rounded border border-[#d6d0c4] bg-white px-2 py-1.5 font-mono text-xs"
                        >
                          {API_FORMAT_OPTIONS.map((o) => (
                            <option key={o.value} value={o.value}>
                              {o.label}
                            </option>
                          ))}
                        </select>
                      </label>
                      <label className="block">
                        <span className="text-[10.5px] text-[#78716c]">Base URL</span>
                        <input
                          value={tc.base_url}
                          onChange={(e) => updateTier(key, { base_url: e.target.value })}
                          className="mt-0.5 w-full rounded border border-[#d6d0c4] bg-white px-2 py-1.5 font-mono text-[11px]"
                        />
                      </label>
                      <label className="block">
                        <span className="text-[10.5px] text-[#78716c]">{isZh ? '模型 ID' : 'Model'}</span>
                        <input
                          list={`models-list-${key}`}
                          value={tc.model}
                          onChange={(e) => updateTier(key, { model: e.target.value })}
                          className="mt-0.5 w-full rounded border border-[#d6d0c4] bg-white px-2 py-1.5 font-mono text-xs"
                        />
                        <datalist id={`models-list-${key}`}>
                          {modelPool.map((m) => (
                            <option key={m} value={m} />
                          ))}
                        </datalist>
                      </label>
                      <div className="block">
                        <div className="flex items-center justify-between text-[10.5px] text-[#78716c]">
                          <span>API Key ({envKey})</span>
                          <span className={configuredEnvs.has(envKey) ? 'text-[#157a54]' : 'text-[#8c857b]'}>
                            {configuredEnvs.has(envKey) ? '● 已配' : '○ 未配'}
                          </span>
                        </div>
                        <div className="relative mt-0.5">
                          <input
                            type={showKey[key] ? 'text' : 'password'}
                            value={envDraft[envKey] || ''}
                            onChange={(e) => setEnvDraft((d) => ({ ...d, [envKey]: e.target.value }))}
                            placeholder={configuredEnvs.has(envKey) ? '留空保持不变' : '输入 API Key'}
                            className="w-full rounded border border-[#d6d0c4] bg-white py-1.5 pl-2 pr-7 font-mono text-[11px]"
                          />
                          <button
                            type="button"
                            onClick={() => setShowKey((s) => ({ ...s, [key]: !s[key] }))}
                            className="absolute right-2 top-1.5 text-[#78716c] hover:text-[#18181b]"
                          >
                            {showKey[key] ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
                          </button>
                        </div>
                      </div>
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
          </div>
        )}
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
                ? `已认证：${platStatus.profile?.userName || 'OK'}`
                : platStatus.error || '未登录'}
            </div>
          )}

          <div className="space-y-2.5 text-xs">
            <label className="block">
              <span className="text-[11px] text-[#78716c]">平台 Base URL</span>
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
                  placeholder="粘贴 HarmonyCTF_Token..."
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
                <span className="text-[11px] text-[#78716c]">默认赛事 ID</span>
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
                <span className="text-[11px] text-[#78716c]">安全上限</span>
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
                <span className="font-mono text-[11px]">自动提交</span>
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
                <span className="text-[11px] text-[#78716c]">预算上限($) / 并发数</span>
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

      {/* 3. Target Repos */}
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
                className="rounded border border-[#d6d0c4] bg-white px-2.5 py-1.5 sm:col-span-2"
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
