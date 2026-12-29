import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Ban, Check, RefreshCw, RotateCcw, Search, ShieldAlert, ShieldCheck, Waypoints } from "lucide-react";
import { api, formatError, maskNodeName } from "../api";
import { scrubIpAddresses } from "../ipPrivacy";
import { serviceNames } from "../exitProtection";
import { tr } from "../interface";
import { AppleSheet } from "./AppleSheet";
import type {
  ServiceRouteAction,
  ServiceRouteCandidate,
  ServiceRouteItemStatus,
  ServiceRoutePreview,
  ServiceRouteVerification,
  ServiceRoutesStatus,
} from "../types";

interface Props {
  open: boolean;
  item: ServiceRouteItemStatus;
  status: ServiceRoutesStatus;
  hideIp?: boolean;
  onClose: () => void;
  onApplied: (next: ServiceRoutesStatus, notice: string) => void;
}

const bezel = "hig-bezel shrink-0 rounded-lg px-3 py-1.5 text-xs font-medium disabled:opacity-50";

export function ServiceRouteSheet({ open, item, status, hideIp = false, onClose, onApplied }: Props) {
  const [query, setQuery] = useState("");
  const [composing, setComposing] = useState(false);
  const [candidates, setCandidates] = useState<ServiceRouteCandidate[]>([]);
  const [cursor, setCursor] = useState<number | null>(null);
  const [loadingList, setLoadingList] = useState(false);
  const [selectedAction, setSelectedAction] = useState<ServiceRouteAction | null>(null);
  const [preview, setPreview] = useState<ServiceRoutePreview | null>(null);
  const [loadingPreview, setLoadingPreview] = useState(false);
  const [applying, setApplying] = useState(false);
  const [error, setError] = useState("");
  const [verification, setVerification] = useState<ServiceRouteVerification | null>(null);
  const [verifying, setVerifying] = useState(false);
  const previewSeq = useRef(0);
  const listSeq = useRef(0);
  const verifySeq = useRef(0);

  const loadCandidates = useCallback(async (searchText: string, offset: number | null = null) => {
    const seq = ++listSeq.current;
    setLoadingList(true);
    setError("");
    try {
      const page = await api.serviceRouteCandidates({
        service: item.service,
        query: searchText.trim() || null,
        cursor: offset,
        limit: 80,
      });
      if (seq === listSeq.current) {
        setCursor(page.next_cursor);
        setCandidates(old => offset === null ? page.items : [...old, ...page.items]);
      }
    } catch (err) {
      if (seq === listSeq.current) setError(formatError(err));
    } finally {
      if (seq === listSeq.current) setLoadingList(false);
    }
  }, [item.service]);

  useEffect(() => {
    if (!open) return;
    setSelectedAction(null);
    setPreview(null);
    setLoadingPreview(false);
    setVerification(null);
    setVerifying(false);
    setError("");
    return () => { ++previewSeq.current; ++verifySeq.current; };
  }, [open, item.service, item.execution_state, status.store_revision, status.routing_mode,
    status.active_profile_id, status.kernel_running, status.tun_active, status.kill_switch_active,
    status.protection_blocked, status.recovery_required, status.pending_recovery]);

  useEffect(() => {
    if (!open || composing) return;
    const handle = window.setTimeout(() => {
      void loadCandidates(query);
    }, query ? 160 : 0);
    return () => { ++listSeq.current; window.clearTimeout(handle); };
  }, [open, query, composing, loadCandidates]);

  const requestPreview = useCallback(async (action: ServiceRouteAction) => {
    const seq = ++previewSeq.current;
    setSelectedAction(action);
    setPreview(null);
    setLoadingPreview(true);
    setError("");
    try {
      const result = await api.previewServiceRoute(item.service, action);
      if (seq === previewSeq.current) {
        setPreview(result);
      }
    } catch (err) {
      if (seq === previewSeq.current) {
        setPreview(null);
        setError(formatError(err));
      }
    } finally {
      if (seq === previewSeq.current) setLoadingPreview(false);
    }
  }, [item.service]);

  const previewOnly = status.protection_blocked || preview?.blocker_code === "protection_conflict";
  // Redact at render time so toggling privacy also covers stale IPC responses.
  const message = (text: string) => scrubIpAddresses(text, hideIp);
  const protectionReason = status.protection_reason ?? preview?.blocker_message
    ?? tr("当前保护下只能预览，原保护与线路保持不变。");
  const handleApply = async () => {
    if (!preview?.token || applying || composing || loadingPreview || previewOnly) return;
    setApplying(true);
    setError("");
    try {
      const opId = `sr-${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;
      const res = await api.applyServiceRoute(preview.token, opId, preview.reload_required);
      const notice =
        res.stage === "applied"
          ? tr("已应用该服务出口，等待新连接。")
          : res.stage === "saved_pending_start"
            ? tr("已保存该服务出口，将在下次启动内核时应用。")
            : tr("该服务出口未发生变化。");
      onApplied(res.status, notice);
      onClose();
    } catch (err) {
      setPreview(null);
      setSelectedAction(null);
      setError(formatError(err));
    } finally {
      setApplying(false);
    }
  };

  const handleVerify = async () => {
    if (verifying) return;
    const seq = ++verifySeq.current;
    setVerifying(true);
    setVerification(null);
    setError("");
    try {
      const result = await api.verifyServiceRoute(item.service);
      if (seq === verifySeq.current) setVerification(result);
    } catch (err) {
      if (seq === verifySeq.current) setError(formatError(err));
    } finally {
      if (seq === verifySeq.current) setVerifying(false);
    }
  };

  const grouped = useMemo(() => {
    const active: ServiceRouteCandidate[] = [];
    const others = new Map<string, { name: string; items: ServiceRouteCandidate[] }>();
    for (const c of candidates) {
      if (c.is_active_profile) {
        active.push(c);
      } else {
        const bucket = others.get(c.profile_id) ?? { name: c.profile_name, items: [] };
        bucket.items.push(c);
        others.set(c.profile_id, bucket);
      }
    }
    return { active, others: Array.from(others.entries()) };
  }, [candidates]);

  const currentLabel =
    item.intent_kind === "fixed_node" && item.node_label
      ? `${maskNodeName(item.node_label, hideIp)}${item.profile_name ? ` · ${maskNodeName(item.profile_name, hideIp)}` : ""}`
      : item.intent_kind === "blocked"
        ? tr("已阻止该服务")
        : tr("沿用原分流");

  const pathLabel = (tag: string) => tag.startsWith("__nr_svc_") ? currentLabel
    : tag === "action:reject" ? tr("已阻止该服务")
    : tag === "unknown" ? tr("需实际匹配") : maskNodeName(tag, hideIp);
  const selectedRefId = selectedAction?.kind === "bind_node" ? selectedAction.ref_id : null;

  const renderCandidate = (c: ServiceRouteCandidate) => {
    const active = selectedRefId === c.ref_id && c.ref_id !== "";
    return (
      <button
        key={`${c.profile_id}:${c.tag}:${c.ref_id}`}
        type="button"
        aria-pressed={active}
        disabled={!c.selectable || applying || composing}
        onClick={() => c.selectable && c.ref_id && void requestPreview({ kind: "bind_node", ref_id: c.ref_id })}
        className={`flex w-full items-start gap-2.5 rounded-xl border px-3 py-2 text-left transition ${
          active
            ? "border-[var(--ds-accent)] bg-[color-mix(in_srgb,var(--ds-accent)_8%,transparent)]"
            : "border-[var(--ds-separator)] hover:bg-black/[0.03] dark:hover:bg-white/[0.04]"
        } disabled:cursor-not-allowed disabled:opacity-55`}
      >
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="truncate text-[12.5px] font-medium">{maskNodeName(c.tag, hideIp)}</span>
            <span className="rounded bg-black/5 px-1.5 py-0.5 text-[10px] text-[var(--ds-text-secondary)] dark:bg-white/10">
              {maskNodeName(c.profile_name, hideIp)}
            </span>
            <span className="rounded bg-black/5 px-1.5 py-0.5 text-[10px] uppercase text-[var(--ds-text-secondary)] dark:bg-white/10">
              {c.protocol}
            </span>
            {c.requires_certificate_probe && (
              <span className="rounded bg-amber-500/15 px-1.5 py-0.5 text-[10px] text-amber-700 dark:text-amber-300">
                {tr("需证书核验")}
              </span>
            )}
          </div>
          {!c.selectable && c.unavailable_reason && (
            <div className="mt-0.5 text-[11px] text-amber-700 dark:text-amber-400">
              {tr("不可选")} · {message(c.unavailable_reason)}
            </div>
          )}
        </div>
        {active && <Check size={15} className="mt-0.5 shrink-0 text-[var(--ds-accent)]" />}
      </button>
    );
  };

  return (
    <AppleSheet
      open={open}
      title={serviceNames[item.service]}
      subtitle={`${tr("已选策略")} · ${currentLabel}`}
      maxWidthClass="w-[min(580px,calc(100vw-2rem))]"
      onClose={() => { if (!applying) onClose(); }}
      dismissOnBackdrop={false}
      footer={
        <div className="flex w-full flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-2">
            {item.intent_kind !== "inherit" && (
              <button
                type="button"
                disabled={applying || loadingPreview}
                onClick={() => void requestPreview({ kind: "inherit" })}
                className={bezel}
              >
                <RotateCcw size={12} className="mr-1 inline" />
                {tr("沿用原分流")}
              </button>
            )}
            <button
              type="button"
              disabled={applying || loadingPreview}
              onClick={() => void requestPreview({ kind: "block_service", reason: null })}
              className={bezel}
            >
              <Ban size={12} className="mr-1 inline" />
              {tr("阻止该服务")}
            </button>
          </div>
          <div className="flex items-center gap-2">
            <button type="button" disabled={applying} onClick={onClose} className={bezel}>
              {tr("取消")}
            </button>
            <button
              type="button"
              disabled={applying || composing || loadingPreview || previewOnly || !preview?.token}
              onClick={() => void handleApply()}
              className="rounded-lg bg-[var(--ds-accent)] px-4 py-1.5 text-xs font-medium text-white disabled:opacity-45"
            >
              {previewOnly ? tr("仅可预览") : applying
                ? tr("处理中…")
                : preview?.reload_required ?? status.kernel_running
                  ? tr("应用并重载")
                  : tr("保存，下次启动时应用")}
            </button>
          </div>
        </div>
      }
    >
      <div className="space-y-4 text-[12.5px]">
        {previewOnly && (
          <div className="flex items-start gap-2 rounded-xl border border-amber-500/30 bg-amber-500/10 px-3 py-2.5 text-xs text-amber-800 dark:text-amber-200">
            <ShieldAlert size={15} className="mt-0.5 shrink-0" />
            <span>{message(protectionReason)}</span>
          </div>
        )}

        {item.excluded_note && (
          <p className="rounded-lg bg-black/[0.03] px-3 py-2 text-[11.5px] text-[var(--ds-text-secondary)] dark:bg-white/[0.04]">
            {message(item.excluded_note)}
          </p>
        )}

        <details className="rounded-xl border border-[var(--ds-separator)] px-3 py-2 text-xs">
          <summary className="cursor-pointer font-medium">
            {tr("匹配范围（{0} 个域名及其子域名）", item.domains.length)}
          </summary>
          <p className="mt-1.5 break-all font-mono text-[11px] text-[var(--ds-text-secondary)]">
            {item.domains.join(" · ")}
          </p>
        </details>

        {/* Search & cross-subscription candidate selector */}
        <div className="space-y-2.5">
          <div className="relative">
            <Search size={14} className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-[var(--ds-text-secondary)]" />
            <input
              type="text"
              value={query}
              aria-label={tr("搜索节点名称、订阅名或协议…")}
              onChange={(e) => {
                ++listSeq.current;
                ++previewSeq.current;
                setSelectedAction(null);
                setPreview(null);
                setLoadingPreview(false);
                setCursor(null);
                setCandidates([]);
                setQuery(e.target.value);
              }}
              onCompositionStart={() => setComposing(true)}
              onCompositionEnd={() => setComposing(false)}
              placeholder={tr("搜索节点名称、订阅名或协议…")}
              className="hig-input w-full rounded-xl py-2 pl-8 pr-3 text-xs"
            />
          </div>

          <div className="max-h-56 space-y-3 overflow-y-auto pr-0.5">
            {loadingList && !candidates.length ? (
              <div className="py-6 text-center text-xs text-[var(--ds-text-secondary)]">
                {tr("加载节点目录中…")}
              </div>
            ) : candidates.length === 0 ? (
              <div className="py-6 text-center text-xs text-[var(--ds-text-secondary)]">
                {tr("未找到匹配的节点")}
              </div>
            ) : (
              <>
                {grouped.active.length > 0 && (
                  <div className="space-y-1.5">
                    <div className="px-1 text-[11px] font-semibold text-[var(--ds-text-secondary)]">
                      {tr("当前订阅")}
                    </div>
                    {grouped.active.map(renderCandidate)}
                  </div>
                )}
                {grouped.others.map(([pid, bucket]) => (
                  <div key={pid} className="space-y-1.5">
                    <div className="px-1 text-[11px] font-semibold text-[var(--ds-text-secondary)]">
                      {tr("其他订阅")} · {maskNodeName(bucket.name, hideIp)}
                    </div>
                    {bucket.items.map(renderCandidate)}
                  </div>
                ))}
                {cursor != null && (
                  <button className={bezel} disabled={loadingList || composing} onClick={() => void loadCandidates(query, cursor)}>
                    {tr("加载更多节点")}
                  </button>
                )}
              </>
            )}
          </div>
        </div>

        {/* Inline impact & path preview */}
        {loadingPreview && (
          <div className="rounded-xl border border-[var(--ds-separator)] px-3 py-3 text-xs text-[var(--ds-text-secondary)]">
            {tr("正在预览影响…")}
          </div>
        )}

        {preview && !loadingPreview && (
          <div className="space-y-2 rounded-xl border border-[var(--ds-separator)] bg-black/[0.02] p-3 text-xs dark:bg-white/[0.03]">
            <div className="flex items-center gap-1.5 font-semibold">
              <Waypoints size={14} className="text-[var(--ds-accent)]" />
              {tr("路径预览")}
            </div>
            <div className="font-medium">{maskNodeName(preview.path_preview, hideIp)}</div>
            <div className="grid grid-cols-1 gap-1 text-[11.5px] text-[var(--ds-text-secondary)] sm:grid-cols-2">
              <div>{tr("变更前")}：{maskNodeName(preview.before_summary, hideIp)}</div>
              <div>{tr("变更后")}：{maskNodeName(preview.after_summary, hideIp)}</div>
            </div>
            {selectedAction?.kind === "bind_node" && <p className="text-[11px] text-[var(--ds-text-secondary)]">
              {tr("出口不可用时：经过本代理的该服务请求将失败，不会自动切换线路。")}
            </p>}
            {preview.token && !previewOnly && <p className="text-[11px] text-[var(--ds-text-secondary)]">
              {preview.reload_required
                ? tr("所有通过此内核的连接会短暂断开，部分客户端可能自行直连。")
                : tr("内核当前未运行，将仅保存已批准意图并在下次启动内核时校验应用。")}
            </p>}
            {preview.direct_risk_warning && (
              <p className="text-[11px] text-amber-700 dark:text-amber-400">
                {message(preview.direct_risk_warning)}
              </p>
            )}
            {preview.overridden_rules.length > 0 && (
              <details className="pt-1 text-[11px]">
                <summary className="cursor-pointer text-[var(--ds-accent)]">
                  {tr("被覆盖的转发规则（{0}）", preview.overridden_rules.length)}
                </summary>
                <ul className="mt-1 list-disc space-y-0.5 pl-4 font-mono text-[10.5px] text-[var(--ds-text-secondary)]">
                  {preview.overridden_rules.map((r, i) => (
                    <li key={i} className="break-all">{maskNodeName(r, hideIp)}</li>
                  ))}
                </ul>
              </details>
            )}
            {preview.blocker_code && preview.blocker_code !== "protection_conflict" && (
              <div role="alert" className="rounded-lg border border-red-500/30 bg-red-500/10 px-2.5 py-2 text-[11.5px] text-red-700 dark:text-red-300">
                {preview.blocker_code === "identity_changed"
                  ? tr("节点来源或身份已变化，请刷新节点列表后重新选择。")
                  : message(preview.blocker_message ?? preview.conflicts.join("；"))}
              </div>
            )}
          </div>
        )}

        {/* Read-only host verification */}
        <div className="space-y-2 rounded-xl border border-[var(--ds-separator)] p-3 text-xs">
          <div className="flex items-center justify-between gap-2">
            <span className="flex items-center gap-1.5 font-medium">
              <ShieldCheck size={14} className="text-[var(--ds-text-secondary)]" />
              {tr("当前策略的连接记录")}
            </span>
            <button
              type="button"
              disabled={verifying}
              onClick={() => void handleVerify()}
              className={bezel}
            >
              <RefreshCw size={12} className={`mr-1 inline ${verifying ? "animate-spin" : ""}`} />
              {verifying ? tr("正在核对…") : tr("核对路径证据")}
            </button>
          </div>
          {verification && (
            <div className="space-y-1.5 pt-1 text-[11.5px]">
              <p className="text-[var(--ds-text-secondary)]">{message(verification.note)}</p>
              {verification.hosts.map((h) => (
                <div key={h.host} className="rounded-lg bg-black/[0.03] px-2.5 py-1.5 dark:bg-white/[0.04]">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono font-medium">{h.host}</span>
                    <span className="text-[11px] text-[var(--ds-text-secondary)]">
                      {h.status === "observed_other_path" ? tr("检测到其他路径") : h.observed_app_connections > 0
                        ? `${tr("已观察到连接")} (${h.observed_app_connections})`
                        : tr("暂无应用连接")}
                    </span>
                  </div>
                  <div className="mt-0.5 text-[10.5px] text-[var(--ds-text-secondary)]">
                    {tr("规则模式")}: {pathLabel(h.predicted_rule_outbound)} · {tr("全局模式")}: {pathLabel(h.predicted_global_outbound)} · {tr("直连模式")}: {pathLabel(h.predicted_direct_outbound)}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        {error && (
          <p role="alert" className="break-words text-xs text-[var(--ds-red)]">
            {message(error)}
          </p>
        )}
      </div>
    </AppleSheet>
  );
}
