import React, { useEffect, useState } from "react";
import { ChevronDown, ChevronRight, Crosshair, Gauge, Info, Search } from "lucide-react";
import type { ProxiesSnapshot, RoutingMode } from "../types";
import { api, formatError } from "../api";
import { ContextMenu, type ContextMenuItem } from "../components/ContextMenu";

interface Props {
  kernelReady: boolean;
  routingMode: RoutingMode;
  onNotify: (msg: string) => void;
}

export const ProxiesPage: React.FC<Props> = ({ kernelReady, routingMode, onNotify }) => {
  const [data, setData] = useState<ProxiesSnapshot | null>(null);
  const [groupFilters, setGroupFilters] = useState<Record<string, string>>({});
  const [searchOpen, setSearchOpen] = useState<Record<string, boolean>>({});
  const [collapsed, setCollapsed] = useState<Record<string, boolean>>({});
  const [testingGroup, setTestingGroup] = useState<string | null>(null);
  const [menu, setMenu] = useState<{ x: number; y: number; items: ContextMenuItem[] } | null>(null);

  const load = async () => {
    if (!kernelReady) return;
    try {
      setData(await api.getProxies());
    } catch (e) {
      onNotify(formatError(e));
    }
  };

  useEffect(() => {
    load();
  }, [kernelReady]);

  const handleSelect = async (group: string, node: string) => {
    try {
      await api.selectProxy(group, node);
      await load();
    } catch (e) {
      onNotify(formatError(e));
    }
  };

  const handleTestSingle = async (nodeName: string) => {
    try {
      await api.testProxyDelay(nodeName);
      await load();
    } catch (err) {
      onNotify(formatError(err));
    }
  };

  const handleTestGroup = async (groupName: string, members: string[]) => {
    setTestingGroup(groupName);
    await Promise.allSettled(
      members.filter((m) => m !== "direct" && m !== "REJECT").map((m) => api.testProxyDelay(m)),
    );
    await load();
    setTestingGroup(null);
  };

  const locateCurrent = (groupName: string, activeNode: string | null) => {
    setCollapsed((prev) => ({ ...prev, [groupName]: false }));
    if (!activeNode) return;
    requestAnimationFrame(() => {
      document
        .getElementById(`node-${groupName}-${activeNode}`)
        ?.scrollIntoView({ behavior: "smooth", block: "nearest" });
    });
  };

  if (!kernelReady) {
    return (
      <div className="mx-auto max-w-2xl rounded-2xl border hig-hairline bg-[var(--ds-surface-elevated)]/65 p-12 text-center text-[13px] text-[var(--ds-text-secondary)]">
        请先在「概览」启动 sing-box，策略组与节点延迟测速将在此实时呈现
      </div>
    );
  }

  return (
    <div className="mx-auto max-w-4xl space-y-4">
      {routingMode === "direct" && (
        <div className="flex items-center gap-2 rounded-xl border border-[var(--ds-amber)]/35 bg-[var(--ds-amber)]/10 px-4 py-2.5 text-xs">
          <Info className="h-4 w-4 shrink-0 text-[var(--ds-amber)]" />
          当前处于「全局直连」模式，所有流量直接走 direct 出站。
        </div>
      )}

      {data?.groups.map((group) => {
        const isCollapsed = !!collapsed[group.name];
        const filterText = (groupFilters[group.name] ?? "").toLowerCase();
        const visible = group.all.filter((n) => n.toLowerCase().includes(filterText));

        return (
          <div
            key={group.name}
            className="overflow-hidden rounded-2xl border hig-hairline bg-[var(--ds-surface-elevated)]/65"
          >
            {/* Clash Party-inspired Group Header + Apple HIG Icons */}
            <div className="flex items-center justify-between px-4 py-3">
              <div
                onClick={() => setCollapsed((p) => ({ ...p, [group.name]: !isCollapsed }))}
                className="min-w-0 flex-1 cursor-pointer"
              >
                <div className="text-[15px] font-semibold tracking-tight">{group.name}</div>
                <div className="mt-0.5 truncate text-[12px] text-[var(--ds-text-secondary)]">
                  {group.type} · {group.now ?? "未选"} ({group.all.length})
                </div>
              </div>

              <div className="flex shrink-0 items-center gap-1">
                {searchOpen[group.name] && (
                  <input
                    autoFocus
                    value={groupFilters[group.name] ?? ""}
                    onChange={(e) =>
                      setGroupFilters((p) => ({ ...p, [group.name]: e.target.value }))
                    }
                    placeholder="过滤节点..."
                    className="mr-1 w-32 rounded-lg border hig-hairline bg-[var(--ds-surface)] px-2.5 py-1 text-xs focus:outline-none"
                  />
                )}
                <button
                  onClick={() => setSearchOpen((p) => ({ ...p, [group.name]: !p[group.name] }))}
                  className="rounded-lg p-1.5 text-[var(--ds-text-secondary)] hover:bg-black/6 hover:text-[var(--ds-text-primary)] dark:hover:bg-white/10"
                  title="筛选节点"
                >
                  <Search className="h-4 w-4" />
                </button>
                <button
                  onClick={() => locateCurrent(group.name, group.now)}
                  className="rounded-lg p-1.5 text-[var(--ds-text-secondary)] hover:bg-black/6 hover:text-[var(--ds-text-primary)] dark:hover:bg-white/10"
                  title="定位当前选中节点"
                >
                  <Crosshair className="h-4 w-4" />
                </button>
                <button
                  disabled={testingGroup === group.name}
                  onClick={() => handleTestGroup(group.name, group.all)}
                  className="rounded-lg p-1.5 text-[var(--ds-text-secondary)] hover:bg-black/6 hover:text-[var(--ds-accent)] disabled:opacity-40 dark:hover:bg-white/10"
                  title="整组测速"
                >
                  <Gauge
                    className={`h-4 w-4 ${testingGroup === group.name ? "animate-pulse text-[var(--ds-accent)]" : ""}`}
                  />
                </button>
                <button
                  onClick={() => setCollapsed((p) => ({ ...p, [group.name]: !isCollapsed }))}
                  className="rounded-lg p-1.5 text-[var(--ds-text-secondary)] hover:bg-black/6 hover:text-[var(--ds-text-primary)] dark:hover:bg-white/10"
                  title={isCollapsed ? "展开" : "折叠"}
                >
                  {isCollapsed ? (
                    <ChevronRight className="h-4 w-4" />
                  ) : (
                    <ChevronDown className="h-4 w-4" />
                  )}
                </button>
              </div>
            </div>

            {/* Clash Party-style 2-Column Compact Node Pills */}
            {!isCollapsed && (
              <div className="grid grid-cols-1 gap-2 border-t hig-hairline p-3 sm:grid-cols-2">
                {visible.map((nodeName) => {
                  const info = data.nodes[nodeName];
                  const selected = group.now === nodeName;
                  const delay = info?.delay_ms;
                  return (
                    <div
                      id={`node-${group.name}-${nodeName}`}
                      key={nodeName}
                      onClick={() => handleSelect(group.name, nodeName)}
                      onContextMenu={(e) => {
                        e.preventDefault();
                        setMenu({
                          x: e.clientX,
                          y: e.clientY,
                          items: [
                            {
                              id: "select",
                              label: "切换到此节点",
                              onSelect: () => handleSelect(group.name, nodeName),
                            },
                            {
                              id: "delay",
                              label: "测试节点延迟",
                              onSelect: () => handleTestSingle(nodeName),
                            },
                            {
                              id: "copy",
                              label: "复制节点名称",
                              separatorBefore: true,
                              onSelect: () => {
                                navigator.clipboard.writeText(nodeName);
                                onNotify(`已复制 ${nodeName}`);
                              },
                            },
                          ],
                        });
                      }}
                      className={`flex h-10 cursor-pointer items-center justify-between rounded-xl border px-3.5 transition ${
                        selected
                          ? "border-[var(--ds-accent)] bg-[var(--ds-accent)]/12"
                          : "hig-hairline bg-[var(--ds-surface)]/80 hover:border-[var(--ds-text-secondary)]/40"
                      }`}
                    >
                      <span className="truncate pr-2 text-[13px] font-medium">{nodeName}</span>
                      <button
                        onClick={(e) => {
                          e.stopPropagation();
                          handleTestSingle(nodeName);
                        }}
                        className={`mono shrink-0 rounded px-1.5 py-0.5 text-[12px] font-medium hover:bg-black/8 dark:hover:bg-white/10 ${
                          delay == null
                            ? "text-[var(--ds-text-secondary)]"
                            : delay < 250
                              ? "text-[var(--ds-green)]"
                              : delay < 600
                                ? "text-[var(--ds-amber)]"
                                : "text-[var(--ds-red)]"
                        }`}
                        title="点击单独测速"
                      >
                        {delay != null ? `${delay}` : "--"}
                      </button>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        );
      })}

      {menu && <ContextMenu x={menu.x} y={menu.y} items={menu.items} onClose={() => setMenu(null)} />}
    </div>
  );
};
