import type { english } from "./en";
import type { AutoGuardEvent } from "./types";

type Copy = keyof typeof english;
type Grade = 1 | 2 | 3 | 4 | 5;
type Scale<T> = readonly [T, T, T, T, T, T];
type Tone = "neutral" | "red" | "amber" | "teal" | "lime" | "green" | "emerald";

// Each exceeded boundary caps the displayed grade. Nothing here feeds the
// scoring engine, node selection, guard or routing policy.
export interface ExperiencePolicy {
  id: string;
  label: Copy;
  hint: Copy;
  detailed: boolean;
  assessment: { checking: Copy; manual: Copy };
  labels: Scale<Copy>;
  tones: Scale<Tone>;
  latency: readonly [number, Grade][];
  jitter: readonly [number, Grade][];
  minScore: readonly [number, Grade][];
  missingJitterCap: Grade;
  noResponse: Grade;
  sustainedJitter?: { above: number; cap: Grade };
  weights: readonly number[]; // newest first
  downgradeSamples: number;
  maxGradeAdjustment: number;
  repeatAlertMs: number;
  advisoryTone?: "warning" | "error";
}

export const experiences: readonly ExperiencePolicy[] = [
  {
    id: "daily", label: "日常模式",
    hint: "按近期表现显示连接状态，减少短暂波动和重复提醒。诊断中保留实测数据。",
    detailed: false,
    assessment: {
      checking: "正在检测出口网络和 AI 服务…",
      manual: "自动评估已关闭，点击「立即刷新」开始检测。",
    },
    labels: ["未测", "连接异常", "有波动", "正常", "良好", "畅快"],
    tones: ["neutral", "red", "amber", "teal", "green", "emerald"],
    latency: [[350, 4], [800, 3], [1500, 2]],
    jitter: [[35, 4], [80, 3]],
    sustainedJitter: { above: 150, cap: 2 },
    minScore: [],
    missingJitterCap: 4, noResponse: 2,
    weights: [3, 2, 1], downgradeSamples: 2, maxGradeAdjustment: 1,
    repeatAlertMs: 15 * 60_000, advisoryTone: "warning",
  },
  {
    id: "professional", label: "专业模式",
    hint: "按本次实测结果即时评级，显示响应时间、边缘波动和评分引擎信息。",
    detailed: true,
    assessment: {
      checking: "正在后台自动执行 5 层实证检测（WAF 挑战 / 商业风险库 / PTR / 13 源 DNSBL / 延迟抖动）...",
      manual: "已关闭自动评估，点击上方「立即刷新」手动执行一次 5 层实证体检。",
    },
    labels: ["未测", "恶劣", "较差", "尚可", "良好", "极佳"],
    tones: ["neutral", "red", "amber", "lime", "green", "emerald"],
    latency: [[250, 4], [500, 3], [900, 2], [1500, 1]],
    jitter: [[12, 4], [35, 3], [80, 2], [150, 1]],
    minScore: [[95, 4], [85, 3], [70, 2], [50, 1]],
    missingJitterCap: 4, noResponse: 1,
    weights: [1], downgradeSamples: 1, maxGradeAdjustment: 0, repeatAlertMs: 0,
  },
];

export function resolveExperience(id: string | null) {
  return experiences.find(item => item.id === id) ?? experiences[0];
}

// Only identical advisory alerts can be quieted. A changed score, different
// node, or a switch, rollback or pause always warrants a fresh notification.
export function repeatAdvisory(policy: ExperiencePolicy, previous: AutoGuardEvent | null, event: AutoGuardEvent) {
  if (!previous || event.kind !== "alert" || previous.kind !== event.kind) return false;
  const elapsed = Date.parse(event.timestamp) - Date.parse(previous.timestamp);
  return elapsed >= 0 && elapsed < policy.repeatAlertMs &&
    previous.worst_service === event.worst_service && previous.worst_score === event.worst_score &&
    previous.threshold === event.threshold && previous.group_name === event.group_name &&
    previous.from_node === event.from_node && previous.to_node === event.to_node &&
    previous.message === event.message;
}
