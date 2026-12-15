import { tr, useLanguage } from "../interface";
import React from "react";

interface Props {
  upHistory: number[];
  downHistory: number[];
}

export const Sparkline: React.FC<Props> = React.memo(({ upHistory, downHistory }) => {
  useLanguage();
  const width = 220;
  const height = 44;
  const maxVal = Math.max(1024, ...upHistory, ...downHistory);

  const toPoints = (data: number[]) => {
    if (data.length < 2) return "";
    return data
      .map((v, idx) => {
        const x = (idx / (data.length - 1)) * width;
        const y = height - Math.max(2, (v / maxVal) * (height - 6));
        return `${x.toFixed(1)},${y.toFixed(1)}`;
      })
      .join(" ");
  };

  return (
    <svg
      width={width}
      height={height}
      viewBox={`0 0 ${width} ${height}`}
      className="overflow-visible"
      preserveAspectRatio="none"
      role="img"
      aria-label={tr("实时速率，绿色为下载，蓝色为上传")}
    >
      <title>{tr("实时速率 · 绿色下载，蓝色上传")}</title>
      <polyline
        fill="none"
        stroke="var(--ds-accent)"
        strokeOpacity="0.45"
        strokeWidth="1.5"
        strokeLinecap="round"
        strokeLinejoin="round"
        points={toPoints(upHistory)}
      />
      <polyline
        fill="none"
        stroke="var(--ds-green)"
        strokeWidth="1.75"
        strokeLinecap="round"
        strokeLinejoin="round"
        points={toPoints(downHistory)}
      />
    </svg>
  );
});
Sparkline.displayName = "Sparkline";
