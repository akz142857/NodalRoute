import { Check, Heart } from "lucide-react";
import { useState } from "react";
import { buddies, type Buddy } from "../buddies";
import BuddyIcon from "../components/BuddyIcon";
import { tr, useLanguage } from "../interface";

const characters = {
  ninja: {
    name: "忍者",
    lines: ["嘘，我在隐身。", "……你是怎么看见我的？", "又是头巾露出来了？", "好吧，只让你看见。"],
  },
  alchemist: {
    name: "炼金师",
    lines: ["再加一滴，应该没事吧。", "啵！……还好戴了护目镜。", "配方没错，锅有点小。", "这瓶好心情，送你啦。"],
  },
  wizard: {
    name: "法师",
    lines: ["许个愿吧。", "嘘，别说出来。", "星星收到了。", "再送你一个愿望。"],
  },
} as const;

export default function BuddiesPage({ buddy, pats, onChoose }: {
  buddy: Buddy;
  pats: number;
  onChoose: (id: Buddy) => void;
}) {
  useLanguage();
  const [hover, setHover] = useState(0);
  const { name, lines } = characters[buddy];
  return (
    <section aria-label={tr("路由伙伴")} className="flex min-h-full select-none flex-col items-center justify-center pb-8">
      <h2 className="sr-only">{tr("选择伙伴")}</h2>
      <button
        type="button"
        aria-label={tr("摸摸{0}", tr(name))}
        className="relative size-[clamp(150px,23vh,196px)] rounded-full"
        onMouseEnter={() => setHover(n => n + 1)}
        onClick={() => onChoose(buddy)}
      >
        <span key={buddy + pats} className={`block size-full ${pats ? "buddy-pat" : ""}`}>
          <BuddyIcon key={hover} buddy={buddy} variant="hero" />
          {pats > 0 && <Heart aria-hidden="true" className="buddy-heart size-7 fill-current" />}
        </span>
      </button>
      <div aria-hidden="true" className="h-2 w-24 rounded-[50%] bg-black/10 blur-[3px] dark:bg-black/30" />
      <p className="mt-6 text-center text-[15px] font-medium" aria-live="polite">
        {tr(lines[pats % lines.length])}
      </p>
      <div role="group" aria-label={tr("选择伙伴")} className="mt-8 flex gap-3">
        {buddies.map(id => (
          <button
            key={id}
            type="button"
            aria-pressed={buddy === id}
            onClick={() => onChoose(id)}
            className="relative flex h-[88px] w-24 flex-col items-center justify-center gap-1.5 rounded-xl border border-[var(--ds-separator)] bg-[var(--ds-card-bg)] text-[13px] font-medium hover:bg-[var(--ds-control-hover)] aria-pressed:border-[var(--ds-accent)] aria-pressed:bg-[var(--ds-accent)]/10"
          >
            <BuddyIcon buddy={id} variant="choice" />
            {tr(characters[id].name)}
            {buddy === id && <Check aria-hidden="true" strokeWidth={3} className="absolute right-1.5 top-1.5 size-3.5 text-[var(--ds-accent)]" />}
          </button>
        ))}
      </div>
    </section>
  );
}
