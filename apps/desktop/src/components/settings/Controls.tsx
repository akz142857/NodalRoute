import { tr } from "../../interface";
import { useId, useState, type ReactNode } from "react";
import { Plus, RotateCcw, Trash2 } from "lucide-react";
import type { AppSettings } from "../../types";
import { ConfirmSheet } from "../ConfirmSheet";

export type SettingsEditor = {
  settings: AppSettings;
  change: (patch: Partial<AppSettings>) => void;
};

export function Group({ title, children, note }: { title: string; children: ReactNode; note?: string }) {
  const id = useId();
  return (
    <section aria-labelledby={id} className="pref-group">
      <h2 id={id}>{title}</h2>
      <div className="hig-card overflow-hidden rounded-[14px]">{children}</div>
      {note && <p className="pref-note">{note}</p>}
    </section>
  );
}

export function Row({ title, hint, children }: { title: string; hint?: string; children: ReactNode }) {
  return (
    <div className="pref-row">
      <div className="min-w-0 flex-1">
        <div className="font-medium">{title}</div>
        {hint && <p className="pref-hint">{hint}</p>}
      </div>
      {children}
    </div>
  );
}

export function Toggle({ title, hint, value, onChange, disabled }: {
  title: string; hint?: string; value: boolean; onChange: (value: boolean) => void; disabled?: boolean;
}) {
  return (
    <Row title={title} hint={hint}>
      <button type="button" role="switch" aria-label={title} aria-description={hint}
        aria-checked={value} disabled={disabled} className="hig-switch" onClick={() => onChange(!value)}>
        <span className="hig-switch-thumb" />
      </button>
    </Row>
  );
}

export function Remove({ label, onClick }: { label: string; onClick: () => void }) {
  return (
    <button type="button" aria-label={label} title={label} onClick={onClick}
      className="shrink-0 rounded-md p-1.5 text-[var(--ds-text-secondary)] hover:bg-[var(--ds-red)]/10 hover:text-[var(--ds-red)]">
      <Trash2 className="size-3.5" aria-hidden />
    </button>
  );
}

export function ConfirmAction({ label, message, onConfirm, disabled }: {
  label: string; message: string; onConfirm: () => Promise<void>; disabled?: boolean;
}) {
  const [open, setOpen] = useState(false);
  return (
    <>
      <button className="pref-button pref-danger" disabled={disabled} onClick={() => setOpen(true)}>{label}…</button>
      {open && <ConfirmSheet title={tr("{0}？", label)} message={message} action={label}
        onCancel={() => setOpen(false)} onConfirm={onConfirm} />}
    </>
  );
}

export function ListEditor({ title, hint, placeholder, items, defaults, onChange }: {
  title: string; hint: string; placeholder: string; items: string[]; defaults: string[]; onChange: (items: string[]) => void;
}) {
  const [draft, setDraft] = useState("");
  const clean = draft.trim();
  const duplicate = items.includes(clean);
  function add() {
    if (!clean || duplicate) return;
    onChange([...items, clean]);
    setDraft("");
  }
  return (
    <Group title={title}>
      <div className="space-y-3 px-4 py-3">
        <div className="flex items-center justify-between gap-3">
          <p className="pref-hint">{hint}</p>
          <button className="pref-button" onClick={() => onChange([...defaults])}>
            <RotateCcw className="size-3" aria-hidden />{tr("恢复默认")}
          </button>
        </div>
        <div className="flex gap-2">
          <input className="pref-field flex-1 font-mono" aria-label={title} value={draft} placeholder={placeholder}
            onChange={e => setDraft(e.target.value)} onKeyDown={e => {
              if (e.key === "Enter" && !e.nativeEvent.isComposing && e.keyCode !== 229) {
                e.preventDefault();
                add();
              }
            }} />
          <button className="pref-button" disabled={!clean || duplicate} onClick={add}>
            <Plus className="size-3.5" aria-hidden />{duplicate ? tr("已添加") : tr("添加")}
          </button>
        </div>
      </div>
      <ul className="pref-list">
        {items.map((item, index) => (
          <li key={item + index}>
            <span className="mono min-w-0 wrap-anywhere">{item}</span>
            <Remove label={tr("删除 {0}", item)} onClick={() => onChange(items.filter((_, i) => i !== index))} />
          </li>
        ))}
        {!items.length && <li className="text-[var(--ds-text-secondary)]">{tr("尚未添加条目")}</li>}
      </ul>
    </Group>
  );
}
