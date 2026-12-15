import React, { useEffect, useId, useRef } from "react";
import { X } from "lucide-react";

interface AppleSheetProps {
  open: boolean;
  title: string;
  subtitle?: string;
  maxWidthClass?: string;
  onClose: () => void;
  children: React.ReactNode;
  footer?: React.ReactNode;
}

/**
 * Native macOS Sheet built on HTML <dialog> with showModal(), native top-layer
 * focus management, Esc dismissal, and progressive click-outside fallback.
 */
export const AppleSheet: React.FC<AppleSheetProps> = ({
  open,
  title,
  subtitle,
  maxWidthClass = "w-[min(520px,calc(100vw-2rem))]",
  onClose,
  children,
  footer,
}) => {
  const ref = useRef<HTMLDialogElement>(null);
  const titleId = useId();
  const pressedOutsideRef = useRef(false);

  useEffect(() => {
    const dialog = ref.current;
    if (!dialog) return;
    if (open && !dialog.open) {
      dialog.showModal();
    } else if (!open && dialog.open) {
      dialog.close();
    }
  }, [open]);

  if (!open) return null;

  const isOutside = (e: React.PointerEvent<HTMLDialogElement>) => {
    const dialog = ref.current;
    if (!dialog) return false;
    const r = dialog.getBoundingClientRect();
    return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
  };

  return (
    <dialog
      ref={ref}
      aria-labelledby={titleId}
      {...({ closedby: "any" } as Record<string, string>)}
      onClose={() => {
        if (ref.current) ref.current.returnValue = "";
        onClose();
      }}
      onPointerDown={(e) => {
        pressedOutsideRef.current = isOutside(e);
      }}
      onPointerUp={(e) => {
        if (pressedOutsideRef.current && isOutside(e)) {
          ref.current?.close();
        }
        pressedOutsideRef.current = false;
      }}
      className={`hig-sheet ${maxWidthClass}`}
    >
      <div className="flex max-h-[calc(100vh-2.5rem)] flex-col overflow-hidden rounded-2xl">
        <div className="flex items-start justify-between gap-4 border-b border-[var(--ds-separator)] px-5 py-4">
          <div className="min-w-0">
            <h1 id={titleId} className="truncate text-[15px] font-semibold tracking-[-0.01em]">
              {title}
            </h1>
            {subtitle && (
              <p className="mt-0.5 text-[11.5px] text-[var(--ds-text-secondary)]">{subtitle}</p>
            )}
          </div>
          <button
            type="button"
            aria-label="关闭窗口"
            onClick={() => ref.current?.close()}
            className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-black/6 text-[var(--ds-text-secondary)] hover:bg-black/12 hover:text-[var(--ds-text-primary)] dark:bg-white/10 dark:hover:bg-white/16"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto px-5 py-4">{children}</div>

        {footer && (
          <div className="flex items-center justify-end gap-2 border-t border-[var(--ds-separator)] px-5 py-3">
            {footer}
          </div>
        )}
      </div>
    </dialog>
  );
};
