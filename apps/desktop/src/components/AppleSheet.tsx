import { tr, useLanguage } from "../interface";
import React, { useId, useLayoutEffect, useRef } from "react";
import { X } from "lucide-react";

interface ModalDialogProps {
  open: boolean;
  label: { titleId: string } | { text: string };
  onClose: () => void;
  className: string;
  dismissOnBackdrop?: boolean;
  children: React.ReactNode;
}

export const ModalDialog: React.FC<ModalDialogProps> = ({
  open,
  label,
  onClose,
  className,
  dismissOnBackdrop = true,
  children,
}) => {
  const ref = useRef<HTMLDialogElement>(null);
  const outsidePointer = useRef<number | null>(null);

  useLayoutEffect(() => {
    const dialog = ref.current;
    if (!open || !dialog) return;
    const previous = document.activeElement;
    dialog.showModal();
    // React's autoFocus runs before the native dialog is visible in WebKit.
    dialog
      .querySelector<HTMLElement>("[data-initial-focus], [autofocus]")
      ?.focus({ preventScroll: true });
    return () => {
      outsidePointer.current = null;
      dialog.close();
      if (previous instanceof HTMLElement && previous.isConnected
        && !document.querySelector("dialog:modal") && document.activeElement === document.body) {
        previous.focus({ preventScroll: true });
      }
    };
  }, [open]);

  if (!open) return null;

  const isOutside = (e: React.PointerEvent<HTMLDialogElement>) => {
    const rect = e.currentTarget.getBoundingClientRect();
    return e.clientX < rect.left || e.clientX > rect.right ||
      e.clientY < rect.top || e.clientY > rect.bottom;
  };

  return (
    <dialog
      ref={ref}
      aria-labelledby={"titleId" in label ? label.titleId : undefined}
      aria-label={"text" in label ? label.text : undefined}
      onCancel={(event) => {
        event.preventDefault();
        onClose();
      }}
      onPointerDown={(event) => {
        outsidePointer.current = dismissOnBackdrop && event.button === 0 && isOutside(event)
          ? event.pointerId
          : null;
      }}
      onPointerUp={(event) => {
        const dismiss = outsidePointer.current === event.pointerId && isOutside(event);
        outsidePointer.current = null;
        if (dismiss) onClose();
      }}
      onPointerCancel={() => { outsidePointer.current = null; }}
      className={className}
    >
      {children}
    </dialog>
  );
};

interface AppleSheetProps {
  open: boolean;
  title: string;
  subtitle?: string;
  maxWidthClass?: string;
  /** Fixed sheet height. Content that changes size (e.g. tabs) then scrolls
   * inside the sheet instead of resizing and re-centering the dialog. */
  heightClass?: string;
  headerActions?: React.ReactNode;
  /** Pinned below the title, outside the scroll area (segmented control, etc.). */
  toolbar?: React.ReactNode;
  /** Changing this value scrolls the body back to the top. */
  scrollKey?: string;
  onClose: () => void;
  dismissOnBackdrop?: boolean;
  children: React.ReactNode;
  footer?: React.ReactNode;
}

export const AppleSheet: React.FC<AppleSheetProps> = ({
  open,
  title,
  subtitle,
  maxWidthClass = "w-[min(520px,calc(100vw-2rem))]",
  heightClass,
  headerActions,
  toolbar,
  scrollKey,
  onClose,
  dismissOnBackdrop,
  children,
  footer,
}) => {
  const titleId = useId();
  const body = useRef<HTMLDivElement>(null);
  useLanguage();
  useLayoutEffect(() => {
    if (body.current) body.current.scrollTop = 0;
  }, [scrollKey]);
  return (
    <ModalDialog
      open={open}
      label={{ titleId }}
      onClose={onClose}
      dismissOnBackdrop={dismissOnBackdrop}
      className={`hig-sheet ${maxWidthClass}`}
    >
      <div className={`flex max-h-[calc(100vh-2.5rem)] flex-col overflow-hidden rounded-2xl ${heightClass ?? ""}`}>
        <div className="flex items-start justify-between gap-4 border-b border-[var(--ds-separator)] px-5 py-4">
          <div className="min-w-0 flex-1">
            <h2 id={titleId} className="truncate text-[15px] font-semibold tracking-[-0.01em]">
              {title}
            </h2>
            {subtitle && (
              <p className="mt-0.5 text-[11.5px] text-[var(--ds-text-secondary)]">{subtitle}</p>
            )}
          </div>
          {headerActions}
          <button
            type="button"
            aria-label={tr("关闭窗口")}
            onClick={onClose}
            className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-black/6 text-[var(--ds-text-secondary)] hover:bg-black/12 hover:text-[var(--ds-text-primary)] dark:bg-white/10 dark:hover:bg-white/16"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        </div>

        {toolbar && (
          <div className="border-b border-[var(--ds-separator)] px-5 py-2.5">{toolbar}</div>
        )}

        <div ref={body} className="min-h-0 flex-1 overflow-y-auto px-5 py-4">{children}</div>

        {footer && (
          <div className="flex items-center justify-end gap-2 border-t border-[var(--ds-separator)] px-5 py-3">
            {footer}
          </div>
        )}
      </div>
    </ModalDialog>
  );
};
