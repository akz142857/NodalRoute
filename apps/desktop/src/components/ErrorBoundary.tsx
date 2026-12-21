import React from "react";
import { AlertTriangle, RotateCcw } from "lucide-react";
import { tr } from "../interface";

interface Props {
  children: React.ReactNode;
  scope?: string;
}

interface State {
  error: Error | null;
}

export class ErrorBoundary extends React.Component<Props, State> {
  state: State = { error: null };

  static getDerivedStateFromError(error: Error): State {
    return { error };
  }

  componentDidCatch(error: Error, info: React.ErrorInfo) {
    console.error(`[ErrorBoundary:${this.props.scope ?? "root"}]`, error, info.componentStack);
  }

  private handleReset = () => {
    this.setState({ error: null });
  };

  render() {
    if (!this.state.error) return this.props.children;
    const message = this.state.error.message || String(this.state.error);
    return (
      <div
        role="alert"
        className="flex h-full min-h-[220px] w-full items-center justify-center p-6"
      >
        <div className="hig-card max-w-md space-y-3 rounded-2xl p-5 text-center">
          <div className="mx-auto flex h-10 w-10 items-center justify-center rounded-xl bg-[var(--ds-red)]/14 text-[var(--ds-red)]">
            <AlertTriangle className="h-5 w-5" aria-hidden="true" />
          </div>
          <div className="text-[14px] font-semibold tracking-tight">
            {tr("页面渲染异常")}
          </div>
          <p className="mono max-h-24 overflow-auto break-words rounded-lg bg-black/5 px-2.5 py-2 text-left text-[11px] text-[var(--ds-text-secondary)] dark:bg-white/6">
            {message}
          </p>
          <div className="flex items-center justify-center gap-2 pt-1">
            <button
              type="button"
              onClick={this.handleReset}
              className="hig-bezel inline-flex items-center gap-1.5 rounded-lg px-3.5 py-1.5 text-[12px] font-medium"
            >
              <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
              {tr("重试渲染")}
            </button>
          </div>
        </div>
      </div>
    );
  }
}
