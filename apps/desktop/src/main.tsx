import React, { Suspense } from "react";
import ReactDOM from "react-dom/client";
import "./styles.css";
import { ErrorBoundary } from "./components/ErrorBoundary";
import { initializeInterface } from "./interface";

const interfaceReady = initializeInterface();

// Suppress the WebView page menu in both windows. Keep native text editing
// and let React's node, subscription and connection menus handle their events.
document.addEventListener("contextmenu", (event) => {
  if (event.defaultPrevented) return;
  const target = event.target;
  if (target instanceof HTMLElement && (
    target.isContentEditable || target.matches("textarea:enabled, input:enabled:not([type=radio], [type=checkbox], [type=range])")
  )) return;
  const selection = window.getSelection();
  if (selection && !selection.isCollapsed && selection.rangeCount &&
    Array.from(selection.getRangeAt(0).getClientRects()).some(rect =>
      event.clientX >= rect.left && event.clientX <= rect.right &&
      event.clientY >= rect.top && event.clientY <= rect.bottom
    )) return;
  event.preventDefault();
});

const isTrayWindow = new URLSearchParams(window.location.search).get("window") === "tray";
const RootView = isTrayWindow
  ? React.lazy(() => import("./TrayPopover"))
  : React.lazy(() => import("./App"));

const rootEl = document.getElementById("root")!;
void interfaceReady.finally(() => {
  ReactDOM.createRoot(rootEl).render(
    <React.StrictMode>
      <ErrorBoundary scope={isTrayWindow ? "tray" : "app"}>
        <Suspense fallback={null}>
          <RootView />
        </Suspense>
      </ErrorBoundary>
    </React.StrictMode>,
  );
});
