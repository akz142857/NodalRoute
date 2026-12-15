import React, { Suspense } from "react";
import ReactDOM from "react-dom/client";
import "./styles.css";
import { initializeInterface } from "./interface";

initializeInterface();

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

ReactDOM.createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <Suspense fallback={null}>
      <RootView />
    </Suspense>
  </React.StrictMode>,
);
