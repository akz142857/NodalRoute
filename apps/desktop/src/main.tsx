import React, { Suspense } from "react";
import ReactDOM from "react-dom/client";
import "./styles.css";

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
