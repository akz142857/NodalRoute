// B uses the production client. A resets the panel on navigation, while C
// mirrors B's observation in the experimental service details.
import { build } from "vite";
import { fileURLToPath } from "node:url";
import { join } from "node:path";

const root = fileURLToPath(new URL("../../", import.meta.url));
const experiment = "/tests/b5/replay.tsx";

function variant(layout) {
  return {
    name: "b5-" + layout,
    enforce: "pre",
    transform(code, id) {
      const replace = (anchor, change) => {
        if (code.split(anchor).length !== 2) throw Error("B5: recheck " + id + " at " + anchor);
        code = code.replace(anchor, () => change);
      };
      const inject = names => { code = 'import { ' + names + ' } from "' + experiment + '";\n' + code; };
      if (layout === "C" && id === join(root, "src/App.tsx")) {
        inject("Session");
        replace("<div className={settingsOpen ?",
          '<Session snapshot={snapshot}><div className={settingsOpen ?');
        replace("<CommandPalette\n", "</Session><CommandPalette\n");
      } else if (id === join(root, "src/components/OverviewPath.tsx")) {
        if (layout === "A") {
          replace("key={scope.key}", 'key={`${scope.key}:${visible}`}');
        } else {
          inject("useRememberPath");
          replace("const requestId = useRef(0);", "useRememberPath(open, target, result);\n  const requestId = useRef(0);");
        }
      } else if (layout === "C" && id === join(root, "src/pages/ExitProtectionPage.tsx")) {
        inject("ServiceEvidence");
        replace("{selected && changes.includes(id)", "{selected && <ServiceEvidence service={id} sample={sample} />}\n{selected && changes.includes(id)");
      } else if (layout === "C" && id === join(root, "src/components/ChainEditor.tsx")) {
        inject("useRememberRecovery");
        replace("async function refresh(initial", "const remember = useRememberRecovery();\n  async function refresh(initial");
        replace("const seq = ++generation.current;", "const seq = ++generation.current; remember(null);");
        replace("setPreview(data);", "remember(data.recovery); setPreview(data);");
      } else return;
      return code;
    },
  };
}

for (const layout of ["A", "B", "C"]) {
  await build({
    root, logLevel: "warn", plugins: layout === "B" ? [] : [variant(layout)],
    build: { outDir: join(root, "../../target/b5-compare", layout), emptyOutDir: false },
  });
  console.log("Built desktop variant", layout);
}
