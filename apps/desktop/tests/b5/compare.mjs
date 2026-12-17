// Separate Vite builds: A is the stock client. Inject React hooks only into
// the two test bundles. Missing/ambiguous anchors abort the experiment.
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
      if (id === join(root, "src/App.tsx")) {
        inject("Session");
        replace("<div className={settingsOpen ?",
          '<Session snapshot={snapshot} onOverview={nav === "overview" && !settingsOpen}><div className={settingsOpen ?');
        replace("<CommandPalette\n", "</Session><CommandPalette\n");
      } else if (id === join(root, "src/components/OverviewPath.tsx")) {
        inject("useReplay, usePathScope");
        replace("const key = JSON.stringify([session, snapshot.active_profile_id, mode, routeKey]);",
          "const {key, onOverview} = usePathScope();");
        replace('key={`${key}:${visible}`} open={open && visible}',
          'key={`${key}:${onOverview}`} open={open && onOverview}');
        replace('const [{ target, result, error }, setCheck] = useState<Check>({ target: "default" });',
          "const [{ target, result, error }, setCheck, replay] = useReplay(open);");
        replace('<div className="path-controls">', '{replay}<div className="path-controls">');
        replace('<span>{description}</span>', '<span>{googleRegion && site + " · "}{description}</span>');
        replace('tr("系统代理和 TUN 均未开启")',
          '(locale === "en" ? "This instance is not managing the system proxy or TUN." : "当前实例未接管系统代理或 TUN。")');
        replace('heading: last ? labels[target] + " ·" : "",',
          'heading: replay ? (locale === "en" ? "Previous · " : "上次 · ") + labels[target] : last ? labels[target] + " ·" : "",');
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
    root, logLevel: "warn", plugins: layout === "A" ? [] : [variant(layout)],
    build: { outDir: join(root, "../../target/b5-compare", layout), emptyOutDir: false },
  });
  console.log("Built desktop variant", layout);
}
