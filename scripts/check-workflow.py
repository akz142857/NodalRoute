"""Validate shared instructions and generate portable Claude Code skill entry points."""
import argparse
from pathlib import Path
import re

import yaml

ROOT = Path(__file__).resolve().parents[1]


def check_links(source, text):
    for link in re.findall(r"\]\(([^)# ]+)(?:#[^)]*)?\)", text):
        if "://" not in link and not (source.parent / link).exists():
            raise ValueError(f"Broken reference in {source}: {link}")


def check(root, write=False):
    if (root / "CLAUDE.md").read_text(encoding="utf-8").strip() != "@AGENTS.md":
        raise ValueError("CLAUDE.md must import AGENTS.md")
    shared = root / ".agents/skills"
    claude = root / ".claude/skills"
    names = {p.parent.name for p in shared.glob("*/SKILL.md")}
    guide = (root / "AGENTS.md").read_text(encoding="utf-8")
    if not names or not guide.strip():
        raise ValueError("Missing project guidance or skills")
    check_links(root / "AGENTS.md", guide)
    if (root / "README.md").is_file():
        check_links(root / "README.md", (root / "README.md").read_text(encoding="utf-8"))
    for source in (root / "docs").rglob("*.md"):
        check_links(source, source.read_text(encoding="utf-8"))
    entries = {}
    for name in sorted(names):
        source = shared / name / "SKILL.md"
        text = source.read_text(encoding="utf-8")
        match = re.fullmatch(r"---\n(.+?)\n---\n(.+)", text, re.S)
        if not match or not match[2].strip():
            raise ValueError(f"Missing frontmatter or body in {source}")
        meta = yaml.safe_load(match[1])
        if (not re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", name) or len(name) > 64
                or not isinstance(meta, dict) or meta.get("name") != name
                or not isinstance(meta.get("description"), str)
                or not meta["description"].strip() or name not in guide):
            raise ValueError(f"Check name, description and AGENTS.md for {name}")
        check_links(source, text)
        # Plain files also work on Windows with core.symlinks=false.
        entry = claude / name / "SKILL.md"
        if entry.resolve() != entry.absolute():
            raise ValueError(f"Use a regular file for {entry}")
        entries[entry] = (f"---\n{match[1]}\n---\n\n"
                          f"从仓库根目录读取并遵循 [.agents/skills/{name}/SKILL.md]"
                          f"(../../../.agents/skills/{name}/SKILL.md) 中与本次请求相关的步骤。\n")
    extra = {p.parent.name for p in claude.glob("*/SKILL.md")} - names
    if extra:
        raise ValueError(f"Unmatched Claude skills: {sorted(extra)}")
    for entry, expected in entries.items():
        if write:
            entry.parent.mkdir(parents=True, exist_ok=True)
            entry.write_text(expected, encoding="utf-8")
        if not entry.is_file() or entry.read_text(encoding="utf-8") != expected:
            raise ValueError(f"Outdated {entry}. Run python3 scripts/check-workflow.py --write")
    print(f"Shared instructions and {len(names)} skill entries verified")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="refresh Claude entry points")
    check(ROOT, parser.parse_args().write)
