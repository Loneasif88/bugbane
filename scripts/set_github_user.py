"""Replace YOUR_USERNAME with your GitHub username in all docs/config:  python scripts/set_github_user.py octocat"""
import pathlib, sys
if len(sys.argv) != 2:
    sys.exit("usage: python scripts/set_github_user.py <github-username>")
root, n = pathlib.Path(__file__).resolve().parents[1], 0
for p in root.rglob("*"):
    if p.is_file() and p.suffix in {".md", ".toml", ".yml", ".yaml", ".py"} and ".git" not in p.parts and p.name != "set_github_user.py":
        s = p.read_text(encoding="utf-8")
        if "YOUR_USERNAME" in s:
            p.write_text(s.replace("YOUR_USERNAME", sys.argv[1]), encoding="utf-8"); n += 1
print(f"Updated {n} files.")
