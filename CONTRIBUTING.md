# Contributing to Bugbane

Thanks for helping make code safer! Good first contributions: new detection rules, fewer false positives,
support for another language, UI polish, docs.

## Setup
    git clone https://github.com/Loneasif88/bugbane && cd bugbane
    python -m unittest discover -s tests -v        # run tests
    python -m bugbane.web                          # run the UI (edit bugbane/ui/index.html and refresh)

No dependencies to install.

## Add a detection rule
Rules live in `bugbane/scanner.py` in the `RULES` list:

    R("ID001", "Category", "HIGH", "Short title",
      r"""regex that matches ONE line""",
      {"py", "js"},                       # languages ("*" = every text file)
      "How to fix it.")

1. Pick a category from the checklist (`CHECKLIST` / `EXTRA`) and a severity (CRITICAL/HIGH/MEDIUM/LOW/INFO).
2. Add a vulnerable line to `examples/vulnerable_demo/` and an assertion in `tests/test_scanner.py`.
3. Check it does not fire on safe code (false positives hurt trust more than missed findings).

## Pull requests
Keep them focused, add tests, and describe what the rule catches and why it matters.
