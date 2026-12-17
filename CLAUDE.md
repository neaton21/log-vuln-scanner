# Project notes for Claude

Learning / portfolio project: automated vulnerability + log scanner. Roadmap is in README.md.
Write code that is clear and explainable. The user is learning from it.

## Commands (Windows, from repo root)
- Tests: `.venv/Scripts/python.exe -m pytest -q`
- Run: `.venv/Scripts/scanner.exe scan-logs samples/auth.log --year 2026`
- Regenerate sample: `.venv/Scripts/python.exe tools/generate_sample_logs.py samples/auth.log`
  (if scenarios change, update the answer key in tests/test_end_to_end.py and README)

## Conventions
- Every scanner emits `scanner.models.Finding`. Don't invent parallel result types.
- Log input is untrusted: count and skip bad lines, never crash.
- Parsers register in `logs/parsers/__init__.py` `PARSERS`.
- No runtime dependencies so far (stdlib only). Ask before adding one.
- Sample/test IPs come from RFC 5737 ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24).
- Network scanning targets only localhost or the user's own lab VMs. Never arbitrary hosts.
