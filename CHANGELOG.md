# Changelog

All notable changes to this project are documented in this file.

## [0.1.0] - 2026-12-16

### Added

- Parsing of AddressSanitizer, LeakSanitizer and UndefinedBehaviorSanitizer
  text reports, including combined logs.
- Extraction of error kind, severity, access operation and size, address,
  thread, summary, context, top frame, allocation site and free site.
- Human-readable triage output, `--json` output, file input and stdin (`-`).
- Tests with concrete reports and edge cases, CI, tag-driven release workflow
  and MIT license.
