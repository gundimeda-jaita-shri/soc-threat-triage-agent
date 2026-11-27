# Security Policy

## Credential & Secret Management

- **Never commit `.env` files or API keys:** Ensure `.env` remains listed in `.gitignore`. Use `.env.example` as a template for local configuration.
- **Offline Fallback Mode:** If `GEMINI_API_KEY` is unset, the triage pipeline runs strictly locally without making outbound network requests.

## Safe Handling of Indicators of Compromise (IOCs)

- **Defanged Telemetry Support:** `src/ioc_extractor.py` parses defanged notation (`hxxp://`, `[.]`) so analysts can inspect malicious URLs, domains, and IPv4 addresses without accidental click-through execution.
- **No Active Detonation:** This system performs static lexical extraction, local ML inference, and structured LLM reasoning. It never downloads payloads, resolves external C2 domains, or executes analyzed artifacts.

## Reporting a Vulnerability

If you discover a security vulnerability in this repository (such as regex denial-of-service in IOC parsing, dependency vulnerabilities, or unintended secret exposure), please report it privately via GitHub Security Advisories rather than opening a public issue.