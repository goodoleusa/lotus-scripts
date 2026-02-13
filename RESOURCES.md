# Lua Scripts & Templates for Cyber Threat Intel & Monitoring

Resources for extending Lotus/Atropos with CTI and monitoring capabilities. Scripts marked **Lotus-compatible** use the Lotus API and run directly. Others require adaptation.

---

## Lua-Based Security Tooling (Portable / Inspirational)

### Nmap NSE (Nmap Scripting Engine)
- **Lua-based** – Largest collection of Lua security scripts in the wild
- **Repo**: https://github.com/nmap/nmap/tree/master/scripts
- **Vuln scripts**: `http-vuln-*`, `ssl-*`, `smb-vuln-*`, `ssh-auth-methods`, etc.
- **HTTP/CTI-relevant**: `http-headers`, `http-enum`, `http-malware-host`, `http-passwd`, `http-config-backup`
- **Note**: Uses different API (`nmap` table, `stdnse`, `shortport`); logic can be ported to Lotus format

### Wireshark Lua Dissectors
- **Lua-based** – Custom protocol/field dissection for packet analysis
- **Docs**: https://wiki.wireshark.org/Lua
- **Use case**: Custom protocol parsing; can inspire regex/pattern logic for response parsing

### ModSecurity Lua
- **Lua support** – Complex rule logic in ModSecurity
- **Docs**: https://github.com/SpiderLabs/ModSecurity/wiki/Reference-Manual#lua
- **Use case**: WAF-style pattern matching and blocking logic

---

## Threat Intel Feeds & Rule Formats (Adapt for Lotus)

| Resource | Format | Use Case |
|----------|--------|----------|
| **AlienVault OTX** | JSON/API | IoC feeds (IPs, domains, hashes, URLs) |
| **MISP** | JSON | STIX/OpenIOC export; indicator lists |
| **Abuse.ch** (URLhaus, etc.) | CSV/JSON | Malware URLs, C2 domains |
| **Sigma Rules** | YAML | Detection logic – translate conditions to Lua |
| **YARA** | Text rules | Pattern matching – use `Matcher:is_match()` with regex equivalents |
| **Snort/Suricata** | Rule syntax | Signature strings – extract regex/strings for body matching |

### Recommended CTI Sources to Feed IoC Lists
- **URLhaus** (abuse.ch): `https://urlhaus.abuse.ch/downloads/text/`
- **PhishTank**: Phishing URL feeds
- **AlienVault OTX Pulse Indicators**: API or CSV export
- **CISA Known Exploited Vulnerabilities**: CVE + product mapping

---

## Monitoring & Response Patterns

### Detection Patterns to Implement in Lotus
- **Sensitive data exposure**: API keys, tokens, JWT, AWS keys, private keys in responses
- **Error disclosure**: Stack traces, env vars, internal IPs in error messages
- **C2/beacon signatures**: Common callback patterns, timer-based behavior fingerprints
- **Suspicious headers**: Missing security headers, version disclosure, debug info
- **Anomaly baselines**: Unexpected status codes, size spikes, timing anomalies

### SIEM/Log Integration
Lotus JSON output can be piped to:
- **Elasticsearch/OpenSearch** – Index scan results
- **Splunk** – Parse `-o out.json` for dashboards
- **Grafana Loki** – Log-based alerting

---

## Lotus Script Templates in This Repo

| Directory | Purpose |
|-----------|---------|
| `cti/` | IoC detection, threat signature matching |
| `monitoring/` | Sensitive data exposure, header checks, response anomalies |

See individual script headers for usage and customization.
