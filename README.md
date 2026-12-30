# Agentic / AOF Threat Intelligence Feed (`ioc.waqasobeidy.com`)

Public companion repository for **[ioc.waqasobeidy.com](https://ioc.waqasobeidy.com)** — a free threat intelligence feed tracking Agentic Offensive Framework (ARTEX, PentAGI, CAIRN, HexStrike, CyberStrikeAI, etc.) Indicators of Compromise (IoCs).

Refreshed every **30 minutes** across **11 public and SOC-confirmed sources**, with GeoIP/ASN enrichment, documented confidence tiers, and automatic CDN/DNS/bogon filtering.

> **Report a false positive:** Open an issue using the [False Positive Report](.github/ISSUE_TEMPLATE/false-positive.md) template.

---

## Keyless / Public Endpoints (No Account Required)

| Surface | URL |
| --- | --- |
| Web dashboard | https://ioc.waqasobeidy.com |
| Native MISP feed | https://ioc.waqasobeidy.com/misp/manifest.json |
| High-confidence RSS | https://ioc.waqasobeidy.com/feed/high.xml |
| All indicators RSS | https://ioc.waqasobeidy.com/feed.xml |
| Exact IoC lookup (supports defanged input) | `https://ioc.waqasobeidy.com/api/v1/public/lookup?value=1[.]94[.]31[.]224` |
| Feed stats | https://ioc.waqasobeidy.com/api/v1/stats |
| Methodology & tier criteria | https://ioc.waqasobeidy.com/methodology |

---

## Free API Key & Integrations

Request a free API key via email magic-link on the **API** tab at [ioc.waqasobeidy.com/#api](https://ioc.waqasobeidy.com/#api) (`20 req/min`, `2,000 req/day`).

### Palo Alto / Fortinet External Dynamic List (EDL)

```text
https://ioc.waqasobeidy.com/api/v1/lists/high_ips.txt?format=edl_bare&api_key=YOUR_API_KEY
```

Optional filters: `&country=MY`, `&framework=ARTEX`, `&source=ThreatFox`.

### Suricata / Snort Rules

```bash
curl -fsS "https://ioc.waqasobeidy.com/api/v1/lists/high_ips.txt?format=suricata" \
  -H "X-API-Key: ${IOC_API_KEY}" -o /etc/suricata/rules/agentic_iocs.rules
```

Generates `alert ip` and `alert dns` rules with deterministic SIDs (`9000000-9899999`).

### STIX 2.1 / CSV

```bash
curl -fsS "https://ioc.waqasobeidy.com/api/v1/lists/high_ips.txt?format=stix2" \
  -H "X-API-Key: ${IOC_API_KEY}" -o agentic_iocs_stix2.json
```

### Microsoft Sentinel (KQL)

```kql
let agentic_ips = _GetWatchlist('agentic_iocs') | project IP;
CommonSecurityLog
| where TimeGenerated > ago(24h)
| where SourceIP in (agentic_ips) or DestinationIP in (agentic_ips)
| project TimeGenerated, SourceIP, DestinationIP, DeviceAction, Activity
```

### Splunk (SPL)

```spl
| inputlookup agentic_iocs.csv
| fields ip_only
| rename ip_only AS src_ip
| join type=inner src_ip [search index=firewall earliest=-24h]
```

### MCP Server for AI Agents (`/mcp`)

Stateless Streamable HTTP endpoint (`https://ioc.waqasobeidy.com/mcp`, requires `X-API-Key`).
Read-only tools: `lookup_ioc`, `get_feed_stats`, `search_iocs`.

```json
{
  "mcpServers": {
    "ioc-waqasobeidy": {
      "url": "https://ioc.waqasobeidy.com/mcp",
      "headers": { "X-API-Key": "ioc_your_key" }
    }
  }
}
```

---

## Confidence Tier Criteria

Full breakdown and live collector health at [ioc.waqasobeidy.com/methodology](https://ioc.waqasobeidy.com/methodology).

- **`high`** (`high_ips`, MISP `to_ids=true`): SOC manual confirmed (exempt from staleness decay), Wiz Research CSV, URLhaus `url_status = online`, ThreatFox `confidence_level >= 75`, or `ip_only` cross-promotion across sibling records.
- **`medium`** (MISP `to_ids=false`): ThreatFox `50-74` (`<50` dropped), URLhaus non-`online`, curated passive feeds (Daily-Hunt, offensive-ai-intel, ThreatDefence, ARTEX_IOC_FEED, Stop-Artex-Against, ThreatBook), or decayed `high`.
- **`low_unverified`**: C2IntelFeeds unverified or decayed `medium`.

Official Cloudflare, Fastly, and AWS CloudFront CDN edge CIDRs plus major public DNS resolvers are excluded automatically; RFC1918/bogon IPs are dropped.

---

## Upstream Sources & Attribution

- [ThreatFox](https://threatfox.abuse.ch) & [URLhaus](https://urlhaus.abuse.ch) (abuse.ch)
- [Wiz Research](https://github.com/wiz-sec-public/wiz-research-iocs)
- [ThreatBook](https://threatbook.io)
- [ThreatDefence](https://github.com/ThreatDefence/agentic-attack-detections)
- [ARTEX_IOC_FEED](https://github.com/Defensive-Networks/ARTEX_IOC_FEED)
- [Stop-Artex-Against](https://github.com/JoasASantos/Stop-Artex-Against)
- [offensive-ai-intel](https://github.com/fareedfauzi/offensive-ai-intel)
- [Daily-Hunt](https://github.com/TheRavenFile/Daily-Hunt)
- [C2IntelFeeds](https://github.com/drb-ra/C2IntelFeeds)
- IP geolocation by [DB-IP](https://db-ip.com)
