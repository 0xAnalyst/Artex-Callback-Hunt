# ARTEX-Hunt

Domains, blocklists and hunting queries for callback and infrastructure hosts linked to **ARTEX**, the open-source agentic attack framework, and to campaigns that used it.

Last reviewed: 31 December 2026 · 38 indicators

## Read this before you block anything

The list has two tiers. They are not interchangeable.

| Tier | Count | What it is | What to do |
| --- | --- | --- | --- |
| **block** | 12 | Operator and framework hosts, associated malware C2, and exact callback hostnames from reported incidents | Block everywhere. Investigate every hit. |
| **hunt** | 26 | Shared services such as `webhook.site`, `dnslog.cn`, `ngrok` and `nip.io`, plus one LLM API reseller | Hunt first. Consider blocking from servers once you know your baseline. |

**Hunt-tier domains are mostly legitimate services.** Developers and authorised pentesters use them daily. A hit is a lead, not a verdict, and blocking them across user networks will break things.

Indicators age. Check hits against your own telemetry before you act on them.

## Block

| File | Use with |
| --- | --- |
| [`blocklists/block.txt`](blocklists/block.txt) | Firewalls, proxies, anything that takes one hostname per line |
| [`blocklists/block.rpz`](blocklists/block.rpz) | BIND, Unbound, Knot and other RPZ-capable resolvers |
| [`blocklists/block.adguard.txt`](blocklists/block.adguard.txt) | AdGuard Home |
| `blocklists/shared-services.*` | The hunt tier in the same formats, for **server segments only** |

Plain text cannot say whether subdomains are included. Check the `match` column in the CSV, or use the RPZ or AdGuard file, which already handle it.

## Hunt

| Platform | File |
| --- | --- |
| Microsoft Defender XDR: network and DNS | [`hunting/kql/defender_network_dns.kql`](hunting/kql/defender_network_dns.kql) |
| Microsoft Defender XDR: command lines | [`hunting/kql/defender_command_line.kql`](hunting/kql/defender_command_line.kql) |
| Microsoft Sentinel: ASIM DNS | [`hunting/kql/sentinel_asim_dns.kql`](hunting/kql/sentinel_asim_dns.kql) |
| CrowdStrike Falcon: LogScale | [`hunting/falcon/artex_dns.logscale`](hunting/falcon/artex_dns.logscale) |
| Splunk: Network Resolution data model | [`hunting/splunk/artex_dns.spl`](hunting/splunk/artex_dns.spl) |
| Sigma: DNS, Windows DNS, proxy | [`hunting/sigma/`](hunting/sigma) |
| Suricata: DNS and TLS SNI, alert only | [`hunting/suricata/artex.rules`](hunting/suricata/artex.rules) |

The Suricata rules load in 7.0.3 and were tested against generated DNS traffic; the TLS rules were only load-tested. The Sigma rules convert cleanly to Splunk. The KQL, SPL and LogScale queries have not been run in a live tenant, so try them on a short time range first.

### Triage a hunt-tier hit

A hit matters more when:

- the source is a server, especially a web or database server
- the process is `curl`, PowerShell or a shell started by a web or database process
- command output is being posted out, or scripts are being pulled in
- one host contacts many different `webhook.site` URLs. [Google reported 491 in a single intrusion](https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks)
- there is no approved penetration test or developer who can explain it

## Indicators

Defanged here. Use [`data/artex_domains.csv`](data/artex_domains.csv) or [`.json`](data/artex_domains.json) for tooling.

| Host | Tier | Category | Association | Source |
| --- | --- | --- | --- | --- |
| `*.godliketrenchan[.]com` | block | Operator infrastructure | Confirmed use | [ThreatMon](https://threatmon.io/inside-an-exposed-artex-workspace/) |
| `u6ud2s[.]dnslog[.]cn` | block | OAST / DNS | Reported ARTEX IOC | [SentinelOne](https://www.sentinelone.com/blog/artex-unmasked-the-rise-of-ai-powered-artex-in-cybercrime-espionage/) |
| `t4u64s[.]dnslog[.]cn` | block | Historical callback | Community reported | [Cypho](https://cypho.io/blogs/artex-ai-pentest-agents-in-the-wild) |
| `b19b4c30946b[.]dnslog[.]cn` | block | Historical callback | Community reported | [Etugen](https://etugen.io/blog/artex-autonomous-swarm-financial-igaming/) |
| `artxdiag20261106artx[.]3vd1og[.]dnslog[.]cn` | block | Historical callback | Community reported | [Eye Security](https://labs.eye.security/how-we-defended-against-an-ai-driven-attack/) |
| `dcd1bvs47are03v1sp1gbospgwt6w9wa8[.]oast[.]pro` | block | Historical callback | Community reported | [Etugen](https://etugen.io/blog/artex-autonomous-swarm-financial-igaming/) |
| `plains-roof-anybody-seasons[.]trycloudflare[.]com` | block | Historical callback | Community reported | [Dosu](https://dosu.dev/security/incident-2026-11-02) |
| `*.artex[.]lol` | block | Framework infrastructure | Reported ARTEX IOC | [Proofpoint](https://www.proofpoint.com/us/blog/threat-insight/security-brief-emerging-threats-artex-signatures-available-community) |
| `staging[.]artex[.]lol` | block | Framework infrastructure | Community reported | [Eye Security](https://labs.eye.security/how-we-defended-against-an-ai-driven-attack/) |
| `nginxmysql[.]com` | block | Associated malware C2 | Campaign-associated | [CrowdStrike](https://www.crowdstrike.com/en-us/blog/vapor-panda-uses-artex-to-scale-global-campaign/) |
| `sqlserver-sqlite[.]com` | block | Associated malware C2 | Campaign-associated | [CrowdStrike](https://www.crowdstrike.com/en-us/blog/vapor-panda-uses-artex-to-scale-global-campaign/) |
| `www[.]ddduuuppp[.]com` | block | Associated malware C2 | Campaign-associated | [CrowdStrike](https://www.crowdstrike.com/en-us/blog/vapor-panda-uses-artex-to-scale-global-campaign/) |
| `*.webhook[.]site` | hunt | Webhook collector | Confirmed use | [Google GTIG](https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks) |
| `*.dnslog[.]cn` | hunt | OAST / DNS | Confirmed use | [Arctic Wolf](https://arcticwolf.com/resources/blog/agentic-intrusions-in-the-wild/) |
| `*.oast[.]online` | hunt | OAST / DNS | Reported suspicious | [Arctic Wolf](https://arcticwolf.com/resources/blog/agentic-intrusions-in-the-wild/) |
| `*.oast[.]pro` | hunt | OAST / DNS | Community reported | [CipherCortex](https://github.com/CipherCortex/artex-iocs) |
| `*.trycloudflare[.]com` | hunt | Tunnel | Community reported | [CipherCortex](https://github.com/CipherCortex/artex-iocs) |
| `*.ceye[.]io` | hunt | OAST / collection | Hunting only | Threat Brief detection rules |
| `*.interact[.]sh` | hunt | OAST / collection | Hunting only | Threat Brief detection rules |
| `*.oast[.]fun` | hunt | OAST / collection | Hunting only | Threat Brief detection rules |
| `*.oast[.]live` | hunt | OAST / collection | Hunting only | Threat Brief detection rules |
| `*.oast[.]site` | hunt | OAST / collection | Hunting only | Threat Brief detection rules |
| `*.oast[.]me` | hunt | OAST / collection | Reported ARTEX IOC | [Eye Security](https://labs.eye.security/how-we-defended-against-an-ai-driven-attack/) |
| `*.oastify[.]com` | hunt | OAST / collection | Hunting only | Threat Brief detection rules |
| `*.burpcollaborator[.]net` | hunt | OAST / collection | Hunting only | Threat Brief detection rules |
| `*.requestrepo[.]com` | hunt | OAST / collection | Hunting only | Threat Brief detection rules |
| `*.requestcatcher[.]com` | hunt | OAST / collection | Hunting only | Threat Brief detection rules |
| `*.pipedream[.]net` | hunt | OAST / collection | Hunting only | Threat Brief detection rules |
| `*.pinggy-free[.]link` | hunt | Tunnel | Hunting only | Analyst watchlist |
| `*.pinggy[.]io` | hunt | Tunnel | Hunting only | Analyst watchlist |
| `*.ngrok[.]io` | hunt | Tunnel | Hunting only | Analyst watchlist |
| `*.ngrok-free[.]app` | hunt | Tunnel | Hunting only | Analyst watchlist |
| `*.ngrok-free[.]dev` | hunt | Tunnel | Hunting only | Analyst watchlist |
| `*.loca[.]lt` | hunt | Tunnel | Hunting only | Analyst watchlist |
| `*.serveo[.]net` | hunt | Tunnel | Hunting only | Analyst watchlist |
| `*.nip[.]io` | hunt | Dynamic DNS | Community reported | [CipherCortex](https://github.com/CipherCortex/artex-iocs) |
| `*.sslip[.]io` | hunt | Dynamic DNS | Community reported | [CipherCortex](https://github.com/CipherCortex/artex-iocs) |
| `*.xcai[.]pro` | hunt | LLM API reseller | Campaign-associated | [FBI FLASH](https://www.ic3.gov/csa/2026/261113.pdf) |

`*.` means the domain and all its subdomains. Entries without it match that exact hostname only.

## Update the list

Edit `data/artex_domains.csv`, then run:

```
python3 tools/build.py
```

This regenerates every blocklist, rule and query. Give each new row the next unused `id`, because Suricata SIDs are derived from it. Never reuse an old one.

Pull requests and false-positive reports are welcome. Please include a public source for any new indicator.

## Credits

Indicators come from public reporting by Google, CrowdStrike, Arctic Wolf, Eye Security, ThreatMon, ThreatDefence, Proofpoint, SentinelOne, Hunt.io, Cypho, Etugen, Dosu, BGD e-GOV CIRT and the FBI, and from the [CipherCortex](https://github.com/CipherCortex/artex-iocs) community feed.
