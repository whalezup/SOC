# Building a One-Person SOC in the Age of AI

A practical guide to running a Security Operations Center of one for an internal network. This is about building a lean, AI-augmented detection and response capability that one human can actually operate without burning out.

---

## 1. Mindset and Scope

A one-person SOC is not a mini version of a corporate SOC with dozens of analysts. It is a fundamentally different operating model. Your goal is not 24/7 coverage with perfect visibility across every subnet. Your goal is to answer three questions with high confidence:

1. What is on my network?
2. What is normal behavior?
3. What is abnormal, and does it matter?

Everything else—threat hunting, compliance reporting, malware reverse engineering—is secondary until those three answers are reliable. A solo operator succeeds through **automation, ruthless prioritization, and knowing what to ignore**. AI helps most by handling the noise so you can focus on the signal.

### What to exclude from scope (at first)
- Cloud environments (AWS/Azure/GCP) unless they are trivial add-ons
- OT/ICS or industrial networks
- User endpoint EDR across hundreds of devices
- 24/7 on-call rotation
- Compliance auditing (SOC2, HIPAA, etc.)

Start with the internal network: servers, workstations, printers, IoT, network infrastructure, and the traffic between them. Expand only after the core loop is working.

---

## 2. Asset Inventory: You Cannot Detect What You Do Not Know

Before any tooling, build a living inventory. In a small network this can start as a spreadsheet or a simple markdown file. Include:

- **Hosts**: hostname, IP, MAC, OS, role (server/workstation/IoT), owner, patch level, last seen
- **Network devices**: switches, routers, access points, firewalls, management IPs, default credentials changed?
- **Services**: open ports, listening services, versions, purpose
- **Accounts**: local admin accounts, service accounts, privileged accounts, last password rotation
- **Software inventory**: applications installed on each host, versions where knowable

**AI assist**: Use an LLM to normalize messy scan output (Nmap XML, DHCP leases, ARP tables) into a consistent inventory format. Paste raw scan text and ask the model to extract structured fields (IP, MAC, hostname, OS guess, open ports). Review its output—do not blindly trust it.

Keep the inventory updated weekly. An out-of-date inventory is worse than no inventory because it creates false confidence.

---

## 3. Data Sources: Visibility Without Overload

A solo SOC drowns in logs if it collects everything. Collect minimally, but correctly.

### Recommended minimum sources

| Source | What it gives you | How to collect |
|--------|------------------|----------------|
| Network flow metadata (NetFlow/sFlow/IPFIX) | Who talked to whom, when, how much data | Mirror port or flow export from your switch/router/firewall |
| DNS logs | What domains are being resolved, by whom | Local DNS resolver (Pi-hole, AdGuard Home, or Windows DNS) logging queries |
| Firewall/proxy logs | Allowed and denied connections | Edge device or host-based firewall logs |
| Endpoint telemetry | Process execution, logins, file changes | Windows Event Log (Security, System, Sysmon) or Linux auditd |
| Authentication logs | Who logged in, from where, success/failure | Active Directory, RADIUS, SSH auth logs |

### What to avoid at first
- Full packet capture (PCAP): storage and analysis burden is too high for one person
- Every Windows event: too noisy; filter to Security and System plus Sysmon
- Cloud API logs unless you have cloud workloads

**AI assist**: LLMs are excellent at parsing unstructured logs. Feed a sample of your firewall or DNS logs to a model and ask it to identify the top 5 anomalies (rare destinations, unusual times, high-volume transfers). Verify its findings against your inventory before acting.

---

## 4. The Tool Stack: Open Source and Low Cost

You do not need a commercial SIEM. The following stack is free or low-cost, runs on modest hardware, and is maintainable by one person.

### Core components

**Security Onion** (or a manual equivalent): A Linux distribution that bundles Zeek (network analysis), Suricata (IDS), Wazuh (host detection), and the Elastic Stack. It is designed exactly for small teams and can be run on a single server with a network tap/mirror port.

**Alternative DIY stack** (if Security Onion is too heavy):
- **Zeek** or **Suricata** for network traffic analysis and alerting
- **Wazuh** or **OSSEC** for host-based detection and log collection
- **Elasticsearch + Kibana** (free/default distribution) or **Graylog** for log search and dashboards
- **TheHive** (free) for case management if you need formal incident tracking

**AI layer**: This is where the age of AI changes the economics. Use an LLM (via API or locally with Ollama/llama.cpp) for:
- Log summarization and anomaly explanation
- Drafting detection rules (Sigma, YARA, Suricata) from plain-language descriptions
- Triage: classifying alerts as likely benign, needs investigation, or critical
- Writing initial incident response drafts

Run models locally (Ollama with a 7B–14B model) for privacy and zero per-query cost, or use a cheap API tier for heavier reasoning.

### Hardware requirements for a single server
- 8–16 CPU cores
- 32–64 GB RAM
- 2–4 TB SSD (logs grow fast; plan retention of 30–90 days)
- One NIC on the management network, one NIC on a span/mirror port

---

## 5. Detection Engineering: Sigma Over Custom Code

Do not write custom detection code in Python or a proprietary SIEM language. Use **Sigma**, an open-source, vendor-neutral rule format. Sigma rules are human-readable, portable across tools, and supported by Wazuh, Elastic, Splunk, and many others.

### A starter rule set for a small network

Focus on these high-signal, low-noise detections:

1. **New admin account created** (Windows Event 4720)
2. **RDP or SSH from an unusual host** (authentication logs + inventory)
3. **Process spawned from a temp directory** (Sysmon Event ID 1)
4. **PowerShell with encoded command** (Sysmon + PowerShell logs)
5. **Lateral movement: SMB admin$ access** (Windows Event 5145 / Sysmon network connection)
6. **DNS query to newly registered or rare domain** (DNS logs + threat feed)
7. **Large outbound data transfer** (NetFlow + baseline)
8. **Disabled security service or deleted event logs** (tampering detection)

**AI assist**: Ask an LLM to write a Sigma rule from your description. Example prompt:

> Write a Sigma rule that detects PowerShell processes with encoded commands (EncodedCommand or -EncodedCommand) on Windows, using Sysmon Event ID 1 and PowerShell operational logs. Include a description, references, and a false-positive note about legitimate admin scripts.

Review, test, and tune every rule before enabling it in production. A rule that fires 50 times a day will train you to ignore it.

---

## 6. Triage: The AI-Augmented Workflow

This is the daily operating loop. As a solo operator, your scarcest resource is attention.

### Daily triage (15–30 minutes)

1. **Review overnight alerts**. Group them by source host and destination. Most will be repeat noise.
2. **Suppress known-good**. Add rules or filters for scanner traffic, backup jobs, monitoring tools, and your own admin activity.
3. **Investigate anomalies**. Pick the top 1–3 that look genuinely suspicious. Use your inventory to ask: does this host normally talk to this destination? Does this user normally run this process?
4. **Decide and document**. Benign → tune the rule and close. Suspicious → open a case. Critical → follow the IR playbook.

### AI triage helper

Build a simple prompt template you paste into your LLM:

```
Alert: [rule name] triggered on [host] at [time]
Source: [src IP] → Destination: [dst IP]
Raw log: [sanitized log lines]
Inventory context: [host role, owner, normal behavior]
Question: Is this likely benign, suspicious, or critical? What 3 questions should I ask next?
```

Have the model draft its reasoning, then you make the call. The model is an assistant, not the decision-maker.

---

## 7. Incident Response: Keep the Playbook Short

When something is confirmed malicious, you need a pre-written plan so you do not improvise under pressure. A one-page playbook beats a hundred-page binder.

### Minimal IR playbook

**Phase 1: Contain**
- Isolate the host from the network (disable switch port, remove from Wi-Fi, or host firewall block)
- Preserve evidence: take a memory dump and disk image if you have the skill; otherwise, snapshot the VM if virtualized
- Change compromised credentials

**Phase 2: Eradicate**
- Remove malware/persistence (or rebuild the host from known-good media)
- Patch the vulnerability that allowed entry
- Reset local admin passwords and rotate service account credentials

**Phase 3: Recover**
- Return host to the network after verification
- Monitor it closely for 48–72 hours

**Phase 4: Post-incident**
- Write a one-paragraph lessons-learned note
- Add or tune a detection rule so you catch this faster next time
- Update your inventory

**AI assist**: Use an LLM to draft your first playbook from this outline, then edit it to match your actual environment and skills. Do not let the model write steps you cannot execute.

---

## 8. Operating Rhythm

Consistency matters more than intensity for a solo SOC.

- **Daily (15–30 min)**: Triage alerts, tune noise, review new assets
- **Weekly (1 hour)**: Update inventory, review firewall deny logs, scan for new devices on the network, check backup integrity
- **Monthly (2–4 hours)**: Hunt one hypothesis (e.g., "Is anything talking to a newly registered domain?"), review false positives, patch detection rules, rotate privileged credentials
- **Quarterly**: Tabletop exercise (walk through a ransomware scenario on paper), review retention and storage, test backups

Schedule these as calendar events. If you skip them, the SOC decays silently.

---

## 9. Reference Architecture

```
[Internal Network]
     |
     | (span/mirror port)
     v
[SOC Server: Security Onion or DIY stack]
  ├── Network sensor (Zeek/Suricata) on mirror port
  ├── Log collector (Wazuh/Fluentbeat) on endpoints
  ├── SIEM (Elastic/Graylog) for search and dashboards
  └── LLM interface (Ollama local or API) for triage assistance

[Endpoints]
  ├── Sysmon (Windows) or auditd (Linux) → forward logs to collector
  ├── OS query or Wazuh agent → host telemetry
  └── Local firewall logs forwarded

[Management]
  └── You: daily triage via SIEM + LLM, weekly inventory review
```

### Cost estimate (first year)
- Hardware server: $1,200–$2,500 (one-time)
- Software: $0 (open source stack)
- LLM API: $0–$50/month (or $0 if running local models)
- Ongoing: electricity and your time

---

## 10. 30/60/90-Day Launch Plan

### Days 1–30: Visibility
- Deploy the SOC server on a mirror port
- Install log forwarders on critical servers
- Build the initial asset inventory
- Enable 5–10 high-signal detection rules
- Establish what "normal" looks like for your network

### Days 31–60: Tuning
- Suppress false positives from known-good activity
- Add detection for lateral movement and credential abuse
- Draft and test your one-page IR playbook
- Run your first mini tabletop exercise

### Days 61–90: Operations
- Establish the daily/weekly/monthly rhythm
- Add AI triage helper to your workflow
- Expand to workstations if capacity allows
- Document lessons learned and refine the playbook

---

## 11. Honest Limitations

A one-person SOC is not a replacement for a mature security program. You will miss things. You cannot cover every alert at 3 AM. You will not reverse-engineer novel malware. What you *can* do is build a capability that catches the majority of opportunistic attacks, slows down determined attackers, and gives you the visibility to know when you are out of your depth—and when to call in external help.

Know your limits. Have a retainer or a trusted external IR firm on standby before you need them.

---

## 12. Quick Reference: First Week Checklist

- [ ] Identify mirror port / span port on your switch
- [ ] Deploy SOC server (Security Onion or DIY stack)
- [ ] Install log agents on 3–5 critical servers
- [ ] Build initial asset inventory (spreadsheet or markdown)
- [ ] Enable 5 detection rules (start with admin creation and unusual auth)
- [ ] Set up LLM interface (Ollama local model or API key)
- [ ] Write one-page IR playbook
- [ ] Schedule daily triage block on your calendar

---

## 13. Tools of Choice: The Shortlist

If you buy or install nothing else today, start here. This is a single-path recommendation so you are not paralyzed by options; alternatives are noted where relevant.

| Layer | Tool of choice | Why | Alternative |
|-------|---------------|-----|-------------|
| SOC server OS | Security Onion (Standalone) | Bundles Zeek, Suricata, Wazuh, Elastic Stack, and Kibana in one installable image built for small teams. One box, one install. | Manual DIY stack: Ubuntu + Zeek/Suricata + Wazuh + Graylog |
| Hardware | Refurbished or new server: 8–16 CPU cores, 32–64 GB RAM, 2–4 TB SSD | Logs grow fast; SSD is non-negotiable for search performance. | Mini PC or used enterprise workstation if budget is tight |
| Network visibility | Managed switch with span/mirror port (or passive TAP) | Without this, your SOC server sees nothing. | Used enterprise switch on the secondary market ($50–$100) |
| Endpoint telemetry | Wazuh agent + Sysmon (Windows) or auditd (Linux) | Gives you process execution, logins, file changes, and network connections. | OSQuery if you prefer SQL-style endpoint queries |
| Log search & dashboards | Elasticsearch + Kibana (bundled with Security Onion) | Searchable, dashboards, alerting; retention you control. | Graylog if Elastic feels too heavy |
| Detection format | Sigma rules | Vendor-neutral, human-readable, portable across Wazuh/Elastic/Splunk. | Native Suricata or YARA rules for network/file-specific cases |
| AI & triage | Ollama with a local 7B–14B model (Llama 3.1, Qwen 2.5) | Zero per-query cost, data stays on your network, fast enough for log summarization and rule drafting. | Anthropic/OpenAI API with sanitized logs (strip hostnames, IPs, usernames first) |
| Asset inventory | Spreadsheet or markdown file + Nmap + LLM normalization | Living document you actually update; LLM turns messy scan output into clean rows. | NetBox or Ralph if you outgrow a spreadsheet |
| Case management | Markdown file or notes app | One person does not need a formal case system yet. | TheHive if you later need structured case tracking or handoffs |
| Forensics | VM snapshots + Autopsy (disk forensics) | Snapshots preserve state quickly; Autopsy is free and capable for basic disk analysis. | Velociraptor only if you need live remote endpoint forensics |

### What to avoid at first
- Commercial SIEMs (Splunk Enterprise, Elastic Cloud paid tiers, Sentinel): licensing cost and complexity outweigh benefits for one operator.
- Full packet capture (PCAP): storage and analysis burden is too high for one person.
- Cloud log pipelines unless you actually run cloud workloads.
- 24/7 staffing tools: you are one person; design around business hours plus on-call only if you genuinely need it.

---

## 14. Security Onion Installation Walkthrough

This is a high-level walkthrough for Security Onion 2.x. Exact menu text and version numbers change between releases; treat this as a framework and consult the official documentation at docs.securityonion.net for step-by-step screenshots.

### Before you begin
- One physical server or VM with two network interface cards (NICs).
- NIC 1: Management network (you will SSH into this and open Kibana in your browser).
- NIC 2: Monitoring network, connected to a span/mirror port or TAP on your switch.
- An Ethernet cable from NIC 2 to the mirror port. This port carries traffic only; it does not need an IP address.
- The Security Onion ISO downloaded from securityonion.net.
- A USB flash drive (8 GB or larger) and a tool to write the image (balenaEtcher, Rufus, or `dd` on Linux).

### Step 1: Write the ISO to USB and boot
1. Flash the Security Onion ISO to the USB drive.
2. Boot the server from the USB.
3. Select the install option. Security Onion will walk you through language, keyboard layout, and disk partitioning. Use the default "Use entire disk" unless you have specific partitioning needs.

### Step 2: Choose Standalone deployment
During installation, you will be asked for the deployment type. Choose **Standalone**. This runs all components (manager, search node, sensors) on one machine, which is exactly what a one-person SOC needs. Distributed deployments are for larger teams with multiple servers.

### Step 3: Configure network interfaces
The installer will ask you to assign roles to your NICs:
- Assign one NIC as the **management** interface (give it a static IP on your management network, e.g., `192.168.1.50`).
- Assign the other NIC as the **monitoring** interface (connected to the mirror port). This interface does not get an IP address; it listens passively.

### Step 4: Complete installation and reboot
1. Set the `socadmin` password (or your chosen admin account) when prompted.
2. Finish the installation, remove the USB, and reboot.
3. Log in at the console or via SSH using your admin credentials.

### Step 5: Run the initial setup
1. Open a terminal and run the setup wizard. In Security Onion 2.x this is commonly launched via the `soconf` setup utility or the first-boot setup menu, depending on the build.
2. Walk through the prompts: confirm your management and monitoring interfaces, set the timezone, and create any additional accounts you need.
3. The wizard will start the core services (Zeek, Suricata, Wazuh manager, Elasticsearch, Kibana, etc.). This may take several minutes the first time.

### Step 6: Update Security Onion
1. Run the Security Onion update packager to pull the latest rules and component versions:
   ```
   sudo soup
   ```
2. Reboot if prompted. `soup` handles updating Suricata rules, Zeek scripts, Wazuh rulesets, and the OS itself in one command.

### Step 7: Access the web interfaces
1. From a workstation on your management network, open a browser and go to `https://<management-IP>`.
2. Log in with your admin credentials.
3. You should see Kibana (for searching logs and building dashboards) and SOCman or the Security Onion console (for case and alert management, depending on version).

### Step 8: Connect your endpoints
1. On each critical server you want to monitor, install the Wazuh agent. Security Onion provides agent installation instructions and packages in the web interface or via `sudo so-allow` for Wazuh enrollment.
2. On Windows endpoints, install Sysmon and forward Windows Event Logs (Security, System, and Sysmon channels) to the Wazuh manager.
3. On Linux endpoints, install the Wazuh agent directly or configure auditd to send logs to the manager.
4. Verify agents appear in the Wazuh dashboard within Kibana or the Security Onion console.

### Step 9: Verify data flow
1. Generate some test traffic from a workstation (browse a website, run an Nmap scan against a non-production host).
2. Check Kibana for Zeek DNS/HTTP logs and Suricata alerts corresponding to that traffic.
3. Check Wazuh for agent check-ins and any OS-level events.
4. If you see nothing, verify the monitoring NIC is plugged into the correct mirror port and that the switch port mirror is actually forwarding traffic.

### Step 10: Initial tuning
1. Set index retention to 30–90 days in Kibana/Elasticsearch settings so your SSD does not fill up.
2. Create your first 5–10 Sigma rules (see Section 5) and enable them in Wazuh or the detection engine.
3. Add known-good traffic to your ignore lists: your own admin workstation, backup jobs, monitoring tools, and scanner traffic.
4. Bookmark the Kibana discover view and set it as your daily triage starting point.

### Ongoing maintenance
- Run `sudo soup` weekly to keep rules and components current.
- Review disk space monthly; expand retention only if you have headroom.
- Revisit the mirror port configuration if you add new switches or VLANs.

---

## 15. Querying Security Onion’s API: Example

Security Onion exposes a REST API that lets you pull alerts, events, and case data programmatically. This is useful for building your own triage scripts, dashboards, or—relevant to the next section—an MCP wrapper.

### Prerequisites
- You need API access enabled on your Security Onion server. In Security Onion 2.x, API access is managed through the Security Onion console (SOCman or the web UI depending on your build).
- You will need an API token or basic-auth credentials created in the Security Onion web interface.

### Example: fetching recent alerts with curl

```bash
# Replace with your Security Onion management IP and API token
SO_HOST="https://192.168.1.50"
SO_TOKEN="your-api-token-here"

# Get recent alerts from the last 24 hours
curl -sk -H "Authorization: Bearer $SO_TOKEN" \
  "$SO_HOST/api/soctopus/alerts?limit=50&timeframe=24h" | jq .
```

### Example: querying Wazuh manager API for agent status

```bash
curl -sk -u "wazuh-api-user:wazuh-api-password" \
  "https://192.168.1.50:55000/agents?status=active" | jq .
```

### Example: pulling Zeek DNS logs from Elasticsearch directly

Security Onion stores Zeek and Suricata data in Elasticsearch. If you have the Elastic credentials:

```bash
curl -sk -u "elastic:your-password" \
  "https://192.168.1.50:9200/zeek-dns-*/_search?size=10" \
  -H 'Content-Type: application/json' \
  -d '{
    "query": {
      "range": {
        "@timestamp": {
          "gte": "now-1h"
        }
      }
    },
    "sort": [
      { "@timestamp": { "order": "desc" } }
    ]
  }' | jq .
```

### What to build with this
For a solo SOC, the most valuable API calls are:
1. **List recent alerts** (to feed into your LLM triage helper)
2. **Get alert details** (source/destination IPs, rule triggered, timestamp)
3. **Agent health** (are your Wazuh agents still phoning home?)
4. **Search logs by IP or hostname** (during an investigation)

### Security notes
- Always use HTTPS (`-sk` skips certificate verification for self-signed certs in testing; in production, use proper TLS).
- Never hardcode tokens in scripts you might share. Use environment variables or a secrets file with restricted permissions.
- Sanitize any data before sending it to an external LLM API: strip hostnames, internal IP ranges, usernames, and domain names.

---

## 16. Sketch: MCP Wrapper Around Security Onion

Model Context Protocol (MCP) lets an AI assistant call tools you define. Security Onion is not an MCP server natively, but you can build a thin MCP server in Python that sits between your AI client (e.g., Claude Desktop, Cursor, or a custom agent) and Security Onion’s APIs.

Below is a conceptual sketch of what that wrapper looks like. It exposes four tools: `list_recent_alerts`, `get_alert_details`, `search_logs_by_ip`, and `check_agent_health`.

### Project structure

```
so-mcp-wrapper/
├── server.py          # MCP server entry point
├── config.py          # Security Onion host, token, TLS settings
├── so_client.py       # Thin client for Security Onion REST API
└── tools.py           # MCP tool definitions and handlers
```

### `server.py` — minimal MCP server using the MCP Python SDK

```python
from mcp.server import Server
from mcp.server.stdio import stdio_server
from mcp.types import Tool, TextContent
import asyncio
import json

from so_client import SecurityOnionClient
from tools import register_tools

app = Server("security-onion-mcp")
so_client = SecurityOnionClient(
    host="https://192.168.1.50",
    token="your-api-token",
    verify_ssl=False,  # set True in production with proper certs
)

# Register the four core tools
register_tools(app, so_client)

async def main():
    async with stdio_server() as (read_stream, write_stream):
        await app.run(
            read_stream,
            write_stream,
            app.create_initialization_options(),
        )

if __name__ == "__main__":
    asyncio.run(main())
```

### `so_client.py` — wraps Security Onion API calls

```python
import httpx
from typing import Any, Dict, List, Optional

class SecurityOnionClient:
    def __init__(self, host: str, token: str, verify_ssl: bool = False):
        self.host = host.rstrip("/")
        self.token = token
        self.verify_ssl = verify_ssl
        self._client = httpx.AsyncClient(verify=verify_ssl, timeout=30.0)

    async def list_alerts(self, limit: int = 50, timeframe: str = "24h") -> List[Dict[str, Any]]:
        url = f"{self.host}/api/soctopus/alerts"
        params = {"limit": limit, "timeframe": timeframe}
        headers = {"Authorization": f"Bearer {self.token}"}
        resp = await self._client.get(url, params=params, headers=headers)
        resp.raise_for_status()
        return resp.json().get("data", [])

    async def get_alert(self, alert_id: str) -> Dict[str, Any]:
        url = f"{self.host}/api/soctopus/alerts/{alert_id}"
        headers = {"Authorization": f"Bearer {self.token}"}
        resp = await self._client.get(url, headers=headers)
        resp.raise_for_status()
        return resp.json()

    async def search_logs(self, index: str, query: str, size: int = 10) -> List[Dict[str, Any]]:
        # Direct Elasticsearch query example
        url = f"{self.host}:9200/{index}/_search"
        resp = await self._client.post(url, json={"query": {"query_string": {"query": query}}, "size": size})
        resp.raise_for_status()
        hits = resp.json().get("hits", {}).get("hits", [])
        return [hit["_source"] for hit in hits]

    async def agent_health(self) -> List[Dict[str, Any]]:
        # Wazuh manager API endpoint for agent status
        url = f"{self.host}:55000/agents"
        # uses basic auth instead of bearer token for Wazuh API
        resp = await self._client.get(url, auth=("wazuh-user", "wazuh-pass"))
        resp.raise_for_status()
        return resp.json().get("data", {}).get("affected_items", [])

    async def close(self):
        await self._client.aclose()
```

### `tools.py` — MCP tool definitions

```python
from mcp.server import Server
from mcp.types import Tool, TextContent
from so_client import SecurityOnionClient
import json

def register_tools(app: Server, so_client: SecurityOnionClient):

    @app.list_tools()
    async def list_tools() -> list[Tool]:
        return [
            Tool(
                name="list_recent_alerts",
                description="List recent Security Onion alerts from the last N hours",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "limit": {"type": "integer", "default": 50, "description": "Max alerts to return"},
                        "timeframe": {"type": "string", "default": "24h", "description": "Lookback window (e.g., 24h, 7d)"},
                    },
                },
            ),
            Tool(
                name="get_alert_details",
                description="Get full details for a specific alert by ID",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "alert_id": {"type": "string", "description": "The alert ID to look up"},
                    },
                    "required": ["alert_id"],
                },
            ),
            Tool(
                name="search_logs_by_ip",
                description="Search Zeek/Suricata logs for a specific IP address",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "ip": {"type": "string", "description": "IP address to search for"},
                        "index": {"type": "string", "default": "zeek-*", "description": "Elasticsearch index pattern"},
                        "size": {"type": "integer", "default": 20},
                    },
                    "required": ["ip"],
                },
            ),
            Tool(
                name="check_agent_health",
                description="Check Wazuh agent health and connectivity status",
                inputSchema={
                    "type": "object",
                    "properties": {},
                },
            ),
        ]

    @app.call_tool()
    async def call_tool(name: str, arguments: dict) -> list[TextContent]:
        if name == "list_recent_alerts":
            alerts = await so_client.list_alerts(
                limit=arguments.get("limit", 50),
                timeframe=arguments.get("timeframe", "24h"),
            )
            # Sanitize before returning: strip sensitive fields if needed
            return [TextContent(type="text", text=json.dumps(alerts, indent=2))]

        elif name == "get_alert_details":
            alert = await so_client.get_alert(arguments["alert_id"])
            return [TextContent(type="text", text=json.dumps(alert, indent=2))]

        elif name == "search_logs_by_ip":
            ip = arguments["ip"]
            index = arguments.get("index", "zeek-*")
            # Build a query that searches common IP fields
            query = f"{ip}"
            results = await so_client.search_logs(index, query, size=arguments.get("size", 20))
            return [TextContent(type="text", text=json.dumps(results, indent=2))]

        elif name == "check_agent_health":
            agents = await so_client.agent_health()
            # Summarize: count active vs disconnected
            active = [a for a in agents if a.get("status") == "active"]
            disconnected = [a for a in agents if a.get("status") != "active"]
            summary = {
                "total": len(agents),
                "active": len(active),
                "disconnected": len(disconnected),
                "disconnected_agents": [a.get("name") for a in disconnected[:10]],
            }
            return [TextContent(type="text", text=json.dumps(summary, indent=2))]

        else:
            raise ValueError(f"Unknown tool: {name}")
```

### `config.py` — keep secrets out of code

```python
import os

SO_HOST = os.getenv("SO_HOST", "https://192.168.1.50")
SO_TOKEN = os.getenv("SO_TOKEN", "")
SO_VERIFY_SSL = os.getenv("SO_VERIFY_SSL", "false").lower() == "true"
WAZUH_USER = os.getenv("WAZUH_USER", "")
WAZUH_PASS = os.getenv("WAZUH_PASS", "")
```

### How to run it

```bash
# Install dependencies
pip install mcp httpx python-dotenv --break-system-packages

# Set environment variables
export SO_HOST="https://192.168.1.50"
export SO_TOKEN="your-token-here"

# Run the MCP server (stdio transport)
python server.py
```

### Connecting it to an AI client

In Claude Desktop, add this to your MCP configuration (`claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "security-onion": {
      "command": "python",
      "args": ["/path/to/so-mcp-wrapper/server.py"],
      "env": {
        "SO_HOST": "https://192.168.1.50",
        "SO_TOKEN": "your-token-here"
      }
    }
  }
}
```

### What this enables

Once connected, your AI assistant can ask things like:
- "What are the most recent alerts from the last hour?"
- "Give me details on alert SO-2024-00123"
- "Search for logs involving 192.168.1.99"
- "Are all my Wazuh agents healthy?"

The assistant never sees raw network traffic unless you explicitly fetch it, and you control exactly which API endpoints the wrapper exposes.

### Important caveats
- This is a sketch, not production code. Add error handling, rate limiting, and pagination before relying on it daily.
- Run the MCP server on the same machine as Security Onion or a trusted management host; do not expose it to the internet.
- If you use an external LLM (not local), sanitize alert and log data before it leaves your network. Strip internal hostnames, IP ranges, usernames, and domain names.
- Prefer local models (Ollama) for anything touching raw security data.

---

*This guide is intended for educational and defensive security purposes on networks you own or have explicit authorization to monitor. Always comply with applicable laws and organizational policies.*
