# Environment profile (example)

Copy this file to `environment.local.md`, which is gitignored, and fill it in. AI agents read it at the start of a session, so they adapt queries to *your* environment instead of guessing. Leave out anything you're not allowed to share with your AI tool.

## Security tooling
- SIEM / log platform: <!-- e.g. Microsoft Sentinel, Splunk ES, Elastic, Chronicle/SecOps, QRadar, Sumo -->
- Query language(s): <!-- KQL / SPL / ES|QL / YARA-L ... -->
- EDR / XDR: <!-- e.g. Defender for Endpoint, CrowdStrike, SentinelOne -->
- Email security: <!-- e.g. Defender for Office 365, Proofpoint, Mimecast -->
- How an agent can run queries: <!-- none (I paste results) / MCP server name / CLI (az, splunk REST, ...) -->
- Credentials the agent may use: <!-- must be read-only -->

## Data sources available (and retention)
| Source | Table / index / sourcetype | Retention |
|---|---|---|
| Endpoint process events | <!-- DeviceProcessEvents / index=edr ... --> | |
| Windows Security events | | |
| Entra ID / IdP sign-ins | | |
| Entra / IdP audit | | |
| M365 / Workspace audit | | |
| Email events | | |
| Firewall / VPN / proxy | | |
| DNS | | |
| Cloud control plane (CloudTrail / Azure Activity / GCP Audit) | | |
| Kubernetes audit | | |
| CI/CD and code platform audit | | |

## Field-name differences from the hunt queries
<!-- e.g. "our process table uses ProcessCommandLine, not CommandLine"; "user field is user_principal" -->

## Technology stack (decides which hunts apply)
- Identity: <!-- AD on-prem? Entra/Azure AD? Okta? ADFS? -->
- Productivity: <!-- M365 / Google Workspace; Teams / Slack -->
- Perimeter / VPN: <!-- Fortinet, Palo Alto, Cisco, Ivanti, Citrix, F5, SonicWall ... -->
- Server apps exposed to the internet: <!-- Exchange, SharePoint, vCenter, ITSM, file transfer ... -->
- Cloud: <!-- AWS / Azure / GCP -->
- Endpoints: <!-- Windows / macOS / Linux mix -->
- Dev: <!-- GitHub / GitLab / Azure DevOps; npm / PyPI usage; CI runners -->
- AI: <!-- self-hosted LLM tooling, agents, MCP servers in use -->

## Constraints
<!-- e.g. "do not query more than 30 days at once", "mask usernames in output", "agent may not access production tenant" -->
