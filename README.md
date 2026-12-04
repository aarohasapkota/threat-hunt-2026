# Threat Hunt Program 2026

Built 2026-12-04 from a sweep of the 2026 threat landscape:
- Microsoft Patch Tuesday, January–November. December's release (2026-12-08) is not out yet.
- 327 additions to CISA's catalog of known exploited vulnerabilities (KEV).
- Vendor zero-day disclosures.
- Ransomware and state-backed group reporting.
- SEC 8-K breach filings.
- Software supply-chain attacks.
- Cloud, identity and AI attack research.

## Quick start: running a hunt with an AI agent
1. Clone this repo and open the folder in your AI coding tool.
2. Type **`/hunt`** (in Cline it's `/hunt.md`). In tools without slash commands, such as Codex or Aider, type **"start a hunt"**.
3. The first time, the agent asks up to 8 questions about your environment and saves the answers to `environment.local.md`, which is never committed.
4. It recommends the 3 hunts that matter most for your setup. Pick one.
5. It goes query by query. It adapts each query to your SIEM, and either you run it and reply with the results (or save them as a CSV in `results/`), or it runs the query itself if it has read-only access.
6. Progress saves to `results/<date>_<HuntID>.md` after every step. When the hunt is done, or the chat gets long, **open a new chat** and type `/hunt continue` or `/hunt` for the next one.

| Command | Does |
|---|---|
| `/hunt` | First run: environment setup, then recommends the next hunts |
| `/hunt H22` | Starts (or resumes) a specific hunt |
| `/hunt continue` | Resumes the unfinished hunt |
| `python3 tools/hunt.py status` | Shows hunts done and in progress (no AI needed) |

## What's here
| Path | What |
|---|---|
| `00_THREAT_CATALOG_2026.md` | **The extensive list.** Every 2026 attack, exploited CVE, campaign and company disclosure we found, each mapped to a hunt ID |
| `hunts/HNN_*.md` | **40 hunt hypotheses.** Each has 11 sections: hypothesis, intel, ATT&CK attack path for *our* environment, data sources, detailed look-fors, KQL/SPL queries, checklist, triage table, first response, detection follow-up, references |
| `hunts/INDEX.md` | One line per hunt with its preconditions. Use it to pick hunts without opening all 40 |
| `tools/hunt.py` | Prints just one section or one query of a hunt, and digests CSV exports. Saves AI tokens |
| `hunts/_TEMPLATE.md` | Template for writing new hunts |
| `navigator/threat_hunt_2026_layer.json` | ATT&CK Navigator layer with 181 techniques. The score is the number of hunts covering each technique. Load it at https://mitre-attack.github.io/attack-navigator/ via *Open Existing Layer → Upload from local* |
| `navigator/technique_coverage.md` | The same coverage as a table |
| `research/01–05` | Raw research with source URLs and a confidence tag per item |
| `tools/build_navigator_layer.py` | Rebuilds the layer after you add or edit hunts (`hunts/_techniques/HNN.json`) |

## Using it with AI coding agents
Any AI coding assistant (Cursor, Claude Code, Copilot, Codex, Gemini CLI, Windsurf, Cline, Aider and others) can plan, adapt, run, triage and write up these hunts. The rules live in [`AGENTS.md`](AGENTS.md), and the how-to and prompts are in [`docs/USING_WITH_AI_AGENTS.md`](docs/USING_WITH_AI_AGENTS.md). **On a small AI plan?** See [`docs/SAVING_TOKENS.md`](docs/SAVING_TOKENS.md). Describe your environment in `environment.local.md` (copy it from `environment.example.md`; it's gitignored).

## How to use it
1. **Scope out what doesn't apply.** Every hunt has a *Preconditions* row; for example, H03 only matters if you run PAN-OS with Captive Portal exposed. Mark the hunts that don't apply as N/A, then work through the rest.
2. **Pull the primary IOCs first** for the edge hunts H01–H07. The research reached most vendor reports (Volexity, Unit 42, Talos, Rapid7) only through secondary coverage, so the hunts are behaviour-based. Add the vendor IOCs to each hunt's section 6.
3. **Check field names.** Queries target Defender XDR / Sentinel (KQL) and Splunk. Table and field names are starting points; adjust them to your schema and log retention. Each checklist starts with a data-source availability check.
4. **Record outcomes.** Each checklist ends with one of three results: *Confirmed compromise / No evidence / Data gap*. Data gaps are findings too, so turn them into logging requests.
5. **Promote queries to detections** using section 10 of each hunt.

## Suggested run order
**Sprint 1 (this week): highest exploitation plus highest impact**
- H38 Ransomware pre-encryption staging (works whatever the entry point)
- The H01–H07 edge hunts that match your perimeter vendors
- H22 Device-code / OAuth phishing
- H23 SSO vishing and MFA enrollment
- H18 Teams help-desk impersonation, Quick Assist and remote-management tools
- H19 ClickFix and infostealers

**Sprint 2: identity, cloud and admin planes**
- H24 On-prem Active Directory
- H25 Hybrid identity and non-human identities
- H26 SaaS OAuth token theft
- H27 AWS credential abuse
- H28 Azure destructive attacks
- H29 Intune / MDM weaponization
- H17 BYOVD and EDR killers
- H16 Windows privilege-escalation zero-days

**Sprint 3: internet-facing servers**
- H08 SharePoint, H09 Exchange / ADFS, H10 vCenter / ESXi
- H11 Remote-support / ITSM / mail servers, H12 Business apps
- H14 Malicious documents, H15 NTLM hash leaks and relay

**Sprint 4: developer, AI and long-dwell actors**
- H31–H33 Supply chain
- H34–H35 AI infrastructure and agents
- H36 BEC
- H37 DPRK IT workers
- H39 China-nexus espionage, H40 Iran / Russia
- H13 Linux, H20 LOLBins / WSL, H21 macOS, H30 Kubernetes

## Hunt index
| ID | Hunt | Category | Priority | # ATT&CK techniques | Applies if… |
|---|---|---|---|---|---|
| [H01](hunts/H01_ivanti_connect_secure_epmm.md) | Ivanti Connect Secure (UTA0576 chain) and EPMM pre-auth RCE | Edge / perimeter | P1 | 15 | We run Ivanti Connect Secure (ICS) and/or Ivanti EPMM (MobileIron Core successor), or did at any point… |
| [H02](hunts/H02_fortinet_forticloud_sso_vpn_stockpile.md) | Fortinet FortiCloud SSO bypass, EMS, and pre-exploited FortiGate / brute-forced VPN access | Edge / perimeter | P1 | 16 | We run FortiGate/FortiOS (SSL-VPN or admin exposed), FortiManager/FortiAnalyzer, FortiClient EMS, or… |
| [H03](hunts/H03_palo_alto_panos_globalprotect.md) | Palo Alto PAN-OS CVE-2026-0300 (CL-STA-1132) and GlobalProtect CVE-2026-0257 (Qilin/Inc) | Edge / perimeter | P1 | 16 | We run PAN-OS firewalls with User-ID Authentication Portal / Captive Portal enabled on an… |
| [H04](hunts/H04_cisco_sdwan_fmc_ise.md) | Cisco SD-WAN rogue peers, SD-WAN Manager/FMC webshells, Interlock via FMC, ISE and ASA/FTD | Edge / perimeter | P1 | 16 | We run Cisco Catalyst SD-WAN (vManage/Manager, vSmart/Controller, vBond/Validator), Secure Firewall… |
| [H05](hunts/H05_citrix_netscaler_f5_bigip.md) | Citrix NetScaler (CitrixBleed 3, webshells, auth bypass) and F5 BIG-IP APM webshells | Edge / perimeter | P1 | 14 | We run NetScaler ADC/Gateway (VPN/ICA proxy/AAA vserver, SAML IdP) and/or F5 BIG-IP with APM (access… |
| [H06](hunts/H06_sonicwall_sma_sslvpn_akira_inc.md) | SonicWall SMA1000 / SonicOS SSL-VPN compromise (INC chain, custom malware, Akira entry, EnCase BYOVD) | Edge | P1 | 19 | We run SonicWall SMA1000 (6210/7210/8200v) and/or a SonicWall firewall with SSL-VPN (SonicOS) reachable… |
| [H07](hunts/H07_edge_pivot_covert_infrastructure.md) | Post-edge-compromise pivot and covert infrastructure (appliance pivots, SOHO/botnet VPN logins, tunnelers) | Edge | P1 | 22 | Any internet-facing VPN/firewall/management appliance (PAN-OS, Fortinet, Ivanti, Cisco, Citrix, SonicWall)… |
| [H08](hunts/H08_sharepoint_onprem_webshell_exploitation.md) | On-prem SharePoint Server exploitation: webshells, MachineKey theft, ransomware use | Server app | P1 | 16 | We run SharePoint Server 2016/2019/Subscription Edition on-premises (including hybrid). SharePoint Online… |
| [H09](hunts/H09_exchange_adfs_golden_saml.md) | On-prem Exchange Server and ADFS: OWA XSS, email-delivered RCE, token-signing certificate theft (Golden SAML) | Server app | P2 | 17 | We run Exchange Server on-premises (including hybrid management servers) and/or ADFS. If mail is fully… |
| [H10](hunts/H10_vmware_vcenter_esxi_ransomware.md) | VMware vCenter / ESXi compromise and the ransomware virtualization playbook | Server app | P1 | 18 | We run VMware vCenter and/or ESXi (or Aria Operations). The vCenter management interface and ESXi hosts… |
| [H11](hunts/H11_remote_support_itsm_mail_servers.md) | Remote-support, ITSM, management and mail servers | Server app | P1 | 15 | We run at least one of: BeyondTrust Remote Support / Privileged Remote Access, ConnectWise ScreenConnect,… |
| [H12](hunts/H12_business_applications.md) | Business applications: PeopleSoft, Oracle EBS, SAP, cPanel, REDCap, CMS and Java middleware | Server app | P1 | 16 | We run at least one of: PeopleSoft, Oracle E-Business Suite, SAP NetWeaver/ICM, cPanel/WHM hosting,… |
| [H13](hunts/H13_linux_servers.md) | Linux servers: SSHole, Copy Fail, GRIDTIDE, AUR rootkit and telnetd | Server/Linux | P2 | 16 | We run Linux servers or containers. SSHole needs Alpine/musl sshd without PAM and exposed SSH. Copy Fail… |
| [H14](hunts/H14_malicious_documents_sfb_chains.md) | Malicious documents and Windows security-feature-bypass phishing chains | Endpoint | P1 | 16 | Users open Office documents and attachments from email on Windows; Microsoft Defender XDR or Sysmon on… |
| [H15](hunts/H15_ntlm_hash_leakage_relay.md) | NTLM hash leakage and relay | Endpoint / Identity | P2 | 11 | Windows AD with NTLM not fully disabled (NTLM auditing available); Outlook/M365 Apps clients; outbound SMB… |
| [H16](hunts/H16_windows_lpe_zero_days_post_access.md) | Windows local privilege-escalation zero-days used after initial access | Endpoint | P1 | 8 | Windows 10/11 and Server 2012–2025 endpoints or servers where a low-privilege foothold is plausible… |
| [H17](hunts/H17_byovd_edr_killers.md) | BYOVD and EDR killers used to blind endpoint security before ransomware | Endpoint | P1 | 8 | Windows endpoints/servers with an EDR or AV agent; ability to see driver loads (Sysmon 6 or Defender… |
| [H18](hunts/H18_helpdesk_impersonation_teams_quick_assist_rmm.md) | Help-desk impersonation via Teams, Quick Assist and RMM abuse | Endpoint | P1 | 11 | Microsoft Teams with external access (federation) enabled, or guest/unmanaged-tenant chat allowed; Quick… |
| [H19](hunts/H19_clickfix_installfix_infostealers.md) | ClickFix, FileFix and InstallFix delivery of infostealers on Windows | Endpoint | P1 | 11 | Windows endpoints with browsers and users who can open the Run dialog (Win+R) or paste into… |
| [H20](hunts/H20_lolbins_wsl_abuse.md) | Living-off-the-land binaries and WSL abuse on Windows endpoints | Endpoint | P2 | 9 | Windows endpoints or servers with command-line process telemetry; whether… |
| [H21](hunts/H21_macos_intrusions.md) | macOS intrusions: Sapphire Sleet fake-Zoom chain, Axios npm payload and ClickFix stealers | Endpoint (macOS) | P2 | 16 | We have managed or unmanaged Macs (developers, executives, crypto/finance staff, recruiters). Telemetry… |
| [H22](hunts/H22_device_code_oauth_phishing.md) | Device-code, OAuth-consent and app-password phishing against Entra ID | Identity | P1 | 12 | Microsoft Entra ID / M365 tenant; device code flow not blocked by Conditional Access |
| [H23](hunts/H23_sso_vishing_mfa_enrollment.md) | SSO vishing and attacker MFA-device enrollment (ShinyHunters / SLSH style) | Identity | P1 | 15 | We use Okta and/or Entra ID for SSO, with a help desk that can reset passwords or MFA, and SaaS apps… |
| [H24](hunts/H24_onprem_ad_attacks.md) | On-prem Active Directory: Kerberos relay to AD CS, DC-facing CVEs, Kerberoasting, dMSA and DCSync | Identity | P1 | 15 | On-prem Active Directory with domain controllers, and AD CS (Enterprise CA with web enrollment / CES) for… |
| [H25](hunts/H25_hybrid_identity_nonhuman.md) | Hybrid identity and non-human identities: ADFS/Golden SAML, Entra Connect, service principals and ARTEX | Identity | P1 | 14 | Hybrid identity: ADFS farm and/or Entra Connect (or Cloud Sync) sync server; Azure subscriptions with… |
| [H26](hunts/H26_saas_oauth_token_theft_exfil.md) | Third-party SaaS integration / OAuth token theft and SaaS data exfiltration | Cloud / SaaS | P1 | 8 | We run Salesforce (or another CRM/SaaS holding customer data) and/or Google Workspace, or have… |
| [H27](hunts/H27_aws_credential_abuse.md) | AWS credential abuse: CI-stolen keys, cryptomining, LLMjacking, S3 theft and destruction | Cloud / SaaS | P1 | 12 | We have AWS accounts with IAM users or long-lived access keys, CI/CD (GitHub Actions etc.) holding AWS… |
| [H28](hunts/H28_azure_agentic_destructive_service_principals.md) | Azure destructive and agentic attacks via compromised service principals | Cloud / SaaS | P1 | 13 | We have Azure subscriptions with service principals / managed identities holding Contributor, Owner or… |
| [H29](hunts/H29_intune_mdm_admin_plane_weaponization.md) | Intune / MDM / admin-plane weaponization | Cloud / SaaS | P1 | 9 | We use Intune (or another MDM such as Workspace ONE/Jamf/Kandji) managing laptops, phones or servers;… |
| [H30](hunts/H30_kubernetes_container_attacks.md) | Kubernetes and container attacks | Cloud / SaaS | P2 | 9 | We run Kubernetes (EKS/AKS/GKE/self-managed) or Docker hosts. Ingress-nginx sections apply only if we run… |
| [H31](hunts/H31_cicd_github_actions_compromise.md) | CI/CD and GitHub Actions compromise (tag hijack, Pwn Request, cache poisoning, OIDC theft) | Supply chain | P1 | 13 | We use GitHub (Enterprise Cloud preferred for audit-log streaming) with GitHub Actions, and/or consume… |
| [H32](hunts/H32_malicious_npm_pypi_packages.md) | Malicious npm/PyPI packages executing on developer workstations and build hosts | Supply chain | P1 | 11 | Developers or build hosts use npm, pnpm, yarn, pip, uv or poetry against the public registries, on… |
| [H33](hunts/H33_malicious_ide_browser_extensions.md) | Malicious IDE and browser extensions (GlassWorm, Checkmarx, Nx Console, Chrome ownership transfers) | Supply chain | P2 | 11 | Developers use VS Code, Cursor, Windsurf, VSCodium or other VS Code forks (Open VSX is the default… |
| [H34](hunts/H34_exposed_self_hosted_ai_infra.md) | Exploitation of exposed self-hosted AI/ML infrastructure (Langflow, LiteLLM, n8n, Ray, Ollama, ComfyUI) | AI | P1 | 14 | We run, or any team might have spun up, self-hosted AI tooling (Langflow, LiteLLM proxy, n8n, Marimo, Ray,… |
| [H35](hunts/H35_ai_agents_mcp_coding_assistants.md) | AI agents, MCP servers and coding assistants as an attack path; AI-enabled malware; shadow AI | AI | P2 | 10 | Developers or staff use AI coding assistants (Claude Code, Cursor, Windsurf, Copilot, Cline), MCP servers… |
| [H36](hunts/H36_bec_direct_send_mailbox_takeover.md) | BEC, M365 Direct Send spoofing and mailbox takeover | Email | P1 | 10 | Exchange Online / M365 tenant. Any mail flow where our own domain is accepted from external IPs (MX points… |
| [H37](hunts/H37_dprk_it_workers_contagious_interview.md) | DPRK remote IT workers and Contagious Interview developer lures | Insider | P2 | 13 | We hire remote contractors or employees without in-person verification, OR we have developers who… |
| [H38](hunts/H38_ransomware_pre_encryption_staging.md) | Ransomware pre-encryption staging (the 2-24 hours before encryption) | Actor/Ransomware | P1 | 27 | Windows AD domain with file servers, hypervisors (ESXi/Hyper-V) and backups (Veeam or similar). Edge… |
| [H39](hunts/H39_china_nexus_cloud_c2_lotl.md) | China-nexus long-dwell espionage with cloud-service C2 and living-off-the-land | Actor/APT | P2 | 18 | Telecom, government, defense, medical/academic research or critical-infrastructure relevance (primary… |
| [H40](hunts/H40_iran_russia_destructive_muddywater.md) | Iran- and Russia-linked destructive operations and MuddyWater espionage | Actor/APT | P2 | 18 | Presence in sectors targeted (energy, water/utilities, healthcare/medtech, defense, electronics, airports,… |

## Confidence and caveats
- **CVE IDs and dates.** Non-Microsoft CVEs come from CISA's KEV feed (catalogVersion 2026.12.03). Microsoft CVEs come from Patch Tuesday coverage, where vendor counts conflict; October 2026 is the lowest-confidence month.
- **Actors and IOCs.** Most actor attribution and post-exploitation detail comes from secondary reporting. Items marked *(unverified)*, [S] or [U] must be confirmed before you act on them.
- **Validation done.** Every CVE ID and IP address in the hunts was cross-checked against the research files. None are invented. The only addresses not found in the research are placeholders: RFC 5737 example IPs that stand in for your own admin hosts, plus localhost.
- **Tradecraft from general knowledge.** Event IDs, log field names and query logic are standard hunting tradecraft, not 2026-specific intel. Validate them in your environment.
- **Known research gaps** (see `00_THREAT_CATALOG_2026.md` §F):
  - December Patch Tuesday.
  - The CISA STIX IOCs for Gunra and SafePay.
  - Primary vendor reports.
  - New AD CS ESC variants.
  - NetBird and Slack abuse.
