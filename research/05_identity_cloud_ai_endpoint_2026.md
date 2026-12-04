# 2026 Threat Landscape: Identity, Cloud, AI, Endpoint, Email/Collab (research as of 2026-12-04)

Method: web search snippets plus two page fetches (Microsoft device-code blog, CrowdStrike CNAME relay blog). Most items were NOT verified against primary advisories.
Legend: [V] = detail read on the vendor page; [S] = from search snippet/secondary source only; [U] = unverified/conflicting date or status; [HUNT-STD] = generic hunt telemetry supplied by analyst knowledge (not from the source), validate in your environment.
Many aggregator pages show crawl dates, not publication dates. Treat dates marked ~ as approximate.

---
## 1. Identity and Active Directory / Entra

### 1.1 OAuth device-code phishing at scale (EvilTokens PhaaS) - Feb-Apr 2026+
- Source: Microsoft Security Blog 2026-04-06 "AI-enabled device code phishing campaign" [V]; CSA notes Mar-May 2026; Huntress, Mimecast, Arctic Wolf [S].
- Kit "EvilTokens" appeared on Telegram ~mid-Feb 2026. Push Security: 37.5x rise in device-code pages by 2026-04-04 [S]. Huntress: campaign vs 344 orgs from 2026-03-02 [S]. Mimecast: 50,000+ campaigns since March [S].
- Technique: attacker generates device code dynamically when victim clicks (beats 15-min expiry), backend polls every 3-5 s, clipboard hijack of code, AI-personalised lures (RFP, invoice, e-sign, voicemail), redirects via Railway, Cloudflare workers.dev, Vercel, AWS Lambda, DigitalOcean. Post-compromise: Graph recon, device registration (PRT; Microsoft Authentication Broker client ID abused per CSA [S]), inbox rules, mail exfil.
- ATT&CK: T1528 (steal app access token), T1566.002, T1078.004, T1098.005 (device registration), T1114.003 (forwarding/inbox rules), T1550.001.
- Hunt:
  - Entra SigninLogs: authenticationProtocol = deviceCode, originalTransferMethod = deviceCodeFlow [S]; ErrorCode 50199 followed by 0 for same user within minutes [V]; correlate with URL click 2 min before to 7 min after [V].
  - AuditLogs: "Register device" by Device Registration Service shortly after deviceCode sign-in; CloudAppEvents Exchange New-InboxRule/Set-InboxRule/UpdateInboxRules (rule names of only special characters) [V]; MailItemsAccessed with UncommonForUser [V]; Graph mail reads by new OAuth app.
  - Network IOCs [V]: 162.220.232.0, 162.220.234.0 (Railway), 89.150.45.0, 185.81.113.0 (HZ Hosting); domains graph-microsoft[.]com, portal-azure[.]com, office365-login[.]com, office-verify[.]net; custom header X-Antibot-Token (64 hex) POST to /api/device/start/ or /start_/ and /state polling. IP lists were ".0" prefixes; confirm CIDR.
  - Response: revokeSignInSessions plus temporary account disable (access tokens live up to ~1h) [V]. Mitigation: Conditional Access block of device code flow.

### 1.2 Kerberos relay via DNS CNAME - CVE-2026-20929 (patched Jan 2026 Patch Tuesday) [V]
- Sources: CrowdStrike blog; Cymulate (Jan 2026) [S].
- CVSS 7.5. Attacker answers DNS with CNAME pointing to the target (e.g., CA01) plus A record to attacker IP; victim requests service ticket HTTP/CA01 and attacker relays to AD CS web enrollment (ESC8-style) to obtain a cert. Works with NTLM disabled.
- ATT&CK: T1557, T1649 (steal/forge auth certs), T1558.
- Hunt: DC 4769 (service ticket) for HTTP/<CA host> from unexpected clients; AD CS 4886/4887 (cert requested/issued) with requester machine/user not matching source IP; 4768 with PKINIT (certificate pre-auth) from new host/IP; DNS server logs/Sysmon 22 for responses containing CNAME to CA/DC hosts; unusual DNS dynamic-update or mDNS/LLMNR poisoning. CrowdStrike detection = anomalous certificate auth + unusual service-ticket request correlation [V]. Event IDs here are [HUNT-STD].
- Related [S/U]: HTTP Kerberos relay with multicast poisoning to AD CS Web Enrollment (reported ~Aug 2026); Synacktiv Black Hat Asia 2026 deck on authentication-reflection mitigations bypass (details not read).

### 1.3 Kerberos RC4 / NTLM hardening - CVE-2026-20833 [S]
- Microsoft moves DC default to AES-SHA1; RC4 blocked in phases; NTLM reduction plus IAKerb planned H2 2026. Hunt impact: 4768/4769 with TicketEncryptionType 0x17 (RC4) will start failing; use to find legacy dependencies and Kerberoasting (T1558.003).

### 1.4 dMSA / BadSuccessor (CVE-2025-53779) - no confirmed 2026 in-the-wild reports found [S]
- 2025 research (Akamai); patch removes instant path but dMSA credential-acquisition technique remains. Hunt (Akamai): repeated dMSA password retrieval in short window; user object newly linked to a dMSA (msDS-ManagedAccountPrecededByLink, msDS-DelegatedMSAState changes), 5136/5137 on msDS-DelegatedManagedServiceAccount objects; audit who has CreateChild on OUs. ATT&CK T1078.002, T1098.
- No 2026 AD CS ESC-specific advisory found in my searches (gap).

### 1.5 Entra Connect / sync
- SyncJacking (Semperis; hard-match takeover): Microsoft platform hardening enforcement expected from ~Mar 2026 [S]. Hunt: AuditLogs "Update user" with onPremisesImmutableId changes; sync account (Sync_*, ADSyncAdmin) sign-ins from non-Connect server IPs; 4624 on Connect server; DCSync-like 4662.
- Entra Connect Health API tenant metadata exposure: change 2026-07-23, fixed service-side 2026-11-19 (CSA note 2026-11-24) [S]. Metadata only.
- Mollema's 2025 sync-credential token-forging research (Black Hat 2025) is context, not 2026.
- CVE-2026-20965 Windows Admin Center Azure extension: accepted cross-tenant PoP tokens; fixed v0.70.00 on 2026-01-13 (Cymulate) [S].
- "CVE-2026-69836" Entra deserialization (2026-08-20) is from a weak source; likely not valid [U].

### 1.6 ShinyHunters-style vishing of SSO (Okta/Entra) - Jan 2026+
- Sources: Okta warning late Jan 2026, BleepingComputer, Mandiant clusters UNC6661/UNC6671/UNC6240 [S].
- Live voice call plus adaptive phishing kit proxying Okta/Entra login, real-time MFA relay, then enrol attacker device as MFA, pivot to SaaS (Salesforce, M365, Slack, Atlassian, etc.) for data theft/extortion. ATT&CK T1566.004, T1556.006, T1621, T1098.005, T1530.
- Hunt: Okta System Log user.mfa.factor.activate / device.enrollment.create / user.session.start from anonymizer ASNs followed by new-factor within minutes; policy.evaluate_sign_on; Entra AuditLogs "User registered security info" / "Register device" and sign-ins with new device + risky IP; help-desk password/MFA reset tickets correlating with inbound calls; mass SaaS export/API events afterward.

### 1.7 Storm-2372-style and OAuth app abuse
- Device code (1.1) is the dominant OAuth abuse. Hunt also: AuditLogs "Consent to application", "Add service principal credentials", "Add app role assignment"; Graph activity logs with new app reading mail/files.

---
## 2. Cloud

### 2.1 TeamPCP supply-chain-to-cloud campaign (Mar 2026+) [S]
- Trivy compromised ~2026-03-19 (malicious tag v0.69.4 per CSA), harvesting cloud/K8s/CI secrets; spread to Checkmarx KICS (Apr 22), LiteLLM on PyPI, Telnyx, elementary-data (Apr 24); Trend Micro counts 7+ waves. Wiz: stolen secrets used in AWS within hours. Mandiant reportedly: 1,000+ SaaS environments hit with infostealer [S]. FBI IC3 advisory 2026-07-02 (ic3.gov/CSA/2026/260702.pdf) not read.
- ATT&CK T1195.002, T1552.001/.004/.005, T1078.004, T1530, T1496.
- Hunt (CloudTrail): GetCallerIdentity, ListBuckets/ListSecrets/GetSecretValue/ListRoles bursts from a CI role or key from unusual IP; STS AssumeRole chain from CI OIDC role outside pipeline; CreateAccessKey, ImportKeyPair; GitHub audit: workflow tag/ref rewrites, new PATs. CI: check pinned Action versions/tag moves; outbound from runners to unknown hosts.
- "Miasma worm" (May 2026, 73 MS GitHub repos disabled) is single-source [U].

### 2.2 Exposed IAM keys, cryptojacking, speed
- AWS blog (late 2025, ongoing into 2026): compromised IAM creds -> EC2/ECS miners; ModifyInstanceAttribute (disableApiTermination) to block termination; new roles. Miners within ~10 min [S]. Qualys (2026-07-27): sub-10-minute cloud takeover with exposed keys [S]. Unit 42: automated GitHub key scanning [S]. Google Cloud Threat Horizons H1 2026: DPRK moving into cloud/K8s for crypto theft; software vuln exploitation overtaking credential abuse as initial vector [S]. NadMesh botnet claims 3,811 AWS keys (self-reported) [U].
- ATT&CK T1496, T1078.004, T1578, T1098.
- Hunt (CloudTrail): RunInstances/ CreateService (ECS) in unused regions, ModifyInstanceAttribute with disableApiTermination=true, CreateRole/AttachRolePolicy by user keys, GetCostAndUsage/ DescribeInstances recon, Lightsail/SageMaker/Bedrock InvokeModel spikes (LLMjacking), AWS GuardDuty CryptoCurrency:* findings.

### 2.3 Agentic cloud attacks - JADEPUFFER / Storm-3168 (Jun-Sep 2026) [S]
- Microsoft blog 2026-09-25: compromised service principals used to enumerate Azure resources and delete Storage accounts, incl. Azure Site Recovery storage; resource locks stopped some; Sysdig discovered (Jul 2026) calls it first agentic ransomware operation. ATT&CK T1485, T1490, T1078.004, T1526.
- Hunt (Azure Activity/Entra): ServicePrincipalSignInLogs from new IP; Microsoft.Storage/storageAccounts/delete, Microsoft.Resources/subscriptions/resourceGroups/delete, locks delete (Microsoft.Authorization/locks/delete), listKeys/regenerateKey bursts, rapid sequential ARM calls with machine-like cadence.

### 2.4 Cloud extortion/ransomware techniques
- Storm-0501 (Microsoft): cloud-native data theft + deletion, extortion via Teams from compromised accounts [S]. Datadog (Jun 2026): four Azure Blob ransomware methods incl. encryption scopes and deleting customer-managed key [S]. Bling Libra/ShinyHunters: S3 theft with S3 Browser/WinSCP [S]. Codefinger SSE-C re-encryption (late 2024/2025) still relevant.
- Hunt: CloudTrail PutObject with x-amz-server-side-encryption-customer-algorithm (SSE-C) at scale, PutBucketLifecycleConfiguration with short expiry, DeleteObject/ DeleteObjectVersion bursts, PutBucketVersioning suspended, KMS ScheduleKeyDeletion/DisableKey, DeleteBackupVault. Azure: encryptionScopes/write, Key Vault key delete/disable, Storage delete.

### 2.5 Kubernetes / container
- ingress-nginx: CVE-2026-1580, -24512, -24513, -24514 (Feb 2026; fixed 1.13.7/1.14.3); CVE-2026-4342 annotation config injection (Mar 2026; fixed 1.13.9/1.14.5/1.15.1) [S]. Singapore CSA alert AL-2026-012. Project retirement context applies. No confirmed in-the-wild exploitation found.
- runc CVE-2025-31133/-52565/-52881 (Nov 2025) container breakouts [S]; "NGINX Rift CVE-2026-42945", "nginx-poolslip CVE-2026-9256", kernel CVE-2026-31431 escape chain come from one weak third-party article [U]. No 2026 runc/containerd CVE found.
- Hunt (K8s audit): create/update ingress with nginx.ingress.kubernetes.io/*-snippet, auth-url, mirror-uid annotations; pods created with privileged/hostPID/hostPath; exec/attach into ingress controller pod; secrets get/list from ingress SA; ServiceAccount token use from outside cluster. Node: runc/containerd spawning shells, writes to /proc/self/exe, /proc/sys/kernel/core_pattern, mounts of /dev/console symlink.

---
## 3. AI-related threats

### 3.1 Langflow mass exploitation (2026)
- CVE-2026-33017 (CVSS 9.3) exploited within ~20 h of 2026-03-17 disclosure; CVE-2026-0768 (9.8) RCE exploited ~Sep 2026; CVE-2026-9198 added to CISA KEV 2026-08-05; also CVE-2026-0769, CVE-2026-5027, CVE-2025-3248. CSA says ~12th exploited Langflow flaw of 2026; VulnCheck 15,000+ successful attempts [S]. CSA: zero-day used to harvest AI and cloud credentials [S].
- ATT&CK T1190, T1552, T1059.
- Hunt: web logs to /api/v1/validate/code, /api/v1/build_public_tmp/*, custom component endpoints from external IPs; langflow process spawning sh/curl/wget/python -c; env-var/ .env reads; follow-on cloud API calls from the host's role (IMDS 169.254.169.254 access from the app container).

### 3.2 Exposed self-hosted AI infra
- ComfyUI: Censys Mar 2026, 1,000+ exposed instances, malicious nodes via ComfyUI Manager, XMRig/lolMiner, proxy botnet [S]. NadMesh Go botnet (Jul 2026) hunts ComfyUI, Ollama, n8n, Open WebUI, Langflow, Gradio via Shodan [S]. Ollama: CVE-2026-7482 "Bleeding Llama" CVSS 9.1 (details not read) [S/U]; CSA 2026-11-30: 54.8% of Rapid7-sampled exposed Ollama servers showed third-party use [S]; Sysdig Jun 2026: Ollama server used as reasoning engine of attacker framework [S].
- Hunt: inbound to 11434 (Ollama), 8188 (ComfyUI), 7860 (Gradio/Langflow), 5678 (n8n) from internet; ComfyUI custom_nodes directory writes; GPU/CPU spikes plus connections to mining pools; process lineage python -> sh -> curl.

### 3.3 MCP and agent frameworks
- 2026 MCP CVEs reported in aggregators [S/U]: LiteLLM CVE-2026-30623, Agent Zero CVE-2026-30624, Bisheng CVE-2026-33224, Windsurf CVE-2026-30615 (zero-click local code exec; patch status conflicting), aws-mcp-server CVE-2026-5058 (CVSS 9.8). CSA notes (Apr-May 2026): MCP STDIO design RCE class; OX Security: 150M+ downloads exposed across SDKs, ~200k instances. Tool poisoning/ WhatsApp exfil (Apr), GitHub MCP prompt-injection private-repo leak (May), mcp-remote command injection (Jul). Anthropic Git MCP server CVE-2025-68143/-68144/-68145 (late 2025).
- "Agentjacking" (CSA 2026-06-15): payload in Sentry events reaches coding agents via Sentry MCP [S].
- ATT&CK (no AI-specific IDs; use ATLAS: AML.T0051 prompt injection, AML.T0053 plugin compromise) plus T1059, T1567.
- Hunt: MCP server processes spawning shells; MCP config file changes (.mcp.json, mcp.json, ~/.cursor, ~/.claude); agent egress to new domains following reads of issues/tickets/error events; GitHub audit for agent-created PRs/gists; DLP on agent-sourced uploads.

### 3.4 AI coding assistant and agent supply chain
- Cline "Clinejection" (Feb 2026): prompt injection in GitHub issue title -> npm install from attacker commit -> Actions cache poisoning -> malicious cline@2.3.0 (installed OpenClaw) live ~8 h [S, Snyk].
- Claude Code CVE-2026-21852 (malicious ANTHROPIC_BASE_URL -> API key exfil), CVE-2025-59536 (SessionStart hook RCE), CVE-2025-54795; Copilot CVE-2025-53773; Cursor CVE-2025-54135/-54130 (CSA list; mostly 2025) [S]. No 2026-numbered Cursor/Copilot CVE confirmed.
- OpenClaw/ClawHub malicious skills: ClawHavoc 341 skills (Koi), Bitdefender ~17% of sampled skills malicious, Unit 42 Feb-May 2026 persistent evasive skills [S].
- Hunt: env var ANTHROPIC_BASE_URL/OPENAI_BASE_URL changes in repo configs; .claude/settings.json hooks, .cursor/rules, AGENTS.md changes in PRs; npm/pip installs launched by agent processes; new skills/extension installs; Sysmon 1/11 for writes to agent config dirs; unexpected child processes from IDE/agent binaries.

### 3.5 AI-enabled malware
- GTIG (Nov 2025, context): PROMPTFLUX (Gemini API hourly VBScript rewrite), PROMPTSTEAL/LAMEHUG (APT28; queries Qwen2.5-Coder via Hugging Face), PROMPTLOCK, QuietVault (uses on-host AI CLIs to hunt secrets), FRUITSHELL [S]. No 2026 GTIG follow-up retrieved (gap).
- Hunt: non-browser processes calling api.openai.com, generativelanguage.googleapis.com, api-inference.huggingface.co, api.anthropic.com; scripts (wscript/cscript/powershell) making HTTPS to LLM APIs (Sysmon 3, DNS 22); invocation of local AI CLIs by unusual parents. ATT&CK T1059, T1027, T1555.

### 3.6 Deepfake vishing / BEC; shadow AI
- M-Trends 2026 (Google): vishing ~23% of cloud-related incidents; AI voice clones of executives [S]. "40% of BEC use deepfakes" is vendor-blog claim [U]. FBI 2025 IC3: 22,000+ AI-related complaints, $893M+ (secondary citation) [U]. Gartner: ~half of CISOs hit by deepfake voice calls [S]. No credible primary data on shadow-AI leakage found (gap).
- Hunt: help-desk MFA/password reset events (Entra "Reset password", "Reset user password" and auth-method changes) after inbound calls; payment-detail change tickets; DLP/CASB for uploads to unsanctioned AI domains.

---
## 4. Endpoint

### 4.1 EDR killers / BYOVD (2026)
- ESET (Mar 2026): ~90 EDR killers; 54 use BYOVD across 35 vulnerable drivers; EDR-killer-as-a-service emerging [S].
- Named: GentleKiller (Gentlemen RaaS; in-house framework, signed flawed driver) [S]; NSecKrnl.sys (NSecsoft, CVE-2025-68947) used by Warlock and Reynolds (kills 30+ security processes), Qilin/Warlock per Talos Apr 2026 [S]; revoked EnCase forensic driver after SonicWall SSL VPN credential compromise (Huntress, early 2026) [S]. Pattern: install driver and confirm load, then run killer separately [S].
- ATT&CK T1562.001, T1068, T1543.003, T1014.
- Hunt: Sysmon 6 (driver loaded) with unsigned/known-vulnerable hashes (LOLDrivers list) or from user-writable paths; Windows 7045 / 4697 new kernel service (type 1) in temp/ProgramData; sc create type= kernel; Sysmon 1 for sc.exe/ fltmc; Microsoft-Windows-CodeIntegrity/Operational 3023/3033/3076 blocklist hits; Sysmon 5 / EDR sensor service stop; Defender tamper alerts; enable HVCI and Microsoft vulnerable driver blocklist, WDAC.

### 4.2 RMM abuse
- Huntress: RMM abuse +277% YoY (2025), ~quarter of incidents; Atera linked to ransomware in >50% of cases; RustDesk/Atera -> ransomware in 1-2 h [S]. Red Canary: four RMMs on one host; Cato: multi-RMM persistence. ScreenConnect delayed use (Feb click, July login) [S]. Sophos: RemSupp used when Quick Assist blocked [S]. NetBird specifically: no source found [gap].
- ATT&CK T1219, T1219.002 (v17+), T1105.
- Hunt: Sysmon 1/ 7045 for installers of ScreenConnect, AnyDesk, Atera, RustDesk, NetBird, MeshAgent, Splashtop, RemSupp from user dirs/ msiexec from URL; Sysmon 22/3 to non-corporate relay domains (e.g., *.screenconnect.com instance names, anydesk relay); multiple RMM products on one host; RMM install outside change window.

### 4.3 Teams + Quick Assist helpdesk impersonation (Microsoft 2026-03-16, 2026-09-02; Blumira 2026-06-05) [S]
- External tenant Teams chat/voice impersonating IT, email bombing, victim asked to launch Quick Assist or approve Teams "request control"; follow-on AnyDesk/ScreenConnect, Go backdoor (Zscaler), Black Basta/Chaos ransomware ties (Sophos/BleepingComputer). ATT&CK T1566.003, T1219, T1204, T1534.
- Hunt: Teams audit "ChatCreated"/ "MessageSent" with ExternalAccess/ participant from external tenant; Sysmon 1 QuickAssist.exe / quickassist (Store app) launches, 4688; network to remoteassistance.support.services.microsoft.com; mail-flood spike (hundreds of messages/min) before Teams contact; follow-on cmd/powershell/ net.exe discovery within 30-120 s.

### 4.4 Windows features/LOLBins
- Qilin ransomware runs Linux encryptors via WSL (Trend Micro; ~early 2026) [S]; SANS ISC (2026-02-11) WSL as LOLBin [S]. Malwarebytes (Jan 2026): RAT chain using forfiles, mshta, curl, tar, reg, expand [S]. Tengu ransomware LOLBins (SOC Prime Jun 2026) [S]. Windows Sandbox/App-V abuse: nothing found [gap].
- ATT&CK T1202, T1218.005, T1059, T1564.006 (VM/ run virtual instance).
- Hunt: wsl.exe, bash.exe, wslhost.exe, "dism /online /enable-feature /featurename:Microsoft-Windows-Subsystem-Linux|VirtualMachinePlatform", wsl --install, wsl --import; Linux ELF in %LOCALAPPDATA%\Packages\*\LocalState\rootfs; Sysmon 1 for mshta/forfiles /c with URL/ curl.exe download-to-tar; 4688 command lines.

### 4.5 macOS and Linux
- Microsoft (2026-05-06): ClickFix with fake macOS utilities, curl loader via Terminal since Feb 2026, delivers infostealers [S]. Kaspersky (Sep 2026): MacSync new layered chain with Swift stealer plus Objective-C backdoor [S/U date].
- Arch Linux AUR: 400+ orphaned packages hijacked from 2026-06-11; Rust infostealer; conditional eBPF rootkit when run as root (LinkPro-family) [S, The Hacker News]. LinkPro eBPF rootkit original Synacktiv ~Oct 2025.
- ATT&CK T1204.004 (ClickFix), T1553.001, T1555.001, T1014, T1195.
- Hunt: macOS: Terminal -> curl|sh/osascript with "do shell script ... with administrator privileges", Endpoint Security events for new LaunchAgents/Keychain access; Linux: bpf() syscall / bpftool prog list from non-standard processes, new eBPF programs attached to getdents/ sys_enter, auditd execve for makepkg/ PKGBUILD from AUR with curl, hidden PIDs (compare /proc vs ps).

---
## 5. Email and collaboration

- Direct Send abuse: Mimecast/Rapid7/Proofpoint/Talos/Abnormal reports (mostly mid/late 2025); KnowBe4 identified 29,785 Direct Send phishing emails in Jul-Aug 2026 (business-hours timing) [S]. Microsoft Q2 2026 email threat report (2026-07-23): BEC back to normal after April spike; an automated BEC campaign hit 67,000 users/42,000 orgs in <3 h [S]. ATT&CK T1566.001, T1672 (email spoofing, ATT&CK v18), T1656.
- Hunt: Exchange message trace / EmailEvents where SenderFromDomain is your own domain, connector empty, SPF fail/none, source IP external, to *.mail.protection.outlook.com; headers Received from unexpected hosts; RejectDirectSend setting (Set-OrganizationConfig -RejectDirectSend $true) as control.
- BEC post-compromise: inbox rules, MailItemsAccessed, forwarding (Set-Mailbox ForwardingSmtpAddress), new payment-detail thread hijack; Storm-0501 uses compromised accounts to message victims in Teams [S].
- Teams abuse: see 4.3. Slack: no 2026-specific finding retrieved [gap].

---
## Gaps / not found
AD CS new ESC variants 2026; Windows Sandbox/App-V abuse; NetBird abuse; Slack abuse; Unit 42/Mandiant 2026 cloud ransomware; Verizon DBIR 2026 data; primary details for Ollama CVE-2026-7482; PRT-specific 2026 research.

## Sources
- https://www.microsoft.com/en-us/security/blog/2026/04/06/ai-enabled-device-code-phishing-campaign/
- https://labs.cloudsecurityalliance.org/research/csa-research-note-oauth-device-code-phishing-surge-20260405/
- https://thehackernews.com/2026/03/device-code-phishing-hits-340-microsoft.html
- https://www.mimecast.com/threat-intelligence-hub/oauth-device-code-phishing-campaigns/
- https://www.huntress.com/blog/tradecraft-tuesday-device-code-phishing-explained
- https://www.crowdstrike.com/en-us/blog/detecting-kerberos-relay-attack-via-dns-cname-abuse/
- https://cymulate.com/blog/kerberos-authentication-relay-via-cname-abuse/
- https://www.synacktiv.com/sites/default/files/2026-05/bypassing_authentication_reflections_mitigations_for_system_shells.pdf
- https://www.akamai.com/blog/security-research/badsuccessor-is-dead-analyzing-badsuccessor-patch
- https://www.semperis.com/blog/syncjacking-azure-ad-account-takeover/
- https://labs.cloudsecurityalliance.org/wp-content/uploads/2026/11/CSA_research_note_entra_connect_health_tenant_exposure_20261124-csa-styled.pdf
- https://helpnetsecurity.com/2026/01/23/okta-vishing-adaptable-phishing-kits
- https://bleepingcomputer.com/news/security/okta-sso-accounts-targeted-in-vishing-based-data-theft-attacks/
- https://www.wiz.io/blog/tracking-teampcp-investigating-post-compromise-attacks-seen-in-the-wild
- https://www.sans.org/blog/when-security-scanner-became-weapon-inside-teampcp-supply-chain-campaign
- https://unit42.paloaltonetworks.com/teampcp-supply-chain-attacks/
- https://www.ic3.gov/CSA/2026/260702.pdf
- https://blog.qualys.com/product-tech/2026/07/27/the-sub-10-minute-cloud-takeover-how-exposed-iam-keys-misconfiguration-and-ai-are-rewriting-the-rules-of-cloud-breaches
- https://aws.amazon.com/blogs/security/cryptomining-campaign-targeting-amazon-ec2-and-amazon-ecs
- https://www.helpnetsecurity.com/2026/03/11/google-cloud-environments-cyber-threats-report/
- https://www.wiz.io/blog/cloud-threat-highlights-h1-2026
- https://microsoft.com/en-us/security/blog/2026/09/25/storm-3168-agentic-driven-cloud-attacks-using-compromised-service-principals
- https://bleepingcomputer.com/news/security/jadepuffer-agentic-ai-attacks-target-azure-destroy-cloud-resources
- https://securitylabs.datadoghq.com/articles/azure-blob-storage-ransomware-four-methods/
- https://www.darkreading.com/threat-intelligence/threat-group-bling-libra-extortion-cloud-attacks
- https://www.csa.gov.sg/alerts-and-advisories/alerts/al-2026-012/
- https://groups.google.com/g/kubernetes-security-discuss/c/iuFRvvKMMwg
- https://www.cncf.io/blog/2025/11/28/runc-container-breakout-vulnerabilities-a-technical-overview/
- https://darkreading.com/vulnerabilities-threats/critical-langflow-flaw-exploited-attacks-rise
- https://www.vulncheck.com/blog/pwning-the-ai-stack
- https://labs.cloudsecurityalliance.org/research/csa-research-note-langflow-sustained-exploitation-20260830-c/
- https://thehackernews.com/2026/04/over-1000-exposed-comfyui-instances.html
- https://blog.xlab.qianxin.com/nadmesh-botnet-analysis-a-product-grade-threat-for-the-ai-service-era-en/
- https://labs.cloudsecurityalliance.org/research/csa-research-note-exposed-ollama-third-party-occupation-2026/
- https://unit42.paloaltonetworks.com/openclaw-ai-supply-chain/
- https://labs.cloudsecurityalliance.org/research/csa-research-note-mcp-security-crisis-20260504/
- https://www.ox.security/mcp-supply-chain/
- https://snyk.io/blog/cline-supply-chain-attack-prompt-injection-github-actions
- https://labs.cloudsecurityalliance.org/research/csa-research-note-ai-coding-assistant-attack-surface-2026040/
- https://cloud.google.com/blog/products/identity-security/cloud-ciso-perspectives-recent-advances-in-how-threat-actors-use-ai-tools
- https://infosecurity-magazine.com/news/aienabled-malware-actively
- https://cloud.google.com/transform/how-to-stop-ai-voice-clones-from-bypassing-your-security-perimeter
- https://www.skadden.com/insights/publications/2026/07/the-rising-tide-of-ai-enabled-social-engineering-scams
- https://www.eset.com/us/about/newsroom/research/eset-research-deep-dive-edr-killers-ransomware/
- https://thehackernews.com/2026/04/qilin-and-warlock-ransomware-use.html
- https://www.huntress.com/blog/encase-byovd-edr-killer
- https://infosecurity-magazine.com/news/gentlekiller-gentlemen-ransomware
- https://www.sentinelone.com/blog/bring-your-own-vulnerable-driver-how-edr-killing-became-an-industry/
- https://www.huntress.com/blog/rmm-abuse-trusted-tools-untrusted-hands
- https://redcanary.com/threat-detection-report/trends/rmm-abuse/
- https://microsoft.com/en-us/security/blog/2026/09/02/impersonating-it-support-threat-actors-turn-remote-session-into-enterprise-wide-access
- https://microsoft.com/en-us/security/blog/2026/03/16/help-on-the-line-how-a-microsoft-teams-support-call-led-to-compromise
- https://www.bleepingcomputer.com/news/security/qilin-ransomware-abuses-wsl-to-run-linux-encryptors-in-windows/
- https://isc.sans.edu/diary/WSL+in+the+Malware+Ecosystem/32704
- https://www.malwarebytes.com/blog/news/2026/01/can-you-use-too-many-lolbins-to-drop-some-rats
- https://microsoft.com/en-us/security/blog/2026/05/06/clickfix-campaign-uses-fake-macos-utilities-lures-deliver-infostealers
- https://dev.to/etairos/over-400-arch-linux-aur-packages-hijacked-to-deploy-infostealer-and-ebpf-rootkit-2ji0
- https://microsoft.com/en-us/security/blog/2026/07/23/email-threat-landscape-q2-2026-trends-and-insights
- https://blog.knowbe4.com/direct-send-how-attackers-weaponize-your-infrastructure-against-you
- https://www.rapid7.com/blog/post/dr-microsoft-365-direct-send-abuse/
