# Microsoft Patch Tuesday 2026 - Month by Month

Compiled 2026-12-04 from web search snippets and fetched articles. Counts differ by outlet (Microsoft vs. third-party counting, Edge/Mariner/CVE-2023 inclusion), so ranges are given. CVSS and CISA KEV status are listed only where a source stated them; otherwise "not stated". Anything marked "unverified" came from one weak source or a conflicting source. Verify against MSRC Security Update Guide and the CISA KEV catalog before acting.

Definition used: "zero-day" = Microsoft's label (publicly disclosed and/or exploited). Exploited items are flagged separately.

Note on the December date: the second Tuesday of December 2026 is **2026-12-08** (not 12-09). It has not happened as of 2026-12-04. No coverage exists yet. Computerworld reported there is no non-security preview update in December 2026.

---

## January 2026 (2026-01-13)
- Total: 112-114 CVEs (BleepingComputer/CrowdStrike 114; CyberScoop/SecurityWeek 112; Tenable 113). Critical: 8 (6 RCE, 2 EoP) per BleepingComputer.

| CVE | Component | Type | Status | CVSS | KEV | Actor | Requirements |
|---|---|---|---|---|---|---|---|
| CVE-2026-20805 | Desktop Window Manager | Info disclosure (leaks remote ALPC port section address, user-mode memory) | Exploited | 5.5 | Yes per CISA-related coverage (not directly confirmed in fetched text; unverified) | None named (found by MSTIC/MSRC) | Local, low-priv; used to defeat ASLR as part of chain |
| CVE-2026-21265 | Windows Secure Boot | Security feature bypass (2011 certificate expiry) | Publicly disclosed | 6.4 | Not stated | n/a | Certs expire: KEK CA 2026-06-24, UEFI CA 2026-06-27, Windows Production PCA 2026-10-19 |
| CVE-2023-31096 | Agere Soft Modem driver (agrsm64.sys / agrsm.sys, third party) | EoP | Publicly disclosed | Not stated | Not stated | Researchers Zeze with TeamT5 | Local; Microsoft removed the vulnerable drivers |

Notable criticals: CVE-2026-20854 (LSASS RCE), CVE-2026-20822 (Graphics EoP), CVE-2026-20876 (VBS Enclave EoP), CVE-2026-20944 (Word RCE), CVE-2026-20952 / -20953 (Office RCE), CVE-2026-20955 / -20957 (Excel RCE).

**Out-of-band, January:** CVE-2026-21509, Microsoft Office OLE mitigation security feature bypass, actively exploited. Emergency fix announced 2026-01-27. Requires user to open a malicious Office file; Preview Pane not a vector. CISA KEV added it (due 2026-02-16). Actor: Zscaler and Ukraine CERT attributed to Russian APT Fancy Bear (Feb 3 update). Office 2021+ gets a service-side fix needing app restart; 2016/2019 need an installed update. CVSS not stated.

Sources:
- https://www.bleepingcomputer.com/news/microsoft/microsoft-january-2026-patch-tuesday-fixes-3-zero-days-114-flaws/
- https://www.crowdstrike.com/en-us/blog/patch-tuesday-analysis-january-2026/
- https://tenable.com/blog/microsofts-january-2026-patch-tuesday-addresses-113-cves-cve-2026-20805
- https://www.securityweek.com/microsoft-patches-exploited-windows-zero-day-111-other-vulnerabilities/
- https://www.helpnetsecurity.com/2026/01/27/microsoft-reveals-actively-exploited-office-zero-day-provides-emergency-fix-cve-2026-21509/

---

## February 2026 (2026-02-10)
- Total: 58-60 (BleepingComputer 58; CrowdStrike/Malwarebytes 59). Critical: 5 (3 EoP, 2 info disclosure). Six actively exploited zero-days, three also publicly disclosed. CyberScoop reports all six added to CISA KEV.

| CVE | Component | Type | Status | Credit / notes |
|---|---|---|---|---|
| CVE-2026-21510 | Windows Shell | Security feature bypass | Exploited + public | MSTIC, MSRC, Office PG, Google TIG; user must open malicious link/file (SmartScreen/Shell prompt bypass; mechanism unverified) |
| CVE-2026-21513 | MSHTML Framework | Security feature bypass | Exploited + public | MSTIC, MSRC, Office PG, Google TIG |
| CVE-2026-21514 | Microsoft Word | Security feature bypass | Exploited + public | MSTIC, MSRC, Office PG, Google TIG, anonymous; user opens malicious doc |
| CVE-2026-21519 | Desktop Window Manager | EoP | Exploited | MSTIC, MSRC; local |
| CVE-2026-21525 | Windows Remote Access Connection Manager (RasMan) | Denial of service (CVSS 6.2 per CyberScoop) | Exploited | ACROS Security / 0patch; sample found in public malware repository, usage unknown |
| CVE-2026-21533 | Windows Remote Desktop Services | EoP | Exploited | CrowdStrike Advanced Research Team; exploit adds new user to Administrators |

CVSS for others not stated. Threat actors: not named in fetched sources. Same-campaign link of 21510/21513/21514 not stated (likely related, unverified).

Notable criticals (all cloud, none classic on-prem): CVE-2026-24302 (Azure Arc EoP), CVE-2026-21522 and CVE-2026-23655 (ACI Confidential Containers EoP / info disclosure), CVE-2026-24300 (Azure Front Door EoP), CVE-2026-21532 (Azure Function info disclosure).

Sources:
- https://www.bleepingcomputer.com/news/microsoft/microsoft-february-2026-patch-tuesday-fixes-6-zero-days-58-flaws/
- https://crowdstrike.com/en-us/blog/patch-tuesday-analysis-february-2026
- https://www.malwarebytes.com/blog/news/2026/02/february-2026-patch-tuesday-includes-six-actively-exploited-zero-days
- https://cyberscoop.com/microsoft-patch-tuesday-february-2026/
- https://www.helpnetsecurity.com/2026/02/11/february-2026-patch-tuesday/

---

## March 2026 (2026-03-10)
- Total: 77-84 (BleepingComputer 79; Tenable 83 with 8 critical; PCWorld 84; Krebs 77+). Critical: 3 per BleepingComputer, 8 per Tenable (counts conflict).
- No exploited zero-days. Two publicly disclosed:

| CVE | Component | Type | Status | Notes |
|---|---|---|---|---|
| CVE-2026-21262 | SQL Server | EoP (grants sysadmin) | Public only | Erland Sommarskog |
| CVE-2026-26127 | .NET | DoS (out-of-bounds read) | Public only | Anonymous |

Notable criticals: CVE-2026-26110, CVE-2026-26113 (Office RCE via Preview Pane), CVE-2026-26144 (Excel info disclosure, zero-click exfil via Copilot Agent mode), CVE-2026-21536 (Devices Pricing Program RCE), CVE-2026-26125 (Payment Orchestrator EoP), CVE-2026-3381 (Mariner Compress::Raw::Zlib).

Sources:
- https://www.bleepingcomputer.com/news/microsoft/microsoft-march-2026-patch-tuesday-fixes-2-zero-days-79-flaws/
- https://www.tenable.com/blog/microsofts-march-2026-patch-tuesday-addresses-83-cves-cve-2026-21262-cve-2026-26127
- https://krebsonsecurity.com/2026/03/microsoft-patch-tuesday-march-2026-edition/
- https://blog.qualys.com/vulnerabilities-threat-research/2026/03/10/microsoft-patch-tuesday-march-2026-security-update-review

---

## April 2026 (2026-04-14)
- Total: 163-167 (Tenable 163; CrowdStrike 164; BleepingComputer 167). Critical: 8. Second-largest at the time.

| CVE | Component | Type | Status | CVSS | Notes |
|---|---|---|---|---|---|
| CVE-2026-32201 | SharePoint Server | Spoofing (improper input validation; unauthenticated, network) | Exploited | 6.5 | KEV status not stated in fetched text. CrowdStrike suspects link to "BlueHammer" exploit released 2026-04-02 (unconfirmed by Microsoft) |
| CVE-2026-33825 | Microsoft Defender | EoP to SYSTEM | Public only | Not stated | Fixed in Defender Antimalware Platform 4.18.26030.3011 (auto-updates). Credit: Zen Dodd, Yuanpei XU (HUST) / Diffract |

Notable criticals: CVE-2026-33826 (Active Directory RCE), CVE-2026-33824 (IKE extension RCE), CVE-2026-33827 (Windows TCP/IP RCE), CVE-2026-32157 (Remote Desktop Client RCE), CVE-2026-32190 (Office RCE), CVE-2026-33114 / -33115 (Word RCE, preview-pane class), CVE-2026-23666 (.NET Framework DoS).

Sources:
- https://www.bleepingcomputer.com/news/microsoft/microsoft-april-2026-patch-tuesday-fixes-167-flaws-2-zero-days/
- https://tenable.com/blog/microsofts-april-2026-patch-tuesday-addresses-163-cves-cve-2026-32201
- https://www.crowdstrike.com/content/crowdstrike-www/locale-sites/us/en-us/blog/patch-tuesday-analysis-april-2026.html
- https://www.malwarebytes.com/blog/news/2026/04/april-patch-tuesday-fixes-two-zero-days-including-one-under-active-attack

---

## May 2026 (2026-05-12)
- Total: 118-139 (Krebs 118+/16 critical; Qualys 137 with 30 critical; Help Net ~120). Critical count conflicts (9-30). **Zero zero-days**: Krebs says first Patch Tuesday in nearly two years with no exploited flaws and none publicly disclosed.

Notable criticals:
- CVE-2026-41089: Windows Netlogon stack buffer overflow, unauthenticated network, SYSTEM on domain controller (Server 2012+). Note: a Canadian Cyber Centre advisory says open-source reporting indicates it is exploited in the wild (post-release; exploitation detail unverified).
- CVE-2026-41096: Windows DNS client RCE.
- CVE-2026-41103: EoP, impersonate user with forged credentials bypassing Entra ID (exploitation more likely).
- CVE-2026-42898: Dynamics 365 on-premises RCE, CVSS 9.9.
- CVE-2026-40364: Word RCE. Four Word RCEs total per SC World.

**Out-of-band, May:** 2026-05-21, SharePoint Server 2016/2019/Subscription Edition CVE-2026-45659 (RCE, CVSS 8.8) inadvertently omitted from May updates. Later: added to CISA KEV on 2026-07-01 and used by "multiple ransomware groups" (no group named). Requires authenticated attacker with at least Site Member access; on-prem and hybrid affected, SharePoint Online not.

Sources:
- https://krebsonsecurity.com/2026/05/patch-tuesday-may-2026-edition/
- https://www.helpnetsecurity.com/2026/05/12/microsoft-may-2026-patch-tuesday/
- https://blog.qualys.com/vulnerabilities-threat-research/2026/05/12/microsoft-patch-tuesday-may-2026-security-update-review
- https://www.darkreading.com/application-security/patch-tuesday-microsoft-zero-day-sight
- https://cyber.gc.ca/en/alerts-advisories/microsoft-security-advisory-may-2026-monthly-rollup-av26-456
- https://systemforce.co.uk/blog/2026/08/29/sharepoint-cve-2026-45659-ransomware-actively-exploited/
- https://www.darkreading.com/vulnerabilities-threats/microsoft-issues-sharepoint-patch

---

## June 2026 (2026-06-09)
- Total: 200-206 (CrowdStrike 206; BleepingComputer 200). Critical: 32-39 (BleepingComputer 33; CrowdStrike 37). Then-record Patch Tuesday. BleepingComputer's headline moved 3 -> 5 -> 6 zero-days as updated; CrowdStrike (at publication) lists 3. Five public disclosures trace to researcher alias "Nightmare-Eclipse" (per Arctic Wolf), with CVE-2026-50507 attributed to Jonas Lykkegaard.

| CVE | Component | Type | Status | CVSS |
|---|---|---|---|---|
| CVE-2026-42897 | Exchange Server (OWA cross-site scripting / spoofing) | Spoofing | **Exploited** (Exchange Emergency Mitigation Service applied a workaround before the fix, per search summary) | Not stated |
| CVE-2026-45586 | Windows CTFMON | EoP ("GreenPlasma") | Public | 7.8 |
| CVE-2026-49160 | HTTP.sys | DoS ("HTTP/2 Bomb", Calif.io) | Public | 7.5 |
| CVE-2026-45585 | BitLocker | SFB ("YellowKey") | Public | Not stated |
| CVE-2026-50507 | BitLocker | SFB ("bitskrieg"), physical access | Public | 6.8 |
| CVE-2020-17103 | Cloud Files Mini Filter Driver | EoP ("Mini-Plasma"; originally P0 2020) | Public | Not stated |

Also reported: CVE-2026-41091 Defender EoP (Redmondmag; status/KEV unverified). KEV status for CVE-2026-42897 not confirmed. No actor named.

Notable criticals: CVE-2026-47288 (Kerberos KDC RCE), CVE-2026-45648 (AD DS RCE), CVE-2026-45657 (Kernel RCE), CVE-2026-47291 (HTTP.sys RCE), CVE-2026-44815 (DHCP Client RCE), CVE-2026-42987 (Windows Deployment Services RCE), CVE-2026-45641 / -47652 / -45607 (Hyper-V RCE), CVE-2026-44812 / -44803 (Win32K-GRFX RCE), CVE-2026-44810 (Crypto Services EoP), CVE-2026-33828 (Device Health Attestation EoP), CVE-2026-32193 (AKS RCE), CVE-2026-45476 (Linux MANA driver EoP), CVE-2026-45463 / -45474 / -45472 (Office RCE), CVE-2026-26142 (Nuance PowerScribe RCE).

Sources:
- https://www.bleepingcomputer.com/news/microsoft/microsoft-june-2026-patch-tuesday-fixes-6-zero-days-200-flaws/
- https://www.crowdstrike.com/en-us/blog/patch-tuesday-analysis-june-2026/
- https://krebsonsecurity.com/2026/06/a-record-breaking-patch-tuesday-for-june-2026/
- https://arcticwolf.com/resources/blog/microsoft-patch-tuesday-security-recap-june-2026-edition/
- https://blog.qualys.com/vulnerabilities-threat-research/2026/06/09/microsoft-and-adobe-patch-tuesday-june-2026-security-update-review
- https://redmondmag.com/articles/2026/06/09/microsoft-june-patch-tuesday-breaks-records.aspx

---

## July 2026 (2026-07-14)
- Total: 570-622 (Malwarebytes/Splashtop 622; Outpost24 621; TechRepublic 570). Critical: 59 (Malwarebytes); Petri says 63 (conflict). Record at the time. (A Lawton-IS preview blog mentions a wormable SPNEGO flaw and Kerberos RC4 enforcement; unverified.)

| CVE | Component | Type | Status | KEV | Notes |
|---|---|---|---|---|---|
| CVE-2026-56155 | Active Directory Federation Services | EoP | **Exploited** | Yes | Reportedly found by Microsoft while investigating attacks; CVSS not stated |
| CVE-2026-56164 | SharePoint Server | EoP (missing authentication check) | **Exploited** | Yes | CVSS not stated |
| CVE-2026-50661 | BitLocker | SFB, physical access | Public only | No | |

No actors named. Also noted: WSUS EoP CVE-2026-50444 (CVSS 8.8; unverified single source).

Sources:
- https://www.malwarebytes.com/blog/bugs/2026/07/july-2026-patch-tuesday-fixes-622-microsoft-cves-including-three-zero-days
- https://blog.qualys.com/vulnerability-threat-research/2026/07/14/microsoft-and-adobe-patch-tuesday-july-2026-security-update-review
- https://securityaffairs.com/195347/security/patch-tuesday-security-updates-for-july-2026-the-largest-update-ever-621-cves-in-one-month.html
- https://outpost24.com/blog/microsoft-patch-tuesday-july-2026/
- https://www.crowdstrike.com/en-us/blog/patch-tuesday-analysis-july-2026/
- https://isc.sans.edu/diary/Microsoft+Patch+Tuesday+July+2026+The+AI+Acopolypse+is+Here/33154/

---

## August 2026 (2026-08-11)
- Total: 398-421 (BleepingComputer 400; SecurityWeek 421; Ivanti 398 with 42 critical). Critical: 42 (37 RCE, 5 EoP).

| CVE | Component | Type | Status | Notes |
|---|---|---|---|---|
| CVE-2026-68820 | Ancillary Function Driver for WinSock (AFD.sys) | EoP to SYSTEM (use-after-free, race condition) | **Exploited** | Check Point ties it to **Lazarus** (North Korea), deploying new FudModule kernel rootkit in Operation Dream Job. Local, low-priv, no user interaction. CVSS not stated (exploit maturity "Unproven" per CVSS temporal). KEV not stated. |
| CVE-2026-62832 | Windows User Profile Service | EoP (link following, "LegacyHive", Nightmare Eclipse) | Public only | |
| CVE-2026-72971 | Container Isolation FS Filter Driver (unionfs.sys) | Tampering | Public only | Credit "yhw & txz" |

Notable criticals: Windows DNS Server RCE CVE-2026-62817, -62820, -65789, -62878 (62878 is an unauthenticated stack overflow; Outpost24 calls DNS wormable, BleepingComputer does not), CVE-2026-62911 (Exchange EoP; Outpost24 describes an auth bypass exposing all mailboxes, unverified), CVE-2026-62818 (AD CS RCE), CVE-2026-62823 (DHCP Server), CVE-2026-62819 (RRAS), CVE-2026-62889 (SSTP), CVE-2026-62815 (QUIC, unauthenticated), CVE-2026-62824 (RDP client), CVE-2026-65791 (iSCSI Target), CVE-2026-62893 (WDS TFTP), CVE-2026-62869 (Entra ID spoofing), CVE-2026-50481 (Azure AD EoP). Table truncated; list not exhaustive.

Sources:
- https://www.bleepingcomputer.com/news/microsoft/microsoft-august-2026-patch-tuesday-fixes-400-flaws-3-zero-days/
- https://helpnetsecurity.com/2026/08/12/august-2026-patch-tuesday-cve-2026-68820
- https://securityweek.com/august-2026-patch-tuesday-microsoft-fixes-421-cves-one-exploited-zero-day
- https://www.ivanti.com/blog/august-2026-patch-tuesday
- https://www.csoonline.com/article/4208185/patch-tuesday-august-2026-a-zero-day-winsock-driver-hole-under-exploit-and-a-maximum-severity-sap-vulnerability.html
- https://securityaffairs.com/?p=197048

---

## September 2026 (2026-09-08)
- Total: 964-974 (Tenable/Malwarebytes 964 with 104 critical; BleepingComputer 966; Ivanti/PCWorld 973; CrowdStrike 972 with 113 critical; SecurityWeek 974). Record at the time.

| CVE | Component | Type | Status | Notes |
|---|---|---|---|---|
| CVE-2026-81963 | Windows Update Stack | EoP to SYSTEM (link resolution + access control) | **Exploited** | Win11 and Server 2025; low-priv authenticated local; reported by MSTIC |
| CVE-2026-85880 | Windows ALPC | EoP to SYSTEM (heap overflow) | **Exploited** | Win10, Server 2012-2022; reported by Proofpoint |

CVSS, KEV, actors not stated.

Notable: CVE-2026-69730 (DNS; ZDI's Dustin Childs calls it successor to SigRed; one of ~20 wormable bugs, unauthenticated, no interaction), CVE-2026-69676 (Kerberos auth bypass leading to RCE on a DC, "Exploitation More Likely"), CVE-2026-55007 (Exchange RCE via malicious Visio attachment), CVE-2026-69414 "ShieldBreak" (Defender EoP; public PoC "ShieldCrash" reportedly bypasses the patch, in-the-wild status unverified), CVE-2026-80093 (Cloud Files Mini Filter EoP, race, details public).

Sources:
- https://www.helpnetsecurity.com/2026/09/09/september-2026-patch-tuesday/
- https://www.tenable.com/blog/microsofts-september-2026-patch-tuesday-addresses-964-cves-cve-2026-81963-cve-2026-85880
- https://crowdstrike.com/en-us/blog/patch-tuesday-analysis-september-2026
- https://bleepingcomputer.com/news/microsoft/microsoft-september-2026-patch-tuesday-fixes-966-flaws-2-zero-days
- https://blog.talosintelligence.com/microsoft-patch-tuesday-for-september-2026/
- https://isc.sans.edu/diary/September+2026+Microsoft+Patch+Tuesday/33320/
- https://www.malwarebytes.com/blog/news/2026/09/microsoft-fixes-record-964-flaws-including-2-exploited-zero-days

---

## October 2026 (2026-10-13)
- Total: 1,407-1,416 (TechRepublic 1,413; WindowsReport 1,411). Critical count not obtained. Sources conflict on zero-day count (ThreatDown says 5 with 2 exploited; others 3 with 1 exploited). Detail pages were mostly 403; this month is **lowest confidence**.

| CVE | Component | Type | Status | CVSS | KEV |
|---|---|---|---|---|---|
| CVE-2026-96951 | Windows Shell | Security feature bypass | **Exploited** | 8.8 | Yes, added 2026-10-13, due 2026-10-16 |
| CVE-2026-108398 | .NET Framework | Not stated | Public | Not stated | No |
| CVE-2026-92707 | MessagePack-CSharp | DoS | Public (zero-day label disputed) | Not stated | No |

CSO Online also references CVE-2026-21510 and CVE-2026-32202 (unverified; likely commentary on older bugs). No actor named. Reported WSUS EoPs: CVE-2026-81969, -83499, -105009 (unverified, from a patch-vendor blog). Exchange items CVE-2026-70571 / -70279 and an Exchange out-of-band advisory on 2026-10-02 for CVE-2026-96940 (CVSS 8.8, privilege escalation, mailbox read) come from low-quality blogs: **unverified**.

Sources:
- https://www.techrepublic.com/article/news-microsoft-october-2026-patch-tuesday/
- https://windowsreport.com/microsoft-october-2026-patch-tuesday-tackles-1411-flaws-including-3-zero-days/
- https://darkreading.com/vulnerabilities-threats/zero-days-microsoft-october-patch-tuesday
- https://www.csoonline.com/article/4234759/october-patch-tuesday-roundup-over-1400-microsoft-holes-to-be-plugged-including-three-zero-days.html
- https://redmondmag.com/articles/2026/10/13/microsoft-october-patch-tuesday-sets-another-record.aspx
- https://jetpatch.com/blog/patch-management/microsoft-october-2026-patch-tuesday/
- https://thecybersecguru.com/exploits/cve-2026-96940-microsoft-exchange-vulnerability/

---

## November 2026 (2026-11-10)
- Total: ~1,093-1,240 (CSO fetched 1,094 with 63 critical; Computerworld 1,240 with 64 critical; OPSWAT headline 1,095). Large inconsistency.

| CVE | Component | Type | Status | CVSS | KEV | Notes |
|---|---|---|---|---|---|---|
| CVE-2026-124194 | Outlook (M365 Apps, Office LTSC 2021/2024) | Spoofing, NTLMv2 hash disclosure to attacker-controlled location | **Exploited** | 6.5 | Yes (CISA confirmed per Senserva) | User must open malicious Office file; hash can be relayed or cracked offline. Credited to an Anthropic researcher using Claude. No actor named |

Notable criticals (CVSS 9.8): CVE-2026-119958 (Windows LDAP RCE, unauthenticated, DC/AD risk), CVE-2026-118207 (Exchange RCE, reachable by anyone who can email the org), CVE-2026-112967 (Xbox Live Networking Service RCE, adjacent), CVE-2026-119990 (Azure OpenAI EoP, cloud-patched). Non-Microsoft same week: Chromium CVE-2026-125350 exploited (KEV); SAP ICM2Shell CVE-2026-76964 / -89126 (CVSS 10).

Sources:
- https://www.csoonline.com/article/4247015/november-2026-patch-tuesday-63-critical-microsoft-fixes-plus-an-outlook-zero-day.html
- https://blog.qualys.com/vulnerabilities-threat-research/2026/11/10/microsoft-patch-tuesday-november-2026-security-update-review
- https://www.crowdstrike.com/en-us/blog/patch-tuesday-analysis-november-2026/
- https://cyberscoop.com/microsoft-patch-tuesday-november-2026/
- https://www.opswat.com/blog/microsoft-s-november-2026-patch-tuesday-one-flaw-in-1-095-scored-6-5-and-it-s-under-attack
- https://senserva.com/blog/daily-security-read-2026-11-13
- https://www.fortra.com/blog/november-2026-patch-tuesday-analysis

---

## December 2026 (2026-12-08)
Not yet released as of 2026-12-04. No data. Check MSRC after release.

---

## Zero-day tally (Microsoft-labelled, per sources above)
- Exploited: Jan 1 (+1 OOB CVE-2026-21509), Feb 6, Mar 0, Apr 1, May 0, Jun 1 (CVE-2026-42897), Jul 2, Aug 1, Sep 2, Oct 1, Nov 1 = 16 exploited in Patch Tuesday releases, plus 1 OOB exploited.
- Publicly disclosed only: Jan 2, Mar 2, Apr 1, Jun 5 (or 3 per CrowdStrike), Jul 1, Aug 2, Oct 2 (one disputed).

## Out-of-band summary
- 2026-01-27: Office CVE-2026-21509 (exploited, Fancy Bear per Zscaler/CERT-UA).
- 2026-05-21: SharePoint CVE-2026-45659 (RCE 8.8; later ransomware use, KEV 2026-07-01).
- Unverified: Exchange CVE-2026-96940 OOB advisory 2026-10-02. No WSUS emergency patch found for 2026.
