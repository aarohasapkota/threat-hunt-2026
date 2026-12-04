# H28 — Azure destructive and agentic attacks via compromised service principals (JADEPUFFER / Storm-3168, Storm-0501)

| Field | Value |
|---|---|
| Hunt ID | H28 |
| Category | Cloud / SaaS |
| Priority | **P1** |
| Intel basis | JADEPUFFER / Storm-3168 agentic-AI attacks with compromised service principals deleting Storage accounts and Azure Site Recovery storage (Microsoft 2026-09-25; Sysdig discovery Jul 2026; Jun-Sep 2026; resource locks stopped some deletions); Storm-0501 cloud-native exfil + deletion + Teams extortion (Microsoft) [S]; Datadog Jun 2026 four Azure Blob ransomware methods incl. encryption scopes and customer-managed key deletion [S]; ARTEX agentic framework (Microsoft 2026-11-05: GitHub secret scraping from Aug 2026, service-principal sign-ins from 2026-10-28, Key Vault exfil in 5 minutes). Refs: `research/05 §2.3, §2.4`, `research/03 §3 (ARTEX)`, see also H25 |
| Intel confidence | Medium: Microsoft blog primary for Storm-3168 and ARTEX; Storm-0501 and Datadog items marked [S]; "first agentic ransomware operation" is Sysdig's claim |
| Preconditions | We have Azure subscriptions with service principals / managed identities holding Contributor, Owner or Storage roles, and Azure Activity + Entra service principal sign-in logs ingested. Skip if no Azure |
| Time window | 2026-06-01 → today (JADEPUFFER activity from June); ARTEX-specific 2026-08-01 → today |

## 1. Hypothesis
An adversary (JADEPUFFER/Storm-3168-style agentic tooling, Storm-0501 or ARTEX) holds a service principal secret or certificate for our Azure tenant, taken from public GitHub, a CI system or a compromised workload, and is enumerating subscriptions then exfiltrating Key Vault and Storage data and deleting storage accounts, recovery vaults and resource locks, which would be visible as service-principal sign-ins from a new IP followed by machine-cadence ARM calls and destructive operations in `AzureActivity`.

## 2. Threat intel summary
- **JADEPUFFER / Storm-3168 (Microsoft 2026-09-25):** compromised service principals used to enumerate Azure resources and delete Storage accounts, including Azure Site Recovery storage. Resource locks stopped some deletions. Sysdig first saw it in Jul 2026 and calls it the first agentic ransomware operation; ATT&CK mapping T1485, T1490, T1078.004, T1526.
- **Machine cadence:** rapid sequential ARM calls, failed-then-retried calls with correct API versions (ARTEX per Microsoft), suggesting an LLM-driven agent iterating on errors.
- **ARTEX (Microsoft 2026-11-05):** scrapes public GitHub for secrets from Aug 2026, service-principal sign-ins to Entra from 2026-10-28, Key Vault exfiltration within 5 minutes. IPs `199.19.77[.]84` and `199.19.77[.]18` (Tor), `65.87.223[.]26`, `157.22.126[.]128`. Microsoft tracks "Storm-0940" with ARTEX in research/03; confirm the actor linkage against the primary page.
- **Storm-0501:** cloud-native data theft then deletion, extortion over Teams from compromised accounts [S].
- **Azure Blob ransomware (Datadog Jun 2026) [S]:** four methods including encryption scopes with attacker keys and deletion of the customer-managed key; also mass delete and copy-to-attacker-account.
- Lock deletion (`Microsoft.Authorization/locks/delete`) and `listKeys`/`regenerateKey` bursts are the research-listed pivots.

## 3. Expected attack path (ATT&CK)
| Step | Tactic | Technique (ID) | What the attacker would do in OUR environment |
|---|---|---|---|
| 1 | Credential Access | T1552.001 Credentials In Files / T1552.004 Private Keys | Scrape public GitHub or CI logs for a service principal client secret/cert |
| 2 | Initial Access | T1078.004 Cloud Accounts | Sign in as the service principal (client_credentials) from a Tor/VPS IP |
| 3 | Discovery | T1526 Cloud Service Discovery, T1580 Cloud Infrastructure Discovery | List subscriptions, resource groups, storage accounts, vaults, recovery vaults, locks, role assignments |
| 4 | Credential Access | T1555.006 Cloud Secrets Management Stores | Read Key Vault secrets/keys/certificates; `listKeys` on storage accounts |
| 5 | Collection / Exfiltration | T1530 Data from Cloud Storage Object, T1537 Transfer Data to Cloud Account | Copy blobs to an attacker storage account (AzCopy/SAS), snapshot disks and export |
| 6 | Defense Evasion | T1562 Impair Defenses | Delete resource locks, diagnostic settings, Defender plans, alert rules |
| 7 | Impact | T1486 Data Encrypted for Impact | Blob encryption scope with attacker key / delete CMK in Key Vault |
| 8 | Impact | T1490 Inhibit System Recovery, T1485 Data Destruction | Delete storage accounts, Recovery Services vaults/ASR storage, backups, resource groups |
| 9 | Impact | T1657 Financial Theft (extortion) | Teams message or email demand from compromised accounts (Storm-0501) |

## 4. Data sources required
| Source | Table / log | Needed for steps |
|---|---|---|
| Azure Activity log (control plane) | `AzureActivity` | 3-8 |
| Entra service principal and managed identity sign-ins | `AADServicePrincipalSignInLogs`, `AADManagedIdentitySignInLogs` | 2 |
| Entra audit | `AuditLogs` (credential add, role assignment) | 1-2, 6 |
| Key Vault data plane | `AzureDiagnostics` (`ResourceType == "VAULTS"`) / `AZKVAuditLogs` | 4, 7 |
| Storage data plane | `StorageBlobLogs` | 5, 7 |
| Defender for Cloud alerts | `SecurityAlert` | all |
| GitHub secret scanning / audit | GitHub | 1 |
| Teams / email | `OfficeActivity`, `EmailEvents` | 9 |

## 5. What to look for (detailed)
**Step 1-2 — SPN sign-in from a new place**
- `AADServicePrincipalSignInLogs` where `ServicePrincipalId` has an IPAddress never seen in the prior 30 days, with `ResultType 0` and `ClientCredentialType` secret or certificate; sign-ins from Tor exit nodes or IP IOCs `199.19.77.84`, `199.19.77.18`, `65.87.223.26`, `157.22.126.128` (ARTEX; Tor nodes rotate).
- `AuditLogs`: `Add service principal credentials`, `Update application – Certificates and secrets management`, `Add owner to service principal` shortly before the new sign-ins (attacker adding their own secret).
- Workload identities sign in from a single place usually (CI egress, Azure region). Any user-agent drift (`python-requests`, `Go-http-client`, `azsdk-*` from unexpected host) is a lead.

**Step 3-4 — enumeration and secret theft**
- `AzureActivity` bursts by one `Caller` (SPN object ID) calling `Microsoft.Resources/subscriptions/resourceGroups/read`, `Microsoft.Storage/storageAccounts/read`, `Microsoft.RecoveryServices/vaults/read`, `Microsoft.Authorization/locks/read`, `Microsoft.Authorization/roleAssignments/read`: dozens of distinct operations within 1-5 minutes, with near-regular intervals (low variance in gaps). ARTEX shows failed calls retried with the correct `api-version`: `ActivityStatusValue == "Failure"` rows followed by Success for the same operation seconds later.
- `Microsoft.Storage/storageAccounts/listKeys/action`, `regenerateKey/action`, `listAccountSas/action`, `Microsoft.KeyVault/vaults/accessPolicies/write`, role assignment writes (`Microsoft.Authorization/roleAssignments/write`) by the SPN.
- Key Vault data plane: `SecretGet`, `SecretList`, `KeyGet`, `KeyList`, `CertificateGet`, many in a short window (ARTEX: within 5 minutes of the first sign-in) from a caller IP not in our ranges. `AZKVAuditLogs` fields `OperationName`, `CallerIPAddress`, `identity_claim_appid_g`.

**Step 5 — exfil**
- `StorageBlobLogs`: `GetBlob`/`ListBlobs` volume by SAS or account key from external IP; `CopyBlob` with a destination outside our tenant; AzCopy user agent `AzCopy/`; `Microsoft.Compute/disks/beginGetAccess/action` (disk export SAS) and `Microsoft.Compute/snapshots/write`.

**Step 6 — evasion**
- `Microsoft.Authorization/locks/delete` (research-listed key signal), `Microsoft.Insights/diagnosticSettings/delete`, `Microsoft.Security/pricings/write` (Defender plan downgrade), `Microsoft.Insights/activityLogAlerts/delete`, `Microsoft.Authorization/policyAssignments/delete`.

**Step 7-8 — impact**
- `Microsoft.Storage/storageAccounts/delete`, `Microsoft.Resources/subscriptions/resourceGroups/delete`, `Microsoft.RecoveryServices/vaults/delete`, `.../backupFabrics/protectionContainers/protectedItems/delete`, Site Recovery operations (`Microsoft.RecoveryServices/vaults/replicationFabrics/.../delete`, ASR replication-related storage account deletes), `Microsoft.Compute/virtualMachines/delete`, `Microsoft.Sql/servers/databases/delete`.
- Blob ransomware: `Microsoft.Storage/storageAccounts/encryptionScopes/write` with `keySource` Microsoft.KeyVault pointing to an attacker vault; blob PUT with `x-ms-encryption-scope`; Key Vault `KeyDelete`, `KeyRotate`, `Microsoft.KeyVault/vaults/keys/delete`/`purge`; storage account `PATCH` setting `encryption.keySource` change; `Microsoft.Storage/storageAccounts/blobServices/write` disabling soft delete/versioning/change feed; `immutabilityPolicies/delete`.
- Resource locks: note which deletions failed because of locks (ActivityStatus `Failed`, error `ScopeLocked`); an attacker who hit locks then called lock delete.

**Step 9 — extortion**
- Teams chats from a compromised user to execs with demand text; `ChatCreated`/`MessageSent` from users with risk events; also new external tenant contact.

## 6. Hunt queries
**Q1 — service principal sign-in from new IP then ARM activity (KQL / Sentinel)**
```kql
let baseline = AADServicePrincipalSignInLogs
  | where TimeGenerated between (ago(60d) .. ago(7d))
  | summarize KnownIPs=make_set(IPAddress, 200) by ServicePrincipalId;
AADServicePrincipalSignInLogs
| where TimeGenerated > ago(7d) and ResultType == 0
| join kind=leftouter baseline on ServicePrincipalId
| where isnull(KnownIPs) or not(set_has_element(KnownIPs, IPAddress))
| join kind=inner (AzureActivity | where TimeGenerated > ago(7d) | project ActTime=TimeGenerated, Caller, OperationNameValue, ActivityStatusValue)
    on $left.ServicePrincipalId == $right.Caller
| where ActTime between (TimeGenerated .. TimeGenerated + 1h)
| summarize Ops=dcount(OperationNameValue), Sample=make_set(OperationNameValue, 15) by ServicePrincipalName, ServicePrincipalId, IPAddress
| order by Ops desc
```
How to read: new-IP SPN sessions that perform ARM calls within the hour; sort by distinct operations. Widen the baseline windows to your churn. `Caller` is the object ID in AzureActivity for SPNs; check it matches your tenant data.

**Q2 — destructive operations and lock deletion (KQL)**
```kql
AzureActivity
| where TimeGenerated > ago(120d)
| where OperationNameValue has_any ("storageAccounts/delete","resourceGroups/delete","locks/delete","vaults/delete","protectedItems/delete","diagnosticSettings/delete","policyAssignments/delete","virtualMachines/delete","databases/delete","encryptionScopes/write")
| where ActivityStatusValue in ("Succeeded","Success","Started","Failed")
| summarize Ops=count(), Types=make_set(OperationNameValue, 20), Failed=countif(ActivityStatusValue=="Failed"), First=min(TimeGenerated), Last=max(TimeGenerated), IPs=make_set(CallerIpAddress, 10) by Caller
| order by Ops desc
```
How to read: a caller deleting multiple resource types in minutes, or deleting a lock then a resource, is the JADEPUFFER signature. Match against approved decommission tickets.

**Q3 — machine cadence ARM calls (KQL)**
```kql
AzureActivity
| where TimeGenerated > ago(30d)
| where CategoryValue == "Administrative" or CategoryValue == "Policy" or OperationNameValue has "/read"
| order by Caller asc, TimeGenerated asc
| serialize
| extend Gap = datetime_diff('millisecond', TimeGenerated, prev(TimeGenerated)), SameCaller = Caller == prev(Caller)
| where SameCaller
| summarize Calls=count(), DistinctOps=dcount(OperationNameValue), AvgGapMs=avg(Gap), StdGapMs=stdev(Gap), Fails=countif(ActivityStatusValue=="Failed")
    by Caller, bin(TimeGenerated, 5m)
| where Calls > 60 and DistinctOps > 15 and AvgGapMs < 5000
| order by Calls desc
```
How to read: many distinct operations at sub-5-second spacing from one identity. Terraform/Bicep pipelines look similar; whitelist their SPNs and flag the rest, especially with failures followed by success.

**Q4 — Key Vault bulk reads from external IPs (KQL)**
```kql
AzureDiagnostics
| where TimeGenerated > ago(60d) and ResourceType == "VAULTS"
| where OperationName in ("SecretGet","SecretList","KeyGet","KeyList","CertificateGet","KeyDelete","SecretDelete","VaultDelete")
| summarize Reads=count(), Ops=make_set(OperationName), Vaults=dcount(Resource) by CallerIPAddress, identity_claim_appid_g, bin(TimeGenerated, 5m)
| where Reads > 20 or Ops has_any ("KeyDelete","SecretDelete","VaultDelete")
| order by Reads desc
```
How to read: ARTEX exfiltrated Key Vault in 5 minutes. A single app ID reading dozens of secrets from an IP outside corp/CI ranges is a lead; delete operations on vaults protected only by soft delete (no purge protection) are critical.

**Q5 — secret/credential added to an app or SPN before use (KQL)**
```kql
AuditLogs
| where TimeGenerated > ago(120d)
| where OperationName in ("Add service principal credentials","Update application – Certificates and secrets management","Add owner to service principal","Add member to role")
| extend Actor = coalesce(tostring(InitiatedBy.user.userPrincipalName), tostring(InitiatedBy.app.displayName)), IP = tostring(InitiatedBy.user.ipAddress)
| project TimeGenerated, OperationName, Actor, IP, Target=tostring(TargetResources[0].displayName)
```
How to read: unplanned secret additions to privileged apps from unfamiliar IPs or by another SPN.

**Q6 — Splunk (Azure activity via Event Hub)**
```spl
index=azure sourcetype="mscs:azure:eventhub" category=Administrative
| spath path=operationName output=op
| search op IN ("*storageAccounts/delete","*locks/delete","*resourceGroups/delete","*vaults/delete","*encryptionScopes/write")
| stats count values(op) as ops dc(op) as kinds min(_time) as first max(_time) as last values(callerIpAddress) as ips by caller
| where kinds>=2 OR count>10
```
How to read: same as Q2; field names depend on the add-on.

## 7. Checklist
**Scoping**
- [ ] List all Azure subscriptions and the SPNs/managed identities with Contributor/Owner/Storage Account Contributor/Key Vault roles (`az role assignment list --all`).
- [ ] Confirm `AzureActivity`, `AADServicePrincipalSignInLogs`, `AADManagedIdentitySignInLogs`, Key Vault and storage diagnostic logs are on and retained 120+ days.
- [ ] Identify which storage accounts, Recovery Services vaults and ASR resources are protected by resource locks, soft delete, immutability and purge protection.
- [ ] Get the list of SPN secrets stored in GitHub/CI and when they were last rotated.

**Execution**
- [ ] Run Q1 and review each SPN session from a new IP; check Tor exit lists and the ARTEX IPs.
- [ ] Run Q2 for destructive and lock-removal operations; reconcile with decommission tickets.
- [ ] Run Q3 and exclude IaC pipelines; review every other machine-cadence caller.
- [ ] Run Q4 for Key Vault bulk reads and deletions; check purge protection status of every vault.
- [ ] Run Q5; confirm each credential add had a change ticket.
- [ ] Search public GitHub (secret scanning) and internal repos for SPN client secrets.
- [ ] Review Defender for Cloud alerts for storage and Key Vault anomalies since 2026-06-01.
- [ ] Review `encryptionScopes/write` and CMK key changes on storage accounts, and soft delete/versioning disablement.
- [ ] For each lead list resources touched and data readable by the SPN.

**Close-out**
- [ ] Record: SPNs abused, IPs, resources deleted/exfiltrated, locks removed.
- [ ] Hand IOCs and detection ideas to detection engineering.
- [ ] Hunt outcome logged: Confirmed compromise / No evidence / Data gap (list gaps).

## 8. Triage: benign vs malicious
| Observation | Likely benign if | Escalate if |
|---|---|---|
| SPN sign-in from new IP | CI provider IP change documented, same app, same operations | Tor/VPS IP, ARTEX IP IOC, preceded by new credential on the app |
| Storage account delete | Approved decommission, tagged, small blast radius | Multiple accounts across subscriptions, ASR storage, lock deleted first |
| Many `/read` calls | Inventory or CSPM tool SPN | Unknown SPN, errors retried with fixed api-version, 15+ operation types in 5 min |
| Key Vault bulk SecretGet | App at startup from the vault's VNet | External IP, app ID not tied to workload, many vaults |
| Encryption scope write | Planned CMK rollout by platform team | Key vault not ours / key later deleted |

## 9. If confirmed (first response)
- Disable the SPN, remove all its credentials, revoke sessions (`Revoke-AzureADUserAllRefreshToken` does not apply to SPNs: remove secrets/certs and rotate); remove Owner/Contributor assignments.
- Place CanNotDelete locks on critical storage/vault resources; enable purge protection and recover soft-deleted storage accounts, vaults and blobs where possible.
- Restore from immutable backups; verify ASR/backup vaults.
- Rotate every secret and key the SPN could read, starting with Key Vault.
- Check for attacker-created apps, role assignments, and storage accounts used as transfer targets.
- Hunt for the same SPN secret in GitHub and CI logs; scrub history.
- Preserve Activity log exports; contact Microsoft support.
- If Teams extortion contact exists, preserve it and involve legal.

## 10. Detection engineering follow-up
- Rule: Q1 with SPN IP baselines; Q2 destructive operation by an identity not in a decommission group; lock-delete as high severity.
- Rule: Q3 machine-cadence and failed-then-success ARM retries; Q4 Key Vault bulk read.
- **Hardening:** use managed identities and workload identity federation instead of secrets; restrict SPN conditional access to named locations (workload identity CA); resource locks on critical resources and restrict `locks/delete` via custom roles; enable soft delete, purge protection and immutability; separate subscriptions for backup/ASR with Resource Guard (multi-user authorisation); secret scanning with push protection on GitHub; least-privilege RBAC.

## 11. References
- https://microsoft.com/en-us/security/blog/2026/09/25/storm-3168-agentic-driven-cloud-attacks-using-compromised-service-principals
- https://bleepingcomputer.com/news/security/jadepuffer-agentic-ai-attacks-target-azure-destroy-cloud-resources
- https://securitylabs.datadoghq.com/articles/azure-blob-storage-ransomware-four-methods/
- Microsoft ARTEX report 2026-11-05 (see `research/03 §3`)
- https://www.wiz.io/blog/cloud-threat-highlights-h1-2026
