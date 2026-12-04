# H27 — AWS credential abuse: CI-stolen keys, cryptomining, LLMjacking, S3 theft and destruction

| Field | Value |
|---|---|
| Hunt ID | H27 |
| Category | Cloud / SaaS |
| Priority | **P1** |
| Intel basis | TeamPCP supply-chain-to-cloud (backdoored Trivy ~2026-03-19, KICS Apr 22, LiteLLM, Telnyx, elementary-data; Wiz: stolen secrets used in AWS within hours; CERT-EU: European Commission AWS account breach, 42 Commission clients and 29+ other EU entities); AWS cryptomining campaign on EC2/ECS (ModifyInstanceAttribute disableApiTermination); Qualys 2026-07-27 sub-10-minute takeover with exposed keys; Bling Libra/ShinyHunters S3 theft with S3 Browser/WinSCP; Codefinger SSE-C re-encryption; Google Threat Horizons H1 2026. Refs: `research/05 §2.1, §2.2, §2.4`, `research/04 §1b, §2` |
| Intel confidence | Medium (Wiz/CERT-EU/AWS blog primary; Qualys, Datadog, Threat Horizons secondary, marked [S]); NadMesh "3,811 AWS keys" is self-reported (unverified) |
| Preconditions | We have AWS accounts with IAM users or long-lived access keys, CI/CD (GitHub Actions etc.) holding AWS credentials or OIDC roles, and CloudTrail ingested into SIEM. Skip if no AWS |
| Time window | 2026-03-01 → today (TeamPCP onset 2026-03-19); mining/key-exposure checks 90 days |

## 1. Hypothesis
An adversary holds AWS credentials stolen from a CI pipeline (compromised scanner/action such as Trivy or KICS), a developer workstation, or a public repo, and is using them to enumerate the account, mine crypto or hijack Bedrock, exfiltrate S3 data, or encrypt/delete data, which would be visible in CloudTrail as recon bursts from an unusual IP, `RunInstances`/ECS activity in unused regions, `InvokeModel` spikes, bulk `GetObject`, SSE-C `PutObject`, lifecycle/versioning changes and KMS key deletion.

## 2. Threat intel summary
- **TeamPCP (Mar 2026+):** backdoored Trivy (malicious tag v0.69.4 per CSA) harvested cloud, K8s and CI secrets; spread to Checkmarx KICS, LiteLLM on PyPI, Telnyx, elementary-data; 7+ waves per Trend Micro. FBI IC3 advisory 2026-07-02 exists but was not read.
- **European Commission (Europa.eu hosting):** intrusion from Mar 19; AWS secret stolen via the backdoored Trivy installed through a normal update; CERT-EU report in April; 90-340 GB (outlets disagree). Wiz: stolen secrets were used in AWS within hours.
- **Exposed keys to miners:** AWS blog: compromised IAM credentials lead to EC2/ECS miners; `ModifyInstanceAttribute` with `disableApiTermination` prevents defenders from killing instances; new roles created. Miners can run within ~10 minutes (Qualys 2026-07-27; Unit 42 notes automated GitHub key scanning) [S].
- **LLMjacking / AI-service abuse:** Bedrock `InvokeModel` spikes, SageMaker and Lightsail use as hunt anchors per research.
- **Data theft:** Bling Libra/ShinyHunters S3 theft with S3 Browser / WinSCP [S]; **ransomware-style:** Codefinger SSE-C re-encryption (late 2024/2025, still relevant), lifecycle-expiry deletion, versioning suspension, KMS `ScheduleKeyDeletion`/`DisableKey`, `DeleteBackupVault`.
- Google Cloud Threat Horizons H1 2026: DPRK moving into cloud/K8s for crypto theft [S]. NadMesh botnet claim of 3,811 AWS keys is self-reported (unverified).

## 3. Expected attack path (ATT&CK)
| Step | Tactic | Technique (ID) | What the attacker would do in OUR environment |
|---|---|---|---|
| 1 | Initial Access | T1195.002 Compromise Software Supply Chain | Trojanised scanner/action/package runs in our CI and reads environment variables and `~/.aws` |
| 2 | Credential Access | T1552.001 Credentials In Files | Harvest `AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY`, OIDC tokens, `.env`, repo secrets; GitHub-scanned exposed keys |
| 3 | Initial Access | T1078.004 Cloud Accounts | Use keys from a VPS IP; `GetCallerIdentity` first |
| 4 | Discovery | T1580 Cloud Infrastructure Discovery | `ListBuckets`, `ListRoles`, `ListSecrets`, `DescribeInstances`, `GetCostAndUsage`, `ListFoundationModels` |
| 5 | Persistence | T1098.001 Additional Cloud Credentials | `CreateAccessKey`, `CreateUser`, `CreateRole`, `AttachRolePolicy`, `ImportKeyPair` |
| 6 | Defense Evasion | T1562.008 Disable or Modify Cloud Logs | `StopLogging`, `DeleteTrail`, `PutEventSelectors`, GuardDuty `DeleteDetector` / `DisableOrganizationAdminAccount` |
| 7 | Impact | T1496 Resource Hijacking | `RunInstances` miners in unused regions, ECS `CreateService`, Bedrock `InvokeModel` |
| 8 | Impact | T1578.002 Create Cloud Instance / T1496 | `ModifyInstanceAttribute disableApiTermination=true` so instances cannot be terminated |
| 9 | Collection | T1530 Data from Cloud Storage | Bulk `GetObject`/`ListObjectsV2` via S3 Browser, WinSCP, aws cli sync; `GetSecretValue` |
| 10 | Impact | T1486 Data Encrypted for Impact | `PutObject`/`CopyObject` with SSE-C customer key; KMS `ScheduleKeyDeletion` |
| 11 | Impact | T1485 Data Destruction / T1490 Inhibit System Recovery | Lifecycle expiry rule, `DeleteObjectVersion` bursts, versioning suspended, `DeleteBackupVault`, snapshot deletion |

## 4. Data sources required
| Source | Table / index / log | Needed for steps |
|---|---|---|
| CloudTrail management events (all regions, org trail) | `AWSCloudTrail` (Sentinel) / `index=aws sourcetype=aws:cloudtrail` | 3-8, 10-11 |
| CloudTrail S3 data events (GetObject/PutObject/DeleteObject) | same, `eventSource=s3.amazonaws.com` | 9-11 (often not enabled) |
| GuardDuty findings | `AWSGuardDuty` / `aws:cloudwatch:guardduty` | 3-9 |
| Bedrock model invocation logging | CloudWatch / S3 | 7 |
| GitHub audit log and Actions logs | `GitHubAuditLogPolling_CL` or API | 1-2 |
| Cost anomaly / Billing | AWS Cost Anomaly Detection | 7 |
| Runner network telemetry | Proxy / firewall | 1-2 |

## 5. What to look for (detailed)
**Step 1-2 — CI exposure**
- Pipelines that used `aquasecurity/trivy-action`, `setup-trivy`, Checkmarx KICS action or LiteLLM/Telnyx/elementary-data packages between 2026-03-19 and the fix dates. Referencing tags (not SHAs) means a tag move could have pulled the malicious version. GitHub audit: workflow tag/ref rewrites, new PATs, workflow runs that list secrets.
- Every AWS key or OIDC role available to those pipelines is "burned": check its CloudTrail activity since the run date.

**Step 3-4 — first use**
- `GetCallerIdentity` then bursts of `ListBuckets`, `ListSecrets`, `GetSecretValue`, `ListRoles`, `DescribeInstances`, `GetCostAndUsage`, `ListUsers` within a few minutes, from an IP not in our egress, CI runner or GitHub Actions ranges. Key `userIdentity.type=IAMUser` with `userAgent` such as `aws-cli`/`Boto3`/`python-requests` for a key that normally runs from CI.
- STS `AssumeRole` chains from a CI OIDC role (`AssumeRoleWithWebIdentity`) outside pipeline schedule or with an unexpected `sub` claim / repo.
- Access key age: keys last used from a new `sourceIPAddress` ASN (hosting providers) after 2026-03-19.

**Step 5-6 — persistence and evasion**
- `CreateAccessKey`, `CreateUser`, `CreateLoginProfile`, `CreateRole`, `AttachRolePolicy` (AdministratorAccess), `PutUserPolicy`, `ImportKeyPair`, `UpdateAssumeRolePolicy` by non-admin identities.
- `StopLogging`, `DeleteTrail`, `UpdateTrail`, `PutEventSelectors`, `DeleteDetector`, `UpdateDetector` disabling, `DeleteFlowLogs`, `DeleteConfigurationRecorder`.

**Step 7-8 — mining and AI abuse**
- `RunInstances` / `CreateFleet` / ECS `RegisterTaskDefinition`+`CreateService`/`RunTask` in regions the org never uses; large instance types (c5/c6/p3/g5) or many instances in a few minutes; `ModifyInstanceAttribute` with `disableApiTermination` true (request `attribute=disableApiTermination`); Lightsail `CreateInstances`; SageMaker `CreateNotebookInstance`/`CreateTrainingJob`.
- GuardDuty `CryptoCurrency:EC2/BitcoinTool.B`, `CryptoCurrency:Runtime/BitcoinTool.B`, `UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration*`, `Recon:IAMUser/*`, `Stealth:IAMUser/CloudTrailLoggingDisabled`.
- Bedrock `InvokeModel`/`InvokeModelWithResponseStream`/`Converse` by identities with no history, in new regions; `PutModelInvocationLoggingConfiguration` deletion; `GetFoundationModelAvailability`/`ListFoundationModels` recon; `CreateModelInvocationJob`. Bedrock usage cost spikes.

**Step 9-11 — S3 and destruction**
- `GetObject` counts per identity per hour far above baseline, `userAgent` containing `S3 Browser`, `WinSCP`, `CloudBerry`, `Cyberduck`, `rclone`; `ListObjectsV2`/`ListBuckets` immediately before. `GetBucketAcl`, `GetBucketPolicy`, `PutBucketPolicy` public.
- SSE-C: `PutObject`/`CopyObject` where `requestParameters` or headers include `x-amz-server-side-encryption-customer-algorithm` (AES256); the object cannot be read without the attacker's key. Also `PutBucketLifecycleConfiguration` with `Expiration.Days` of 1-7, `PutBucketVersioning Status=Suspended`, `DeleteObject`/`DeleteObjects`/`DeleteObjectVersion` bursts, `PutObjectLockConfiguration` changes.
- KMS `ScheduleKeyDeletion`, `DisableKey`, `PutKeyPolicy` modifications; Backup `DeleteBackupVault`, `DeleteRecoveryPoint`; `DeleteSnapshot`, `DeregisterImage`, RDS `DeleteDBInstance` w/o final snapshot.

## 6. Hunt queries
**Q1 — recon burst from an access key from a new IP (KQL / Sentinel AWSCloudTrail)**
```kql
AWSCloudTrail
| where TimeGenerated > ago(90d)
| where EventName in ("GetCallerIdentity","ListBuckets","ListSecrets","GetSecretValue","ListRoles","ListUsers","DescribeInstances","GetCostAndUsage","ListFoundationModels")
| where UserIdentityType in ("IAMUser","AssumedRole")
| summarize Events=dcount(EventName), Names=make_set(EventName), First=min(TimeGenerated), Last=max(TimeGenerated)
    by UserIdentityAccessKeyId, UserIdentityArn, SourceIpAddress, bin(TimeGenerated, 10m)
| where Events >= 4
| order by TimeGenerated desc
```
How to read: 4+ distinct discovery calls from one key in 10 min. Exclude known scanners (CSPM tools). Check the IP against CI ranges and compare with the key's usual IP.

**Q2 — compute/AI use in unused regions and termination protection (KQL)**
```kql
let usedRegions = dynamic(["us-east-1","eu-west-1"]); // set to your regions
AWSCloudTrail
| where TimeGenerated > ago(30d)
| where EventName in ("RunInstances","CreateFleet","RunTask","CreateService","CreateInstances","CreateNotebookInstance","InvokeModel","InvokeModelWithResponseStream","Converse")
     or (EventName == "ModifyInstanceAttribute" and RequestParameters has "disableApiTermination")
| where AWSRegion !in (usedRegions) or EventName == "ModifyInstanceAttribute"
| summarize Count=count(), Events=make_set(EventName), Regions=make_set(AWSRegion), IPs=make_set(SourceIpAddress, 10) by UserIdentityArn, bin(TimeGenerated, 1h)
| order by Count desc
```
How to read: first-ever activity in a region plus `disableApiTermination` is the AWS-documented mining pattern. For Bedrock, drop the region filter and group by identity to find new callers.

**Q3 — persistence and logging tamper (KQL)**
```kql
AWSCloudTrail
| where TimeGenerated > ago(90d)
| where EventName in ("CreateAccessKey","CreateUser","CreateLoginProfile","AttachRolePolicy","PutUserPolicy","ImportKeyPair","UpdateAssumeRolePolicy","StopLogging","DeleteTrail","UpdateTrail","PutEventSelectors","DeleteDetector","DisableOrganizationAdminAccount","DeleteConfigurationRecorder")
| project TimeGenerated, EventName, UserIdentityArn, SourceIpAddress, UserAgent, AWSRegion, RequestParameters, ErrorCode
| order by TimeGenerated desc
```
How to read: map every row to a change ticket; `CreateAccessKey` for a different user than the caller, or any logging-disable event, is high severity.

**Q4 — S3 destructive and encryption patterns (KQL, needs S3 data events for object-level)**
```kql
AWSCloudTrail
| where TimeGenerated > ago(90d)
| where EventSource == "s3.amazonaws.com"
| where EventName in ("PutBucketLifecycleConfiguration","PutBucketVersioning","DeleteObjects","DeleteObject","PutObject","CopyObject","DeleteBucket","PutBucketPolicy")
| extend SSEC = RequestParameters has "x-amz-server-side-encryption-customer-algorithm" or AdditionalEventData has "SSEApplied" and AdditionalEventData has "SSE_C"
| summarize Count=count(), SSEC=countif(SSEC), Events=make_set(EventName) by UserIdentityArn, SourceIpAddress, bin(TimeGenerated, 1h)
| where Count > 500 or SSEC > 0 or Events has_any ("PutBucketLifecycleConfiguration","PutBucketVersioning")
| order by TimeGenerated desc
```
How to read: any `SSEC > 0` in an account that does not use SSE-C is a red flag (Codefinger). Lifecycle with 1-7 day expiry or versioning suspension on non-test buckets: verify with owner immediately.

**Q5 — KMS and backup destruction (KQL)**
```kql
AWSCloudTrail
| where TimeGenerated > ago(90d)
| where EventName in ("ScheduleKeyDeletion","DisableKey","DeleteBackupVault","DeleteRecoveryPoint","DeleteSnapshot","DeregisterImage","DeleteDBInstance","DeleteDBSnapshot")
| project TimeGenerated, EventName, UserIdentityArn, SourceIpAddress, AWSRegion, RequestParameters
```
How to read: ScheduleKeyDeletion has a 7-30 day window; if found, cancel with `CancelKeyDeletion` immediately.

**Q6 — Splunk: high-volume S3 download by a tool user agent**
```spl
index=aws sourcetype=aws:cloudtrail eventSource="s3.amazonaws.com" eventName IN ("GetObject","ListObjectsV2","ListBuckets")
| eval tool=if(match(userAgent,"(?i)S3 Browser|WinSCP|CloudBerry|Cyberduck|rclone"),1,0)
| stats count dc(requestParameters.key) as objs sum(tool) as toolhits values(sourceIPAddress) as ips by userIdentity.arn, bin(_time, 1h)
| where count>2000 OR toolhits>0
| sort -count
```
How to read: tool user agents against production buckets from non-admin identities are suspect; big counts from backup roles are usually benign.

**Q7 — CI/GitHub exposure (KQL, if GitHub audit in Sentinel)**
```kql
GitHubAuditLogPolling_CL
| where TimeGenerated > ago(120d)
| where action_s in ("workflows.created_workflow_run","git.push","protected_branch.policy_override","repo.add_secret","oauth_authorization.create","personal_access_token.access_granted")
| where action_s != "workflows.created_workflow_run" or workflow_name_s has_any ("trivy","kics","checkmarx")
| summarize Count=count(), Repos=make_set(repo_s, 20) by action_s, actor_s, bin(TimeGenerated, 1d)
```
How to read: list repos whose pipelines used the compromised tooling around 2026-03-19 and Apr 22; those AWS keys need rotation review. Field names depend on the connector.

## 7. Checklist
**Scoping**
- [ ] Confirm CloudTrail is on for all regions and organisation-wide, with 90+ days in SIEM; note whether S3 data events are enabled.
- [ ] Inventory IAM users and access keys (`aws iam generate-credential-report`); list keys older than 90 days and keys used by CI.
- [ ] Identify pipelines that used Trivy, KICS, LiteLLM, Telnyx or elementary-data and the AWS credentials/roles exposed to them.
- [ ] Build the list of regions in legitimate use and egress IPs of CI runners and offices.
- [ ] Confirm GuardDuty is enabled in all regions and findings reach the SIEM.

**Execution**
- [ ] Run Q1 and triage each key/IP pair against the CI and office baseline.
- [ ] Run Q2 for unused regions, `disableApiTermination` and Bedrock callers; check the Cost Explorer for the same dates.
- [ ] Run Q3 and reconcile with change tickets; check logging-disable events first.
- [ ] Run Q4 and Q6 for S3 theft/encryption; check bucket versioning and lifecycle configs of critical buckets (`aws s3api get-bucket-lifecycle-configuration`).
- [ ] Run Q5; confirm no KMS key is in `PendingDeletion` (`aws kms list-keys` + `describe-key`).
- [ ] Run Q7 and rotate any key exposed to compromised tooling regardless of findings.
- [ ] Review GuardDuty findings `CryptoCurrency:*`, `Recon:IAMUser/*`, `UnauthorizedAccess:IAMUser/*` for 90 days.
- [ ] Check public GitHub and package-registry exposure of our keys (secret scanning alerts).
- [ ] Review Bedrock invocation logs/usage by identity and model.

**Close-out**
- [ ] Record: keys/roles abused, regions, resources created, buckets read, data volume.
- [ ] Hand IOCs and rule ideas to detection engineering.
- [ ] Hunt outcome logged: Confirmed compromise / No evidence / Data gap (list gaps).

## 8. Triage: benign vs malicious
| Observation | Likely benign if | Escalate if |
|---|---|---|
| Discovery burst from a key | CSPM/scanner role from the vendor's known IPs | IAM user key from hosting ASN, GetCallerIdentity first, followed by CreateAccessKey or RunInstances |
| RunInstances in a new region | Approved project with a ticket and tags | No ticket, GPU/compute-heavy types, many instances, `disableApiTermination` set |
| Bedrock InvokeModel spike | Known app role with a product launch | New identity, new region, access key principal, no model invocation logging config |
| SSE-C PutObject | Account uses SSE-C by design | Account never used SSE-C; many objects in minutes |
| Lifecycle / versioning change | IaC pipeline with PR | Console/CLI change from unknown IP, 1-7 day expiry |
| KMS ScheduleKeyDeletion | Planned key retirement | Key protects live buckets/backups, requestor unknown |

## 9. If confirmed (first response)
- Deactivate/delete the access key (`aws iam update-access-key --status Inactive`), attach an explicit deny-all policy to the principal; invalidate role sessions with `aws:TokenIssueTime` deny.
- Terminate attacker instances (clear `disableApiTermination` first); delete rogue IAM users/roles/keys.
- Cancel scheduled KMS deletions; re-enable logging and GuardDuty; restore versioning and remove lifecycle rules.
- Rotate every secret the identity could read (Secrets Manager, SSM, CI secrets).
- Preserve CloudTrail and, for S3 theft, scope object access via data events.
- Pin CI actions by commit SHA, re-run affected pipelines with rotated credentials.
- Open an AWS support case for abuse charges and for compromised-account guidance.

## 10. Detection engineering follow-up
- Rule: Q1 pattern with CI/vendor allow-list; Q2 region-novelty and `disableApiTermination`; Q3 logging-tamper (high severity).
- Rule: SSE-C PutObject in accounts without SSE-C use; lifecycle/versioning change on tagged critical buckets.
- **Hardening:** replace long-lived IAM keys with OIDC roles scoped to repo/branch; SCPs denying unused regions and `StopLogging`/`DeleteTrail`; Bedrock access limited to named roles; S3 Object Lock and MFA delete on critical buckets; SCP denying SSE-C (`s3:x-amz-server-side-encryption-customer-algorithm`); KMS deletion guardrails; pin actions by SHA; secret scanning push protection; budget alarms.

## 11. References
- https://www.wiz.io/blog/tracking-teampcp-investigating-post-compromise-attacks-seen-in-the-wild
- https://www.sans.org/blog/when-security-scanner-became-weapon-inside-teampcp-supply-chain-campaign
- https://unit42.paloaltonetworks.com/teampcp-supply-chain-attacks/
- https://www.ic3.gov/CSA/2026/260702.pdf (not read)
- https://aws.amazon.com/blogs/security/cryptomining-campaign-targeting-amazon-ec2-and-amazon-ecs
- https://blog.qualys.com/product-tech/2026/07/27/the-sub-10-minute-cloud-takeover-how-exposed-iam-keys-misconfiguration-and-ai-are-rewriting-the-rules-of-cloud-breaches
- https://www.wiz.io/blog/cloud-threat-highlights-h1-2026
- https://www.helpnetsecurity.com/2026/03/11/google-cloud-environments-cyber-threats-report/
- https://www.darkreading.com/threat-intelligence/threat-group-bling-libra-extortion-cloud-attacks
- https://techcrunch.com/2026/04/03/europes-cyber-agency-blames-hacking-gangs-for-massive-data-breach-and-leak/
