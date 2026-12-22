# Brute-Force Attack Detection — Microsoft Sentinel Home Lab

## Overview

This project simulates and detects brute-force and password-spraying attacks against a Windows Server RDP endpoint, using Microsoft Sentinel for log collection, custom KQL detection logic, and full incident investigation and response.

The goal was to go beyond installing a SIEM and watching logs arrive — to actually generate real attack traffic, write original detection logic, validate it against real data, and work the resulting alert the way a SOC Tier 1 analyst would: triage, investigate, classify, and close.

**MITRE ATT&CK mapping:** T1110 (Brute Force), T1110.003 (Password Spraying)

> All attack traffic in this project was generated against my own isolated lab VM, with inbound RDP restricted to my own source IP. Screenshots have been redacted to remove account, subscription, and IP details.

---

## Lab Architecture

| Component | Details |
|---|---|
| Cloud platform | Microsoft Azure |
| SIEM | Microsoft Sentinel (Log Analytics workspace) |
| Victim host | Windows Server 2022 Datacenter (Azure Edition), Standard_D2s_v4 |
| Log collection | Azure Monitor Agent (AMA) via "Windows Security Events via AMA" connector |
| Attacker host | Kali Linux (VMware Fusion, Apple Silicon) |
| Attack tool | THC-Hydra (RDP module) |
| Network control | NSG inbound rule scoped to a single source IP (`/32`), default-deny otherwise |
| Cost control | Azure budget with 50%/80%/100% alerts; Log Analytics daily ingestion cap |

```mermaid
flowchart LR
    A[Kali Linux<br/>THC-Hydra] -->|RDP 3389<br/>NSG: single source IP /32| B[Windows Server 2022<br/>victim VM in Azure]
    B -->|Windows Security events<br/>Azure Monitor Agent + DCR| C[Log Analytics<br/>SecurityEvent table]
    C --> D[Microsoft Sentinel<br/>custom KQL analytics rule]
    D --> E[High-severity incident<br/>triage, classify, close]
```

![Resource group overview](screenshots/01-resource-group.png)

---

## 1. Environment Setup

- Created a dedicated resource group (`rg-sentinel-lab`) so the entire lab could be deployed and torn down as a single unit.
- Set a $20 monthly Azure budget with alerts at 50%, 80%, and 100% of spend to prevent runaway costs.
- Deployed a Log Analytics workspace with a 1 GB/day ingestion cap.
- Enabled Microsoft Sentinel on the workspace.
- Deployed the victim VM and locked RDP (3389) inbound access to a single source IP via NSG rule, with a default-deny rule beneath it.

![Budget alerts](screenshots/02-budget.png)
![NSG rule scoped to single IP](screenshots/03-nsg-rule.png)

---

## 2. Log Collection

- Installed the **Windows Security Events via AMA** solution from Sentinel's Content Hub.
- Created a Data Collection Rule (DCR) targeting the victim VM, collecting all Security events.
- Confirmed the Azure Monitor Agent installed successfully and logs began flowing into the `SecurityEvent` table.

![Data connector showing live ingestion](screenshots/04-connector.png)
![Baseline KQL query confirming 4625 events](screenshots/05-baseline-query.png)

---

## 3. Simulated Attack

Using a Kali Linux VM on an isolated attacker network, two distinct attack patterns were executed against the victim VM with Hydra:

**Brute-force (one account, many passwords):**
```bash
hydra -l labadmin -P passlist.txt -t 1 -W 3 rdp://<victim-ip>
```

**Password spray (one password, many accounts):**
```bash
hydra -L userlist.txt -p '<lab-password>' -t 1 -W 3 rdp://<victim-ip>
```

The password-spray test generated a tight cluster of failed logon attempts across multiple decoy accounts in under 30 seconds — the textbook signature of a spray attack, distinct from the single-account brute-force pattern above. A later, separate test with the correct password successfully authenticated as the `labadmin` account, demonstrating a realistic "attack succeeds" scenario rather than an all-failure run.

![Hydra attack output](screenshots/06-hydra-output.png)
![Failed-then-successful logon pattern in Sentinel](screenshots/07-failure-success-pattern.png)

### Key finding: logon type

RDP attempts against a host with Network Level Authentication (NLA) enabled appear in Windows Security logs as **LogonType 3 (Network)**, not LogonType 10 (RemoteInteractive). This is an easy assumption to get wrong when building detections and worth calling out explicitly.

---

## 4. Detection Logic

A custom scheduled analytics rule was built in Sentinel rather than relying on a built-in template, correlating failed and successful logons by account and source IP:

```kql
let timeframe = 24h;
let failed = SecurityEvent
| where EventID == 4625
| where TimeGenerated > ago(timeframe)
| summarize FailedCount = count(), FirstFailure = min(TimeGenerated), LastFailure = max(TimeGenerated)
    by IpAddress, TargetUserName
| where FailedCount >= 3;
let success = SecurityEvent
| where EventID == 4624
| where TimeGenerated > ago(timeframe);
success
| join kind=inner failed on IpAddress, TargetUserName
| where TimeGenerated > FirstFailure
| project TimeGenerated, TargetUserName, IpAddress, FailedCount, FirstFailure, LastFailure, LogonType
```

**Rule configuration:**
- Severity: High
- MITRE ATT&CK: Credential Access — T1110 / T1110.003
- Schedule: runs hourly, looks back 24 hours
- Alert threshold: triggers on any match
- Entity mapping: Account (`TargetUserName`) and IP (`IpAddress`), enabling Sentinel's investigation graph

![Analytics rule logic](screenshots/08-rule-logic.png)
![Active rule with MITRE mapping](screenshots/09-active-rule.png)

### Detection gap identified

Accounts that receive only a single failed attempt before a later successful logon fall below this rule's 3-failure threshold and would not trigger an alert on their own. That is a real limitation of a per-account threshold: a true password spray (one attempt against many accounts) can stay under it on every account while still being obvious in aggregate.

### Proposed improvement: distinct-account spray detection

After the lab run I wrote a second query that looks at the pattern from the other direction: one source IP failing against many **distinct** accounts in a short window. It is saved in [`detections/password-spray-distinct-accounts.kql`](detections/password-spray-distinct-accounts.kql), clearly marked as proposed and not yet deployed or tested, so the deployed rule above remains the one that produced the incident in this write-up. The deployed query is saved in [`detections/brute-force-failed-then-success.kql`](detections/brute-force-failed-then-success.kql).

```kusto
let timeframe = 1h;
SecurityEvent
| where TimeGenerated > ago(timeframe)
| where EventID == 4625
| summarize FailedCount = count(),
            DistinctAccounts = dcount(TargetUserName),
            Accounts = make_set(TargetUserName, 20),
            FirstFailure = min(TimeGenerated),
            LastFailure = max(TimeGenerated)
    by IpAddress
| where DistinctAccounts >= 5 and FailedCount >= 5
| project IpAddress, DistinctAccounts, FailedCount, Accounts,
          FirstFailure, LastFailure
```

In production I would tune those thresholds to the environment, add alert suppression so an hourly rule with a long lookback does not re-fire on the same activity, and pair detection with prevention: MFA, account lockout policy, and removing direct RDP exposure in favor of a VPN, Azure Bastion, or just-in-time access.

---

## 5. Incident Investigation and Response

The rule fired correctly, generating a High-severity incident. Investigation included:

- Reviewing the alert's entity graph, visually confirming the link between the compromised account and the source IP
- Confirming 16 failed logon attempts from a single IP, followed by a successful authentication
- Classifying the incident as a **True Positive**
- Documenting closing notes with root cause and recommended remediation
- Closing the incident

![Incident investigation graph](screenshots/10-investigation-graph.png)
![Closed incident with classification and closing notes](screenshots/11-closed-incident.png)

**Closing notes (excerpt):**

> Confirmed brute-force/password-spray attack against RDP (port 3389) targeting account "labadmin." Detected 16 failed logon attempts (Event ID 4625) from IP X.X.X.X, followed by a successful authentication (Event ID 4624) from the same IP, matching the analytics rule's correlation logic. Classification: True Positive. Recommended remediation: reset the affected account's credentials, review post-authentication activity, and block the source IP at the network perimeter in a production environment.

---

## Key Takeaways

- Built and tore down a cloud lab with cost controls in place from the start (budget alerts, ingestion cap, resource group isolation).
- Wrote original KQL detection logic rather than relying solely on built-in content, including a join across two event types correlated by account and IP.
- Generated and analyzed two distinct real attack patterns (brute-force vs. password spray) and could articulate the difference in their log signatures.
- Worked a full incident lifecycle: detection → investigation → entity graph review → classification → documented closure.
- Identified and documented two genuine limitations: a detection threshold gap, and an entity-mapping configuration issue that initially broke the investigation graph.

## Repository Structure

- `README.md` — this write-up
- `detections/` — the deployed KQL rule and the proposed password-spray improvement
- `screenshots/` — redacted evidence for each stage of the lab

## Tools Used

Azure (VM, NSG, Budgets, Log Analytics), Microsoft Sentinel, KQL, Kali Linux, Hydra, VMware Fusion

---
