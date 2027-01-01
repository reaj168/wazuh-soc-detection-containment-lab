# Automated SOC Detection, Correlation & Active Response Lab (Wazuh + Sysmon)

An end-to-end Security Operations Center (SOC) detection engineering and automated containment project built in an isolated VirtualBox lab. This project simulates a multi-stage Living-off-the-Land (LotL) attack combining **Obfuscated PowerShell Execution (`T1059.001`)** and **System Information Discovery (`T1082`)**, detects the chain via custom Wazuh rules on Sysmon telemetry, and **terminates the active malicious process in ~2.16 seconds** before staged data exfiltration can complete.

---

## Project Highlights & Verified Results

| Metric / Capability | Verified Lab Result |
| :--- | :--- |
| **Telemetry Source** | Sysmon (Event ID 1 — Process Creation) on Windows 10 (`windows10-victim`) |
| **SIEM / XDR Platform** | Wazuh Manager & Dashboard on Ubuntu (`reaj-VirtualBox`) |
| **MITRE ATT&CK Coverage** | `T1059.001` (PowerShell), `T1082` (System Information Discovery) |
| **Detection-to-Containment Time** | **2.16 seconds** (`13:57:16.130` Rule `100101` → `13:57:18.289` Rule `657`) |
| **Impact Prevention** | Active malicious `powershell.exe` (`PID 8952`) terminated mid-execution; staged file `C:\Windows\Temp\sim_exfil.txt` blocked (`Test-Path` = `False`) |
| **False-Positive Tuning** | Standalone `systeminfo.exe` scoped to Level `4` telemetry (`100100`); automated kill restricted strictly to obfuscated PowerShell (`100101`) |

---

## Lab Architecture

```text
+--------------------------------------------------+         Host-Only Lab Network         +--------------------------------------------------+
|             Windows 10 Victim Endpoint           |          (192.168.91.0/24)            |               Ubuntu Wazuh Manager               |
|         Hostname: DESKTOP-U7RE7G9 (Agent 002)    |                                       |              Hostname: reaj-VirtualBox           |
|              Static IP: 192.168.91.20            |                                       |               Static IP: 192.168.91.10           |
+--------------------------------------------------+                                       +--------------------------------------------------+
| 1. Simulated Attack (Encoded PS + systeminfo)    |                                       |                                                  |
| 2. Sysmon captures Event ID 1 (Process Create)   | -- TCP 1514 (Encrypted Telemetry) --> | 3. Analysisd evaluates custom local_rules.xml    |
|    - ProcessGuid, ParentProcessGuid, LogonId     |                                       |    - Rule 100101 (Lvl 10): Encoded PS (T1059.001)|
|    - CommandLine, SHA256, IMPHASH                |                                       |    - Rule 100102 (Lvl 12): Escalation (T1082)    |
|                                                  |                                       |                                                  |
| 5. Active Response executes contain-threat.cmd   | <-- Active Response Dispatch (657) -- | 4. Manager triggers Active Response on ID 100101 |
|    - Terminates active malicious PID 8952        |                                       |    - Logged to Wazuh Dashboard & alerts.json     |
|    - Writes audit entry to soc-containment.log   |                                       |                                                  |
+--------------------------------------------------+                                       +--------------------------------------------------+
```

---

## Repository Structure

```text
wazuh-soc-detection-containment-lab/
├── README.md                              # Project overview, architecture, and key findings
├── detections/
│   ├── local_rules.xml                    # Custom tiered Wazuh rules (100100, 100101, 100102)
│   └── README.md                          # Regex logic and built-in rule shadowing fix
├── active-response/
│   ├── ossec-manager-snippet.conf         # Wazuh Manager Active Response trigger config
│   └── README.md                          # Containment script design & deployment notes
├── simulation/
│   └── run-attack-simulation.ps1          # Reproducible safe purple-team validation script
├── incident-reports/
│   └── INC-20270101-001.md                # Tier 1/2 SOC Incident Investigation Ticket
├── evidence/
│   └── SCREENSHOT-CHECKLIST.md            # Visual proof of detection, live kill & forensics
└── docs/
    └── INTERVIEW-PREP-CHEATSHEET.md       # Technical walkthrough & STAR interview stories
```

---

## Detection Engineering & Tiered Alerting

To balance rapid containment with zero disruption to legitimate IT administration, detection logic is split into three progressive tiers inside [`detections/local_rules.xml`](detections/local_rules.xml):

1. **Rule `100100` (Level `4` — Low-Severity Telemetry):** Logs standalone `systeminfo.exe` discovery (`T1082`) for threat-hunting visibility without waking analysts or triggering automated kills.
2. **Rule `100101` (Level `10` — High-Confidence Execution & Containment Trigger):** Detects `powershell.exe` invoked with Base64-encoded command flags (`-e`, `-en`, `-enc`, `-enco`, `-encodedcommand`) and immediately triggers Wazuh Active Response.
3. **Rule `100102` (Level `12` — Multi-Stage Escalation):** Correlates `systeminfo.exe` spawned directly from an encoded PowerShell parent command line, surfacing active post-exploitation reconnaissance at elevated priority.

---

## Real-World Engineering Challenges Solved

### 1. Resolving Built-In Rule Shadowing (`Rule 92057`)
During live validation, custom Rule `100101` initially failed to fire even though Rule `100102` matched the child process. Inspecting `/var/ossec/logs/alerts/alerts.json` revealed that Wazuh's built-in Sysmon rule **`92057`** (*"Powershell.exe spawned a powershell process which executed a base64 encoded command"*, Level `12`) evaluated first under `61603`, intercepting the event before sibling rules in `local_rules.xml` could run.
* **Fix:** Chained Rule `100101` directly to both the generic Sysmon Event 1 rule and the intercepting built-in rule using `<if_sid>61603,92057</if_sid>`, restoring deterministic evaluation and Active Response dispatch.

### 2. False-Positive Tuning Before Enabling Automated Kills
In Phase 1, attaching Active Response directly to `systeminfo.exe` (`100100`) proved that automated containment worked—but also demonstrated two operational risks: routine IT scripts could be killed, and short-lived binaries often exit before the kill command arrives.
* **Fix:** Scoped automated containment exclusively to obfuscated PowerShell (`<rules_id>100101</rules_id>`) while downgrading standalone `systeminfo.exe` to Level `4` telemetry.

### 3. Lab Network Resilience & Forensic Clock-Drift Analysis
* **APIPA Fallback (`169.254.x.x`):** Resuming saved VirtualBox states across different Wi-Fi networks caused DHCP timeouts on the Windows 10 agent. Locking `Ethernet 2` to a static Host-Only IP (`192.168.91.20/24`) eliminated agent dropouts.
* **VM Clock Drift:** Forensic timeline correlation revealed a ~15-second delta between the Windows endpoint containment log (`13:57:01`) and Ubuntu SIEM timestamps (`13:57:16`–`13:57:18`), reinforcing the operational necessity of NTP synchronization in production SOC environments.

---

## Validation Evidence

### 1. Full Detection-to-Containment Chain in Wazuh Dashboard (2.16s)
![Wazuh Dashboard Alert Chain](evidence/01-wazuh-dashboard-alert-chain.png)

### 2. Live-Kill Containment & Blocked Exfiltration on Windows 10
![PowerShell Live Kill Verification](evidence/02-live-kill-containment-proof.png)

### 3. Extracted Sysmon Forensic Metadata (`PID 8952`)
![Forensic Pivots Extraction](evidence/03-forensic-metadata-extraction.png)

### 4. Rule Configuration & Active Agent Verification
![Wazuh Manager Config and Agent Status](evidence/04-rule-config-and-agent-status.png)

### 5. Troubleshooting Proof: Identifying Built-In Rule `92057` Shadowing
![Built-In Rule 92057 Shadowing Diagnosis](evidence/05-rule-92057-shadowing-troubleshooting.png)

---

## Incident Investigation Report

A complete Tier 1/2 SOC investigation ticket built from real lab telemetry—including process lineage (`PID 7976 → PID 8952 → systeminfo.exe`), `processGuid`, `parentProcessGuid`, `logonId (0xacaa6)`, `SHA256` / `IMPHASH` LotL analysis, decoded UTF-16LE payload, and hardening recommendations—is documented in:

➡️ **[`incident-reports/INC-20270101-001.md`](incident-reports/INC-20270101-001.md)**
