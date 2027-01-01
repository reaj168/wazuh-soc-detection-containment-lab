# Evidence Inventory

All five validation screenshots from the live lab are included in this folder and linked directly in `README.md`:

1. **`01-wazuh-dashboard-alert-chain.png`** — Wazuh Threat Hunting → Events table showing the 3-hit chain within 2.16 seconds: Rule `100101` (Level 10), Rule `100102` (Level 12), and Rule `657` (Active Response).
2. **`02-live-kill-containment-proof.png`** — Windows 10 Administrator PowerShell showing `Attacker PID: 8952`, empty `Get-Process` result, `Test-Path` returning `False`, and `soc-containment.log` recording `Action=Terminated active malicious PID 8952`.
3. **`03-forensic-metadata-extraction.png`** — Ubuntu terminal showing extracted `SHA256`, `IMPHASH`, `processGuid`, `parentProcessGuid`, `logonId (0xacaa6)`, and Base64 `commandLine`.
4. **`04-rule-config-and-agent-status.png`** — Ubuntu terminal showing `<if_sid>61603,92057</if_sid>` in `local_rules.xml`, `<rules_id>100101</rules_id>` in `ossec.conf`, and `windows10-victim` (`ID: 002`) as `Active`.
5. **`05-rule-92057-shadowing-troubleshooting.png`** — Ubuntu terminal showing `alerts.json` diagnosis where built-in Sysmon Rule `92057` intercepted encoded PowerShell prior to rule chaining.
