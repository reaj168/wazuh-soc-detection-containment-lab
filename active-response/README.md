# Automated Active Response Containment

## How the Kill Chain Works

1. Wazuh Manager evaluates Sysmon Event ID 1 telemetry and fires **Rule `100101`** (Level `10`).
2. `wazuh-execd` dispatches the configured `contain-threat` Active Response command back to the originating Windows agent (`location="local"`), logging **Rule `657`** in the SIEM.
3. On `windows10-victim`, Wazuh executes `C:\Program Files (x86)\ossec-agent\active-response\bin\contain-threat.cmd`, which invokes `contain-threat.ps1` and passes the Wazuh alert JSON over `stdin`.
4. The PowerShell containment script parses `data.win.eventdata.processId`, `user`, `image`, and `rule.id`, terminates the live malicious PID via `Stop-Process -Force`, and records a timestamped forensic entry in `C:\Windows\Temp\soc-containment.log`.

## Verified Endpoint Containment Log Entry

```text
2027/01/01 13:57:01 [SOC-CONTAINMENT] Rule=100101 | User=DESKTOP-U7RE7G9\clientadmin | Binary=C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe | Action=Terminated active malicious PID 8952
```

## Copying Your Exact Scripts from Windows 10

Before pushing to GitHub, copy your live containment scripts from the Windows 10 VM into this `active-response/` folder so reviewers can inspect your code directly:

```powershell
Copy-Item "C:\Program Files (x86)\ossec-agent\active-response\bin\contain-threat.cmd" .
Copy-Item "C:\Program Files (x86)\ossec-agent\active-response\bin\contain-threat.ps1" .
```
