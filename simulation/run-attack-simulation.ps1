<#
.SYNOPSIS
    Safe, harmless multi-stage purple-team simulation for Wazuh + Sysmon validation.
.DESCRIPTION
    Simulates MITRE ATT&CK T1059.001 (Encoded PowerShell) + T1082 (System Information Discovery)
    followed by a 30-second staging delay and a simulated exfiltration file write.
    If Wazuh Active Response (Rule 100101) is functioning, the spawned process is terminated
    within ~2-5 seconds and C:\Windows\Temp\sim_exfil.txt is never created.
.NOTES
    Run ONLY inside an authorized, isolated lab VM (Administrator PowerShell).
#>

# 1. Clean up any prior test artifact
Remove-Item "C:\Windows\Temp\sim_exfil.txt" -Force -ErrorAction SilentlyContinue

# 2. Build harmless UTF-16LE Base64 payload: discovery + 30s delay + fake exfil file
$payload = 'systeminfo.exe | Out-Null; Start-Sleep 30; "EXFIL" | Set-Content C:\Windows\Temp\sim_exfil.txt'
$b64 = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($payload))

# 3. Launch hidden encoded PowerShell child process
$proc = Start-Process powershell.exe -ArgumentList "-NoP -W Hidden -EncodedCommand $b64" -PassThru
Write-Host "[*] Launched simulated attacker PID: $($proc.Id)" -ForegroundColor Cyan
Write-Host "[*] Waiting 10 seconds for Wazuh Active Response containment..." -ForegroundColor Yellow
Start-Sleep -Seconds 10

# 4. Validate live termination and blocked impact
$stillRunning = Get-Process -Id $proc.Id -ErrorAction SilentlyContinue
$exfilCreated = Test-Path "C:\Windows\Temp\sim_exfil.txt"

if (-not $stillRunning -and -not $exfilCreated) {
    Write-Host "[+] PASS: PID $($proc.Id) was terminated before staging completed. sim_exfil.txt blocked." -ForegroundColor Green
} else {
    Write-Host "[-] FAIL: Process still running ($([bool]$stillRunning)) or exfil file created ($exfilCreated)." -ForegroundColor Red
}

Write-Host "`n[*] Latest SOC Containment Log Entries:" -ForegroundColor Cyan
Get-Content "C:\Windows\Temp\soc-containment.log" -Tail 3
