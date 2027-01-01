# Detection Rules Documentation

## Rule Hierarchy & Design Rationale

| Rule ID | Level | Parent (`if_sid`) | Target Telemetry | Purpose |
| :--- | :---: | :--- | :--- | :--- |
| `100100` | `4` | `61603` | `win.eventdata.image` ending in `\systeminfo.exe` | Baseline visibility for `T1082` without triggering automated containment |
| `100101` | `10` | `61603,92057` | `powershell.exe` + Base64 encoded flag (`>=20` chars) | High-confidence `T1059.001` alert and Wazuh Active Response trigger |
| `100102` | `12` | `100100` | `systeminfo.exe` with encoded `powershell.exe` parent | Behavioral correlation escalating multi-stage post-exploitation activity |

## Troubleshooting Note: Built-In Rule `92057` Shadowing

Wazuh evaluates stock rules (`0800-sysmon_id_1.xml`) before custom `local_rules.xml`. When `powershell.exe` spawned a child `powershell.exe` with `-EncodedCommand`, built-in Rule `92057` claimed the event first, preventing a sibling rule anchored only to `<if_sid>61603</if_sid>` from executing.

Adding `92057` to `<if_sid>61603,92057</if_sid>` inside Rule `100101` ensured the custom rule fires consistently whether the encoded PowerShell process is launched from `powershell.exe`, `cmd.exe`, or `explorer.exe`.

## Exporting Your Exact Live File from Ubuntu

To guarantee the repository contains the exact XML running on your Wazuh Manager, copy it directly from your Ubuntu VM:

```bash
sudo cp /var/ossec/etc/rules/local_rules.xml ~/local_rules.xml
```
