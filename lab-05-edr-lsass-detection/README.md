# Lab 05: EDR Detection & Response: LSASS Credential Dumping (`T1003.001`)

## 1. Executive Summary

This lab demonstrates end-to-end **Endpoint Detection & Response (EDR)** engineering and **SOC Tier 1 incident containment** using **LimaCharlie EDR** on a **Windows Server 2022** virtual machine (`192.168.231.130`).

Instead of dropping an external binary like Mimikatz, I simulated an **LSASS memory credential dump** using a built-in, signed Windows **LOLBin** (`rundll32.exe` + `comsvcs.dll, MiniDump`), hunted the resulting `NEW_PROCESS` and `SENSITIVE_PROCESS_ACCESS` telemetry, built and triggered a custom YAML **Detection & Response (D&R)** rule, and executed live **EDR Host Network Isolation**.

| Field | Details |
| --- | --- |
| **Engagement Type** | EDR Detection Engineering & Containment Lab |
| **MITRE ATT&CK** | `T1003.001` (OS Credential Dumping: LSASS Memory), `T1218.011` (System Binary Proxy Execution: Rundll32) |
| **Target Endpoint** | Windows Server 2022 x64 (`192.168.231.130`), LimaCharlie Sensor `v5.6.1` (`rphcpsvc`) |
| **Attack Simulation** | `rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump <LSASS_PID> C:\LabTest\lsass.dmp full` |
| **Custom D&R Rule** | `T1003.001-LSASS-Dump-via-comsvcs-MiniDump` |
| **Containment Verified** | Live Network Isolation (`ping 1.1.1.1` failed with `General failure.`, `100% loss`) |

### Attack & Detection Flow

```mermaid
flowchart TD
    A["1. PowerShell (PID 5956)<br><small>Admin runs rundll32.exe + comsvcs.dll</small>"] --> B["2. NEW_PROCESS Event<br><small>rundll32.exe (PID 8052 / 2116), Signed=1</small>"]
    B --> C["3. SENSITIVE_PROCESS_ACCESS<br><small>Targets lsass.exe (PID 692), Access 0x1FFFFF</small>"]
    C --> D["4. D&R Rule Triggered<br><small>T1003.001-LSASS-Dump-via-comsvcs-MiniDump</small>"]
    D --> E["5. SOC Containment<br><small>Isolate Network → ping 1.1.1.1 fails (100% loss)</small>"]
```

---

## 2. Lab Environment & Sensor Deployment

### 2.1 LimaCharlie Organization & Windows Sensor Installation
1. Created a new LimaCharlie organization (`Lab-01`) and generated a Windows x64 installation key.
2. Installed the LimaCharlie agent on Windows Server 2022 (`192.168.231.130`) via Administrator PowerShell (`Installation completed successfully`).
3. Verified the sensor (`v5.6.1`) appeared **Online** (`Receiving`) in LimaCharlie and confirmed the Windows service `rphcpsvc` (`LimaCharlie`) was `Running`.

![Creating LimaCharlie organization](images/01-limacharlie-org-created.png)

![LimaCharlie Windows x64 sensor installation](images/02-limacharlie-agent-install.png)

![LimaCharlie sensor online overview](images/03-limacharlie-sensor-online.png)

![Verifying rphcpsvc service in PowerShell](images/04-verify-rphcpsvc-service.png)

---

## 3. Attack Simulation: LSASS Dump via LOLBin (`comsvcs.dll`)

### 3.1 Baseline Defense Observation (Microsoft Defender)
Before disabling Real-time Protection for telemetry testing, the initial attempt to execute `rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump` was immediately blocked by Microsoft Defender (`Access is denied`) and flagged as **`HackTool:Win32/DumpLsass.H`** (`High` severity).

![Windows Defender blocking initial LSASS dump](images/05-defender-blocked-lsass-dump.png)

![Windows Defender HackTool:Win32/DumpLsass.H alert](images/06-defender-hacktool-dumplsass.png)

### 3.2 Executing the Simulation in a Controlled Lab Folder
To observe full EDR telemetry and test custom detection logic, Real-time Protection was temporarily toggled off inside the isolated lab VM, and the dump was executed into `C:\LabTest`:

```powershell
$lsassPid = (Get-Process lsass).Id
rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump $lsassPid C:\LabTest\lsass.dmp full
```

Verification confirmed `C:\LabTest\lsass.dmp` was written to disk (`53,894,790` bytes / ~51.4 MB).

![Temporarily disabling Defender Real-time protection in lab VM](images/07-defender-realtime-off-for-lab.png)

![LSASS memory dump file created on disk](images/08-lsass-dump-created.png)

---

## 4. EDR Telemetry Hunting & Process Tree Analysis

### 4.1 Timeline & Raw Event Forensics
Filtering the LimaCharlie **Timeline** for `comsvcs.dll` surfaced both **`NEW_PROCESS`** and **`SENSITIVE_PROCESS_ACCESS`** events:
- **Target Process:** `lsass.exe` (`PROCESS_ID: 692`)
- **Access Flags:** `2097151` (`0x1FFFFF` / `PROCESS_ALL_ACCESS`)
- **Child Process:** `C:\Windows\system32\rundll32.exe` (`PID: 8052`, `FILE_IS_SIGNED: 1`, SHA-256 hash `0bb68e54629555fb9f70fb8d7b95fe1a5f987eeeef57de0a2671eeb14063ced1`)
- **Exact Command Line:** `"C:\Windows\system32\rundll32.exe" C:\Windows\System32\comsvcs.dll MiniDump 692 C:\LabTest\lsass.dmp full`
- **Parent Process:** `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` (`PID: 5956`, executed as `Administrator`, SID `S-1-5-21-...-500`)

![LimaCharlie timeline showing NEW_PROCESS and SENSITIVE_PROCESS_ACCESS](images/09-edr-telemetry-timeline.png)

![Expanded NEW_PROCESS JSON showing parent PowerShell process](images/10-edr-parent-powershell-event.png)

### 4.2 Process Tree Visualization
The LimaCharlie **Processes** view clearly linked the full execution chain:
`Explorer.EXE` -> `powershell.exe` (`PID: 5956`) -> `rundll32.exe` (`PID: 2116` on rule test) -> `SENSITIVE_PROCESS_ACCESS` (`2` events) + `TERMINATE_PROCESS`.

![LimaCharlie process tree visualization](images/11-edr-process-tree.png)

---

## 5. Custom Detection & Response (D&R) Rule

Because attackers abuse signed Windows binaries (`FILE_IS_SIGNED: 1`), file-hash blocklists will not catch this technique. I created a behavioral LimaCharlie D&R rule matching `rundll32.exe` combined with `comsvcs` and `MiniDump` in the command line.

### Detect (YAML)
```yaml
event: NEW_PROCESS
op: and
rules:
  - op: ends with
    path: event/FILE_PATH
    value: rundll32.exe
    case sensitive: false
  - op: contains
    path: event/COMMAND_LINE
    value: comsvcs
    case sensitive: false
  - op: contains
    path: event/COMMAND_LINE
    value: MiniDump
    case sensitive: false
```

### Respond (YAML)
```yaml
- action: report
  name: T1003.001-LSASS-Dump-via-comsvcs-MiniDump
```

After saving the rule (`Created: T1003.001-LSASS-Dump-via-comsvcs-MiniDump`), I re-ran the `rundll32.exe` command and confirmed the live alert fired in the **Detections** tab at **`2026-12-29 19:05:38`**.

![LimaCharlie D&R rule YAML editor](images/12-dr-rule-yaml-editor.png)

![D&R rule created confirmation](images/13-dr-rule-created-toast.png)

![Re-running LSASS dump command to trigger D&R rule](images/14-rerun-lsass-dump-trigger.png)

![Live detection alert fired in LimaCharlie Detections](images/15-edr-detection-alert-fired.png)

---

## 6. Live SOC Containment (Host Isolation) & Cleanup

### 6.1 Network Isolation Proof
I triggered **Isolate from Network** from the LimaCharlie sensor overview. Running `ping 1.1.1.1` inside the VM failed immediately with **`General failure.`** (`Packets: Sent = 4, Received = 0, Lost = 4 (100% loss)`), confirming network containment while LimaCharlie maintained its management channel.

![Ping failing with General failure during EDR host isolation](images/16-edr-host-isolation-ping-fail.png)

### 6.2 Post-Lab Cleanup
After clicking **Rejoin Network** in LimaCharlie, I removed the dump artifact, removed the temporary folder exclusion, and turned Microsoft Defender Real-time protection back **On**:

```powershell
Remove-Item C:\LabTest\lsass.dmp -Force -ErrorAction SilentlyContinue
Remove-MpPreference -ExclusionPath "C:\LabTest"
Set-MpPreference -DisableRealtimeMonitoring $false
```

---

## 7. Investigation Findings Summary

| Field / Evidence Item | Recorded Value | Screenshot |
| --- | --- | --- |
| **VM Hostname & OS** | Windows Server 2022 x64 (`192.168.231.130`, Sensor `v5.6.1`) | `03-limacharlie-sensor-online.png` |
| **LSASS Target PID & Dump Size** | `lsass.exe` PID `692` / `lsass.dmp` = `53,894,790` bytes (~51.4 MB) | `08-lsass-dump-created.png` |
| **Exact Command Line Captured** | `"C:\Windows\system32\rundll32.exe" C:\Windows\System32\comsvcs.dll MiniDump 692 C:\LabTest\lsass.dmp full` | `09-edr-telemetry-timeline.png` |
| **Parent -> Child Process** | `Explorer.EXE` -> `powershell.exe` (`5956`) -> `rundll32.exe` (`8052` / `2116`) | `11-edr-process-tree.png` |
| **Custom D&R Rule Name** | `T1003.001-LSASS-Dump-via-comsvcs-MiniDump` | `12-dr-rule-yaml-editor.png` |
| **Alert Triggered (Timestamp)** | `2026-12-29 19:05:38` | `15-edr-detection-alert-fired.png` |
| **Host Isolation Proof** | `ping 1.1.1.1` -> `General failure.` (`100% loss`) | `16-edr-host-isolation-ping-fail.png` |

---

## 8. SOC L1 & Interview Review Notes

1. **Why do attackers target `lsass.exe` right after getting Administrator access?**
   `lsass.exe` stores active user credentials, NTLM hashes, and Kerberos tickets in RAM. Dumping it lets attackers steal credentials for lateral movement and privilege escalation.
2. **Why use `rundll32.exe` with `comsvcs.dll` instead of Mimikatz?**
   `rundll32.exe` and `comsvcs.dll` are legitimate, Microsoft-signed Windows binaries, so attackers do not have to drop custom malware on disk. This technique is called **Living off the Land (LOLBin / T1218.011)**.
3. **Why match on `FILE_PATH` and `COMMAND_LINE` instead of a file hash?**
   `rundll32.exe` is a legitimate signed Windows binary (`FILE_IS_SIGNED: 1`), so its hash is benign. Behavioral detection must inspect the command-line arguments (`comsvcs` + `MiniDump`).
4. **Why use EDR Host Isolation instead of shutting down an infected server?**
   Shutting down wipes volatile RAM evidence (running processes, network connections, injected code) and stops the SOC from investigating. Isolation blocks lateral movement and C2 while keeping the EDR management channel open.
5. **If an attacker renames `rundll32.exe` to `update.exe`, how can we make the rule stronger?**
   The current `FILE_PATH` check would miss `update.exe`. A stronger rule matches on `SENSITIVE_PROCESS_ACCESS` targeting `*\lsass.exe`, or checks `ORIGINAL_FILE_NAME: RUNDLL32.EXE` / `comsvcs.dll` in `COMMAND_LINE` (or ordinal `#24`).
6. **After isolating the host in a real company, what are the next 2 steps?**
   (1) Reset passwords and revoke active sessions for any accounts logged into that host (to invalidate stolen LSASS credentials), and (2) hunt across SIEM/EDR for lateral movement and escalate to Tier 2 / IR with the full timeline.
