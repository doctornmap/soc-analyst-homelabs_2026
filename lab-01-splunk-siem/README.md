# Lab 01: Splunk Enterprise SIEM, Endpoint Telemetry & Real-Time Brute-Force Detection

## Overview

This lab builds an end-to-end **SOC detection engineering and log analysis pipeline** using **Splunk Enterprise** on Ubuntu, **Splunk Universal Forwarder + Sysmon** on Windows Server 2022, and **Kali Linux** as the attacker host.

### Environment & Architecture
All three virtual machines run on the isolated NAT subnet **`192.168.231.0/24`**:

| Role | Hostname / OS | IP Address | Software & Configuration |
| --- | --- | --- | --- |
| **SIEM / Indexer** | Ubuntu Server `26.04.1 LTS` | `192.168.231.132` | Splunk Enterprise `10.9.0.3`, TCP receiving on port `9997`, dedicated index `endpoint` |
| **Target Endpoint** | `WIN-SRV-2022` (Windows Server 2022) | `192.168.231.130` | Splunk Universal Forwarder `10.9.0.3` shipping `WinEventLog:Security`, `WinEventLog:Sysmon`, and `WinEventLog:System` (`renderXml = false`) |
| **Attacker VM** | `KALI` (Kali Linux) | `192.168.231.129` | `nmap`, `smbclient` |

> **Transparency note (hostname):** Earlier raw Windows event logs show the default ComputerName `WIN-OIVJGML2945`, while the Splunk dashboard chart shows `WIN-SRV-2022` (set via `host = WIN-SRV-2022` in the forwarder's `inputs.conf`).

![Ubuntu Server hostnamectl](images/01-ubuntu-hostnamectl.png)

![Windows Server systeminfo](images/02-windows-systeminfo.png)

---

## Phase 1: Infrastructure & Splunk Setup

### 1.1 Ubuntu Preparation & SSH Access
We checked the Ubuntu Server IP address (`192.168.231.132`), connected over SSH from Windows Server 2022, verified available disk space (well over the 5 GB minimum Splunk requires), and updated packages:

```bash
# Ubuntu Server
hostname -i
df -h /
sudo apt update && sudo apt install -y curl wget net-tools
```

```powershell
# Windows Server PowerShell
ssh doctor@192.168.231.132
```

![Ubuntu hostname -i](images/03-ubuntu-hostname-ip.png)

![SSH connection from Windows Server to Ubuntu](images/04-ssh-to-ubuntu.png)

![Ubuntu disk space check](images/05-ubuntu-disk-space.png)

![Ubuntu apt update and package install](images/08-ubuntu-apt-update.png)

### 1.2 Splunk Enterprise Installation & Receiving (TCP `9997`)
We downloaded Splunk Enterprise `10.9.0.3` (`.deb`), installed it, accepted the license, logged into Splunk Web (port `8000`), enabled receiving on **TCP `9997`**, and created the dedicated **`endpoint`** index:

```bash
sudo dpkg -i splunk-*.deb
sudo -H -u splunk /opt/splunk/bin/splunk start --accept-license
ss -tulnp | grep -E '8000|9997'
```

![Splunk deb package download](images/10-splunk-deb-download.png)

![Splunk dpkg installation](images/11-splunk-dpkg-install.png)

![Splunk initial startup](images/12-splunk-start-1.png)

![Splunk Web UI login](images/14-splunk-web-login.png)

![Splunk receiving enabled on TCP 9997](images/19-splunk-receiving-4.png)

![Listening ports showing 8000 and 9997](images/20-splunk-ports-9997.png)

![Dedicated endpoint index in Splunk](images/21-splunk-index-endpoint.png)

### 1.3 Windows Universal Forwarder & Live Log Ingestion
We verified connectivity from Windows Server 2022 to `192.168.231.132:9997`, installed Splunk Universal Forwarder `10.9.0.3`, configured `inputs.conf` (`renderXml = false` for out-of-the-box `key=value` field extraction), and confirmed live ingestion in Splunk Web:

```powershell
Test-NetConnection -ComputerName 192.168.231.132 -Port 9997
```

```powershell
$inputsContent = @"
[default]
host = WIN-SRV-2022

[WinEventLog://Security]
disabled = 0
index = endpoint
sourcetype = WinEventLog:Security
renderXml = false

[WinEventLog://System]
disabled = 0
index = endpoint
sourcetype = WinEventLog:System
renderXml = false

[WinEventLog://Microsoft-Windows-Sysmon/Operational]
disabled = 0
index = endpoint
sourcetype = WinEventLog:Sysmon
renderXml = false
"@

Set-Content -Path "C:\Program Files\SplunkUniversalForwarder\etc\system\local\inputs.conf" -Value $inputsContent -Encoding ASCII
Restart-Service SplunkForwarder
Get-Service SplunkForwarder
```

```spl
index=endpoint | stats count by host, sourcetype
```

![Test-NetConnection to port 9997](images/22-test-netconnection-9997.png)

![Universal Forwarder installation](images/25-uf-install-3.png)

![Configuring inputs.conf and restarting SplunkForwarder](images/26-uf-inputs-conf.png)

![Splunk stats count confirming live log ingestion](images/27-splunk-stats-count.png)

---

## MITRE ATT&CK Mapping Table

| Technique ID | Technique Name | Simulated Activity | Telemetry & Detection Source |
| --- | --- | --- | --- |
| **T1110** | Brute Force | SMB port 445 wrong passwords (`smbclient` loop) | Windows Security `EventCode=4625` + Splunk Real-time Alert |
| **T1033** | System Owner/User Discovery | `whoami /priv` | Sysmon Event ID `1` (`whoami.exe`) |
| **T1087.001** | Account Discovery: Local Account | `net user` / `net1.exe`, `net localgroup administrators` | Sysmon Event ID `1` (`net.exe` spawning `net1.exe`) |
| **T1071.001** | Application Layer Protocol: Web Protocols | `Invoke-WebRequest -Uri "https://example.com" -UseBasicParsing` | Sysmon Event IDs `3` (Network) & `22` (DNS Query) |

---

## Phase 2: Discovery & Network Telemetry

To validate endpoint visibility in `index=endpoint`, we ran four common post-exploitation discovery and network commands on Windows Server 2022:

### 2.1 Privilege Discovery (`whoami /priv`)
```powershell
whoami /priv
```

```spl
index=endpoint sourcetype="WinEventLog:Sysmon" EventCode=1 whoami.exe
```

![Triggering whoami /priv](images/33-trigger-whoami-priv.png)

![Splunk Sysmon Event ID 1 for whoami /priv](images/34-splunk-whoami-priv.png)

### 2.2 Local Account Discovery (`net user` & `net1.exe`)
Windows uses `net.exe` as a front-end wrapper that spawns `net1.exe` in the background. Monitoring both binaries prevents attackers from bypassing detections by calling `net1.exe` directly.

```powershell
net user
```

```spl
index=endpoint sourcetype="WinEventLog:Sysmon" EventCode=1 (net.exe OR net1.exe) user
```

![Triggering net user](images/35-trigger-net-user.png)

![Splunk Sysmon Event ID 1 for net.exe and net1.exe](images/36-splunk-net-user.png)

### 2.3 Local Administrators Discovery (`net localgroup administrators`)
```powershell
net localgroup administrators
```

```spl
index=endpoint sourcetype="WinEventLog:Sysmon" EventCode=1 (net.exe OR net1.exe) localgroup
```

![Triggering net localgroup administrators](images/37-trigger-net-localgroup.png)

![Splunk Sysmon Event ID 1 for net localgroup administrators](images/38-splunk-net-localgroup.png)

### 2.4 Outbound HTTPS & DNS Correlation (`Invoke-WebRequest`)
```powershell
Invoke-WebRequest -Uri "https://example.com" -UseBasicParsing
```

```spl
index=endpoint sourcetype="WinEventLog:Sysmon" (EventCode=3 OR EventCode=22) powershell
```

![Triggering Invoke-WebRequest](images/39-trigger-iwr-example.png)

![Splunk Sysmon Event ID 22 DNS Query](images/40-splunk-sysmon-id22-dns.png)

![Splunk Sysmon Event ID 3 HTTPS connection](images/41-splunk-sysmon-id3-https.png)

---

## Phase 3: Live Kali Brute-Force Attack & Real-Time Alert

### 3.1 Splunk Alert Configuration
We created the following detection rule in Splunk Web:

```spl
index=endpoint sourcetype="WinEventLog:Security" EventCode=4625
| stats count as failed_attempts by host, EventCode
| where failed_attempts >= 5
```

> **Transparency note (alert type):** The alert (`EventCode=4625_where_failed_attempts_>=_5`) was saved as a **Real-time** alert (**Trigger mode:** `Digest`, **Severity:** `Critical`), not a 15-minute scheduled search.

![Creating the Splunk alert search](images/42-splunk-alert-search.png)

![Saving the alert as Real-time Critical Digest](images/43-splunk-alert-realtime.png)

![Configuring the alert trigger condition](images/44-splunk-alert-condition.png)

### 3.2 Network Recon & Firewall Validation (Nmap Before/After)
We confirmed Windows Server 2022's IP (`192.168.231.130`). From Kali (`192.168.231.129`), `ping` returned `100% packet loss` because Windows Defender Firewall blocks inbound ICMP by default. An initial Nmap scan showed port `445` was `filtered`:

```powershell
ipconfig
```

```bash
ping -c 3 192.168.231.130
nmap -sC -sV 192.168.231.130
```

We added a temporary inbound rule (`Lab-Allow-SMB-445`) on Windows Server 2022, then re-scanned port `445` from Kali to confirm `445/tcp open microsoft-ds`:

```powershell
New-NetFirewallRule -DisplayName "Lab-Allow-SMB-445" -Direction Inbound -Protocol TCP -LocalPort 445 -Action Allow
```

```bash
nmap -Pn -p 445 192.168.231.130
```

![Windows Server ipconfig](images/45-windows-ipconfig.png)

![Kali ping blocked by Windows Firewall](images/46-kali-ping-blocked.png)

![Nmap scan before opening port 445 showing filtered ports](images/47-nmap-before-filtered.png)

![Adding temporary Lab-Allow-SMB-445 firewall rule](images/48-windows-firewall-allow-445.png)

![Nmap scan after opening port 445 showing 445/tcp open](images/49-nmap-after-open-445.png)

### 3.3 SMB Brute-Force Execution & Event `4625` Attribution
From Kali Linux, we ran a 6-attempt SMB login loop against `Administrator`:

```bash
for i in {1..6}; do smbclient -L //192.168.231.130 -U Administrator%WrongPass$i; done
```

All 6 attempts failed with `NT_STATUS_LOGON_FAILURE`, and the Splunk alert `EventCode=4625_where_failed_attempts_>=_5` triggered at **`2026-12-23 10:01:43 UTC`** (`Real-time`, `Critical`, `Digest`).

Inspecting the raw `EventCode=4625` event confirmed full attacker attribution:
- **Logon Type:** `3` (Remote network logon over SMB)
- **Target Account:** `Administrator` (`WORKGROUP`)
- **Workstation Name:** `KALI`
- **Source Network Address:** `192.168.231.129`
- **Source Port:** `43760`
- **Authentication Package:** `NTLM`
- **Status / Sub Status:** `0xC000006D` / `0xC000006A` (`0xC000006A` indicates the account name exists, but the password is incorrect)

![smbclient brute-force attempts returning NT_STATUS_LOGON_FAILURE](images/50-smbclient-logon-failure.png)

![Splunk triggered alert](images/51-splunk-triggered-alert.png)

![Event 4625 attribution details in Splunk](images/52-event-4625-attribution.png)

---

## Phase 4: Dashboard & Cleanup

### 4.1 Dashboard Export (`lab_01_splunk.pdf`)
> **Transparency note (dashboard scope):** The exported dashboard PDF (`lab_01_splunk.pdf`) currently shows **2 panels** (`sourcetype` counts + `failed_logins` by host):
- **Last 24 hours by sourcetype:** `WinEventLog:Security` (`1,763`), `WinEventLog:Sysmon` (`9,522`), `WinEventLog:System` (`2,186`)
- **Failed logins by host:** `WIN-SRV-2022` `failed_logins = 22`

![Splunk Lab 01 2-panel dashboard](images/53-splunk-dashboard.png)

### 4.2 Firewall Cleanup
After completing the SMB test, we removed the temporary inbound firewall rule on Windows Server 2022:

```powershell
Remove-NetFirewallRule -DisplayName "Lab-Allow-SMB-445"
```

![Removing temporary Lab-Allow-SMB-445 firewall rule](images/54-firewall-cleanup.png)
