# Lab 01: Splunk Enterprise SIEM, Endpoint Telemetry & Real-Time Brute-Force Detection

## 1. Overview

This lab demonstrates an end-to-end **SOC detection engineering and log analysis pipeline** using **Splunk Enterprise** on Ubuntu, **Splunk Universal Forwarder + Sysmon** on Windows Server 2022, and **Kali Linux** as the attacker host.

Key outcomes:
- Deployed Splunk Enterprise (`10.9.0.3`) on Ubuntu `26.04.1 LTS` receiving endpoint logs on **TCP `9997`** into a dedicated `endpoint` index.
- Shipped `WinEventLog:Security`, `WinEventLog:Sysmon`, and `WinEventLog:System` from Windows Server 2022 (`renderXml = false`).
- Generated discovery and network telemetry (`whoami /priv`, `net user` / `net1.exe`, `net localgroup administrators`, `Invoke-WebRequest`) and hunted Sysmon Event IDs `1`, `3`, and `22`.
- Built and triggered a **Real-time (Digest, Critical)** Splunk alert (`EventCode=4625_where_failed_attempts_>=_5`) against an SMB brute-force simulation from Kali Linux (`NT_STATUS_LOGON_FAILURE`).
- Attributed the attack via Event `4625` (`Logon Type 3`, `NTLM`, `0xC000006D` / `0xC000006A`, `192.168.231.129:43760`) and exported a 2-panel monitoring dashboard (`lab_01_splunk.pdf`).

---

## 2. Architecture & Telemetry Pipeline

All three virtual machines operate on the local NAT subnet **`192.168.231.0/24`**:

| Role | Hostname / OS | IP Address | Software & Configuration |
| --- | --- | --- | --- |
| **SIEM / Indexer** | Ubuntu `26.04.1 LTS` | `192.168.231.132` | Splunk Enterprise `10.9.0.3` (Web UI: `8000`, S2S Receiver: TCP `9997`, Index: `endpoint`) |
| **Target Endpoint** | `WIN-SRV-2022` (Windows Server 2022) | `192.168.231.130` | Splunk Universal Forwarder + Sysmon (`inputs.conf` with `renderXml = false`) |
| **Attacker VM** | `KALI` (Kali Linux) | `192.168.231.129` | `nmap`, `smbclient` |

> **Host-name note:** The dashboard and forwarder-tagged logs use `WIN-SRV-2022` (set via `host = WIN-SRV-2022` in `inputs.conf`), whereas earlier native Windows event logs recorded the machine's default ComputerName `WIN-OIVJGML2945`.

---

## 3. MITRE ATT&CK Mapping

| Technique ID | Technique Name              | Simulated Activity                                              | Telemetry & Detection Source                           |
| ------------ | --------------------------- | --------------------------------------------------------------- | ------------------------------------------------------ |
| **T1110**    | Brute Force                 | 6 failed SMB login attempts from Kali via `smbclient`           | Windows Security Event `4625` + Splunk Real-time Alert |
| **T1033**    | System Owner/User Discovery | `whoami /priv` privilege check                                  | Sysmon Event ID `1` (`whoami.exe`)                     |
| **T1087**    | Account Discovery           | `net user`, `net1.exe`, `net localgroup administrators`         | Sysmon Event ID `1` (`net.exe` spawning `net1.exe`)    |
| **T1071**    | Application Layer Protocol  | `Invoke-WebRequest -Uri "https://example.com" -UseBasicParsing` | Sysmon Event ID `3` (Network) & `22` (DNS Query)       |

---

## 4. Phase 1: Environment Preparation

### 4.1 Verify Ubuntu Server & Windows Server Versions

Ubuntu Server version info:

![Ubuntu Server hostnamectl](images-lab01/01-ubuntu-hostnamectl.png)

```bash
# Ubuntu Server
hostnamectl
```

Windows Server version info:

![Windows Server systeminfo](images-lab01/02-windows-systeminfo.png)

```powershell
# Windows Server PowerShell
systeminfo
```

### 4.2 Check Ubuntu IP & Connect via SSH

We check the Ubuntu Server's local NAT IP address and connect over SSH from Windows Server 2022:

![Ubuntu hostname -i](images-lab01/03-ubuntu-hostname-ip.png)

```bash
# Ubuntu Server
hostname -i
# Local NAT address: 192.168.231.132
```

```powershell
# Windows Server PowerShell
ssh doctor@192.168.231.132
```

![SSH connection from Windows Server to Ubuntu](images-lab01/04-ssh-to-ubuntu.png)

### 4.3 Verify Disk Space & Update Ubuntu Packages

Before installing Splunk, we confirm more than **5 GB** of free disk space is available (Splunk automatically pauses indexing if free disk drops below 5 GB):

```bash
# Ubuntu Server via SSH
df -h /
```

![Ubuntu disk space check](images-lab01/05-ubuntu-disk-space.png)

![VMware dynamic disk settings 1](images-lab01/06-vm-disk-dynamic-1.png)

The virtual disk is **Dynamic**, so it expands as needed.

![VMware dynamic disk settings 2](images-lab01/07-vm-disk-dynamic-2.png)

Update Ubuntu packages and install basic utilities:

```bash
# Ubuntu Server via SSH
sudo apt update && sudo apt install -y curl wget net-tools
```

![Ubuntu apt update and package install](images-lab01/08-ubuntu-apt-update.png)

---

## 5. Phase 2: Install & Configure Splunk Enterprise (Ubuntu)

### 5.1 Download, Install & Start Splunk Enterprise

1. On the Windows host browser, log in to `splunk.com` → **Free Trials & Downloads** → **Splunk Enterprise** → **Linux** → **`.deb` package** → click **Download via Command Line (wget)** and copy the command.
2. Paste the `wget` command into the Ubuntu SSH terminal and wait for the `.deb` package (~600-800 MB) to finish downloading.

![Splunk wget download link](images-lab01/09-splunk-wget-link.png)

![Splunk deb package download](images-lab01/10-splunk-deb-download.png)

```bash
# Ubuntu Server via SSH
sudo dpkg -i splunk-*.deb
```

![Splunk dpkg installation](images-lab01/11-splunk-dpkg-install.png)

```bash
# Ubuntu Server via SSH
sudo -H -u splunk /opt/splunk/bin/splunk start --accept-license
```

![Splunk initial startup 1](images-lab01/12-splunk-start-1.png)

![Splunk initial startup 2](images-lab01/13-splunk-start-2.png)

![Splunk Web UI login](images-lab01/14-splunk-web-login.png)

### 5.2 Why We Enable Receiving on TCP `9997`

- **Least privilege / smaller attack surface:** A fresh Splunk Enterprise server does **not** listen for incoming forwarder logs until an admin turns receiving on. (For example, a dedicated search head does not collect data directly from endpoints.)
- **Splunk's own protocol:** Receiving uses Splunk's **Splunk-to-Splunk (S2S)** streaming protocol over TCP (`[splunktcp://9997]` in `inputs.conf`).
- **Cloud difference:** On **Splunk Cloud Platform**, port `9997` is already configured and enabled by default.
- **Standard convention:** Using `9997` keeps lab and production documentation easy to follow.

| Port | Used For | Notes |
| --- | --- | --- |
| **TCP `9997`** | Forwarder → Indexer logs | Standard S2S log receiving port; enabled manually on-prem |
| **TCP `8000`** | Splunk Web UI | Default browser interface port on Splunk Enterprise |
| **TCP `8089`** | Management / REST API | Used by `splunkd`, deployment server, and internal management |
| **TCP `8088`** | HTTP Event Collector (HEC) | Receives logs over HTTP/JSON from apps, scripts, or cloud tools |

![Listening ports before enabling 9997](images-lab01/15-splunk-ports-before.png)

```bash
# Ubuntu Server via SSH
ss -tulnp | grep -E '8000|9997'
```

**Encryption and access control:** Basic port `9997` forwarding is unencrypted by default. In production, teams enable **TLS/SSL certificates** on both the indexer and forwarders and add an access token (`splunktcptoken`) to reject unauthorized forwarders.

Configure the receiver listener on **TCP `9997`** in Splunk Web:

![Splunk receiving configuration 1](images-lab01/16-splunk-receiving-1.png)

![Splunk receiving configuration 2](images-lab01/17-splunk-receiving-2.png)

![Splunk receiving configuration 3](images-lab01/18-splunk-receiving-3.png)

![Splunk receiving configuration 4](images-lab01/19-splunk-receiving-4.png)

Verify TCP `9997` is now listening:

```bash
# Ubuntu Server via SSH
ss -tulnp | grep -E '8000|9997'
```

![Listening ports showing 8000 and 9997](images-lab01/20-splunk-ports-9997.png)

| Action | Command |
| --- | --- |
| **Start (ON)** | `sudo -H -u splunk /opt/splunk/bin/splunk start` |
| **Stop (OFF)** | `sudo -H -u splunk /opt/splunk/bin/splunk stop` |
| **Restart** | `sudo -H -u splunk /opt/splunk/bin/splunk restart` |
| **Check Status** | `sudo -H -u splunk /opt/splunk/bin/splunk status` |

### 5.3 Create Dedicated Index `endpoint`

Using a dedicated index (instead of dumping everything into `main`) keeps searches fast and organized:

![Creating dedicated endpoint index in Splunk](images-lab01/21-splunk-index-endpoint.png)

From Windows Server 2022, verify network reachability to Ubuntu on TCP `9997`:

```powershell
# Windows Server PowerShell
Test-NetConnection -ComputerName 192.168.231.132 -Port 9997
# Output must show: TcpTestSucceeded : True
```

![Test-NetConnection to port 9997](images-lab01/22-test-netconnection-9997.png)

---

## 6. Phase 3: Splunk Universal Forwarder (Windows Server 2022)

### 6.1 Install Splunk Universal Forwarder
- **What it is:** A lightweight log-shipping agent (no web UI, low CPU/RAM).
- **Why we use it:** It collects `Security`, `System`, and `Sysmon` logs and forwards them over TCP `9997` to the Ubuntu Splunk Enterprise indexer.

![Universal Forwarder installer 1](images-lab01/23-uf-install-1.png)

![Universal Forwarder installer 2](images-lab01/24-uf-install-2.png)

![Universal Forwarder installer 3](images-lab01/25-uf-install-3.png)

### 6.2 Configure `inputs.conf` to Ship Security, System & Sysmon Logs

By default, a fresh Universal Forwarder does not know which Windows Event Logs to send. Create the local `inputs.conf` file and restart `SplunkForwarder`:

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

**Why `renderXml = false` for this homelab?**
Setting `renderXml = false` sends human-readable `key=value` logs (`EventCode`, `Image`, `CommandLine`, `DestinationIp`). Splunk extracts these fields automatically without extra Splunkbase Technical Add-ons. In production SOCs, teams often use `renderXml = true` with the official Splunk Add-on for Sysmon for smaller log size and CIM compliance.

![Configuring inputs.conf and restarting SplunkForwarder](images-lab01/26-uf-inputs-conf.png)

### 6.3 Verify Live Log Ingestion in Splunk Web

Run this SPL query to confirm `Security`, `System`, and `Sysmon` logs are arriving in `endpoint`:

```spl
index=endpoint | stats count by host, sourcetype
```

![Splunk statistics table confirming live log ingestion](images-lab01/27-splunk-stats-count.png)

---

## 7. Phase 4: Simulated Attack & Detection Walkthrough

### 7.1 Local Failed Logon Test (`EventCode=4625`)

- **Action:** Press **`Win + L`** to lock the Windows Server VM, enter a wrong password 5 times, then log in with the valid password.
- **MITRE ATT&CK:** **T1110 - Brute Force**.
- **Telemetry:** Security Event `4625` (Failed Logon) repeated 5 times, followed by `4624` (Successful Logon).

```spl
index=endpoint sourcetype="WinEventLog:Sysmon"
```

![Sysmon events in Splunk 1](images-lab01/28-sysmon-events-1.png)

![Sysmon events in Splunk 2](images-lab01/29-sysmon-events-2.png)

```spl
index=endpoint EventCode=4625
```

![Event 4625 results 1](images-lab01/30-event-4625-1.png)

![Event 4625 results 2](images-lab01/31-event-4625-2.png)

![Event 4625 results 3](images-lab01/32-event-4625-3.png)

---

### 7.2 Endpoint Discovery & PowerShell Network Telemetry (`Sysmon IDs 1, 3, 22`)

Trigger commands executed on Windows Server 2022:

```powershell
whoami /priv
net user
net localgroup administrators
Invoke-WebRequest -Uri "https://example.com" -UseBasicParsing
```

#### 1. Privilege Discovery (`whoami /priv`)
Attackers check their current user context and token privileges immediately after gaining access (**T1033**):

```powershell
whoami /priv
```

![Triggering whoami /priv](images-lab01/33-trigger-whoami-priv.png)

```spl
index=endpoint sourcetype="WinEventLog:Sysmon" EventCode=1 whoami.exe
```

![Splunk Sysmon Event ID 1 for whoami /priv](images-lab01/34-splunk-whoami-priv.png)

#### 2. Local Account Discovery (`net user` & `net1.exe`)
Attackers list local accounts to identify high-value targets such as `Administrator` or service accounts (**T1087**):

```powershell
net user
```

![Triggering net user](images-lab01/35-trigger-net-user.png)

```spl
index=endpoint sourcetype="WinEventLog:Sysmon" EventCode=1 (net.exe OR net1.exe) user
```

![Splunk Sysmon Event ID 1 for net.exe and net1.exe](images-lab01/36-splunk-net-user.png)

**Why do we see both `net.exe` and `net1.exe`?**
In Windows, `net.exe` is a front-end wrapper that spawns **`net1.exe`** in the background for commands like `net user` or `net localgroup`. Attackers sometimes run **`net1 user`** directly to bypass basic SIEM rules that only watch `net.exe`.

#### 3. Local Administrators Discovery (`net localgroup administrators`)
Attackers enumerate members of the local `Administrators` group to plan credential theft or privilege escalation:

```powershell
net localgroup administrators
```

![Triggering net localgroup administrators](images-lab01/37-trigger-net-localgroup.png)

```spl
index=endpoint sourcetype="WinEventLog:Sysmon" EventCode=1 (net.exe OR net1.exe) localgroup
```

![Splunk Sysmon Event ID 1 for net localgroup administrators](images-lab01/38-splunk-net-localgroup.png)

#### 4. Outbound PowerShell Web & DNS Correlation (`Invoke-WebRequest`)
Makes PowerShell reach out to `example.com` over HTTPS (`port 443`). The `-UseBasicParsing` flag prevents Windows Server from stalling on an Internet Explorer first-launch prompt (**T1071**):

```powershell
Invoke-WebRequest -Uri "https://example.com" -UseBasicParsing
```

![Triggering Invoke-WebRequest](images-lab01/39-trigger-iwr-example.png)

```spl
index=endpoint sourcetype="WinEventLog:Sysmon" (EventCode=3 OR EventCode=22) powershell
```

DNS query (`Sysmon Event ID 22`):

![Splunk Sysmon Event ID 22 DNS Query](images-lab01/40-splunk-sysmon-id22-dns.png)

TCP HTTPS connection (`Sysmon Event ID 3`):

![Splunk Sysmon Event ID 3 HTTPS connection](images-lab01/41-splunk-sysmon-id3-https.png)

---

### 7.3 Real-Time Splunk Alerting

Create a **Real-time** alert in Splunk Web (**Trigger mode: Digest**, **Severity: Critical** - *not* a 15-minute scheduled search):

```spl
index=endpoint sourcetype="WinEventLog:Security" EventCode=4625
| stats count as failed_attempts by host, EventCode
| where failed_attempts >= 5
```

- **Alert Name:** `EventCode=4625_where_failed_attempts_>=_5`

![Creating the Splunk alert search](images-lab01/42-splunk-alert-search.png)

![Saving the alert as Real-time Critical Digest](images-lab01/43-splunk-alert-realtime.png)

![Configuring the alert trigger condition](images-lab01/44-splunk-alert-condition.png)

---

### 7.4 Network Recon & SMB Brute-Force Attack (Kali → Windows Server 2022)

Check the Windows Server IP address (`192.168.231.130`):

```powershell
ipconfig
```

![Windows Server ipconfig](images-lab01/45-windows-ipconfig.png)

From Kali (`192.168.231.129`), `ping` returns `100% packet loss` because Windows Server 2022 blocks inbound ICMP by default:

```bash
ping -c 3 192.168.231.130
```

![Kali ping blocked by Windows Firewall](images-lab01/46-kali-ping-blocked.png)

#### Nmap Before & After Opening Port 445
Initial Nmap scan shows `998 filtered tcp ports` (including SMB port `445`), while `5357/tcp` (WSDAPI) and `5985/tcp` (WinRM) are open:

```bash
nmap -sC -sV 192.168.231.130
```

![Nmap scan before opening port 445 showing filtered ports](images-lab01/47-nmap-before-filtered.png)

Temporarily allow inbound TCP `445` on Windows Server 2022:

```powershell
New-NetFirewallRule -DisplayName "Lab-Allow-SMB-445" -Direction Inbound -Protocol TCP -LocalPort 445 -Action Allow
```

![Adding temporary Lab-Allow-SMB-445 firewall rule](images-lab01/48-windows-firewall-allow-445.png)

Re-scan port `445` from Kali to confirm it switched from `filtered` to `445/tcp open microsoft-ds`:

```bash
nmap -Pn -p 445 192.168.231.130
```

![Nmap scan after opening port 445 showing 445/tcp open](images-lab01/49-nmap-after-open-445.png)

#### SMB Brute-Force Execution
Send 6 failed authentication attempts against `Administrator` using `smbclient`:

```bash
for i in {1..6}; do smbclient -L //192.168.231.130 -U Administrator%WrongPass$i; done
```

All 6 attempts failed with `NT_STATUS_LOGON_FAILURE`:

![smbclient brute-force attempts returning NT_STATUS_LOGON_FAILURE](images-lab01/50-smbclient-logon-failure.png)

---

### 7.5 Alert Trigger & Event `4625` Attribution

The Splunk alert `EventCode=4625_where_failed_attempts_>=_5` triggered at **`2026-12-23 10:01:43 UTC`** (**Real-time**, **Critical**, **Digest**):

![Splunk triggered alert](images-lab01/51-splunk-triggered-alert.png)

Inspecting the raw `EventCode=4625` event confirms full attacker attribution:
- **Logon Type:** `3` (Remote network login via SMB)
- **Target Account:** `Administrator` (`WORKGROUP`)
- **Workstation Name:** `KALI`
- **Source Network Address & Port:** `192.168.231.129:43760`
- **Authentication Package:** `NTLM` (typical when connecting by IP instead of domain name)
- **Status / Sub Status:** `0xC000006D` / `0xC000006A` (`0xC000006A` specifically means the username exists, but the password was wrong, confirming the attacker found a valid account name)

![Event 4625 attribution details in Splunk](images-lab01/52-event-4625-attribution.png)

---

### 7.6 Monitoring Dashboard (`lab_01_splunk.pdf`)

The exported dashboard PDF (`lab_01_splunk.pdf`, Last 24 hours) currently shows **2 panels**:
1. **Event counts by sourcetype:** `WinEventLog:Security` (`1,763`), `WinEventLog:Sysmon` (`9,522`), `WinEventLog:System` (`2,186`).
2. **Failed logins by host:** `WIN-SRV-2022` `failed_logins = 22`.

![Splunk Lab 01 2-panel dashboard](images-lab01/53-splunk-dashboard.png)

---

## 8. Lessons Learned & Cleanup

### Firewall Cleanup
Remove the temporary SMB firewall rule on Windows Server 2022 (PowerShell as Administrator) to restore the hardened baseline:

```powershell
Remove-NetFirewallRule -DisplayName "Lab-Allow-SMB-445"
```

![Removing temporary Lab-Allow-SMB-445 firewall rule](images-lab01/54-firewall-cleanup.png)

### Key Takeaways & Caveats
- **Real-time vs. scheduled alerting:** This lab used a **Real-time (Digest, Critical)** alert for instant feedback; in high-volume production environments, scheduled searches (e.g., every 5-15 minutes) are preferred to reduce indexer CPU load.
- **Unencrypted S2S forwarding:** Port `9997` forwarding ran in plaintext inside an isolated lab subnet (`192.168.231.0/24`). Production deployments should enforce TLS certificates and `splunktcptoken` authentication.
- **Dashboard scope:** The current exported PDF (`lab_01_splunk.pdf`) covers 2 core panels (sourcetype volume and `failed_logins` by host) and can be expanded with Sysmon process and network panels in future iterations.
