# Lab 04: Windows Sysmon Deployment, Attack Telemetry & Sigma Rules

| Field | Details |
| --- | --- |
| **Platform** | Windows Server |
| **Tools & Stack** | Sysinternals Sysmon (`sysmon64.exe`), SwiftOnSecurity Config, PowerShell, Windows Event Viewer, Sigma |
| **Log Sources & IDs** | Windows Security Event Log (`4624`, `4625`), Sysmon Event IDs `1` (Process Creation), `3` (Network Connection), `22` (DNS Query) |
| **MITRE ATT&CK** | `T1110` (Brute Force), `T1087.001` (Account Discovery: Local Account), `T1033` / `T1069` (Discovery via `whoami /priv`), `T1071.001` (Application Layer Protocol: Web Protocols) |

![Download Sysmon](images/01-download-sysmon.png)

```bash
# Download Sysmon
PS C:\Users\Administrator\Desktop\Sysmon> Invoke-WebRequest -URI "https://download.sysinternals.com/files/Sysmon.zip" -OutFile "Sysmon.zip"
```

![Unzip Sysmon](images/02-unzip-sysmon.png)

```bash 
# Unzip Sysmon
PS C:\Users\Administrator\Desktop\Sysmon> Expand-Archive -Path "Sysmon.zip" -DestinationPath "C:\Users\Administrator\Desktop\Sysmon"
```

Download a config: "https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/refs/heads/master/sysmonconfig-export.xml"

**The default Sysmon config** provided by Microsoft has two big problems:

1. It misses key attacks: By default, Sysmon does not log important things (like network connections/DNS queries, etc..)
2. Too much "junk": Without rules, Windows creates thousands of boring logs every minute, which floods Event Viewer (and later makes SIEM slow and expensive.).

**The SwiftOnSecurity XML config** fixes both problems by acting like a **smart filter**.

1. Cuts the noise: It ignores normal, safe Windows background activity so we do not waste time reading useless logs. 
2. Catches real attacker tricks: It turns on logging for high-risk actions attackers actually do - like suspicious processes (Event ID 1), network connections (Event ID 3), files dropped in Temp folders (Event ID 11), registry persistence (Event ID 13), and DNS queries (Event ID 22).
	

![Download Sysmon Config](images/03-download-sysmon-config.png)

```bash
# Download a Sysmon config
Invoke-WebRequest -URI "https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/refs/heads/master/sysmonconfig-export.xml" -OutFile "sysmonconfig-export.xml"
```

![Install Sysmon64](images/04-install-sysmon64.png)

```bash
# Run the 64-bit Sysmon file with sysmonconfig-export.xml file we downloaded 
.\sysmon64.exe -accepteula -i sysmonconfig-export.xml
# - - -
.\sysmon64.exe # - run the 64-bit Sysmon file
-accepteula # - accept the 'EULA' license agreement 
-i # - install Sysmon as a Windows background service so it starts automatically every time the server boots
sysmonconfig-export.xml # - Load 'SwiftOnSecurity' filter rules right away
```

![Sysmon Install Output](images/05-sysmon-install-output.png)

```text
Sysmon service installed and started successfully.
  Service name: sysmon64
  Driver name:  SysmonDrv
```

To be sure that Sysmon64 successfully started, we can verify it with a simple command:

```bash
Get-Service Sysmon64
```

![Verify Sysmon Service](images/06-verify-sysmon-service.png)

Now let's generate real attack logs

#### 1. So the first one was a Simulation of Brute-Force Attack:
We are looking for `Event IDs` `4625 - Failed Logon` and `4624 - Successful Logon`.
Sysmon does **not** catch these `IDs` - they live in **Windows Logs**.

1. Let's lock our session with a key combination `Win+L`
2. Let's try to "Brute-Force" our `Administrator account` with a wrong password, for example `5555` x `5 times`.
3. Then we have to log in, and see what our Windows Security Event Log captured.

So, open `eventvwr.msc`
1. Within `PowerShell`
2. Or with `Win+R` combination -> `Run`

![Brute-Force Event IDs 4625 and 4624](images/07-bruteforce-4625-4624.png)

#### 2. So, let's trigger Sysmon.

Go to `Applications and Services Logs → Microsoft → Windows → Sysmon → Operational`

![Event Viewer Sysmon Operational Log](images/08-event-viewer-sysmon-log.png)
- - -

```bash
# Our trigger-commands stack. 
whoami /priv 
net user 
Invoke-WebRequest -Uri "https://example.com" -UseBasicParsing
```

#### Let's discuss these triggers:

1. `whoami /priv`

```bash
whoami /priv
```

What does this one do? 
`Shows who you are logged in as and lists your privileges`
So, the logic is: Right after hacking a machine, an attacker checks "Am I already an Admin, or do I need to escalate my privileges?"
So we try to catch this with `Sysmon Event ID 1` (Process Creation) - records `whoami.exe` and the exact command line.
![Trigger whoami /priv](images/09-trigger-whoami-priv.png)

So let's trigger `Sysmon Event ID 1`

![Sysmon Event ID 1 whoami /priv](images/10-sysmon-id1-whoami.png)

And Sysmon successfully catches our event `whoami /priv`.

```bash
#so what do we catch here?
Process Create:
RuleName: -
UtcTime: 2026-12-20 12:17:53.450 # - time of trigger
ProcessGuid: {d81c8dbf-c771-6b27-ca01-000000000300} 
ProcessId: 4360 # - process id
Image: C:\Windows\System32\whoami.exe # - image exe
FileVersion: 10.0.20348.1 (WinBuild.160101.0800)
Description: whoami - displays logged on user information
Product: Microsoft® Windows® Operating System
Company: Microsoft Corporation
OriginalFileName: whoami.exe
CommandLine: "C:\Windows\system32\whoami.exe" /priv # - exact command executed
CurrentDirectory: C:\Users\Administrator\Desktop\Sysmon\
User: WIN-OIVJGML2945\Administrator # - who initiated this command
LogonGuid: {d81c8dbf-9cd2-6b27-322f-320000000000}
LogonId: 0x322F32
TerminalSessionId: 1
IntegrityLevel: High
Hashes: MD5=F0A0791523F2F55790337C5E401F27A1,SHA256=A703FCBC2159F86FD6F7BDFDCB6140042EECE715B108DE843575B5D688ADFBF5,IMPHASH=62935820E434AF643547B7F5F5BD0292 # - MD5 hash
ParentProcessGuid: {d81c8dbf-9d06-6b27-4601-000000000300}
ParentProcessId: 5700 # - parent process
ParentImage: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
ParentCommandLine: "C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" 
ParentUser: WIN-OIVJGML2945\Administrator # - parent user
```
- - -

2. `net user`

```bash
net user
```

What does it do?
Lists `all user accounts` that exist on that **Windows Server**.
Why attackers run it: They want to see other accounts (like `Administrator` or service accounts) to steal or target next.
So we try to catch this one with `Sysmon Event ID 1` (Process Creation) - records `net.exe` running from `PowerShell`.

![Trigger net user](images/11-trigger-net-user.png)

So let's trigger `Sysmon Event ID 1`

![Sysmon Event ID 1 net.exe and net1.exe](images/12-sysmon-id1-net-net1.png)

**Event #1 (`12:24:55.367`):** `powershell.exe` (PID `5700`) launched **`net.exe`** (PID `3716`).
**Event #2 (`12:24:55.400`):** Just 33 milliseconds later, **`net.exe`** (PID `3716`) launched **`net1.exe`** (PID `4632`). Notice that `ParentProcessId` in Event #2 is `3716` - that proves `net.exe` is the parent of `net1.exe`!

##### Why Windows Does This

In Windows, `net.exe` is mostly just a front-end wrapper. For commands like `net user` or `net localgroup`, Windows passes the real work over to **`net1.exe`** in the background.

**Attacker bypass trick:** Because many basic SIEM rules only watch for `net.exe`, smart attackers type **`net1 user`** directly to hide from alerts.

- - -
#### How does `Sysmon Event ID 1` work? (or any other `ID`)

So if we take a look at `sysmonconfig-export.xml`, we see that we catch ALL Events except `EXCLUDE` = list of events. So if we can't find some event in this ID list, we catch that one.

![Sysmon Config Exclude Rules](images/13-sysmon-config-exclude-rules.png)

3. `Invoke-WebRequest`

```bash
Invoke-WebRequest -URI "https://example.com" -UseBasicParsing
```

What does it do?
Makes `PowerShell` reach out to `example.com` over `HTTPS` (`port 443`).
The `-UseBasicParsing` flag tells Windows Server to grab the web page directly without trying to launch a web browser in the background (which causes an error on fresh Windows Server).

`example with -UseBasicParsing`

![Invoke-WebRequest with -UseBasicParsing](images/14-iwr-with-usebasicparsing.png)

`example without -UseBasicParsing`

- Without that flag, PowerShell **pauses and waits** for a human to click **Close**.
- If that script runs in the background with no user watching the screen, nobody ever clicks **Close** - so the script freezes forever and never gets the `200 OK`

![Invoke-WebRequest without -UseBasicParsing](images/15-iwr-without-usebasicparsing.png)

With the flag we receive our `200 OK` without any freeze and block error.
So the hackers always use this flag.
So with this command we trigger `Sysmon Event ID 3` (Network Connection - `powershell.exe` connecting out on port 443) and `Event ID 22` (DNS Query - looking up `example.com`).

##### So we triggered `Sysmon Event ID 3` (Network connection detected.)

![Sysmon Event ID 3 PowerShell Network Connection](images/16-sysmon-id3-powershell.png)

And also here is our `DNS QUERY`, `EVENT ID 22`:

![Sysmon Event ID 22 DNS Query](images/17-sysmon-id22-dns.png)


Why `Invoke-WebRequest` instead of `ping`? Because `powershell.exe` making an outbound HTTPS request is guaranteed to trigger Sysmon network and DNS alerts!

![ping vs Invoke-WebRequest 1](images/18-ping-vs-iwr-1.png)

![ping vs Invoke-WebRequest 2](images/19-ping-vs-iwr-2.png)

**No ports and no "connection":** `ping` does **not** use TCP or UDP, and it does **not** use ports at all. It uses **ICMP**, which only sends simple "Are you alive?" packets - not a TCP connection. Because Sysmon **Event ID 3** only monitors **TCP and UDP**, it cannot log `ping` traffic.

Because Sysmon is blind to ICMP traffic, clever attackers sometimes hide commands or stolen data inside `ping` packets (**ICMP Tunneling**). That is why a real SOC never trusts just one tool - we combine **Sysmon** (endpoint logs) with **Firewall logs, Wireshark, or Suricata** (network logs) to catch ICMP traffic.

### Sigma rules (`net/net1` and `whoami /priv`)

- [whoami_priv_discovery.yml](sigma-rules/whoami_priv_discovery.yml)
- [net_net1_account_discovery.yml](sigma-rules/net_net1_account_discovery.yml)

```yaml
title: Privilege Discovery via Whoami
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|endswith: '\whoami.exe'
        CommandLine|contains:
            - '/priv'
            - '/all'
    condition: selection
level: low
```

```yaml
title: Local Account Discovery via Net or Net1
status: experimental
description: Detects local user account enumeration using net.exe or the net1.exe bypass.
author: doctornmap
date: 2026-12-20
tags:
    - attack.discovery
    - attack.t1087.001
logsource:
    category: process_creation
    product: windows
detection:
    selection_img:
        Image|endswith:
            - '\net.exe'
            - '\net1.exe'
    selection_cli:
        CommandLine|contains: 'user'
    condition: selection_img and selection_cli
falsepositives:
    - Legitimate system administrator account checks
level: low
```