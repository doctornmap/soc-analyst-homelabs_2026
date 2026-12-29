# Lab 03: Network Traffic & PCAP Forensics — NetSupport RAT (*The Lucky Turkey*)

![NetSupport RAT IDS Alert Overview](images/01-ids-alert-overview.png)
- - -
## 1. Executive Summary
This lab documents a SOC Tier 1 network forensics investigation of a real-world **NetSupport RAT** infection captured in a Windows Active Directory environment (`2026-11-10-traffic-analysis-exercise.pcap` from Malware-Traffic-Analysis.net).

Starting from a single IDS alert pointing to C2 IP **`93.152.209[.]36:443`**, I analyzed the packet capture in Wireshark, identified the compromised workstation and user account, inspected the C2 beaconing payload, pivoted to uncover a malicious web redirect domain (`adsmanagertgo[.]click`), and ruled out a suspicious-looking HTTP `.exe` download as a legitimate Microsoft Defender update (false positive).

| Field | Details |
| :--- | :--- |
| **Investigation Type** | Network Forensics / PCAP Triage (SOC Tier 1) |
| **Case Source** | Malware-Traffic-Analysis.net — *The Lucky Turkey* (`2026-11-10`) |
| **Malware Family** | NetSupport RAT (abused NetSupport Manager remote access tool) |
| **Tools Used** | Wireshark, VirusTotal (OSINT) |
| **Verdict** | **True Positive** — Active NetSupport RAT C2 beaconing confirmed |

![Wireshark UTC Filter Setup](images/02-wireshark-utc-filter.png)
- - -
## 2. Core SOC Investigation Findings

| #      | Question                                          | Verified Answer                                                                                | Evidence                                    |
| :----- | :------------------------------------------------ | :--------------------------------------------------------------------------------------------- | :------------------------------------------ |
| **Q1** | Date & Start Time of NetSupport RAT Traffic (UTC) | `2026-11-10 18:22:07 UTC` *(TCP SYN: `18:22:07.509531Z`, first HTTP POST: `18:22:07.728744Z`)* | `ip.addr == 93.152.209.36`                  |
| **Q2** | Infected Windows Client IP                        | `10.11.10.147`                                                                                 | TCP SYN Source IP                           |
| **Q3** | Infected Client MAC Address                       | `00:12:f0:e5:17:43` *(Intel)*                                                                  | Ethernet II `Src`                           |
| **Q4** | Infected Host Name                                | `DESKTOP-5OMVI3L` *(Domain: `theluckyturkey.com`)*                                             | Kerberos `CNameString` (`desktop-5omvi3l$`) |
| **Q5** | Windows User Account Name                         | `edward.winslow`                                                                               | Kerberos `AS-REQ` (`CNameString`)           |
- - -
## 3. Step-by-Step Analysis

### 3.1 C2 Traffic Identification & 60-Second Beaconing
After setting Wireshark to **UTC Date and Time of Day**, I filtered for the alerted C2 IP (`ip.addr == 93.152.209.36`):
* The infected host (`10.11.10.147`) initiated a TCP handshake to **`93.152.209[.]36:443`** at **`2026-11-10 18:22:07.509531Z`**.
* Immediately after the handshake (`18:22:07.728744Z`), the host began sending plain-text HTTP `POST` requests to `http://93.152.209[.]36/fakeurl.htm` over TCP port `443`.
* Checking the `Delta` column confirmed a steady **~60-second beaconing interval** (`18:23:08Z`, `18:24:08Z`, `18:25:08Z`, `18:26:08Z`, `18:27:08Z`, `18:28:08Z`, `18:29:08Z`), which is a strong indicator of automated C2 check-ins.

![C2 60-Second Beaconing Delta](images/03-c2-60s-beaconing-delta.png)

- - -
### 3.2 Host & User Attribution via Kerberos
To identify the compromised workstation and user inside Active Directory (`10.11.10.0/24`, DC at `10.11.10.10`), I filtered Kerberos authentication traffic for `10.11.10.147`:

1. **Host Name & MAC Address:** Filtering `kerberos.CNameString && ip.addr == 10.11.10.147` showed Frame 99 (`AS-REQ`) with machine account `desktop-5omvi3l$` (`DESKTOP-5OMVI3L`), realm `theluckyturkey.com`, and source MAC `00:12:f0:e5:17:43`.

![Kerberos Host and MAC Attribution](images/04-kerberos-host-mac-attribution.png)

2. **User Account:** Excluding machine accounts (`$`) with `kerberos.CNameString && !(kerberos.CNameString contains "$") && ip.addr == 10.11.10.147` isolated Frame 902 (`AS-REQ`), revealing the active domain user **`edward.winslow`**.

![Kerberos User Attribution edward.winslow](images/05-kerberos-user-edward-winslow.png)

- - -
### 3.3 C2 Payload Analysis (`Follow TCP Stream`)
Following TCP Stream 132 (`125 client packets`, `2 server packets`, `29 kB` total) revealed classic NetSupport RAT signatures:
* **Protocol Mismatch on Port 443:** Instead of encrypted TLS, the malware used **plain-text HTTP** over port `443` to blend in with standard HTTPS traffic.
* **Hardcoded Signature Headers:**
  * `POST http://93.152.209[.]36/fakeurl.htm HTTP/1.1`
  * `User-Agent: NetSupport Manager/1.3`
  * `Content-Type: application/x-www-form-urlencoded`
* **Encrypted Heartbeat Payload:** The HTTP body contained repeating `Content-Length: 36` blocks (`CMD=ENCD`, `ES=1`, `DATA=...`), confirming encrypted C2 keep-alive beaconing rather than bulk data exfiltration.

![Follow TCP Stream 132 NetSupport Headers](images/06-follow-tcp-stream-132-headers.png)
- - -
![Follow TCP Stream 132 Encrypted Payload](images/07-follow-tcp-stream-132-payload.png)

- - -
### 3.4 Pivoting: Initial Access Context & False Positive Triage
To look beyond the initial alert, I ran `(dns.qry.name || http.request || tls.handshake.extensions_server_name) && ip.addr == 10.11.10.147` to inspect web activity before and after the infection:

![DNS HTTP TLS Pivot Timeline](images/08-pivot-dns-http-tls-timeline.png)

* **Malicious Pivot — `adsmanagertgo[.]click` (True Positive):**
  * At `18:20:43 UTC`, the host contacted `crownherliving[.]com` (`66.223.49[.]89`), followed one second later (`18:20:44 UTC`) by a TLS handshake to **`adsmanagertgo[.]click`** (`172.67.217[.]8`)—roughly 83 seconds before NetSupport C2 traffic began.
  * VirusTotal confirmed **`adsmanagertgo[.]click`** as malicious (**`18 / 92`** vendors, Community Score `-69`), created only **1 month ago** (Registrar: `Hosting Concepts B.V. d/b/a Registrar.eu`), and tagged `new_domain_2m` and `known infection source`.
- - -
![VirusTotal Malicious Domain adsmanagertgo.click](images/09-virustotal-adsmanagertgo-click.png)
- - -
* **False Positive Ruled Out — `au.download.windowsupdate.com`:**
  * At `18:30:16 UTC`, Frame 25984 showed a plain HTTP `.exe` download (`am_delta_patch_1.463.227.0_20ad56408249a83034b2b3e48fb1c09d0b9c6bb9.exe`) from `au.download.windowsupdate.com` (`199.232.214.172`) using `User-Agent: Microsoft-Delivery-Optimization/10.1`.
  * Checking VirusTotal confirmed **`0 / 92`** detections, `top-1K` reputation, and a 29-year domain age (`CSC Corporate Domains, Inc.`). This was verified as a **legitimate Microsoft Defender antivirus definition update** and closed as a false positive.
- - -
![VirusTotal Benign Microsoft Update](images/10-virustotal-windowsupdate-fp.png)

- - -
### 3.5 C2 IP OSINT (`93.152.209[.]36`)
Checking the alerted C2 IP **`93.152.209[.]36`** (`93.152.209.0/24`) on VirusTotal confirmed malicious infrastructure:
* **VirusTotal Detections:** **`9 / 92`** security vendors (including Fortinet, Kaspersky, Forcepoint ThreatSeeker, AlphaSOC, and SOCRadar)
* **Community Score:** `-11`
* **ASN / Owner:** `AS 58215 (Omniline Investment s.r.o.)`
* **Country:** Bulgaria (`BG`)
- - -
![VirusTotal C2 IP 93.152.209.36](images/11-virustotal-c2-ip-93-152-209-36.png)
- - -
## 4. Indicators of Compromise (IOCs)

### Malicious IOCs (Block & Hunt)
| Type           | Indicator (Defanged)                 | Context / Role                              | OSINT Verdict                                           |
| :------------- | :----------------------------------- | :------------------------------------------ | :------------------------------------------------------ |
| **IPv4**       | `93.152.209[.]36`                    | NetSupport RAT C2 Server (TCP/443)          | VirusTotal `9/92` (`AS 58215`, BG)                      |
| **URL**        | `hxxp://93.152.209[.]36/fakeurl.htm` | NetSupport RAT HTTP C2 beacon URI           | Confirmed C2 endpoint                                   |
| **User-Agent** | `NetSupport Manager/1.3`             | Hardcoded NetSupport RAT HTTP header        | Malicious / unauthorized RMM                            |
| **Domain**     | `adsmanagertgo[.]click`              | Suspicious redirect / initial access domain | VirusTotal `18/92` (1 mo old, `known infection source`) |

### Benign Activity (Do NOT Block)
| Indicator | Reason |
| :--- | :--- |
| `au.download.windowsupdate.com` (`199.232.214.172`) | Legitimate Microsoft Defender definition update (`0/92` on VirusTotal) |
| `10.11.10.10` | Internal Active Directory Domain Controller (`THELUCKYTURKEY`) |

---

## 5. MITRE ATT&CK Mapping

| Tactic | Technique ID | Technique Name | Observed Evidence |
| :--- | :--- | :--- | :--- |
| **Initial Access** | `T1189` | Drive-by Compromise | Redirect to newly registered malicious domain `adsmanagertgo[.]click` right before C2 start |
| **Command and Control** | `T1219` | Remote Access Software | Unauthorized use of NetSupport Manager (`NetSupport Manager/1.3`) as a RAT |
| **Command and Control** | `T1071.001` | Application Layer Protocol: Web Protocols | C2 communication carried over HTTP `POST /fakeurl.htm` |
| **Command and Control** | `T1571` | Non-Standard Port | Plain-text HTTP C2 traffic transmitted over TCP port `443` |
| **Command and Control** | `T1573` | Encrypted Channel | Encrypted `CMD=ENCD` payload inside HTTP `POST` body |

---

## 6. SOC Tier 1 Containment & Remediation Plan
1. **Host Isolation:** Immediately isolate `DESKTOP-5OMVI3L` (`10.11.10.147`) via EDR/NAC to stop active NetSupport RAT C2 beaconing.
2. **Account Containment:** Force a password reset and revoke active Kerberos/Active Directory sessions for **`edward.winslow`**.
3. **Network Blocking:** Block `93.152.209[.]36` and `adsmanagertgo[.]click` at the perimeter firewall, proxy, and DNS filter.
4. **Enterprise Hunt:** Search proxy, firewall, and EDR logs across the organization for `NetSupport Manager/1.3`, `/fakeurl.htm`, `93.152.209[.]36`, and `adsmanagertgo[.]click` to check if any other endpoints were affected.
5. **Eradication & Recovery:** Escalate to Tier 2/IR to check persistence (Run keys, Scheduled Tasks, `client32.exe` artifacts), collect forensic evidence, and reimage the host if full remediation cannot be verified.

---

## 7. Lessons Learned
* **Always set Wireshark to UTC first** and sort by packet number (`No.`) so incident timelines stay accurate.
* **Verify `.exe` downloads before alerting:** Plain HTTP downloads from Microsoft Update can look suspicious at first glance, so checking User-Agent, domain age, and VirusTotal prevents noisy false-positive escalations.
* **Check `Delta` times and TCP streams:** Even when the inner payload is encrypted (`CMD=ENCD`), plain-text HTTP headers on port 443 and an exact 60-second heartbeat interval immediately expose NetSupport RAT C2 traffic.

