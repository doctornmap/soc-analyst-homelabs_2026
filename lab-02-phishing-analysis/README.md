# Lab 02: Phishing Email Analysis & Header Forensics (Real-World FFGolf Case)

## 1. Overview & Verdict

This lab investigates a real-world phishing campaign targeting **French Golf Federation (FFGolf)** members regarding **2027 license renewals** (Nov 28-29, 2026), confirmed by FFGolf's official security alert (Nov 30, 2026) following their Nov 19, 2026 data-leak warning.

**Final SOC Verdict:** **Confirmed Phishing (High-Evasion Campaign)**
- **Why it bypassed basic filters:** The email passed `SPF`, `DKIM`, and `DMARC` (`p=REJECT`) from legitimate FFGolf mail infrastructure (`ffg-mta03.ffgolf.org`, `185.43.242.161`) and received `SCL:1` / `SFV:NSPM` (`Not Spam`).
- **How it was caught:** Decoding the **Base64** MIME body in **CyberChef** exposed urgency-driven social engineering and a lookalike domain (`malicencegolf[.]com`). OSINT via **AbuseIPDB** and **VirusTotal** confirmed `180[.]178[.]191[.]53` is linked to multi-brand phishing reports (PhishFort) and **cloaking/iframe evasion** (`0/93` detections on VirusTotal).

| Field | Details |
| --- | --- |
| **Tools Used** | MXToolbox Email Header Analyzer, CyberChef (`From Base64`), Browserling Sandbox, AbuseIPDB, IP WHOIS, VirusTotal |
| **Suspicious Domain** | `malicencegolf[.]com` (`hxxps://malicencegolf[.]com/?licence=...`) |
| **Malicious Hosting IP** | `180[.]178[.]191[.]53` (AbuseIPDB / Plesk) |
| **Legitimate / Redirect Infrastructure** | `ffg-mta03.ffgolf.org` (`185[.]43[.]242[.]161`), `PA4PR04CU001.outbound.protection.outlook.com` (`40[.]107[.]162[.]134`), `34[.]36[.]15[.]118` (Google Frontend for `coucou.ffgolf.org`) |

![FFGolf official phishing alert](images/01-ffgolf-official-alert.png)

![Phishing email preview](images/02-phishing-email-preview.png)

---

## 2. MITRE ATT&CK Mapping

| Technique ID | Technique Name | Observed Behavior | Detection / Analysis Method |
| --- | --- | --- | --- |
| **T1566.002** | Phishing: Spearphishing Link | License renewal lure with `malicencegolf[.]com` link and Dec 15 deadline urgency | CyberChef Base64 decode + URL inspection |
| **T1027** | Obfuscated Files or Information | MIME HTML body encoded in Base64 (note: Base64 MIME is normal for French UTF-8 emails, not always intentional malware obfuscation) | CyberChef `From Base64` |
| **T1583.001** | Acquire Infrastructure: Domains | Lookalike domain `malicencegolf[.]com` impersonating `ffgolf.org` | Domain & AbuseIPDB OSINT |
| **T1656** | Impersonation | Impersonating FFGolf license renewal communications | Email lure + sender context |
| **T1036** | Masquerading / Cloaking | `0/93` VT score; iframe/service-worker redirect to `ffgolf.org` | VirusTotal behavior/redirect trace |

---

## 3. Phase 1: Email Header Forensics

We extracted the raw email headers and analyzed them in **MXToolbox Email Header Analyzer** (`https://mxtoolbox.com/EmailHeaders.aspx`).

![Email source view](images/03-email-source-view.png)

![Raw email headers](images/04-email-raw-headers.png)

![MXToolbox Email Header Analyzer](images/05-mxtoolbox-header-analyzer.png)

### 3.1 Authentication & Mail Hops
- **`Authentication-Results`:** `SPF=pass`, `DKIM=pass`, `DMARC=pass (p=REJECT)`
- **`ARC`:** Hop 1 showed `dkim=none`
- **Sending MTA to Microsoft 365:** Hostname `ffg-mta03.ffgolf.org`, IP `185[.]43[.]242[.]161`
- **Handoff to Yahoo:** `PA4PR04CU001.outbound.protection.outlook.com` (`40[.]107[.]162[.]134`)

![SPF, DKIM, and DMARC pass results](images/06-spf-dkim-dmarc-pass.png)

![MXToolbox mail hops 1](images/07-mxtoolbox-hops-1.png)

![MXToolbox mail hops 2](images/08-mxtoolbox-hops-2.png)

### 3.2 Spam Filtering Headers (`SCL` & `SFV`)
- **`SCL:1` (Spam Confidence Level, -1 to 9):** `1` means delivered directly to the inbox (not classified as spam).
- **`SFV:NSPM` (Spam Filtering Verdict):** `NSPM` = Not Spam.

> **Analyst Note:** Headers like `SCL:1` and `SFV:NSPM` can be forged if an attacker injects fake headers. Always verify which `Received` server added them and cross-check against `SPF/DKIM/DMARC`. Even when authentication passes legitimately (as in this case, likely due to compromised/abused sender infrastructure), an analyst must still inspect the message body and URLs.

![SCL and SFV headers](images/09-scl-sfv-headers.png)

---

## 4. Phase 2: Payload Deobfuscation (CyberChef)

The email body used `Content-Type: text/html; charset=UTF-8` with `Content-Transfer-Encoding: base64`. Decoding the Base64 block in **CyberChef** (`From Base64`) revealed the full social-engineering lure:

- **Urgency / Time Pressure:** Subject `"Renouvellement de votre licence - action requise avant le 15 décembre"` pressures the victim to act before December 15, claiming their license expires on December 31, 2026 and takes under two minutes to renew.
- **Credential-Harvesting / Scam Link:** `hxxps://malicencegolf[.]com/?licence=...` (a lookalike domain impersonating the official `ffgolf.org` domain).

![CyberChef Base64 decode revealing phishing link](images/10-cyberchef-base64-decode.png)

---

## 5. Phase 3: Sandbox & Threat Intelligence (OSINT)

### 5.1 Isolated Sandbox Inspection (Browserling)
To avoid exposing our host IP or browser session, we opened `hxxps://malicencegolf[.]com/?licence` inside an isolated **Browserling** sandbox (`Windows 10 / Chrome 156`):
- The domain returned **`503 Service Unavailable`** (`Apache Server at malicencegolf[.]com Port 443`), indicating the phishing landing page had already been taken down or rotated.
- Visiting the resolved IP **`180[.]178[.]191[.]53`** directly displayed a **Plesk Web Server's Default Page**.

![Browserling sandbox showing 503 Service Unavailable](images/11-browserling-503-unavailable.png)

![Browserling URL bar showing malicencegolf.com](images/12-browserling-url-bar.png)

![Direct IP 180[.]178[.]191[.]53 showing Plesk default page](images/13-ip-plesk-default-page.png)

### 5.2 AbuseIPDB & IP WHOIS (`180[.]178[.]191[.]53`)
Querying `malicencegolf[.]com` on **AbuseIPDB** resolved it to **`180[.]178[.]191[.]53`**:
- **ISP / ASN:** `Telecom Services (LDI) Provider` (`AS399979`), domain `493networking.cc`, located in **Frankfurt am Main, Hesse, Germany**.
- **Abuse History:** **3 reports** from **PhishFort** (`2026-12-02`, `2026-12-11`, `2026-12-13`) categorized under **`Phishing`** and **`Bad Web Bot`**, including reports for **cloaking**, **credential harvesting**, and impersonating **Wero** and **Netflix**.
- **IP WHOIS:** `180.0.0.0/8` (`APNIC-180`), allocated to **APNIC** (South Brisbane, QLD, Australia).

![AbuseIPDB overview for 180[.]178[.]191[.]53](images/14-abuseipdb-ip-overview.png)

![AbuseIPDB PhishFort phishing reports](images/15-abuseipdb-phishfort-reports.png)

![IP WHOIS details for 180[.]178[.]191[.]53](images/16-whois-apnic-180.png)

### 5.3 VirusTotal URL Analysis (`hxxps://malicencegolf[.]com/`)
- **Vendor Score:** **`0/93`** security vendors flagged the URL as malicious (`Fortinet` flagged it as **`Spam`**).
- **Cloaking / Redirect Behavior:** VirusTotal's URL trace (`2026-12-02 02:28:08 UTC`, IP `34[.]36[.]15[.]118`, Google Frontend) recorded a redirect/iframe load to:
  `https://coucou.ffgolf.org/_/service_worker/6b40/sw_iframe.html?origin=https%3A%2F%2Fwww.ffgolf.org&1p=1`
  Attackers use cloaking to show benign or official content to automated scanners while serving phishing pages to real targets.

![VirusTotal URL report showing cloaking redirect](images/17-virustotal-cloaking-redirect.png)

---

## 6. Indicators of Compromise (IOCs) & SOC Recommendations

### Malicious IOCs (Block / Alert)
| Type | Indicator | Context |
| --- | --- | --- |
| **Domain** | `malicencegolf[.]com` | Lookalike phishing domain impersonating `ffgolf.org` |
| **URL** | `hxxps://malicencegolf[.]com/?licence=` | Decoded Base64 lure link |
| **IPv4** | `180[.]178[.]191[.]53` | Malicious hosting IP (`AS399979`), 3 PhishFort phishing reports (infrastructure reuse across FFGolf, Wero, and Netflix) |

### Benign / Do NOT Block (Legitimate Infrastructure)
| Type | Indicator | Context |
| --- | --- | --- |
| **IPv4** | `34[.]36[.]15[.]118` | Google Frontend serving `coucou.ffgolf.org` (legitimate redirect target) |
| **IPv4** | `40[.]107[.]162[.]134` | `PA4PR04CU001.outbound.protection.outlook.com` (Microsoft 365 outbound relay) |
| **IPv4** | `185[.]43[.]242[.]161` | `ffg-mta03.ffgolf.org` (legitimate FFGolf mail server) |

### SOC Takeaways
1. **Never stop at SPF/DKIM/DMARC:** Legitimate-looking authentication only proves where the mail came from, not that the message is safe.
2. **Always decode Base64/obfuscated MIME parts:** Attackers hide urgency lures and lookalike URLs inside Base64-encoded HTML bodies.
3. **Never trust a `0/93` VirusTotal score alone:** Combine VT behavior traces with **AbuseIPDB**, **WHOIS**, and sandbox checks to catch cloaking and shared phishing infrastructure.
