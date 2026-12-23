# SOC Analyst Homelab Portfolio (2026)

Hands-on blue-team homelabs built for **SOC Tier 1 / Junior Detection Engineering** readiness. Each lab includes live attack simulation, log analysis, MITRE ATT&CK mapping, detection rules, and visual evidence.

## Labs Index

| Lab | Topic | Key Tools & Artifacts | Status |
| --- | --- | --- | --- |
| **[Lab 01](./lab-01-splunk-siem/)** | Splunk Enterprise SIEM & Real-Time Brute-Force Alerting | Splunk `10.9.0.3`, Universal Forwarder, Sysmon, Nmap, SMB (`Event 4625`) | Done |
| **Lab 02** | Phishing Email Analysis & Header Forensics | Email Headers (`SPF`/`DKIM`/`DMARC`), OSINT, IOC Defanging | In Progress |
| **Lab 03** | Network Traffic & PCAP Forensics | Wireshark, TCP/HTTP/DNS Analysis | Planned |
| **[Lab 04](./lab-04-windows-sysmon/)** | Windows Sysmon Deployment, Attack Telemetry & Sigma Rules | Sysmon v15.31, SwiftOnSecurity Config, Event IDs `1`/`3`/`22`, Sigma | Done |
| **Lab 05** | Vulnerability Scanning & Risk Triage | Nmap, OpenVAS / Nessus | Planned |
| **Lab 06** | Linux Log Analysis & SSH Brute-Force Detection | Ubuntu, `auth.log`, `fail2ban` / SIEM | Planned |
| **Lab 07** | Firewall Rules & Network Segmentation | pfSense / Windows Firewall / UFW | Planned |
| **Lab 08** | Incident Response Playbook & Final SOC Case Study | Full Triage Report, Containment, MITRE ATT&CK | Planned |

## Core Skills & Stack
* **SIEM & Telemetry:** Splunk Enterprise, Splunk Universal Forwarder, Windows Security Logs, Sysmon
* **Detection & Frameworks:** SPL, Sigma Rules, MITRE ATT&CK
* **Systems & Network:** Windows Server 2022, Ubuntu Server, Kali Linux, Nmap, SMB/NTLM


