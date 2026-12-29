# Lab 06: Linux SSH Brute-Force Detection & Python Log Parser

## 1. Executive Summary

This lab demonstrates **Linux authentication log forensics**, **custom Python detection scripting**, and **UFW host containment** against a simulated SSH brute-force attack.

Using **Kali Linux** (`192.168.231.129`) against **Ubuntu Server 26.04.1 LTS** (`192.168.231.132`), I executed a multi-wave Hydra password-guessing campaign followed by a successful login (`T1110.001` -> `T1078`), triaged `/var/log/auth.log` with Linux CLI tools, built a zero-dependency Python parser (`scripts/ssh_log_parser.py`) to correlate failed and accepted logins, exported a CSV triage report, and blocked the attacker IP at the host firewall (`ufw`).

| Field | Details |
| --- | --- |
| **Engagement Type** | Linux Log Forensics, Python Automation & Host Containment |
| **MITRE ATT&CK** | `T1110.001` (Brute Force: Password Guessing), `T1078` (Valid Accounts) |
| **Target Host** | `ubuntuserver` (`192.168.231.132`, Ubuntu `26.04.1 LTS`, Kernel `7.0.0-48-generic`) |
| **Attacker VM** | `kali` (`192.168.231.129`, Hydra `v9.7`) |
| **Tools Used** | OpenSSH, Hydra, Linux CLI (`grep`, `awk`, `sort`, `uniq`), Python 3 (`re`, `csv`, `argparse`, `collections`), UFW |
| **Detection Result** | `30` failed attempts (`20` invalid users) + `2` accepted logins from `192.168.231.129` (`[CRITICAL]`) |
| **Containment Verified** | UFW rule `[1] 22 DENY IN 192.168.231.129` -> Kali `ssh` failed with `Connection timed out` |

### Attack, Detection & Containment Flow

```mermaid
flowchart TD
    A["1. Hydra Waves A & B<br><small>192.168.231.129 → 30 Failed Logins</small>"] --> B["2. Wave C: Valid Login<br><small>doctor@192.168.231.132 Accepted</small>"]
    B --> C["3. Linux CLI Triage<br><small>grep / awk on /var/log/auth.log</small>"]
    C --> D["4. Python Log Parser<br><small>Alerts BRUTE FORCE + CRITICAL Correlation + CSV</small>"]
    D --> E["5. UFW Containment<br><small>DENY IN 192.168.231.129 → Timed Out</small>"]
```

---

## 2. Lab Setup & Target Verification (`ubuntuserver`)

1. Verified the Ubuntu Server IP (`192.168.231.132`) and enabled OpenSSH (`ssh.service` active and listening on `0.0.0.0:22` and `:::22` at `2026-12-29 19:39:20 UTC`).
2. Confirmed `passwordauthentication yes` via `sudo sshd -T | grep -i passwordauthentication` for the controlled lab simulation.

```bash
hostname -I
sudo systemctl enable --now ssh
sudo systemctl status ssh --no-pager
sudo sshd -T | grep -i passwordauthentication
```

![Ubuntu Server IP and active SSH service](images/01-ubuntu-ssh-setup.png)

![Confirming passwordauthentication yes in sshd](images/02-sshd-passwordauth-yes.png)

---

## 3. Attack Simulation from Kali Linux (`192.168.231.129`)

### 3.1 Connectivity & Custom Wordlists
Verified network reachability (`0% packet loss` to `192.168.231.132`) and created two compact wordlists (`/tmp/lab_pass.txt` with 10 passwords and `/tmp/lab_users.txt` with `admin`, `test`, `deploy`, `postgres`):

```bash
ip a
ping -c 3 192.168.231.132
printf "123456\npassword\nadmin123\nletmein\nqwerty\nwelcome1\nroot2026\nsummer2026\nwrongpass1\nwrongpass2\n" > /tmp/lab_pass.txt
printf "admin\ntest\ndeploy\npostgres\n" > /tmp/lab_users.txt
```

![Kali IP and ping reachability to Ubuntu Server](images/03-kali-network-ping.png)

![Creating compact lab wordlists on Kali](images/04-kali-wordlists-created.png)

### 3.2 Three-Wave Attack Execution
- **Wave A (Username Guessing):** `hydra -L /tmp/lab_users.txt -P /tmp/lab_pass.txt -t 4 ssh://192.168.231.132` generated `Invalid user` / `Failed password` events (`test`, `admin`) before sshd rate-throttling dropped excess concurrent connections.
- **Wave B (Targeted Brute Force):** `hydra -l doctor -P /tmp/lab_pass.txt -t 2 ssh://192.168.231.132` sent 10 targeted password guesses against `doctor`.
- **Wave C (Compromise Simulation):** Logged in via `ssh doctor@192.168.231.132` and ran post-login recon (`whoami; id; uname -a; exit`).

![Hydra Wave A invalid user guessing](images/05-hydra-wave-a-invalid-users.png)

![Hydra Wave B targeted brute force against doctor](images/06-hydra-wave-b-targeted-doctor.png)

![Wave C successful SSH login and recon](images/07-wave-c-ssh-login-recon.png)

---

## 4. Linux CLI Log Investigation

Copied `/var/log/auth.log` (`23K`, ISO-8601 UTC timestamps) to `~/auth_lab.log` and ran core SOC triage commands:

```bash
sudo cp /var/log/auth.log ~/auth_lab.log
sudo chown $USER:$USER ~/auth_lab.log

# 1. View recent failed logins
grep -E "Failed password|Invalid user" ~/auth_lab.log | tail -n 15

# 2. Rank attacker source IPs
grep "Failed password" ~/auth_lab.log | grep -oE "from [0-9.]+" | sort | uniq -c | sort -nr

# 3. Rank targeted usernames
grep "Failed password" ~/auth_lab.log | awk '{for(i=1;i<=NF;i++) if($i=="for") print $(i+1)=="invalid"?$(i+3):$(i+1)}' | sort | uniq -c | sort -nr

# 4. Hunt successful logins
grep "Accepted password" ~/auth_lab.log
```

**CLI Findings:**
- **Top Source IP:** `30` failed attempts from `192.168.231.129`.
- **Targeted Usernames:** `10` `test`, `10` `doctor`, `10` `admin`.
- **Accepted Logins:** `2` successful password logins for `doctor` from `192.168.231.129` at `2026-12-29T19:55:38.994535+00:00` (port `33256`) and `2026-12-29T19:58:57.675595+00:00` (port `55510`).

![Linux CLI log hunt output](images/08-linux-cli-log-hunt.png)

![Accepted password entries in auth_lab.log](images/09-grep-accepted-password.png)

---

## 5. Automated Detection: Python SSH Log Parser

I wrote [ssh_log_parser.py](scripts/ssh_log_parser.py) using only Python 3 built-in libraries (`argparse`, `csv`, `re`, `collections`). It supports both classic syslog and ISO-8601 timestamps, flags IPs exceeding the threshold (`-t 5`), correlates failed attempts with accepted logins from the same IP, and exports a CSV report.

```bash
python3 ssh_log_parser.py ~/auth_lab.log -t 5 -o ssh_alerts_summary.csv
```

**Observed Parser Output:**
- **Total lines read:** `180`
- **Failed password hits:** `30` (`invalid users: 20`)
- **Accepted logins:** `2`
- **Brute Force Alert:** `192.168.231.129` -> `30 attempts [ALERT: BRUTE FORCE]`
- **Compromise Correlation:**
  - `[CRITICAL] 192.168.231.129 had 30 failures, then ACCEPTED (password) as 'doctor' at 2026-12-29T19:55:38.994535+00:00`
  - `[CRITICAL] 192.168.231.129 had 30 failures, then ACCEPTED (password) as 'doctor' at 2026-12-29T19:58:57.675595+00:00`
- **CSV Export:** `ssh_alerts_summary.csv` (`32` SSH events)

![Python ssh_log_parser.py source in nano](images/10-python-parser-code.png)

![Python parser triage report output](images/11-python-parser-output.png)

---

## 6. SOC Containment (UFW) & Verification

On `ubuntuserver`, I allowed port `22/tcp` generally and inserted a `DENY` rule for `192.168.231.129` at **position 1** so it matches before `ALLOW IN Anywhere`:

```bash
sudo ufw allow 22/tcp
sudo ufw insert 1 deny from 192.168.231.129 to any port 22
sudo ufw --force enable
sudo ufw status numbered
```

Testing from Kali (`ssh -o ConnectTimeout=5 doctor@192.168.231.132`) failed with **`Connection timed out`**, proving host containment works.

![UFW status numbered showing rule 1 DENY IN 192.168.231.129](images/12-ufw-deny-rule-active.png)

![Kali SSH connection timed out after UFW block](images/13-kali-ssh-timed-out.png)

---

## 7. MITRE ATT&CK Mapping

| Tactic | Technique ID | Technique Name | Observed Evidence |
| --- | --- | --- | --- |
| **Credential Access** | `T1110.001` | Brute Force: Password Guessing | `30` failed SSH password attempts from `192.168.231.129` (`Hydra`) |
| **Initial Access** | `T1078` | Valid Accounts | Successful SSH login as `doctor` after brute-force failures |

---

## 8. Production Limitations, Hardening & Cleanup

### Production Limitations & Hardening Notes
- **Time-Window Correlation:** `ssh_log_parser.py` flags any IP with `>= 5` failures and an accepted login anywhere in the log file. In production, analysts also verify timestamp order and time windows (whether the accepted login occurred *after* the failures within 10 to 30 minutes).
- **Linux SSH Hardening:** Disable SSH password authentication (`PasswordAuthentication no`, key-based auth only), deploy **Fail2ban** for automated IP banning, enforce MFA where supported, and restrict SSH access via firewall allow-lists.

### Lab Cleanup
```bash
# On Ubuntu_Server
sudo ufw delete deny from 192.168.231.129 to any port 22

# On Kali_Offence
rm -f /tmp/lab_pass.txt /tmp/lab_users.txt
```
