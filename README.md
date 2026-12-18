# Segmented DMZ & Default-Deny Defense-in-Depth Lab (OPNsense + Debian + Docker)

![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)
![Platform: VMware](https://img.shields.io/badge/Platform-VMware_Workstation-607078.svg)
![Firewall: OPNsense](https://img.shields.io/badge/Firewall-OPNsense-D94F00.svg)
![IDS: Suricata](https://img.shields.io/badge/IDS-Suricata_19%2C199_rules-2E7D32.svg)
![OS: Debian 12](https://img.shields.io/badge/OS-Debian_12-A81D33.svg)

A 4-zone segmented homelab built on **OPNsense**, **Debian 12**, **Nginx TLS**, **Docker**, **Suricata IDS**, **Fail2Ban**, **Auditd**, and **Rsyslog**. The lab applies **zero-trust principles** (network segmentation, default-deny inter-zone rules, least-privilege exposure, and out-of-band management) and validates core security controls with correlated attacker, firewall, host, and IDS evidence synchronized in **UTC (`Etc/UTC`)**.

> Full rebuild instructions, VMware network mapping, SSL certificate generation, and verification steps: [`docs/deployment-guide.md`](docs/deployment-guide.md).

---

## Architecture Overview

```mermaid
flowchart LR
    KALI["Kali Attacker<br/>192.168.206.50<br/>(WAN / VMnet8)"]
    MGMT["Windows Admin Host<br/>10.10.99.100<br/>(MGMT / VMnet7)"]
    OPN["OPNsense Firewall<br/>WAN .206.30 | DMZ .20.1<br/>LAN .30.1 | MGMT .99.1"]
    DMZ["debian-dmz (Debian 12)<br/>10.10.20.10 (VMnet5)<br/>Nginx TLS · Fail2Ban · UFW · Auditd"]
    LAN["debian-lan (Debian 12)<br/>10.10.30.10 (VMnet6)<br/>Docker Flask :8080 · Suricata · Rsyslog"]

    KALI -->|"TCP 443 (HTTPS)"| OPN
    OPN -->|"NAT TCP 443"| DMZ
    DMZ -->|"HTTP :8080 + XFF"| LAN
    DMZ -.->|"UDP 514 Syslog"| LAN
    OPN -.->|"UDP 514 filterlog"| LAN
    MGMT -.->|"SSH :22 / HTTPS :443"| OPN
    MGMT -.->|"SSH :22 (Key-only)"| DMZ
    MGMT -.->|"SSH :22 (Key-only)"| LAN
```

### Key Design Decisions

- **Suricata placed behind Nginx on `debian-lan` (`ens32`):** inspects **decrypted HTTP** traffic between DMZ and the Flask container without breaking TLS or deploying an extra IDS VM on a 16 GB RAM host.
- **Client IP attribution via controlled `X-Forwarded-For`:** Nginx overwrites any client-supplied header using `proxy_set_header X-Forwarded-For $remote_addr;`, allowing Suricata EVE JSON alerts to record both the proxy relay (`src_ip: 10.10.20.10`) and original client (`xff: 192.168.206.50`).
- **Tuned Suricata ruleset & RAM footprint:** reduced Emerging Threats Open rules to **`19,199` active rules** (`0` load errors) so `debian-lan` runs smoothly inside `925 MB` RAM (`668 MB` used, `257 MB` available; `Swap: 48/974 MB`).
- **Docker bypass mitigation:** added a boot-time `DOCKER-USER` iptables rule (`docker-user-fw.service`, `Type=oneshot`) dropping `ens32` traffic to `ctorigdstport 8080` from any source other than `10.10.20.10`, because published Docker ports otherwise bypass UFW `INPUT` rules (verified to drop unauthorized traffic and persist across `systemctl restart docker`).
- **Isolated Rsyslog ruleset:** UDP 514 remote logs route through a dedicated `ruleset="remote_udp"` into `/var/log/remotelogs/%HOSTNAME%/%PROGRAMNAME%.log`, keeping `debian-lan` local logs inside `/var/log/syslog`.
- **Unified UTC timeline:** all VMs were standardized on `Etc/UTC` prior to the primary correlation runs (`2026-12-17 UTC`) and follow-up `DOCKER-USER` verification (`2026-12-18 UTC`) so Nmap, OPNsense `filterlog`, Nginx, Fail2Ban, Suricata, and Auditd timestamps align directly (legacy `+07:00` entries seen in historical log buffers, such as one line in `02-recon-nmap-log.png`, predate the timezone switch).

---

## Firewall Policy Matrix (OPNsense)

| Direction | Source | Destination | Proto / Port | Action | Purpose |
| :--- | :--- | :--- | :--- | :---: | :--- |
| WAN → DMZ | `Any` | `192.168.206.30` (NAT → `10.10.20.10`) | `TCP 443` | **ALLOW** | Public HTTPS entry point |
| WAN → Firewall | `Any` | `192.168.206.30` | All other ports | **BLOCK (Log)** | Drop inbound reconnaissance |
| DMZ → LAN | `10.10.20.10/32` | `10.10.30.10/32` | `TCP 8080` | **ALLOW** | Reverse proxy to backend app |
| DMZ → LAN | `10.10.20.10/32` | `10.10.30.10/32` | `UDP 514` | **ALLOW** | Centralized syslog forwarding |
| DMZ → Internet | `10.10.20.10/32` | `Any` | `TCP/UDP` | *Disabled* | Setup-only rule (`Temp Allow`) turned off |
| DMZ → Any | `Any` | `Any` | `Any` | **BLOCK (Log)** | Default-deny isolation (`UUID: 44d78bbe-...`) |
| LAN → Any | `Any` | `Any` | `Any` | **BLOCK (Log)** | Default-deny LAN isolation |
| MGMT → Firewall | `10.10.99.100` | `10.10.99.1` | `TCP 22, 443` | **ALLOW** | Out-of-band SSH & Web UI administration |
| MGMT → DMZ / LAN | `10.10.99.100` | `10.10.20.10` / `10.10.30.10` | `TCP 22` | **ALLOW** | Out-of-band key-only SSH administration |

*For the complete exported interface ruleset (including disabled setup rules), see [`configs/opnsense/config-sanitized.xml`](configs/opnsense/config-sanitized.xml).*

![OPNsense DMZ Firewall Rules](docs/images/01-opnsense-rules.png)

---

## Host Hardening Snapshot

| Control | `debian-dmz` (`10.10.20.10`) | `debian-lan` (`10.10.30.10`) | Evidence |
| :--- | :--- | :--- | :--- |
| **Lynis Hardening Index** | **72** (`261` tests, Firewall `[V]`) | **71** (`257` tests, Firewall `[V]`) | [`lynis-dmz.txt`](evidence/05-hardening/lynis-dmz.txt), [`lynis-lan.txt`](evidence/05-hardening/lynis-lan.txt) |
| **Password / Umask Policy** | `PASS_MAX_DAYS 90`, `MIN 1`, `UMASK 027` | `PASS_MAX_DAYS 90`, `MIN 1`, `UMASK 027` | [`login-defs-dmz.txt`](evidence/05-hardening/login-defs-dmz.txt), [`login-defs-lan.txt`](evidence/05-hardening/login-defs-lan.txt) |
| **UFW (IPv4-only)** | `22/tcp` from `.99.100`; `443/tcp` from Any | `22/tcp` from `.99.100`; `8080/tcp` from `.20.10`; `514/udp` from `.30.1`, `.20.10` | [`dmz ufw`](configs/debian-dmz/ufw-status.txt), [`lan ufw`](configs/debian-lan/ufw-status.txt) |
| **Fail2Ban Jails** | `sshd`, `nginx-botsearch` | `sshd` (`maxretry=3`) | [`dmz jail`](configs/debian-dmz/fail2ban-jail.local), [`lan jail`](configs/debian-lan/fail2ban-jail.local) |
| **Docker / Container** | N/A | `Flask 3.1.3`, `DOCKER-USER` drop & restart-persistence verified | [`04-docker-user.txt`](evidence/04-dmz-isolation/04-docker-user.txt) |
| **Auditd** | Loaded (`hardening.rules`) | Loaded + verified live trigger | [`04-audit-triggered.log`](evidence/04-dmz-isolation/04-audit-triggered.log) |

![Lynis Audit, Suricata Startup, and Memory Usage](docs/images/06-lynis-audit.png)

*(Notes: Screenshot `06` captures the unfiltered `suricata.log` tail—including legacy runs `[35366]` and `[761]`—prior to trimming `evidence/05-hardening/suricata-startup.txt` down to UTC run `[1325]`. Only post-hardening raw Lynis reports are stored in `evidence/05-hardening/`; initial pre-hardening baseline files were not preserved. On `debian-lan`, `sysctl-hardening.conf` sets `ip_forward = 0`, but Docker enables IPv4 forwarding at runtime for container networking, so `net.ipv4.conf.all.forwarding` appearing as `[DIFFERENT]` in `lynis-lan.txt` is an intentional exception.)*

---

## Validation Scenarios & Evidence

### 1. External Reconnaissance (Nmap Top 1000 vs. OPNsense `filterlog`)

- **Command (Kali, `13:15:59–13:16:04 UTC`):** `sudo nmap -sS -Pn --top-ports 1000 192.168.206.30` (`5.20 s`)
- **Result:** Only **`443/tcp open (https)`**; **`999 filtered tcp ports (no-response)`**. OPNsense `filterlog` shows `block,in` entries on `em0` (`13:16:05+00:00`) and the permitted `pass,out` NAT flow to `10.10.20.10:443` on `em1` (`13:16:02+00:00`).

![Nmap Top 1000 and OPNsense filterlog](docs/images/02-recon-nmap-log.png)

- Evidence: [`01-nmap-top1000.txt`](evidence/01-recon/01-nmap-top1000.txt) · [`01-opnsense-block.log`](evidence/01-recon/01-opnsense-block.log)

---

### 2. Web Layer-7 IDS Detection (`sqlmap` + `curl` Simulation)

- **Command (Kali, `13:31:56–13:32:25 UTC`):** Ran real `sqlmap/1.10.12#stable` against `https://192.168.206.30/search?q=1`, followed by supplementary `curl` probes for XSS and LFI (`/etc/passwd`).
- **Result:** Suricata raised **42 alerts** across **8 distinct signatures** (`2008538`, `2006446`, `2009714`, `2009815`, `2017808`, `2049400`, `2016935`, `2053479`). Note that `/search` has no backend database (`sqlmap` rightly reported `q` not injectable), and several combined signatures (SQLi, `<script>`, `xp_cmdshell`, `/etc/passwd`) were triggered by `sqlmap`'s heuristic/probe URI as well as the later `curl` `/etc/passwd` probe (`13:32:25`). EVE JSON records both `src_ip: "10.10.20.10"` and `xff: "192.168.206.50"`; `02-suricata-eve.json` stores a **15-alert tail excerpt** of the 42 alerts, while deduplicated representative records and the MITRE ATT&CK **`T1190`** tags for SIDs `2008538` and `2006446` are recorded in `02-suricata-eve-summary.json`.

![sqlmap Execution and Suricata fast.log](docs/images/03a-suricata-sqlmap.png)
![Suricata Deduplicated Alerts and EVE JSON](docs/images/03b-suricata-eve.png)

- Evidence: [`02-sqlmap.txt`](evidence/02-web-ids/02-sqlmap.txt) · [`02-curl-sim.txt`](evidence/02-web-ids/02-curl-sim.txt) · [`02-suricata-fast.log`](evidence/02-web-ids/02-suricata-fast.log) · [`02-suricata-eve-summary.json`](evidence/02-web-ids/02-suricata-eve-summary.json) · [`02-suricata-eve.json`](evidence/02-web-ids/02-suricata-eve.json)

---

### 3. Fail2Ban Active Response Lifecycle (`nginx-botsearch`)

- **Sequence:** `HTTP 200` (before ban) → 7 × `404` probes (`/wp-login.php`, `/xmlrpc.php`, `/phpmyadmin/`, `/cgi-bin/test`, `/roundcube/`, `/admin.php`, `/webmail/`) → Fail2Ban matched `5/7` (`13:46:10`) and issued `NOTICE Ban 192.168.206.50` (`13:46:20`) → `nftables` `chain f2b-nginx-botsearch` rejected **`1 packet / 60 bytes`** (`icmp-port-unreachable`) → Kali `curl` hit **`Connection refused` in `18 ms`** → `unbanip 192.168.206.50` → `HTTP 200` restored. *(The `sshd` jail is configured and loaded on both Debian hosts, while active ban/unban testing focused on `nginx-botsearch`.)*

![Fail2Ban Full Lifecycle](docs/images/04-fail2ban-lifecycle.png)

- Evidence: [`03-lifecycle-kali.txt`](evidence/03-fail2ban/03-lifecycle-kali.txt) · [`03-fail2ban-status.txt`](evidence/03-fail2ban/03-fail2ban-status.txt) · [`03-fail2ban-ban.log`](evidence/03-fail2ban/03-fail2ban-ban.log) · [`03-fw-ban-rule.txt`](evidence/03-fail2ban/03-fw-ban-rule.txt) · [`03-fail2ban-unban.txt`](evidence/03-fail2ban/03-fail2ban-unban.txt) · [`03-nginx-access.log`](evidence/03-fail2ban/03-nginx-access.log)

---

### 4. DMZ Isolation, `DOCKER-USER` Enforcement & Auditd Trigger Validation

- **Unauthorized traffic test (from `debian-dmz`):** `10.10.30.10:22`, `10.10.99.1:443`, `10.10.99.100:22`, and `8.8.8.8:443` all returned **`BLOCKED`**, while control traffic to `10.10.30.10:8080` returned **`HTTP 200`**.
- **OPNsense `filterlog` & Auditd (`debian-lan`):** TCP blocks match rule UUID `44d78bbe-7d34-49a3-b6f6-b4d5561ad806`. Modifying and reverting a harmless comment on `/etc/ssh/sshd_config` triggered live Auditd events (`comm=tee`, `comm=sed`) preserving **`auid=thien uid=root`** (`key=ssh_config_changes`, `13:52:16 UTC`).
- **Docker `DOCKER-USER` enforcement (`debian-lan`, `2026-12-18 UTC`):** an unauthorized probe from the OPNsense LAN interface (`10.10.30.1`, `nc -zv -w 3 10.10.30.10 8080`) returned `Operation timed out`, incrementing the `DROP` counter to **`2` packets / `120` bytes** (`ens32`, `!10.10.20.10`, `ctorigdstport 8080`). Both the rule and its counters survived `sudo systemctl restart docker`.

![DMZ Isolation, OPNsense Blocks, and Auditd Trigger](docs/images/05-dmz-isolation.png)

- Evidence: [`04-isolation-test.txt`](evidence/04-dmz-isolation/04-isolation-test.txt) · [`04-dmz-blocked.log`](evidence/04-dmz-isolation/04-dmz-blocked.log) · [`04-audit-rules.txt`](evidence/04-dmz-isolation/04-audit-rules.txt) · [`04-audit-triggered.log`](evidence/04-dmz-isolation/04-audit-triggered.log) · [`04-docker-user.txt`](evidence/04-dmz-isolation/04-docker-user.txt)

---

<details>
<summary><b>Key Configuration Snippets (Nginx XFF &amp; Isolated Rsyslog Ruleset)</b></summary>

**Nginx (`configs/debian-dmz/reverse-proxy.conf`)**
```nginx
proxy_set_header X-Real-IP $remote_addr;
proxy_set_header X-Forwarded-For $remote_addr; # Overwrite spoofed client headers
```

**Rsyslog (`configs/debian-lan/rsyslog-server.conf`)**
```rsyslog
module(load="imudp")

template(name="RemoteLogs" type="string" string="/var/log/remotelogs/%HOSTNAME%/%PROGRAMNAME%.log")

ruleset(name="remote_udp") {
    action(type="omfile" dynaFile="RemoteLogs")
    stop
}

input(type="imudp" port="514" ruleset="remote_udp")
```
</details>

---

## Repository Structure

```text
.
├── README.md
├── LICENSE
├── .gitignore
├── docs/
│   ├── deployment-guide.md
│   └── images/                  # 7 verification screenshots (01..06)
├── configs/
│   ├── opnsense/                # Sanitized config.xml
│   ├── debian-dmz/              # Nginx, Fail2Ban, SSH, sysctl, Auditd, UFW, modprobe
│   └── debian-lan/              # Flask app, Dockerfile, Suricata, Rsyslog, DOCKER-USER, hardening
├── scripts/
│   └── sanitize_opnsense.py     # Redacts credentials, keys, certs, PSK, OTP seeds
└── evidence/
    ├── 01-recon/
    ├── 02-web-ids/
    ├── 03-fail2ban/
    ├── 04-dmz-isolation/
    └── 05-hardening/
```

---

## Known Limitations & Production Notes

- **Scope vs. full Zero-Trust:** This lab implements network segmentation, default-deny firewalling, and least-privilege ports (*zero-trust principles*). It does not include identity-aware proxies, mTLS between DMZ and LAN, or SSO.
- **OPNsense management access:** **SSH** (key-only, user `thien`, `admins` group) is explicitly bound to the `MGMT` interface (`opt2`, `10.10.99.1`), with root login and password authentication disabled. The **Web UI** (`<webgui><interfaces /></webgui>`) remains at its default interface binding rather than bound solely to `MGMT`; access is restricted to `10.10.99.100` via firewall policy, and the LAN anti-lockout rule (`noantilockout=1`) is disabled (`configs/opnsense/config-sanitized.xml`).
- **Detection-only IDS, Suricata profile & unencrypted syslog:** Suricata runs in IDS mode (not inline IPS). `sudo suricata --dump-config | grep -i profile` shows both `detect.profile = medium` and `detect-engine.0.profile = low` configured in `suricata.yaml` (loads cleanly with `19,199` rules and `0` errors). UDP 514 syslog has no TLS or authentication; production deployments would use TLS syslog or a SIEM agent.
- **Docker `DOCKER-USER` & container hardening:** `04-docker-user.txt` confirms the boot-time `DROP` rule (`docker-user-fw.service`, `Type=oneshot`) blocked an unauthorized probe from `10.10.30.1` (OPNsense shell, `nc -zv -w 3 10.10.30.10 8080`, `Operation timed out`, **`2` packets / `120` bytes dropped**) and remained intact with its counters after `sudo systemctl restart docker` (`2026-12-18 UTC`). The lab Flask container runs using the built-in development server with an intentionally unescaped `/search` endpoint strictly for IDS testing.
- **Reproducibility & logging export gaps:** The `debian-dmz` Rsyslog client forwarding config (e.g., `rsyslog-client.conf`) and an end-to-end verification log confirming both OPNsense and DMZ delivery into `/var/log/remotelogs/` are not yet included in this repository.
- **Self-signed TLS certificate:** Generated for `IP:192.168.206.30` (1-year validity); browsers/clients require `-k` or manual trust.
- **Configuration workflow:** Configs were exported from isolated VMs via `scp` and sanitized offline before committing (to avoid placing Git credentials or root SSH access on DMZ/LAN hosts). In production, configuration management would flow Git → servers via Ansible/IaC with automated encrypted firewall backups.

## License

Released under the [MIT License](LICENSE).
