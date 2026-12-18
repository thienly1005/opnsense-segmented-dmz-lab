# Deployment Guide

This guide walks through rebuilding the 4-zone OPNsense segmented DMZ lab from clean virtual machines on a single 16 GB RAM host (VMware Workstation). All hosts use **IPv4 only** and are standardized on **UTC (`Etc/UTC`)** so attacker, firewall, host, and IDS logs correlate directly.

---

## 0. Prerequisites & Build Order

| Component | Version / Notes | Recommended Lab Sizing |
| :--- | :--- | :--- |
| Hypervisor | VMware Workstation (16 GB RAM host) | — |
| `OPNsense-FW` | OPNsense 26.7 (FreeBSD) | 2 vCPU, 2 GB RAM, 20 GB disk, 4 NICs |
| `debian-dmz` | Debian 12 | 1–2 vCPU, 1 GB RAM, 15–20 GB disk, 1 NIC |
| `debian-lan` | Debian 12 | 1–2 vCPU, 1 GB RAM (observed `925 MB`), 20 GB disk, 1 NIC |
| `kali-attacker` | Kali Linux (`nmap`, `sqlmap`, `curl`) | 2 vCPU, 2 GB RAM, 1 NIC (`VMnet8`) |
| MGMT Host | Windows 11 (browser + OpenSSH client) | Host NIC on `VMnet7` (`10.10.99.100`) |

**Packages to install while temporary Internet rules are enabled:**
- **`debian-dmz`:** `nginx`, `openssl`, `fail2ban`, `ufw`, `auditd`, `rsyslog`, `lynis`, `curl`
- **`debian-lan`:** Docker Engine (`docker.io`), `suricata`, `suricata-update`, `rsyslog`, `fail2ban`, `ufw`, `auditd`, `lynis`, `curl`

**Recommended build order:** create VMware networks → install & configure OPNsense (keep temporary Internet rules ON) → configure static IPs, UTC, and install packages on both Debian VMs → apply hardening and services → run `suricata-update` → disable temporary Internet rules → execute validation tests.

---

## 1. VMware Virtual Networks & Addressing Plan

Create the following virtual networks in VMware Workstation (**Edit → Virtual Network Editor**):

| Zone | VMware Network | Type | Subnet | OPNsense Interface |
| :--- | :--- | :--- | :--- | :--- |
| **WAN** | `VMnet8` | NAT | `192.168.206.0/24` | `em0` (`192.168.206.30`) |
| **DMZ** | `VMnet5` | Host-only | `10.10.20.0/24` | `em1` (`10.10.20.1`) |
| **LAN** | `VMnet6` | Host-only | `10.10.30.0/24` | `em2` (`10.10.30.1`) |
| **MGMT** | `VMnet7` | Host-only | `10.10.99.0/24` | `em3` (`10.10.99.1`) |

Host IP allocation:

| Host | OS | IP Address | Default Gateway | Role |
| :--- | :--- | :--- | :--- | :--- |
| `OPNsense-FW` | OPNsense 26.7 | `.206.30` / `.20.1` / `.30.1` / `.99.1` | `192.168.206.2` (VMnet8 NAT) | Perimeter firewall, NAT, inter-zone policy |
| `debian-dmz` | Debian 12 | `10.10.20.10/24` | `10.10.20.1` | Nginx TLS proxy, Fail2Ban, UFW, Auditd |
| `debian-lan` | Debian 12 | `10.10.30.10/24` | `10.10.30.1` | Docker Flask (`:8080`), Suricata IDS, Rsyslog (`:514/udp`) |
| `kali-attacker` | Kali Linux | `192.168.206.50/24` | `192.168.206.2` | External security validation client |
| MGMT Host | Windows 11 | `10.10.99.100/24` | — | Web UI / SSH administration workstation |

*(Optional)* If your Windows host needs persistent static routes to reach DMZ/LAN through the MGMT gateway, run in an elevated CMD:

```cmd
route -p add 10.10.20.0 mask 255.255.255.0 10.10.99.1
route -p add 10.10.30.0 mask 255.255.255.0 10.10.99.1
```

---

## 2. OPNsense Firewall Setup

1. Attach 4 NICs matching `em0` (WAN), `em1` (DMZ), `em2` (LAN), and `em3` (MGMT).
2. Set system timezone to **`Etc/UTC`** (**System → Settings → General**).
3. Create the NAT Port Forward on WAN:
   - `TCP 443` on `192.168.206.30` → `10.10.20.10:443` (with associated filter rule).
4. Configure inter-zone firewall rules matching the policy matrix in [`../README.md`](../README.md):
   - **WAN:** allow only `TCP 443` (via NAT rule); block and log all other inbound traffic.
   - **DMZ:** allow `10.10.20.10/32` → `10.10.30.10/32` on `TCP 8080` and `UDP 514`.
   - **DMZ:** add a temporary Internet rule (`Temp Allow DMZ Internet for Setup`) only while installing packages, then **disable** it once setup completes.
   - **DMZ:** place `Default Deny DMZ with Log` at the bottom (logging enabled; repo export UUID: `44d78bbe-7d34-49a3-b6f6-b4d5561ad806`).
   - **LAN:** place a `Default Deny LAN` rule with logging enabled at the bottom (use a temporary Internet rule only during `apt` / `suricata-update`, then disable it).
   - **MGMT:** allow `10.10.99.100` to reach `10.10.99.1` on `TCP 22, 443`, and `10.10.20.10` / `10.10.30.10` on `TCP 22`.
5. Lock down management access:
   - Create an admin user (`thien`, group `admins`, shell `/bin/sh`) with your SSH public key under **System → Access → Users**.
   - Test `ssh thien@10.10.99.1` before changing SSH settings.
   - Under **System → Settings → Administration → Secure Shell**, bind SSH strictly to `MGMT` (`opt2`), and uncheck **Permit root user login** and **Permit password login**.
   - Under **Firewall → Settings → Advanced**, check **Disable anti-lockout** (`noantilockout=1`).
   - *Note on Web UI binding:* In the exported [`../configs/opnsense/config-sanitized.xml`](../configs/opnsense/config-sanitized.xml), `<webgui><interfaces /></webgui>` remains at its default binding and Web UI access is restricted via firewall rules. To restrict the listener itself, select `MGMT` under **System → Settings → Administration → Listen Interfaces**.
6. Enable remote syslog forwarding (**System → Settings → Logging → Remote**) sending logs to `10.10.30.10:514/udp`.
7. Reference sanitized backup: [`../configs/opnsense/config-sanitized.xml`](../configs/opnsense/config-sanitized.xml).

---

## 3. Baseline Hardening (Both Debian 12 VMs)

Set the static IP matching Section 1 during installation (or in `/etc/network/interfaces`), install required packages listed in Section 0, and apply the matching config files from `configs/debian-dmz/` and `configs/debian-lan/`:

```bash
# 1. Standardize timezone to UTC before collecting logs
sudo timedatectl set-timezone Etc/UTC

# 2. Apply SSH, sysctl, Auditd, and kernel module hardening
sudo cp sshd-hardening.conf /etc/ssh/sshd_config.d/99-hardening.conf
sudo cp sysctl-hardening.conf /etc/sysctl.d/99-hardening.conf
sudo cp audit-hardening.rules /etc/audit/rules.d/hardening.rules
sudo cp disable-unused-protocols.conf /etc/modprobe.d/disable-unused-protocols.conf

sudo sshd -t && sudo systemctl reload ssh
sudo sysctl --system
sudo augenrules --load
```

> **Note on `ip_forward` (`debian-lan`):** `sysctl-hardening.conf` sets `ip_forward = 0`, but Docker enables IPv4 forwarding at runtime for container networking. Seeing `net.ipv4.conf.all.forwarding` flagged as `[DIFFERENT]` in `lynis-lan.txt` is an intentional exception on the Docker host.

Set password and umask policy in `/etc/login.defs`:
- `PASS_MAX_DAYS 90`
- `PASS_MIN_DAYS 1`
- `UMASK 027`

Configure UFW in **IPv4-only** mode:
1. Set `IPV6=no` in `/etc/default/ufw`.
2. Allow only required ports (matching `configs/debian-dmz/ufw-status.txt` and `configs/debian-lan/ufw-status.txt`).
3. Run `sudo ufw enable` (or `sudo ufw reload`) and verify with `sudo ufw status verbose`.

---

## 4. `debian-dmz` Services (`10.10.20.10`)

### 4.1. Self-Signed TLS Certificate

Generate a 1-year self-signed certificate with SAN `IP:192.168.206.30`:

```bash
sudo mkdir -p /etc/nginx/ssl
sudo openssl req -x509 -nodes -days 365 -newkey rsa:2048 \
  -keyout /etc/nginx/ssl/dmz.key \
  -out /etc/nginx/ssl/dmz.crt \
  -subj "/C=VN/ST=HCM/L=HoChiMinh/O=EnterpriseLab/CN=192.168.206.30" \
  -addext "subjectAltName=IP:192.168.206.30"
sudo chmod 600 /etc/nginx/ssl/dmz.key
```

### 4.2. Nginx Reverse Proxy

1. Copy `configs/debian-dmz/reverse-proxy.conf` to `/etc/nginx/sites-available/reverse-proxy`.
2. Symlink into `/etc/nginx/sites-enabled/` and remove the default site if present.
3. Confirm `proxy_set_header X-Forwarded-For $remote_addr;` is set (overwrites any client-spoofed header).
4. Validate and reload:

```bash
sudo nginx -t && sudo systemctl reload nginx
```

### 4.3. Fail2Ban (`sshd` + `nginx-botsearch`)

1. Copy `configs/debian-dmz/fail2ban-jail.local` to `/etc/fail2ban/jail.local`.
2. Copy `configs/debian-dmz/fail2ban-local.conf` to `/etc/fail2ban/fail2ban.local` (`allowipv6 = auto`).
3. Validate and restart:

```bash
sudo fail2ban-client -t
sudo systemctl restart rsyslog fail2ban
sudo fail2ban-client status
```

### 4.4. Rsyslog Client Forwarding (`UDP 514`)

*(Note: the live DMZ forwarding file is not currently exported under `configs/debian-dmz/`.)* To recreate forwarding from `debian-dmz` to `debian-lan`, add a drop-in such as `/etc/rsyslog.d/50-remote.conf`:

```rsyslog
*.* @10.10.30.10:514
```

Then validate and restart:

```bash
sudo rsyslogd -N1 && sudo systemctl restart rsyslog
```

---

## 5. `debian-lan` Services (`10.10.30.10`)

### 5.1. Web App Container (Docker + Flask)

Copy `configs/debian-lan/app.py` and `configs/debian-lan/Dockerfile` to `~/webapp/`. For reproducible builds matching the documented runtime (`Flask 3.1.3`), ensure the `pip install` line in `Dockerfile` pins `flask==3.1.3` (and optionally pin the base image patch version). Then build and run:

```bash
cd ~/webapp
sudo docker build -t lab-webapp .
sudo docker run -d --name webapp --restart unless-stopped \
  -p 8080:8080 \
  -e LAB_ADMIN_PASS="<your-lab-password>" \
  lab-webapp
```

> **Security note:** `app.py` intentionally leaves `/search` unescaped for Suricata IDS testing and uses Flask's built-in development server. Never expose it directly to the Internet.

### 5.2. Prevent Docker Bypassing UFW (`DOCKER-USER`)

Published Docker ports bypass UFW `INPUT` rules. Install `configs/debian-lan/docker-user-fw.service` (`Type=oneshot`, applied at boot) to `/etc/systemd/system/docker-user-fw.service` so only `10.10.20.10` can reach port `8080` via `ens32`:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now docker-user-fw
sudo iptables -L DOCKER-USER -n -v
```

*(Recommended verification after setup: confirm the rule stays in place after `sudo systemctl restart docker` and that a connection from an unauthorized IP such as the OPNsense shell increments the `DROP` packet counter.)*

### 5.3. Centralized Rsyslog (`UDP 514`)

Copy `configs/debian-lan/rsyslog-server.conf` to `/etc/rsyslog.d/10-server.conf`. It binds `imudp` to a dedicated `ruleset="remote_udp"` so remote logs land in `/var/log/remotelogs/%HOSTNAME%/%PROGRAMNAME%.log` without swallowing local `debian-lan` logs in `/var/log/syslog`.

```bash
sudo rsyslogd -N1
sudo systemctl restart rsyslog
```

### 5.4. Suricata IDS (`ens32`)

1. Copy `configs/debian-lan/suricata.yaml` to `/etc/suricata/suricata.yaml` and `configs/debian-lan/suricata-disable.conf` to `/etc/suricata/disable.conf`.
2. *(While temporary Internet rule is enabled)* run:

```bash
sudo suricata-update --disable-conf /etc/suricata/disable.conf
sudo systemctl restart suricata
```

3. Confirm `19199 rules successfully loaded` and `Engine started.` in `/var/log/suricata/suricata.log`. If tuning engine profile settings, check the effective config with `sudo suricata --dump-config | grep -i profile`.

### 5.5. Fail2Ban (`sshd`)

Copy `configs/debian-lan/fail2ban-jail.local` to `/etc/fail2ban/jail.local`, then validate and restart:

```bash
sudo fail2ban-client -t
sudo systemctl restart fail2ban
```

---

## 6. Post-Deployment Verification Checklist

Before disabling temporary Internet setup rules on OPNsense, confirm all packages and Suricata rules are installed. After disabling Internet access, run the verification checks (all timestamps in **UTC**):

1. **External Recon (Kali):**
   ```bash
   sudo nmap -sS -Pn -n --top-ports 1000 192.168.206.30
   ```
   Expected: only `443/tcp open`, `999 filtered tcp ports`, matching `block,in` entries in OPNsense `filterlog`.

2. **Web Layer-7 IDS (Kali → LAN):**
   ```bash
   sqlmap -u "[https://192.168.206.30/search?q=1](https://192.168.206.30/search?q=1)" --batch --level=1 --risk=1 --threads=1 --timeout=5 --retries=1
   ```
   Expected: Suricata alerts in `fast.log` and `eve.json` with `src_ip: "10.10.20.10"` and `xff: "192.168.206.50"`. Note that `evidence/02-web-ids/02-suricata-eve.json` in this repo is a 15-alert tail excerpt of the 42 alerts; deduplicated entries and MITRE `T1190` tags are recorded in `02-suricata-eve-summary.json`.

3. **Fail2Ban Active Response (Kali → DMZ):**
   Confirm `HTTP 200` → send 7 × `404` probes (`/wp-login.php`, `/xmlrpc.php`, `/phpmyadmin/`, `/cgi-bin/test`, `/roundcube/`, `/admin.php`, `/webmail/`) → wait 12 s → verify `Connection refused` and `nftables` counter hit → run `sudo fail2ban-client set nginx-botsearch unbanip 192.168.206.50` → confirm `HTTP 200` restored.

4. **DMZ Isolation & Auditd (`debian-dmz` / `debian-lan`):**
   - From DMZ, confirm TCP connections to `10.10.30.10:22`, `10.10.99.1:443`, `10.10.99.100:22`, and `8.8.8.8:443` are blocked while `http://10.10.30.10:8080` returns `HTTP 200`.
   - On LAN, confirm TCP drops appear under rule UUID `44d78bbe-7d34-49a3-b6f6-b4d5561ad806` in `/var/log/remotelogs/OPNsense.internal/filterlog.log`.
   - Append and remove a harmless comment on `/etc/ssh/sshd_config`, run `sudo sshd -t`, and confirm `sudo ausearch -k ssh_config_changes -ts recent -i` captures `auid=<user> uid=root`.

5. **Optional Extra Checks (Centralized Logging & `DOCKER-USER`):**
   - Confirm both `OPNsense.internal` and `debian-dmz` directories exist under `/var/log/remotelogs/` on `debian-lan` and receive fresh UTC entries.
   - From the OPNsense shell (source `10.10.30.1`, not `10.10.20.10`), test `nc -zv -w 3 10.10.30.10 8080` and verify the `DROP` counter in `sudo iptables -L DOCKER-USER -n -v` increments.

---

## 7. Safe Config Export & Sanitization

Never commit raw firewall backups directly to Git. Pull `/conf/config.xml` to a location **outside** the repository, then run `scripts/sanitize_opnsense.py`:

```cmd
scp thien@10.10.99.1:/conf/config.xml "%USERPROFILE%\Desktop\OPNsense-FW-config-backup.xml"
python scripts\sanitize_opnsense.py "%USERPROFILE%\Desktop\OPNsense-FW-config-backup.xml" "configs\opnsense\config-sanitized.xml"
```

Before committing exported files:
- Manually inspect `config-sanitized.xml` for any non-secret identifying metadata (e.g., `<descr>` full name fields) if you want those redacted as well.
- Strip ANSI color codes from raw Lynis text exports and discard legacy non-UTC (`+07:00`) log lines if starting fresh.
- Remove temporary `~/export` folders on both Debian VMs (`rm -rf ~/export`) after pulling files via `scp`.
