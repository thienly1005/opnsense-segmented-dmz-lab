# Deployment Guide

This guide walks through rebuilding the 4-zone OPNsense segmented DMZ lab from clean virtual machines on a single 16 GB RAM host (VMware Workstation). All hosts use **IPv4 only** and are standardized on **UTC (`Etc/UTC`)** so attacker, firewall, host, and IDS logs correlate directly.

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

| Host | OS | IP Address | Role |
| :--- | :--- | :--- | :--- |
| `OPNsense-FW` | OPNsense 26.7 | `.206.30` / `.20.1` / `.30.1` / `.99.1` | Perimeter firewall, NAT, inter-zone policy |
| `debian-dmz` | Debian 12 | `10.10.20.10` | Nginx TLS proxy, Fail2Ban, UFW, Auditd |
| `debian-lan` | Debian 12 | `10.10.30.10` | Docker Flask (`:8080`), Suricata IDS, Rsyslog (`:514/udp`) |
| `kali-attacker` | Kali Linux | `192.168.206.50` | External security validation client |
| MGMT Host | Windows 11 | `10.10.99.100` | Web UI / SSH administration workstation |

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
   - **DMZ:** allow `10.10.20.10/32` → `10.10.30.10/32` on `TCP 8080` and `UDP 514`.
   - **DMZ:** add a temporary Internet rule (`Temp Allow DMZ Internet for Setup`) only while installing packages, then **disable** it once setup completes.
   - **DMZ:** place `Default Deny DMZ with Log` at the bottom (logging enabled).
   - **MGMT:** allow `10.10.99.100` to reach Web UI (`443`) and SSH (`22`) on `10.10.99.1`, `10.10.20.10`, and `10.10.30.10`.
5. Lock down management access:
   - Create an admin user (`thien`, group `admins`, shell `/bin/sh`) with your SSH public key under **System → Access → Users**.
   - Test `ssh thien@10.10.99.1` before changing SSH settings.
   - Under **System → Settings → Administration → Secure Shell**, bind SSH strictly to `MGMT` (`opt2`), and uncheck **Permit root user login** and **Permit password login**.
   - Under **Firewall → Settings → Advanced**, check **Disable anti-lockout**.
6. Enable remote syslog forwarding (**System → Settings → Logging → Remote**) sending logs to `10.10.30.10:514/udp`.
7. Reference sanitized backup: [`../configs/opnsense/config-sanitized.xml`](../configs/opnsense/config-sanitized.xml).

---

## 3. Baseline Hardening (Both Debian 12 VMs)

Run on both `debian-dmz` and `debian-lan` using the matching files in `configs/debian-dmz/` and `configs/debian-lan/`:

```bash
# 1. Standardize timezone to UTC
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

Set password and umask policy in `/etc/login.defs`:
- `PASS_MAX_DAYS 90`
- `PASS_MIN_DAYS 1`
- `UMASK 027`

Configure UFW in **IPv4-only** mode:
1. Set `IPV6=no` in `/etc/default/ufw`.
2. Allow only required ports (matching `configs/debian-dmz/ufw-status.txt` and `configs/debian-lan/ufw-status.txt`).
3. Run `sudo ufw reload && sudo ufw status verbose`.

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

---

## 5. `debian-lan` Services (`10.10.30.10`)

### 5.1. Web App Container (Docker + Flask 3.1.3)

Copy `configs/debian-lan/app.py` and `configs/debian-lan/Dockerfile` to `~/webapp/`, then build and run the container:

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

Published Docker ports bypass UFW `INPUT` rules. Install `configs/debian-lan/docker-user-fw.service` to `/etc/systemd/system/docker-user-fw.service` so only `10.10.20.10` can reach port `8080` via `ens32`:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now docker-user-fw
sudo iptables -L DOCKER-USER -n -v
```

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

3. Confirm `19199 rules successfully loaded` and `Engine started.` in `/var/log/suricata/suricata.log`.

### 5.5. Fail2Ban (`sshd`)

Copy `configs/debian-lan/fail2ban-jail.local` to `/etc/fail2ban/jail.local`, then restart Fail2Ban:

```bash
sudo fail2ban-client -t
sudo systemctl restart fail2ban
```

---

## 6. Post-Deployment Verification Checklist

Before disabling the temporary Internet setup rules on OPNsense, verify every package is installed. After disabling Internet access, run the 4 validation checks (all timestamps in **UTC**):

1. **External Recon (Kali):**
   ```bash
   sudo nmap -sS -Pn -n --top-ports 1000 192.168.206.30
   ```
   Expected: only `443/tcp open`, `999 filtered tcp ports`, matching `block,in` entries in OPNsense `filterlog`.

2. **Web Layer-7 IDS (Kali → LAN):**
   ```bash
   sqlmap -u "[https://192.168.206.30/search?q=1](https://192.168.206.30/search?q=1)" --batch --level=1 --risk=1 --threads=1 --timeout=5 --retries=1
   ```
   Expected: Suricata alerts in `fast.log` and `eve.json` with `src_ip: "10.10.20.10"` and `xff: "192.168.206.50"`.

3. **Fail2Ban Active Response (Kali → DMZ):**
   Confirm `HTTP 200` → send 7 × `404` probes (`/wp-login.php`, `/xmlrpc.php`, `/phpmyadmin/`, `/cgi-bin/test`, `/roundcube/`, `/admin.php`, `/webmail/`) → wait 12 s → verify `Connection refused` and `nftables` counter hit → `sudo fail2ban-client set nginx-botsearch unbanip 192.168.206.50` → confirm `HTTP 200` restored.

4. **DMZ Isolation & Auditd (`debian-dmz` / `debian-lan`):**
   - From DMZ, confirm TCP connections to `10.10.30.10:22`, `10.10.99.1:443`, `10.10.99.100:22`, and `8.8.8.8:443` are blocked while `http://10.10.30.10:8080` returns `HTTP 200`.
   - On LAN, confirm TCP drops appear under rule UUID `44d78bbe-7d34-49a3-b6f6-b4d5561ad806` in `filterlog.log`.
   - Append and remove a harmless comment on `/etc/ssh/sshd_config`, run `sudo sshd -t`, and confirm `sudo ausearch -k ssh_config_changes -ts recent -i` captures `auid=<user> uid=root`.

---

## 7. Safe Config Export & Sanitization

Never commit raw firewall backups directly to Git. Pull `/conf/config.xml` to a location **outside** the repository, then run `scripts/sanitize_opnsense.py`:

```cmd
scp thien@10.10.99.1:/conf/config.xml "%USERPROFILE%\Desktop\OPNsense-FW-config-backup.xml"
python scripts\sanitize_opnsense.py "%USERPROFILE%\Desktop\OPNsense-FW-config-backup.xml" "configs\opnsense\config-sanitized.xml"
```

After pulling files from Debian VMs via `scp`, remove the temporary `~/export` folders on both servers (`rm -rf ~/export`).
