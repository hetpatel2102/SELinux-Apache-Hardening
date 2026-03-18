# SELinux Access Control & Apache Hardening Lab

![Domain](https://img.shields.io/badge/Domain-Access%20Control%20%26%20MAC-2962FF?style=for-the-badge&logoColor=white)

![OS](https://img.shields.io/badge/Platform-Fedora%20%7C%20RHEL-CC0000?style=for-the-badge&logo=redhat&logoColor=white)

![Tools](https://img.shields.io/badge/Tools-SELinux%20%7C%20Apache%20%7C%20OpenSSL%20%7C%20ausearch-8E24AA?style=for-the-badge&logoColor=white)

![Mode](https://img.shields.io/badge/SELinux%20Mode-Enforcing-00C853?style=for-the-badge&logoColor=white)


---

## Overview

This project demonstrates real-world SELinux administration on a Fedora system running in **enforcing mode** with the **targeted policy**. The goal was to explore how SELinux enforces mandatory access control in a realistic Apache server setup — covering port labeling, TLS certificate context management, file context relabeling, user role transitions via sudo, and per-user content directories. All concepts are directly applicable to hardening Linux servers in enterprise environments.

---

## Environment

| Component       | Details                                                 |
|-----------------|---------------------------------------------------------|
| OS              | Fedora (RHEL-based)                                     |
| SELinux Mode    | Enforcing                                               |
| SELinux Policy  | Targeted                                                |  
| Web Server      | Apache httpd + mod_ssl                                  |
| Key Tools       | `semanage`, `restorecon`, `ausearch`, `openssl`, `curl` |

---

## Task 1 — Changing Apache's Port (SELinux Port Policy)

**Goal:** Move Apache from default port 80 to a custom port `10288`, and update SELinux to allow it.

**What happened:**
Edited `/etc/httpd/conf/httpd.conf` and changed `Listen 80` to `Listen 10288`. Apache failed to restart because SELinux labeled port `10288` as `unreserved_port_t` — a type that `httpd_t` (Apache's SELinux domain) is not allowed to bind to. SELinux denied the `name_bind` action at the kernel level before the connection even reached the firewall.

**Fix:**
```bash
# Add port 10288 to the http_port_t label
sudo semanage port -a -t http_port_t -p tcp 10288

# Allow it through the firewall
sudo firewall-cmd --add-port=10288/tcp --permanent
sudo firewall-cmd --reload

# Restart Apache
sudo systemctl restart httpd
```

**Result:** `semanage port -l | grep http` confirmed `10288` now listed under `http_port_t`. Apache served content successfully on port `10288`.

**Key concept:** SELinux port labels are independent of firewall rules. Even if a port is open in `firewalld`, SELinux can still block a process from binding to it if the port type doesn't match the process domain's policy.

---

## Task 2 — HTTPS Setup & Certificate SELinux Context

**Goal:** Enable HTTPS using a self-signed RSA certificate, and assign correct SELinux contexts to the key material.

**Certificate generated using:**
```bash
openssl req -x509 -newkey rsa:2048 -keyout /etc/pki/tls/private/het.key \
  -out /etc/pki/tls/certs/het.crt -days 365 -nodes
```

**File locations and SELinux contexts:**

| File        | Path                           | Context  | Permissions                    |
|-------------|--------------------------------|----------|--------------------------------|
| Certificate | `/etc/pki/tls/certs/het.crt`   | `cert_t` | `-rw-r--r--` (root only write) |
| Private Key | `/etc/pki/tls/private/het.key` | `cert_t` | `-rw-------` (root read only)  |

**Why `cert_t`?**
The `cert_t` context is the SELinux-designated label for TLS/SSL key material. Apache running as `httpd_t` has explicit policy rules allowing it to read files labeled `cert_t`. Placing certificates outside `/etc/pki/tls/` with a wrong context (e.g., `user_home_t`) would cause SELinux to silently block Apache from reading them.

**Verified with:**
```bash
curl -k -v https://localhost 2>&1 | grep -A 10 "Server certificate"
# Output confirmed: CN=turbo, O=NEU, L=Boston, ST=MA, C=US
# TLSv1.3 / TLS_AES_256_GCM_SHA384
```

---

## Task 3 — File Context Relabeling for Web Content

**Goal:** Move a custom `index.html` into Apache's web root and fix the SELinux denial that follows.

**What happened:**
```bash
mv ~/index.html /var/www/html/index.html
curl http://localhost:10288
# → 403 Forbidden
```

The `mv` command **preserves the source file's SELinux label**. The file came from the home directory, so it kept the `user_home_t` context. Apache runs as `httpd_t`, and SELinux policy does not allow `httpd_t` to read files labeled `user_home_t`.

**AVC denial confirmed via:**
```bash
sudo ausearch -m avc -ts recent
# type=AVC ... avc: denied { read } for comm="httpd"
# scontext=system_u:system_r:httpd_t:s0
# tcontext=unconfined_u:object_r:user_home_t:s0
```

**Fix:**
```bash
sudo restorecon -v /var/www/html/index.html
# Relabeled: user_home_t → httpd_sys_content_t
```

**Result:**
```bash
curl http://localhost:10288
# I am Het Patel and this is my S E L I N U X Project ;)
```

**Key concept:** `restorecon` re-applies the correct SELinux label based on the file's **current location** in the filesystem, not where it came from. Files moved with `mv` always need relabeling; files copied with `cp` into the right location usually get the correct label automatically.

---

## Task 4 — Sudo Role Transition (cy5130_u → webadm_r)

**Goal:** Create a confined SELinux user (`cy5130_u`) and configure `sudo` to transition their role to `webadm_r` when running `/bin/sh`.

**Steps:**
```bash
# Create system user and map to SELinux user
sudo useradd user2
sudo semanage login -a -s cy5130_u -r s0-s0:c0.c1023 user2

# Relabel home directory
sudo restorecon -R /home/user2

# Edit sudoers to allow role transition
# TYPE=webadm_t ROLE=webadm_r /bin/sh
```

**Before sudo:**
```
user2@fedora:~$ id -Z
cy5130_u:staff_r:staff_t:s0:c0.c1023
```

**After `sudo /bin/sh`:**
```
sh-5.3# id -Z
cy5130_u:webadm_r:webadm_t:s0-s0:c0.c1023
```

**Key concept:** SELinux role transitions enforce the **principle of least privilege** at the OS level. The user's identity (`cy5130_u`) stays the same, but their **role and type** — which control what they can actually do — change only when explicitly authorized via sudo policy.

---

## Task 5 — Per-User Apache Content Directory

**Goal:** Serve a personal `index.html` from `user2`'s `~/public_html` directory via Apache's UserDir feature.

**Configuration changes:**

`/etc/httpd/conf.d/userdir.conf`:
- Commented out `UserDir disabled`
- Enabled `UserDir public_html`

**SELinux context and permissions applied:**
```bash
# Set correct context on user's public_html content
# Label: httpd_user_content_t (NOT httpd_sys_content_t — this is user content, not system content)
sudo chcon -t httpd_user_content_t /home/user2/public_html/index.html

# Set correct directory permissions
sudo chmod 711 /home/user2        # Apache can traverse, but not list
sudo chmod 755 /home/user2/public_html

# Enable SELinux boolean to allow Apache to access home dirs
sudo setsebool -P httpd_enable_homedirs on
```

**Result:**
```bash
curl http://localhost:10288
# I am Het Patel and this is my S E L I N U X Project ;)

curl http://localhost:10288/~user2/
# Hello I am user 2
```

**Key concept:** `httpd_user_content_t` is specifically designed for user-owned web content, distinct from `httpd_sys_content_t` used for system-level web files. The SELinux boolean `httpd_enable_homedirs` must also be explicitly enabled — even with correct file contexts, Apache is blocked by default from traversing home directories.

---

## Key SELinux Commands Reference

```bash
sestatus                          # Check SELinux mode and policy
semanage port -l | grep http      # List all http-labeled ports
semanage port -a -t http_port_t -p tcp <port>  # Add port label
restorecon -v <file>              # Relabel file to correct context
chcon -t <type> <file>            # Manually set SELinux file context
ausearch -m avc -ts recent        # View recent SELinux denials
ls -lZ <file>                     # Show file with SELinux context
id -Z                             # Show current user's SELinux context
setsebool -P <boolean> on         # Set persistent SELinux boolean
semanage login -a -s <user> <login>  # Map Linux user to SELinux user
```

---

## Concepts Demonstrated

- **Mandatory Access Control (MAC)** enforced by the Linux kernel via SELinux
- **Type Enforcement** — processes and files have types; policy defines allowed interactions
- **Port labeling** — SELinux controls which process types can bind to which ports
- **File context management** — `mv` preserves labels; `restorecon` fixes them
- **AVC log analysis** — reading `ausearch` output to diagnose denials
- **SELinux user/role/type model** — identity → role → type → permissions
- **Sudo role transitions** — privilege escalation scoped by SELinux policy, not just Unix permissions
- **SELinux Booleans** — runtime policy toggles without rewriting policy modules

---

## Disclaimer

Conducted in an isolated virtual machine environment for **self-directed learning** in Linux security and mandatory access control. All configurations are intended to build defensive security awareness.
