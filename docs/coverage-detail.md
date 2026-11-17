# Coverage Detail

Detailed breakdown of what each driftify section installs, configures, or modifies, organized by profile tier.

## rpm

Repo setup (EPEL on EL, RPM Fusion Free on Fedora), base + extra-repo packages, RPM Fusion packages (x264/x265 at minimal, chromaprint-tools/unrar at standard, ffmpeg at kitchen-sink), ghost package (install-then-remove), node_exporter package (logging/monitoring standard+), AIDE package (logging/monitoring kitchen-sink).

## services

Enable httpd/nginx, disable kdump, mask bluetooth, drop-in overrides (httpd at standard, nginx at kitchen-sink), node_exporter service (logging/monitoring standard+), legacy SysVinit script (legacy compat standard+), xinetd service (legacy compat kitchen-sink), systemd unit shadow for sshd (unit shadows standard+).

Unit state beyond `.service` enablement:

- minimal: `tmp.mount` masked; `getty@tty2.service` enabled (template instance).
- standard: local static `driftify-static.service` with a hand-made `multi-user.target.wants/` link; local `driftify-also-main.service` enabled, which enables `driftify-also-member.service` through `Also=`; `cockpit.socket` set against its preset (enabled on RHEL 9, disabled on RHEL 10).
- kitchen-sink: `cups.service` on with `cups.socket` off; `iscsid.service` on with `iscsid.socket` off; `virtnetworkd.service` on with its three sockets off; `wg-quick@wg0.service` enabled with `/etc/wireguard/wg0.conf`; `multipathd.socket` enabled through `Also=` (RHEL 9; skipped where the socket has no `[Install]`); local `driftify-upheld.service` with an `.upholds/` link (systemd 254+, so not RHEL 9); default target `graphical.target`.

## config

Modified RPM-owned configs, unowned app configs, orphaned configs, IPA client certs (auth/identity standard+), keytab files (auth/identity standard+), SSSD config/cache (auth/identity standard+), PAM faillock config (auth/identity standard+), custom PAM drop-in (auth/identity standard+), authselect profile (auth/identity standard+), AD/winbind smb.conf (auth/identity kitchen-sink), LDAP cert (auth/identity kitchen-sink), tmpfiles.d entries for appone/cleanup (tmpfiles.d standard+), tmpfiles.d age-based cleanup (tmpfiles.d kitchen-sink), custom tuned profile dir (performance tuning standard+), rsyslog forwarding config (logging/monitoring standard+), journald config (logging/monitoring standard+), AIDE config (logging/monitoring kitchen-sink), logrotate config (logging/monitoring kitchen-sink), auditd rules (logging/monitoring kitchen-sink), cross-tree symlinks /etc→/var, /opt→/usr (cross-tree symlinks standard+), nested symlink chains (cross-tree symlinks kitchen-sink), xinetd config (legacy compat kitchen-sink), anacrontab entries (legacy compat kitchen-sink), cron.allow (legacy compat kitchen-sink).

## network

Firewalld rules, custom zones, /etc/hosts entries, NetworkManager profiles, proxy environment, ifcfg network config (legacy compat standard+).

## storage

NFS/CIFS fstab entries, app data dirs under /var, unbacked /var dirs (pgsql, myapp, cache) (tmpfiles.d standard+), mixed-backing /var tree (tmpfiles.d kitchen-sink).

## scheduled

Cron jobs, systemd timers, at jobs, per-user crontabs.

## containers

Quadlet .container/.network units, docker-compose.yml.

## nonrpm

pip venvs, npm projects, Go binaries, mystery binaries, git repos, /usr/bin/custom-tool (files in /usr standard+), /usr/lib/systemd/system/myapp.service (files in /usr standard+), /usr/share/myapp/ (files in /usr standard+), /usr/sbin/custom-daemon (files in /usr kitchen-sink), /usr/lib64/libcustom.so (files in /usr kitchen-sink), /usr/libexec/myapp-helper (files in /usr kitchen-sink).

## kernel

Sysctl overrides, modules-load.d, dracut config, GRUB args, hugepages sysctl (performance tuning standard+), THP disable (live+GRUB+sysctl) (performance tuning standard+), CPU isolation GRUB args (performance tuning kitchen-sink), IRQ affinity (performance tuning kitchen-sink), NUMA sysctl (performance tuning kitchen-sink).

## platform

EL8 detection (el8 support standard+), _try_install wrapper (el8 support standard+), _el8_safe_tmpfiles wrapper (el8 support standard+).

## selinux

SELinux booleans, audit rules, custom policy modules.

## users

App users/groups, sudoers rules, SSH keys, subuid/subgid.

## secrets

Fake AWS keys, PEM keys, DB connection strings, API tokens.

## Role profiles

### webapp

| Item | Expected outcome | Evidence |
|---|---|---|
| rpm: EPEL from `EPEL_URLS[os_major]` on RHEL; nothing extra on Fedora | Clean: repo-enabling narration and its `dnf install` | measured (RHEL 10) |
| rpm: `_try_install` per group: `["nginx"]`, `["postgresql"]`, the admin tools, `["certbot", "python3-certbot-nginx"]`, `["htop"]`, each followed by `rpm -q` per package | Clean: packages in one `dnf install` | measured |
| rpm: no RPM Fusion, no ghost package, no module stream, no version lock, no mixed arch | n/a | |
| users: `/etc/sysusers.d/myapp.conf` (0644): `u myapp - "myapp web application" /var/lib/myapp`, then `systemd-sysusers /etc/sysusers.d/myapp.conf` | Clean: the file in the config tree. The account is not in `inspectah-users.toml` or `.ks` | code |
| users: login user `deploy`, UID 1100, created with `useradd -m -u 1100 -s /bin/bash deploy` when `id deploy` fails, with `~/.ssh/authorized_keys` (0600, `.ssh` 0700, both `chown deploy:deploy`) holding an obviously fake public key, in the same style as the ladder's `appuser` key | Clean: `inspectah-users.toml` and `.ks` | measured (users render there, not in the Containerfile) |
| users: `/etc/sudoers.d/deploy` (0440): `deploy ALL=(root) NOPASSWD: /usr/bin/systemctl restart myapp, /usr/sbin/nginx -s reload` | Clean: config tree | measured |
| config: `/etc/nginx/nginx.conf`: `worker_connections 4096;` via `_apply_directives` | Clean: modified RPM config in the config tree | measured |
| config: `/etc/nginx/conf.d/myapp.conf`: redirect 80 to 443; TLS server on 443 using the cert and key below; `client_max_body_size 20m`; `location /static/` from `/srv/www/myapp/static`; `location /` proxied to `http://127.0.0.1:8000` | Clean: config tree | measured |
| config: self-signed pair from `_webapp_tls_pair()`: `/etc/pki/tls/certs/myapp.crt` (0644), `/etc/pki/tls/private/myapp.key` (0600). Both present: kept. Key only: a new certificate signed from it. Otherwise: a new pair, key written first | Both redacted inline in `secrets-review.md` (privatekey and certificate patterns). No Containerfile marker | measured |
| config: `/etc/myapp/settings.toml`: bind address, worker count, static path, log level | Clean: config tree | measured |
| config: `/etc/myapp/app.env` (0640, then `chgrp myapp`): `DATABASE_HOST=db.internal`, `DATABASE_USER=myapp`, `DATABASE_PASSWORD=<fake>`, `CACHE_URL=redis://cache.internal:6379/0` | `DATABASE_PASSWORD` redacted in `secrets-review.md` | measured (the `password` pattern on similar lines) |
| config: `/etc/ssh/sshd_config.d/00-hardening.conf` (0600): `PermitRootLogin no`, `MaxAuthTries 3`, `ClientAliveInterval 300`, `X11Forwarding no`; no `PasswordAuthentication` | Clean: config tree | measured |
| config: `/etc/chrony.conf`: managed block with two internal NTP servers | Clean: modified RPM config | measured |
| config: `/etc/systemd/journald.conf.d/50-myapp.conf`: `SystemMaxUse=500M` | Clean: config tree | measured |
| config: `/etc/logrotate.d/myapp`: daily, keep 14, for `/var/log/myapp/*.log` | Clean: config tree | measured |
| config: `/etc/security/limits.d/90-myapp.conf`: `myapp soft/hard nofile 65535` | Clean: config tree | measured |
| config: `/etc/systemd/system/nginx.service.d/override.conf`: `[Service] LimitNOFILE=65535` | Clean: drop-ins `COPY` | measured |
