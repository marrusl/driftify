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

A role profile sets up one typical kind of host, so a plain `sudo inspectah scan` shows a typical migration. Every item in a role passes this test; every answer must be yes:

1. **Would an administrator setting up this role do it?** Name the part of the host that uses it. "nginx reads it" is a yes; "inspectah should handle it" is a no.
2. **Does a plain `sudo inspectah scan` see it?** It must sit inside the default scan roots and need no scan flags. One exception: the workload the role exists to run (for `webapp`, the app code and the static files it serves). A migration does not carry it and the operator ships it; its rows say "Not carried". A helper script or tool around the workload is not the workload.
3. **Is its expected outcome written down?** The item's row goes into the role's table below in the same commit.
4. **Does it stay within the role's operator-FIXME budget?** `webapp`'s budget is 2: `/etc/hosts` and the SELinux boolean. An item that would add one must replace one.
5. **Is it the same on every target OS,** apart from where its package comes from?

These are a no for any role: unit-state test cases (masks, `Also=` pairs, hand links to static units, socket and service splits, `.upholds`), at jobs, SysVinit scripts and xinetd, module streams, version locks, ghost packages, mixed-arch installs, writes under `/usr` outside `/usr/local`, compiled binaries, GRUB or kernel arguments, modules-load or modprobe files, custom SELinux modules, NFS or CIFS mounts, static NetworkManager connections, identity stacks (SSSD, IPA, Kerberos, winbind), and units configured to fail. They belong on the ladder. `ROLE_FORBIDDEN_PATTERNS` in `tests/test_driftify.py` encodes this list, and a change here changes that constant in the same commit.

### webapp

Each row gives the outcome expected in the rendered Containerfile or the other export files. "Clean" means a plain instruction or a file in the carried config tree, with no FIXME, advisory, omission or warning. The modes and owners below are host facts: the export writes carried files at 0644 and a `COPY` makes them root-owned. `tests/fixtures/webapp-manifest-<os>.json` pins every file and command of a whole run per OS; a change to a planted item updates its row here in the same commit.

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
| config: self-signed pair from `_webapp_tls_pair()`: `/etc/pki/tls/certs/myapp.crt` (0644), `/etc/pki/tls/private/myapp.key` (0600). Both present with one public key (`openssl pkey -pubout` and `openssl x509 -pubkey` agree): kept. Key only, or a certificate that does not match the key: a new certificate signed from the key. Otherwise: a new pair, key written first | Both redacted inline in `secrets-review.md` (privatekey and certificate patterns). No Containerfile marker | measured |
| config: `/etc/myapp/settings.toml`: bind address, worker count, static path, log level | Clean: config tree | measured |
| config: `/etc/myapp/app.env` (0640, then `chgrp myapp`): `DATABASE_HOST=db.internal`, `DATABASE_USER=myapp`, `DATABASE_PASSWORD=<fake>`, `CACHE_URL=redis://cache.internal:6379/0` | `DATABASE_PASSWORD` redacted in `secrets-review.md` | measured (the `password` pattern on similar lines) |
| config: `/etc/ssh/sshd_config.d/00-hardening.conf` (0600): `PermitRootLogin no`, `MaxAuthTries 3`, `ClientAliveInterval 300`, `X11Forwarding no`; no `PasswordAuthentication` | Clean: config tree | measured |
| config: `/etc/chrony.conf`: managed block with two internal NTP servers | Clean: modified RPM config | measured |
| config: `/etc/systemd/journald.conf.d/50-myapp.conf`: `SystemMaxUse=500M` | Clean: config tree | measured |
| config: `/etc/logrotate.d/myapp`: daily, keep 14, for `/var/log/myapp/*.log` | Clean: config tree | measured |
| config: `/etc/security/limits.d/90-myapp.conf`: `myapp soft/hard nofile 65535` | Clean: config tree | measured |
| config: `/etc/systemd/system/nginx.service.d/override.conf`: `[Service] LimitNOFILE=65535` | Clean: drop-ins `COPY` | measured |
| network: `firewall-cmd --permanent --add-service=http --add-service=https`, then `--reload`; recorded skipped when `firewall-cmd` is absent or the services do not query `yes` (firewalld stopped) | Clean: zone file in the config tree | measured |
| network: `/etc/hosts` managed block: `10.0.20.15 db.internal`, `10.0.20.16 cache.internal` | Operator FIXME: `# FIXME: These /etc/hosts entries need to be added to the image:`. Image mode wants these in the image or in DNS | measured |
| storage: `/srv/www/myapp/static/` with `style.css`, `app.js`, `robots.txt` (starting `User-agent: *`), root-owned, 0644; `/srv/www`, `/srv/www/myapp` and the static directory set to 0755 with `chmod` whatever root's umask | Not carried on a plain scan: `/srv` is host data on the bootc base, the honest answer for deployed static files | code |
| nonrpm: `/opt/myapp/app/`: `wsgi.py` (exposes `app`), `myapp/__init__.py` (`/` names the app, `/health` returns `myapp ok`, the body the services proof expects), `myapp/templates/index.html`, `cleanup.py` (removes expired session files), root-owned, 0644; `/opt/myapp` and the app's directories set to 0755 with `chmod` whatever root's umask | Not carried: the operator ships app code | measured (code under `/opt` not rendered for kitchen-sink) |
| nonrpm: `/opt/myapp/venv` from `python3 -m venv`, then `pip install --quiet` of `WEBAPP_PIP_PACKAGES` (`flask`, `gunicorn`, `psycopg[binary]`, pinned), then `chmod -R go+rX` so `myapp` can read it whatever root's umask; either command failing aborts. Proved by `gunicorn --version` and by every pin in `pip freeze --local` (names normalized, the `[binary]` extra dropped), abort on failure | Active venv `RUN` block plus the C-extension `# WARNING:` (`psycopg-binary`, `markupsafe`), and the `python3 not found in RPM package list` `# WARNING:` when `python3` is not in the added packages | measured (RHEL 10 kitchen-sink venvs), code for the condition |
| nonrpm: `/opt/myapp/requirements.txt` from `pip freeze --local`, `WEBAPP_REQUIREMENTS_FALLBACK` when that is empty | Makes the venv high confidence, so it renders active | code and measured |
| kernel: `/etc/sysctl.d/90-webapp.conf`: `net.core.somaxconn = 4096`, `net.ipv4.tcp_tw_reuse = 1`, `net.ipv4.ip_local_port_range = 10240 65000`, `fs.file-max = 2097152` | Clean: config tree | measured |
| kernel: tuned `throughput-performance` via `_set_tuned_profile`; recorded skipped when `tuned-adm active` names another profile | Clean: `RUN echo` lines | measured |
| kernel: no GRUB or kernel argument changes, no modules-load or modprobe files | n/a | |
| selinux: `setsebool -P httpd_can_network_connect on`, proved by `getsebool`, abort on failure | Nothing rendered today (persistent booleans not reported). Once reported: operator FIXME `1 non-default boolean(s) detected` and `RUN setsebool -P ...` | measured (dropped on RHEL 10), code |
| selinux: `semanage fcontext -a -t httpd_sys_content_t '/srv/www(/.*)?'` and `restorecon -Rv /srv/www` via `_add_selinux_fcontext`, only when the static tree and `semanage` exist; proved by `stat -c %C`, abort on failure | Clean commands inside inspectah's build-time guard (its own text has the word FIXME 6 times); no operator action | measured (identical rule, RHEL 10) |
| scheduled: `/etc/cron.d/myapp-maintenance`: `15 3 * * * myapp /opt/myapp/venv/bin/python /opt/myapp/app/cleanup.py` and `30 4 * * 0 myapp /usr/bin/psql -h db.internal -U myapp -c 'VACUUM ANALYZE'`; not written, and recorded skipped, without the `myapp` account, the venv or `postgresql` | Clean: carried as a configuration file, and cron runs it in the image | code (read from inspectah's code and tests, not measured with this profile) |
| scheduled: no at jobs, no per-user crontab, no `@reboot` | n/a | |
| services: `/etc/systemd/system/myapp.service`: `User=myapp`, `EnvironmentFile=/etc/myapp/app.env`, `ExecStart=/opt/myapp/venv/bin/gunicorn -w 4 -b 127.0.0.1:8000 wsgi:app`, `WorkingDirectory=/opt/myapp/app`, `StateDirectory=myapp`, `LogsDirectory=myapp`, `[Install] WantedBy=multi-user.target`, no `Type=`; then `systemctl daemon-reload` | Clean `enable` row; unit file in the config tree | code: the "holds a redacted value" omission applies to template instances only (`InstanceConfigNotStaged` in `unit_plan.rs`), and this unit is not one. No renderer reads `User=` |
| services: nginx: `nginx -t`, `systemctl enable --now nginx`, then `systemctl reload-or-restart nginx` so an nginx that was already running loads the role's configuration; proved enabled and active. myapp: `systemctl enable --now myapp`, proved by that command's exit code, enabled and active, then by `curl -sf` of `http://127.0.0.1:8000/health` returning `myapp ok` within 5 tries 1 s apart, and the same body from `https://127.0.0.1/health` through nginx (`curl -k`, the pair is self-signed). Every health request has `--connect-timeout 2 --max-time 5`. Any failure aborts. A unit whose start prerequisite a skip flag removed (nginx: the TLS pair `myapp.conf` names; myapp: its account, venv or `app.env`) is enabled without `--now` and its start recorded skipped; without `myapp.conf` the proof through nginx is recorded skipped | Clean `enable` rows | measured |
| services: `systemctl enable --now certbot-renew.timer` when `systemctl list-unit-files` names it (shipped by the certbot package), proved enabled and active; recorded skipped otherwise | Clean `enable` row | code |
| services: no masks, no `Also=` pairs, no static units, no socket and service splits, no `.upholds`, no template instances, no SysVinit or xinetd | n/a | |

#### Starting host

Every count below assumes this host:

- driftify has never run on it: no `/var/lib/driftify.stamp` and no `/etc/driftify.stamp`.
- `/etc/hostname` is non-empty, and SELinux is enforcing.
- A fresh install of the target OS from its standard installer or cloud image, registered (RHEL) with BaseOS and AppStream, with firewalld running, and nothing else changed except podman.
- `curl` is installed: the `myapp` health check calls it, and the role does not install it.
- `chrony` is installed: the config step edits `/etc/chrony.conf` and does not create it.
- The driftify checkout and the inspectah binary sit outside inspectah's default scan roots (`/opt`, `/srv`, `/usr/local`, `/var/www`), for example under `/root`.
- DHCP networking: no static NetworkManager connections, no `route-*` files, no non-default `ip rule` entries.
- Network access to the distro repos, EPEL (RHEL) and PyPI, and a `podman login` to the registry that serves the bootc base image for the build.

#### Host and version facts

Four facts of the starting host and of inspectah's version enter the counts. Each is read from the export's `inspection-snapshot.json`:

- **B** is 1 when the snapshot holds an included non-default SELinux boolean (`.selinux.boolean_overrides`), else 0. It stays 0 until inspectah reports persistently set booleans.
- **P** is 1 when `python3` is not among `.rpm.packages_added` (arch suffix stripped), else 0. It adds inspectah's `python3 not found in RPM package list` warning.
- **H** is 1 when `.meta.hostname` is non-empty, which inspectah reads from `/etc/hostname`. It is 1 on the starting host.
- **R** is the length of `.network.static_routes`. inspectah counts every entry of `/etc/iproute2` as a static route file; `webapp` plants no route.

#### Expected totals

Rerun the acceptance check on RHEL 9, RHEL 10 and Fedora for each inspectah release that changes the renderer, and record the new totals, the inspectah version and the date in the table below. The check is the script in the design spec's "Acceptance on a real host" section (`docs/specs/proposed/2026-11-16-role-profiles-webapp-design.md`). A number that moves is classed, in the commit that records it, as a driftify bug, an inspectah change or a wrong expectation.

Counts are for the rendered `Containerfile` unless stated.

| Marker | Expected | RHEL 9 | RHEL 10 | Fedora |
|---|---|---|---|---|
| `^# FIXME:` lines | 1 + B | not yet measured | not yet measured | not yet measured |
| Lines containing FIXME | 7 + B | not yet measured | not yet measured | not yet measured |
| `^# Advisory:` | 0 | not yet measured | not yet measured | not yet measured |
| `^# Omitted:` | 0 | not yet measured | not yet measured | not yet measured |
| `^# WARNING:` | 1 + P | not yet measured | not yet measured | not yet measured |
| `^RUN dnf module` | 0 | not yet measured | not yet measured | not yet measured |
| Lines containing FIXME in `kickstart-suggestion.ks` | 2H + R | not yet measured | not yet measured | not yet measured |
| `name = "myapp"` in `inspectah-users.toml` | 0 | not yet measured | not yet measured | not yet measured |
| `name = "deploy"` in `inspectah-users.toml` | present | not yet measured | not yet measured | not yet measured |
| `config/etc/sysusers.d/myapp.conf` in the export | present | not yet measured | not yet measured | not yet measured |
| `secrets-review.md` | names the TLS key, the certificate and `DATABASE_PASSWORD` | not yet measured | not yet measured | not yet measured |
| Files naming `driftify.stamp` in the export | none | not yet measured | not yet measured | not yet measured |
| `podman build` of the export | succeeds | not yet measured | not yet measured | not yet measured |
| B, P, H, R | | not yet measured | not yet measured | not yet measured |
| `ConditionNeedsUpdate=/etc` in the built image (recorded, not gated) | | not yet measured | not yet measured | not yet measured |
| inspectah version | | not yet measured | not yet measured | not yet measured |
| Date | | not yet measured | not yet measured | not yet measured |
