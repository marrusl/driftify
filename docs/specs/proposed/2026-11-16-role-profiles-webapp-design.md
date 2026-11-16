# Role Profiles: `webapp`

**Date:** 2026-11-16
**Status:** Proposed
**Code read at:** driftify `294d8b1`, inspectah `9ed049e5`

## Intent

driftify's three profiles, `minimal` < `standard` < `kitchen-sink`, are built
to give every inspectah inspector something to detect, corner cases included.
They do that well, and the price is a Containerfile that reads as a list of
problems. In Mark's words: "What we have is good at ticking every box (or
nearly) but it therefore produces lengthy FIXME-filled containerfiles. We need
something that is busy but more realistic with fewer corner cases too." And:
"Hitting corner cases is important, but so is seeing a more typical user
experience."

This spec adds **role profiles**: a host set up for one job, the way an
administrator would set it up, so a scan of it shows what a typical migration
looks like. Most things convert cleanly and the operator FIXMEs are the
exception. The first role is `webapp`, a web application server: a small
Flask app under gunicorn behind nginx with TLS, a PostgreSQL client, certbot,
a deploy user and an ops cron job.

### What Mark decided

- The ladder stays as it is. Its job is inspector coverage, including corner
  cases, and `run-fleet-test.sh` keeps working unchanged (Mark, 2026-11-16).
- Role-named profiles are added alongside the ladder. Their job is to show a
  typical migration: a busy, lived-in host where most things convert cleanly
  and operator FIXMEs are the exception (Mark, 2026-11-16).
- The first role is `webapp`. More roles may follow, and a second one should
  be "another of the same kind", with no machinery beyond that (Mark,
  2026-11-16).
- A role is built as its own set of section methods on the existing helpers,
  leaving the ladder code unchanged (Mark, 2026-11-16).
- Three defects found while planning this are fixed in the same work: a wrong
  dnf version comment, a version lock that renders twice, and the stamp file
  appearing in exports (Mark, 2026-11-16). See
  [Folded-in fixes](#folded-in-fixes).

## Goals

1. `sudo ./driftify.py --profile webapp` turns a fresh RHEL 9, RHEL 10 or
   Fedora host into a working web application server: nginx answers on 443
   and proxies to the app.
2. A plain `sudo inspectah scan` of that host, with no extra scan flags,
   produces a Containerfile with at most two operator FIXMEs, no advisories
   and no omitted units (exact counts in [Expected totals](#expected-totals)).
3. The expected outcome of every planted item is written down, so a scan that
   differs from it is visible as a regression in driftify or in inspectah.
4. Adding a second role means writing one more set of section methods and one
   more table, nothing else.

## Non-goals

- Inspector coverage. That is the ladder's job, and `webapp` does not try to
  touch every inspector.
- Fleet or multi-host scenarios. A role runs on one host and is not part of
  the fleet test.
- Making the Containerfile FIXME-free. Some FIXMEs are honest: a real web
  host has `/etc/hosts` entries image mode wants handled elsewhere.
- Options inside a role (an optional NFS mount, an optional quadlet). A role
  is one fixed host. A variation that matters becomes its own role.
- Changing inspectah's wording. Where inspectah's output is noisier than the
  host deserves, this spec says so and leaves the fix to inspectah.

## Anti-goals

These would make the work a failure even if every test passed:

- **`webapp` slowly collects corner cases.** Each addition looks harmless,
  and in a year it is `standard` with a different name. The
  [content rule](#what-belongs-in-a-role-profile) exists to refuse them.
- **The ladder's behavior changes.** No ladder method, gate or constant
  changes meaning. The only shared code that changes is listed in
  [Design](#design), and each change is a no-op for a rung.
- **A role reaches the fleet test or a rank comparison.** A role is not a
  rung, and nothing may treat it as one.
- **A third prose mirror.** `_run_description()` and `_print_summary()` are
  already hand-kept mirrors of the `drift_*` methods (see the contract in the
  `_run_description()` docstring). The role path must not add another.
- **`webapp` needs scan flags to look right.** A typical user runs a plain
  scan. If the role only reads well with `--scan-path` or
  `--include-unmanaged`, it is not showing the typical experience.
- **The role goes stale silently.** The `topology` subcommand is a warning:
  hand-maintained fixture content that nobody re-ran against inspectah. The
  [Testing](#testing) section is what prevents that here.

## Constraints

- **Target OSes:** RHEL 9, RHEL 10 and current Fedora. CentOS Stream 9 and 10
  follow RHEL. EL8 is not a target (see
  [Decisions](#decisions), item 4).
- **Package manager:** RHEL 9 and RHEL 10 both ship dnf 4 (RHEL 10 is dnf
  4.20). dnf5 is Fedora only. Code must not assume dnf5 from an EL major
  version.
- **No `dnf module` calls.** RHEL 10 and current Fedora have no modularity.
  On RHEL 9, nginx and postgresql install from their default streams with a
  plain `dnf install`.
- **Python:** driftify is stdlib-only and single-file. No minimum version is
  stated in the repo, but the module-level annotation
  `def _run_topology(argv: list[str])` is evaluated at import, so the script
  already needs Python 3.9 (RHEL 9's version). Role code must not raise that
  floor: no `match`, no `X | None` annotations at function level, nothing
  newer than 3.9.
- **Disposable hosts.** As for the ladder: run on a throwaway VM, restore by
  snapshot.

## Approaches considered

### A. A rung minus exclusions

Declare `webapp` as `standard` minus a list of items.

- **For:** cheap to declare. No new content to maintain.
- **Against:** the noise sits inside `minimal` and `standard` themselves: the
  `tmp.mount` mask and `/etc/hosts` entries (minimal), the at job, httpd
  beside nginx, SSSD, IPA and Kerberos, the `Also=` pair, the ghost package
  (standard). The `needs_profile()` gates each cover a whole block of items,
  so excluding one item needs a new per-item check inside a dozen `drift_*`
  methods and both prose mirrors. It turns into approach C one item at a
  time, and the result is still a test fixture with parts removed, not a web
  server.

### B. A role as its own section methods (picked)

A role name maps to a short ordered list of `_webapp_<section>()` methods.
They call the existing helpers (`_write_managed_text`, `_apply_directives`,
`_append_managed_block`, `_write_if_absent`, `_try_install`, `run_cmd`,
`_write_venv_requirements`) and nothing in the ladder.

- **For:** the ladder code paths do not change, so `run-fleet-test.sh` stays
  correct by construction. The role reads as one coherent host in one place.
  A second role is another list of methods. It does not rule out C later: C's
  data layer would call these same helpers.
- **Against:** about 400 to 600 new lines for `webapp`. Some content
  resembles ladder content (a venv, a cron file) and is written again rather
  than shared. That is accepted: sharing it would couple the role to ladder
  gates.

### C. Planted items as tagged data

Every planted item becomes a record tagged with the profiles it belongs to.

- **For:** one source for content, plan text and summary. Roles become data.
- **Against:** rewrites all of the ladder's gates (97 lines call
  `needs_profile()`, 60 of them in the two prose mirrors) and both mirrors in
  a 4,400-line file, and puts the fleet test's cross-profile variants at risk.
  That is far more than one role needs now.

**Picked: B.** It is the only option that leaves the ladder untouched, which
is the first thing Mark decided. What would change this: three or more roles
wanted soon, or a revived multi-host scenario feature. Then C pays for
itself, and B's role methods become its primitive layer.

## Design

### Selection and the ladder guard

- `PROFILES` and `PROFILE_RANK` (top of `driftify.py`) are unchanged.
- A new constant beside them: `ROLES = ("webapp",)`. A test asserts
  `set(ROLES).isdisjoint(PROFILES)`.
- `--profile` takes `choices=PROFILES + ROLES`. The default stays `standard`.
  Help text: `drift profile. Ladder (cumulative): minimal, standard
  (default), kitchen-sink. Role (one host type): webapp`. The epilog gets one
  example line: `sudo ./driftify.py --profile webapp   # a typical web app
  server`.
- `Driftify.__init__` sets `self.is_role = profile in ROLES`.
- `needs_profile()` raises `RuntimeError(f"needs_profile({level!r}) called
  under role profile {self.profile!r}")` when `self.is_role`. On the role
  path nothing should call it: no helper below the `drift_*` methods calls it
  today (checked: every call is in a `drift_*` method, a ladder sub-method,
  `_rpm_package_counts()` or the two mirrors). Raising turns a stray call
  into a test failure instead of a silent wrong answer. The alternative,
  returning `False`, would keep a stray call from planting ladder content
  but would hide the bug.

### The role runner

`run()` gets one branch after the confirmation and stamp start:

```python
if self.is_role:
    self._run_role()
else:
    # existing drift_* sequence, unchanged
```

`_run_role()` walks `self._role_steps()`, an ordered list of
`(section, method)` pairs:

```python
def _role_steps(self):
    return {
        "webapp": [
            ("rpm", self._webapp_rpm),
            ("users", self._webapp_users),
            ("config", self._webapp_config),
            ("network", self._webapp_network),
            ("storage", self._webapp_storage),
            ("nonrpm", self._webapp_nonrpm),
            ("kernel", self._webapp_kernel),
            ("selinux", self._webapp_selinux),
            ("scheduled", self._webapp_scheduled),
            ("services", self._webapp_services),
        ],
    }[self.profile]
```

For each step it skips the section if it is in `self.skip` (printing the same
`_skip(...)` line the ladder prints), otherwise calls `_next_step(section)`
and the method. `self._total` is computed from the role's steps minus skipped
sections when `self.is_role`, instead of from `SECTIONS`.

Order matters, as it does in the ladder: users come before anything owned by
`myapp` or `deploy` (config, nonrpm, scheduled), SELinux labels come before
nginx starts, and services come last so `systemctl enable --now` starts units
whose files, users and labels already exist. A comment above the list says so.

`webapp` has no `containers` or `secrets` step. Its two secrets (the TLS key
and the database password) are part of its config, because nginx and the app
need them to start. `--skip-containers` and `--skip-secrets` are accepted and
have no effect under `webapp`.

### Plan text and summary

The role path does not add a prose mirror:

- **Plan (shown before the confirm prompt):** the first line of each role
  step method's docstring is its plan line. `_run_description()` returns
  those lines for the non-skipped steps when `self.is_role`, and the ladder
  branch below it is untouched. The plan line sits next to the code it
  describes, so it gets edited with it.
- **Summary (after the run):** role methods record outcomes as they go with
  `self._role_record(section, status, text)`, where status is `planted` or
  `skipped`, into `self._role_log`. This is the pattern `_unit_cases` already
  uses for unit-state cases. `_print_summary()` gets one early branch: under a
  role it prints the banner, then each section's recorded lines, then the
  stamp path and the inspectah hint, and returns. The ladder summary below the
  branch is untouched.
- **Package counts:** role packages live in their own constants:

  ```python
  WEBAPP_PACKAGES = {
      "base": ["nginx", "postgresql", "policycoreutils-python-utils",
               "openssl", "logrotate", "rsync", "vim-enhanced", "tmux",
               "jq", "bash-completion", "tar", "git", "tuned"],
      # EPEL on RHEL; Fedora ships these in its own repos.
      "extra": ["certbot", "python3-certbot-nginx", "htop"],
  }
  ```

  A `_role_package_counts()` helper returns `(base, extra, total)`, folding
  `extra` into `base` on Fedora. The plan line says `EPEL + 16 packages` on
  RHEL and `16 packages` on Fedora. The summary records each install group as
  planted or skipped, so it reports what landed, not what was asked for.
  `_rpm_package_counts()` is not called on the role path.

### Stamp

- The stamp moves to `/var/lib/driftify.stamp` for every profile (see
  [Fix 3](#3-the-stamp-ends-up-in-the-image)).
- `StampFile.start()` gains a `kind` field, `"ladder"` or `"role"`, so a
  reader can tell the two apart without knowing the role names.
- A role run refuses to start when a stamp exists from a different profile:
  `"this host already ran driftify --profile standard; revert the VM
  snapshot before running webapp"`. Stacking a role on a rung, or a rung on a
  role, produces a host that is neither, and the export would be misread.
  Re-running the same role is allowed (every role step is idempotent, as the
  ladder's are). A ladder run keeps today's behavior, which the fleet test
  relies on. See [Decisions](#decisions), item 5.

### Flags, dry run and inspectah handoff

- `--skip-<section>` works per role step as described above.
- `--dry-run` works unchanged: role methods use the same helpers, which
  print `[DRY RUN]` lines instead of acting, and the read-only probes
  (`_user_exists`, `_group_exists`) return `False` in dry run.
- `-y`, `-q`, `--verbose`, `--run-inspectah` and `--inspectah-output` work
  unchanged. `webapp` keeps everything inside inspectah's default scan roots,
  so `--run-inspectah` needs no extra flags.
- `main()` refuses `--profile webapp` on EL8 with
  `"webapp supports RHEL 9, RHEL 10, CentOS Stream 9 and 10, and Fedora"`
  ([Decisions](#decisions), item 4).

### The fleet test and the architect demo

- `run-fleet-test.sh` takes no profile argument. Its profile list is
  hard-coded (`PROFILES=(minimal standard kitchen-sink)`), so a role cannot
  reach it. **No change.** A comment above that line says roles are
  deliberately not part of the fleet sequence.
- `run-architect-test.sh` drives the `topology` subcommand, which has no
  profile concept. **No change.**
- The ladder's cross-profile variants (kitchen-sink overwriting files that
  standard wrote) only run on the ladder path, so a role never meets them.

## What `webapp` plants

Every item is marked with the outcome expected in the rendered Containerfile
or the other export files. "Clean" means a plain instruction or a file in the
carried config tree, with no FIXME, advisory, omission or warning.

The evidence column says where each expectation comes from:

- **measured** means the same kind of item was seen in a real export: a RHEL
  10.2 aarch64 kitchen-sink scan, inspectah `0.9.0-beta.5`, snapshot schema
  28. The `webapp` item itself has not been scanned yet.
- **code** means read from inspectah's renderer or collector at `9ed049e5`,
  with no export seen.

### rpm

Plan line: `Enable EPEL (RHEL), install nginx, PostgreSQL client, certbot and
admin tools`.

| Item | Outcome | Evidence |
|---|---|---|
| EPEL from `EPEL_URLS[os_major]` on RHEL; nothing extra on Fedora | Clean: repo-enabling narration and its `dnf install` | measured (RHEL 10) |
| `_try_install` per group: `["nginx"]`, `["postgresql"]`, the admin tools, `["certbot", "python3-certbot-nginx"]`, `["htop"]` | Clean: packages in one `dnf install` | measured |
| No RPM Fusion, no ghost package, no module stream, no version lock, no mixed arch | n/a | |

On RHEL 9, nginx and postgresql come from their default module streams with
no `dnf module` call. inspectah may render a module stream line for them.
That is clean if it does; it has not been measured on RHEL 9.

### users

Plan line: `Create the myapp service account and a deploy login user with
sudo rights for app restarts`.

| Item | Outcome | Evidence |
|---|---|---|
| System user `myapp`: `useradd -r -M -d /var/lib/myapp -s /sbin/nologin myapp` | Clean: `inspectah-users.toml` and `.ks` | measured (users render there, not in the Containerfile) |
| Login user `deploy`, UID 1100, with `~/.ssh/authorized_keys` holding an obviously fake public key, in the same style as the ladder's `appuser` key | Clean, as above | measured |
| `/etc/sudoers.d/deploy` (mode 0440): `deploy ALL=(root) NOPASSWD: /usr/bin/systemctl restart myapp, /usr/sbin/nginx -s reload` | Clean: config tree | measured |

### config

Plan line: `Configure nginx with TLS in front of the app, app settings, sshd
hardening, chrony, journald, logrotate and limits`.

| Item | Outcome | Evidence |
|---|---|---|
| `/etc/nginx/nginx.conf`: `worker_connections 4096;` via `_apply_directives` | Clean: modified RPM config in the config tree | measured |
| `/etc/nginx/conf.d/myapp.conf`: redirect 80 to 443; TLS server on 443 using the cert and key below; `client_max_body_size 20m`; `location /static/` from `/srv/www/myapp/static`; `location /` proxied to `http://127.0.0.1:8000` | Clean: config tree | measured |
| Self-signed pair generated at plant time with `openssl req -x509 -newkey rsa:2048 -nodes -days 365 -subj /CN=<hostname>`, written with `_write_if_absent` so a re-run keeps it: `/etc/pki/tls/certs/myapp.crt` (0644), `/etc/pki/tls/private/myapp.key` (0600) | Both redacted inline in `secrets-review.md` (privatekey and certificate patterns). No Containerfile marker | measured |
| `/etc/myapp/settings.toml`: bind address, worker count, static path, log level | Clean: config tree | measured |
| `/etc/myapp/app.env` (0640, group `myapp`): `DATABASE_HOST=db.internal`, `DATABASE_USER=myapp`, `DATABASE_PASSWORD=<fake>`, `CACHE_URL=redis://cache.internal:6379/0` | `DATABASE_PASSWORD` redacted in `secrets-review.md` | measured (the `password` pattern on similar lines) |
| `/etc/ssh/sshd_config.d/00-hardening.conf` (0600): `PermitRootLogin no`, `MaxAuthTries 3`, `ClientAliveInterval 300`, `X11Forwarding no` | Clean: config tree | measured |
| `/etc/chrony.conf`: managed block with two internal NTP servers | Clean: modified RPM config | measured |
| `/etc/systemd/journald.conf.d/50-myapp.conf`: `SystemMaxUse=500M` | Clean: config tree | measured |
| `/etc/logrotate.d/myapp`: daily, keep 14, for `/var/log/myapp/*.log` | Clean: config tree | measured |
| `/etc/security/limits.d/90-myapp.conf`: `myapp soft/hard nofile 65535` | Clean: config tree | measured |
| `/etc/systemd/system/nginx.service.d/override.conf`: `[Service] LimitNOFILE=65535` | Clean: drop-ins `COPY` | measured |

`PasswordAuthentication no` is deliberately left out: a real hardened host
would set it, but on a throwaway VM reached by password over ssh it locks the
user out at the next sshd restart. The summary carries the same
`PermitRootLogin` warning the ladder prints.

### network

Plan line: `Open http and https in firewalld and add backend hosts to
/etc/hosts`.

| Item | Outcome | Evidence |
|---|---|---|
| `firewall-cmd --permanent --add-service=http --add-service=https`, then `--reload` (skipped with a warning when `firewall-cmd` is absent) | Clean: zone file in the config tree | measured |
| `/etc/hosts` managed block: `10.0.20.15 db.internal`, `10.0.20.16 cache.internal` | **Operator FIXME expected:** `# FIXME: These /etc/hosts entries need to be added to the image:`. Honest: image mode wants these in the image or in DNS | measured |

### storage

Plan line: `Create the static file tree under /srv/www/myapp`.

| Item | Outcome | Evidence |
|---|---|---|
| `/srv/www/myapp/static/` with `style.css`, `app.js`, `robots.txt`, owned by `myapp` | No Containerfile output on a plain scan; `/srv` is a symlink to `/var/srv` on the bootc base, so this is host data, which is the honest answer for uploaded or deployed static files | code (nonrpm scans `/srv` for software, unmanaged files need `--include-unmanaged`) |

`/var/lib/myapp` and `/var/log/myapp` are made by systemd from
`StateDirectory=` and `LogsDirectory=` (see services). Because the unit file
is in `/etc/systemd/system`, inspectah counts it as carried config and
classifies the directories as carried: no FIXME (code: `var_dirs.rs`, the
`/etc/systemd/system` rule and `UnresolvedReason::UnownedUnit`). This is the
fix for the ladder's `/var/lib/myapp` FIXME, which comes from putting the
unit in `/usr/lib/systemd/system`.

### nonrpm

Plan line: `Deploy the app under /opt/myapp with a gunicorn venv and a deploy
script`.

| Item | Outcome | Evidence |
|---|---|---|
| `/opt/myapp/app/` with a small Flask app (`wsgi.py`, `myapp/__init__.py`, a template), owned by `myapp` | App code is not rendered: the operator ships app code. Honest | measured (code under `/opt` not rendered for kitchen-sink) |
| `/opt/myapp/venv` from `python3 -m venv`, then `pip install` of `flask`, `gunicorn`, `psycopg[binary]` at pinned versions | Active venv `RUN` block (high confidence) plus **2 WARNINGs**: `python3 not found in RPM package list` and the C-extension note (`psycopg-binary` and `markupsafe` ship compiled modules) | measured (same two warnings per kitchen-sink venv) |
| `/opt/myapp/requirements.txt` from `_write_venv_requirements` with a pinned fallback | Makes the venv high confidence, so it renders active rather than commented out | code and measured |
| `/usr/local/bin/myapp-deploy` (0755): a shell script that rsyncs a release into `/opt/myapp/app` and restarts the service | Clean: `/usr/local` script | code |

The "python3 not found" warning is likely a false alarm on any base that
ships python3 for dnf. It is listed because it will appear, not because the
host deserves it.

### kernel

Plan line: `Tune network sysctls for a busy web server and select the
throughput-performance tuned profile`.

| Item | Outcome | Evidence |
|---|---|---|
| `/etc/sysctl.d/90-webapp.conf`: `net.core.somaxconn = 4096`, `net.ipv4.tcp_tw_reuse = 1`, `net.ipv4.ip_local_port_range = 10240 65000`, `fs.file-max = 2097152` | Clean: config tree | measured |
| tuned `throughput-performance` via the existing `_set_tuned_profile` helper (`tuned` is already in the rpm step's list; the helper installs it again only if `tuned-adm` is missing) | Clean: `RUN echo` lines | measured |
| No GRUB or kernel argument changes, no modules-load or modprobe files | n/a | |

### selinux

Plan line: `Let nginx reach the app (httpd_can_network_connect) and label the
static tree httpd_sys_content_t`.

| Item | Outcome | Evidence |
|---|---|---|
| `setsebool -P httpd_can_network_connect on` (nginx proxying to port 8000 needs it) | Today: **nothing rendered**, because inspectah does not yet report persistently set booleans. Once it does: **operator FIXME expected** (`# FIXME: 1 non-default boolean(s) detected`) followed by `RUN setsebool -P ...` | measured (dropped on RHEL 10), code (`containerfile.rs` boolean block) |
| `semanage fcontext -a -t httpd_sys_content_t '/srv/www(/.*)?'` and `restorecon -Rv /srv/www`, through the existing `_add_selinux_fcontext` helper | Clean commands, wrapped in inspectah's build-time guard. The guard's own text contains the word FIXME 6 times (4 `printf` messages that fire only on a conflict at build time, 2 preamble comments). No operator action needed | measured (identical rule, RHEL 10) |

### scheduled

Plan line: `Add nightly session cleanup and a weekly database maintenance job
in /etc/cron.d`.

| Item | Outcome | Evidence |
|---|---|---|
| `/etc/cron.d/myapp-maintenance`: `15 3 * * * myapp /opt/myapp/venv/bin/python -m myapp.cleanup` and `30 4 * * 0 myapp /usr/bin/psql -h db.internal -U myapp -c 'VACUUM ANALYZE'` | Clean: converted to systemd timers | measured (all kitchen-sink cron jobs converted) |
| No at jobs, no per-user crontab, no `@reboot` | n/a | |

### services

Plan line: `Enable and start nginx, the myapp gunicorn service and the
certbot renewal timer`.

| Item | Outcome | Evidence |
|---|---|---|
| `/etc/systemd/system/myapp.service`: `User=myapp`, `EnvironmentFile=/etc/myapp/app.env`, `ExecStart=/opt/myapp/venv/bin/gunicorn -w 4 -b 127.0.0.1:8000 wsgi:app`, `WorkingDirectory=/opt/myapp/app`, `StateDirectory=myapp`, `LogsDirectory=myapp`, `[Install] WantedBy=multi-user.target` | Clean `enable` row; unit file in the config tree | code: the "holds a redacted value" omission applies to template instances only (`InstanceConfigNotStaged` in `unit_plan.rs`), and this unit is not one |
| `systemctl enable --now nginx myapp` | Clean `enable` rows | measured |
| `systemctl enable --now certbot-renew.timer` (shipped by the certbot package; skipped and recorded if the package did not install) | Clean `enable` row | code |
| No masks, no `Also=` pairs, no static units, no socket and service splits, no `.upholds`, no template instances, no SysVinit or xinetd | n/a | |

Each enable is confirmed with `systemctl is-enabled` after the change and
recorded as planted or skipped, using the same check `_apply_unit_state`
makes for the ladder.

### Expected totals

Counts for the rendered `Containerfile` unless stated.

| Marker | Today | After inspectah's boolean fix | Evidence |
|---|---|---|---|
| Operator `# FIXME:` lines | **1** (`/etc/hosts`) | **2** (+ boolean) | measured / code |
| Word FIXME inside the fcontext guard `RUN` lines and preamble | 6 | 6 | measured (RHEL 10) |
| `grep -c FIXME Containerfile` | 7 | 8 | sum of the above |
| `# Advisory:` | 0 | 0 | code: every kitchen-sink advisory came from a unit-state case, and `webapp` plants none |
| `# Omitted:` | 0 | 0 | code |
| `# WARNING:` | 2 | 2 | measured |
| Commented-out venv blocks | 0 | 0 | code |
| `kickstart-suggestion.ks` FIXMEs | 1 on RHEL 10 (stock `/etc/iproute2/README` reported as a route file, an inspectah false positive); 0 once that is fixed | same | measured (RHEL 10) |
| `secrets-review.md` | TLS key, certificate, `DATABASE_PASSWORD` | same | measured |

For comparison, the same RHEL 10 kitchen-sink export has 4 operator FIXMEs,
10 lines containing FIXME, 7 advisories, 1 omitted unit, 3 warnings and 6
kickstart FIXMEs. The difference is mostly what `webapp` leaves out (unit
state cases, at jobs, a unit in `/usr/lib`, static network and network
mounts), not fewer sections.

A booted image built from that Containerfile will not start nginx until the
operator provides the TLS key and the database password. That is the typical
migration experience and is the point of having the secrets in the role.

### Per-OS differences

| | RHEL 9 | RHEL 10 | Fedora |
|---|---|---|---|
| dnf | 4 | 4.20 | 5 |
| Extra repo | EPEL 9 for certbot and htop | EPEL 10 for certbot and htop | none: both in Fedora |
| Modularity | nginx and postgresql from default streams, no `dnf module` | none | none |
| Python in the venv | 3.9 | 3.12 | 3.13 or later |
| `tuned` | usually preinstalled | usually preinstalled | installed by the role |
| Kickstart route false positive | not measured | 1 | not measured |
| Measured at all | no | kitchen-sink analogs | no |

Every pinned Python package must have wheels for all three Python versions
on both x86_64 and aarch64. The builder checks this when choosing pins.

## What belongs in a role profile

A contributor proposing a new item for `webapp`, or any role, applies this
test. Every answer must be yes.

1. **Would an administrator setting up this role do it?** Name the part of
   the host that uses it. "nginx reads it" is a yes; "inspectah should handle
   it" is a no.
2. **Does a plain `sudo inspectah scan` see it?** It must sit inside the
   default scan roots and need no scan flags.
3. **Is its expected outcome written down?** The item's row, with its
   expected rendering, goes into the role's table in
   `docs/coverage-detail.md` in the same commit.
4. **Does it stay within the role's operator-FIXME budget?** `webapp`'s
   budget is 2: `/etc/hosts` and the SELinux boolean. An item that would add
   one must replace one, or the budget changes by editing this spec.
5. **Is it the same on every target OS,** apart from where its package comes
   from?

These are a no for any role, whatever the argument: unit-state test cases
(masks, `Also=` pairs, hand links to static units, socket and service splits,
`.upholds`), at jobs, SysVinit scripts and xinetd, module streams, version
locks, ghost packages, mixed-arch installs, writes under `/usr` outside
`/usr/local`, compiled binaries, GRUB or kernel arguments, custom SELinux
modules, NFS or CIFS mounts, static NetworkManager connections, identity
stacks (SSSD, IPA, Kerberos, winbind), and units configured to fail. Each of
those belongs in the ladder, where corner cases are the point.

## Testing

### Unit tests (`tests/test_driftify.py`)

New test class `TestWebappRole`, reusing `DriftifyTestCase` and
`RedirectedFixtureTestCase`:

1. **Selection.** `build_parser()` accepts `--profile webapp`; the default is
   still `standard`; `ROLES` and `PROFILES` are disjoint.
2. **Ladder guard.** Under `webapp`, `needs_profile(level)` raises
   `RuntimeError` for every rung. The existing rank tests stay unmodified and
   pass.
3. **Full dry run on each OS.** With `detect_os` patched to `("rhel", 9)`,
   `("rhel", 10)` and `("fedora", 43)`, a `webapp` dry run completes, and every
   `drift_*` method is patched to fail the test if called.
4. **Dry-run manifest.** Capture the `[DRY RUN]` lines from a full dry run
   and compare the set of files written and commands run against an explicit
   list in the test. Any change to `webapp`'s content fails this test until
   the list is updated, and the test's docstring says to update the role's
   table in `docs/coverage-detail.md` in the same commit. This is the main
   guard against the role going stale.
5. **Anti-corner-case check.** No dry-run line matches any of: `tmp.mount`,
   `systemctl mask`, `Also=`, `UpheldBy`, `/etc/init.d`, `xinetd`, `\bat\b`
   job queueing, `dnf module`, `versionlock`, `/usr/lib/systemd/system`,
   `grubby`, `semodule`, `nfs`, `cifs`, `nmconnection`, `sssd`, `ipa`. This
   test encodes the [content rule](#what-belongs-in-a-role-profile)'s
   standing no-list.
6. **Content.** With `RedirectedFixtureTestCase`, run the config, users,
   network and services steps into a temp tree and check the files that
   carry meaning: `myapp.conf` proxies to `127.0.0.1:8000` and points at the
   cert and key paths; `myapp.service` sits under `etc/systemd/system` with
   `StateDirectory=myapp`; `app.env` is mode 0640; the key is 0600; a second
   run changes nothing.
7. **Plan and summary.** The plan lists one line per non-skipped role step,
   taken from docstrings; `--skip-selinux` removes that line; the summary
   prints recorded outcomes and never a ladder line. Package counts fold
   `extra` into `base` on Fedora.
8. **Stamp.** `kind` is `"role"` for `webapp` and `"ladder"` for a rung. A
   `webapp` run refuses when the stamp records another profile, and accepts a
   stamp recording `webapp`.
9. **EL8 refusal.** With `detect_os` patched to `("rhel", 8)`, `main()` exits
   non-zero for `--profile webapp`.

**Ladder unchanged.** Before writing any role code, the implementer captures
the dry-run output of each rung on `("rhel", 9)`, `("rhel", 10)` and
`("fedora", 43)` and diffs it against the same capture after the work. The
only allowed differences are the stamp path and the `_try_install` dnf5 flag
from [Fix 1](#1-the-dnf-version-comment), which shows in dry run only if the
builder chooses to print it. Any other difference is a regression.

`make test` must pass.

### Acceptance on a real host

Before the dnf fix ships, the implementer runs `dnf install` with one
unknown package name beside a real one, with `--skip-broken` alone, on
Fedora, and records whether the real package installs (see
[Fix 1](#1-the-dnf-version-comment)).

The implementer runs this on a fresh snapshot of each of RHEL 9, RHEL 10 and
Fedora, and records the measured numbers, the inspectah version and the date
in the role's table in `docs/coverage-detail.md`:

```bash
sudo ./driftify.py --profile webapp -y
systemctl is-active nginx myapp                       # both: active
curl -sk https://localhost/ | grep -q myapp           # app answers through nginx
curl -sk https://localhost/static/robots.txt          # static file served (SELinux label works)
sudo inspectah scan
# unpack the export, then in its directory:
grep -c '^# FIXME:' Containerfile                     # expect 1 (2 after the boolean fix)
grep -c FIXME Containerfile                           # expect 7 (8)
grep -c '^# Advisory:' Containerfile                  # expect 0
grep -c '^# Omitted:' Containerfile                   # expect 0
grep -c '^# WARNING:' Containerfile                   # expect 2
grep -c FIXME kickstart-suggestion.ks                 # expect 0 or 1 (route false positive)
grep -rl driftify.stamp .                             # expect no output
```

A number that differs from this spec is either a driftify bug, an inspectah
change, or an expectation that was wrong. The implementer says which in the
commit that records it. Re-run the acceptance check on each inspectah
release that changes the renderer, which is how the role stays honest after
it ships.

## Folded-in fixes

### 1. The dnf version comment

**Root cause.** `_try_install()` (`driftify.py:1219-1233`) has the comment
`--skip-unavailable was dnf4-only and removed in dnf5 (EL10+)` at lines
1224-1225. It comes from commit `90d0d5c`, which replaced
`--skip-unavailable` with `--skip-broken` after the former was rejected as
an unrecognized argument and attributed that to dnf5 on EL10. RHEL 10 runs
dnf 4.20, so the rejection came from dnf 4, which is consistent with
`--skip-unavailable` being a dnf5 option rather than a dnf 4 one.

**Does code act on the belief?** No code branches on "EL10 means dnf5": a
search for `dnf5`, `os_major >= 10` and similar finds only this comment. But
the uniform `--skip-broken` is itself built on the belief that the flag
behaves the same on both. On dnf 4 it does what `_try_install` wants:
`--skip-broken` relaxes strict mode, so a package name with no match is
skipped and the rest install. On dnf5 (Fedora) the two jobs are split:
`--skip-broken` only skips dependency problems, and a name with no match
fails the whole command unless `--skip-unavailable` is also passed. So on
Fedora, one missing package in a group skips the entire group, which is the
opposite of the helper's docstring. This is from dnf5's documented option
split, recalled and **unverified**: it has not been checked on a Fedora host.
Confirming it on Fedora is the first step of the fix's commit (see
[Decisions](#decisions), item 2).

**Fix.**

- Rewrite the comment to state the real split: dnf 4 (RHEL 8, 9, 10) skips
  unmatched names under `--skip-broken`; dnf5 (Fedora 41 and later) needs
  `--skip-unavailable` as well.
- Add `_dnf_is_v5()`, cached, which runs `dnf --version` once (not in dry
  run) and returns true when the output names dnf5. Probing the binary is
  used instead of `_is_fedora() and os_major >= 41` because it is what
  decides the flag's meaning, and it stays right on a host where dnf5 is
  installed on purpose.
- `_try_install()` passes `--skip-broken --skip-unavailable` when
  `_dnf_is_v5()`, and `--skip-broken` otherwise.
- A unit test patches the probe both ways and checks the command.
- If the Fedora check shows dnf5 already skips unknown names under
  `--skip-broken`, the fix reduces to correcting the comment: no
  `_dnf_is_v5()`, no flag change, no ladder difference on Fedora.

This touches a shared helper, so on Fedora the ladder may install packages
it used to skip as a group. That is a fix, not a change in what the ladder
asks for, but it is a ladder behavior difference on Fedora. See
[Decisions](#decisions), item 2.

### 2. The curl version lock renders twice

**Root cause: inspectah, not driftify.** driftify plants the lock once
(`driftify.py:1390`, one `dnf versionlock add curl`). The RHEL 10 export
confirms this: the carried `/etc/dnf/plugins/versionlock.list` holds one
entry, `curl-0:8.12.1-6.el10.*`, while the snapshot's `rpm.version_locks`
holds that same entry twice, and the Containerfile renders it twice.
inspectah's collector `parse_version_locks()`
(`crates/collect/src/inspectors/rpm/modules.rs:81-110`) reads both
`/etc/yum/pluginconf.d/versionlock.list` and
`/etc/dnf/plugins/versionlock.list` and appends every entry from each. On
RHEL, the `yum` package owns `/etc/yum/pluginconf.d` (seen in the export's
file ownership list) as a compatibility link to `/etc/dnf/plugins`, so the
same file is read twice. The link itself is from packaging knowledge, not
seen in the export.

**Fix:** in inspectah, see
[Companion fixes in inspectah](#companion-fixes-in-inspectah). Nothing
changes in driftify. `webapp` plants no version lock, so its numbers do not
depend on this.

### 3. The stamp ends up in the image

**Root cause.** `STAMP_PATH = Path("/etc/driftify.stamp")` (`driftify.py:22`).
inspectah carries unowned files under `/etc` into the image's config tree, as
it should, so every export of a driftify host shows
`config/etc/driftify.stamp` (seen in the RHEL 10 export and listed in its
audit report as an unowned config file).

**Which side.** driftify. A real user expects inspectah to carry an unowned
file in `/etc`, because on a real host that file is theirs. Teaching
inspectah the name of one test tool's file would put fixture knowledge in
the product and hide nothing a user cares about. The stamp is also not
configuration: it is a record of what happened to this host, which is host
state, and host state belongs in `/var`.

**Where in `/var`.** Not a `/var/lib/driftify/` directory: inspectah lists
non-empty directories under `/var/lib`, `/var/log` and `/var/cache` to depth
2 (`crates/collect/src/inspectors/storage.rs`, `discover_var_directories`),
so a directory would show up as an unbacked `/var` directory, be provisioned
in the image and earn an audit advisory. A single file directly in
`/var/lib` is not a directory, and no inspector reads `/var/lib` files, so it
stays out of the export (code; the acceptance check's last `grep` confirms
it).

**Fix.**

- `STAMP_PATH = Path("/var/lib/driftify.stamp")`.
- `LEGACY_STAMP_PATH = Path("/etc/driftify.stamp")`. At run start, outside
  dry run, if the legacy file exists, remove it and print one info line, so a
  host that ran an older driftify does not keep leaking it. In dry run,
  print what would be removed.
- The "existing stamp" warning in `run()` and the refusal described under
  [Stamp](#stamp) read the new path, falling back to the legacy path, so a
  host stamped by an older version is still recognized.
- Update the `StampFile` docstring, README ("Run record"), `design.md`
  (Stamp File section, the file list and the sample summary output) and the
  summary line that prints the path.
- Existing tests that set `driftify.STAMP_PATH` keep working; add one for the
  legacy cleanup.

## Companion fixes in inspectah

These belong to inspectah and are a separate change there. Nothing in this
spec edits inspectah.

### Version locks read twice through the yum compatibility link

- **Where:** `crates/collect/src/inspectors/rpm/modules.rs`,
  `parse_version_locks()` (lines 81-110).
- **What happens:** both config paths are read, and on RHEL
  `/etc/yum/pluginconf.d` resolves to `/etc/dnf/plugins`, so every lock is
  collected twice and `render_containerfile` (`crates/pipeline/src/render/
  containerfile.rs`, the Version Locks block around lines 1185-1196) emits
  `dnf versionlock add` twice for it.
- **Expected behavior:** each distinct lock pattern appears once in
  `rpm.version_locks` and once in the Containerfile. The simplest fix is to
  drop an entry whose `raw_pattern` was already collected, keeping first-seen
  order; it also covers a host that really has two copies of the file.
  Skipping a config path whose resolved path was already read is the
  alternative.
- **Test:** a `MockExecutor` with the same content at both paths yields one
  entry.

### Version lock names parse empty

Seen while diagnosing the above: both snapshot entries have `"name": ""`.
`parse_versionlock_line()` (same file, lines 112-155) splits on `:` and
treats the part before it as the epoch, which fits `epoch:name-...` but not
the `name-epoch:version-release.arch` form dnf 4 writes
(`curl-0:8.12.1-6.el10.*`). The epoch parse fails silently to 0 and the name
is never captured. The Containerfile uses `raw_pattern`, so the rendered line
is right, but anything that keys on `name` (refine, fleet aggregation) sees
an empty name. **Expected behavior:** `name` is `curl`, `epoch` 0, `version`
`8.12.1`, `release` `6.el10`, `arch` `*` for that line, with a test for both
forms.

### Not companion fixes, listed for context

`webapp`'s expected totals include three inspectah behaviors that are already
known on inspectah's side and are not part of this work: persistently set
SELinux booleans are not reported, the stock `/etc/iproute2/README` is
reported as a static route file, and "python3 not found in RPM package list"
fires on bases that ship python3. When each is fixed, the role's expected
totals change as the [table](#expected-totals) says.

## Docs touched

- **README.md:** a "Role profiles" subsection after "Profiles": what a role
  is, that roles are not cumulative, are not part of the fleet test, and
  refuse to stack on another profile's stamp; a one-row table for `webapp`;
  the new usage line; the `--profile` row in the CLI reference; the "Run
  record" bullet with the new stamp path.
- **docs/coverage-detail.md:** a "Role profiles" section after the ladder
  sections, with a `webapp` table (item, expected outcome, evidence) and the
  measured totals per OS with the inspectah version and date. The ladder
  sections are unchanged.
- **design.md:** a "Role profiles" section after "Profiles" summarizing this
  spec's design and content rule; the Stamp File section and file list for
  the new path; the Profile column of the coverage map stays ladder-only.
- **CHANGELOG.md `[Unreleased]`:** Added: the `webapp` role profile. Changed:
  the stamp moves to `/var/lib/driftify.stamp` (with the legacy cleanup).
  Fixed: `_try_install` on dnf5 skips only the unavailable package, not its
  group (unless the Fedora check in [Decisions](#decisions), item 2 shows no flag change is needed).

## Left to the builder

- Exact pins for `flask`, `gunicorn` and `psycopg[binary]` (wheels on every
  target, as above) and the fallback `requirements.txt`.
- The Flask app's content, kept small: one page that names the app, one
  health route.
- The exact text of the deploy script, `settings.toml`, the cron commands and
  the plan and summary lines, within what this spec states.
- Whether the role methods live in one block of `Driftify` or after the
  ladder sections; one block with a heading comment is suggested.
- The format check in `_dnf_is_v5()`, confirmed against `dnf --version`
  output on Fedora and RHEL 10.
- Splitting the work into commits: the three folded-in fixes each go in
  their own commit before the role.

## Decisions

Mark accepted all six on 2026-11-16. The design above assumes each.

1. **Keep the `/srv/www` fcontext rule in `webapp`** (Mark, 2026-11-16). It
   is real web-host drift and nginx needs it to serve the static tree. The
   cost is 6 lines containing the word FIXME in inspectah's build-time
   guard, none of which asks the operator to do anything. Ruled out: serving
   static files from `/usr/share/nginx/html`, already labeled, which removes
   all six but hides a step a real migration has.
2. **Ship the dnf5 `--skip-unavailable` fix with this work, as its own
   commit** (Mark, 2026-11-16). It changes ladder behavior on Fedora (a
   group with one missing package now installs the rest instead of
   nothing), which touches the "ladder unchanged" decision. Condition: the
   dnf5 behavior is unverified, so confirming it on a real Fedora host is
   the first step of that commit, before any code changes. If the check
   shows dnf5 already skips unknown names under `--skip-broken`, the fix
   reduces to correcting the comment. Ruled out: a comment-only fix now and
   the flag fix later.
3. **Move the stamp to `/var/lib/driftify.stamp` on the driftify side, with
   the legacy cleanup** (Mark, 2026-11-16). It changes a documented path
   that anyone's own scripts may read. Ruled out: an inspectah exclusion for
   `/etc/driftify.stamp`.
4. **Refuse `webapp` on EL8 with a clear message** (Mark, 2026-11-16). EL8
   is not a stated target, and the role has not been designed for its
   Python 3.6 or its package set. Ruled out: attempting EL8 support.
5. **Refuse a role run on a host stamped by a different profile** (Mark,
   2026-11-16), so a `webapp` export is never a mixed host. Ruled out:
   today's warning-only behavior.
6. **The operator-FIXME budget of 2 for `webapp`: `/etc/hosts` and the
   boolean** (Mark, 2026-11-16). Ruled out: a lower budget, which means
   dropping the `/etc/hosts` entries a real web host commonly has.
