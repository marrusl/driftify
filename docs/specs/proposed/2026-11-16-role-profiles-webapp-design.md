# Role Profiles: `webapp`

**Date:** 2026-11-16
**Status:** Proposed
**Code read at:** driftify `d3d6144`, inspectah `9bd03647`. Every inspectah
reference below was checked there; `crates/` is identical at `82367189`.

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

The full list, with what each rules out, is in [Decisions](#decisions).

## Goals

1. `sudo ./driftify.py --profile webapp` turns a fresh RHEL 9, RHEL 10 or
   Fedora host into a working web application server: nginx answers on 443
   and proxies to the app. When it cannot, it says so and exits non-zero.
2. A plain `sudo inspectah scan` of that host, with no extra scan flags,
   produces a Containerfile with at most two operator FIXMEs, no advisories
   and no omitted units (exact counts in [Expected totals](#expected-totals)).
3. The expected outcome of every planted item is written down, so a scan that
   differs from it is visible as a regression in driftify or in inspectah.
4. Adding a second role means writing one more set of section methods and one
   more table, nothing else.
5. The rendered Containerfile of a `webapp` export builds into an image with
   `podman build` ([Decisions](#decisions), item 9).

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
- **The ladder's behavior changes beyond what Mark decided.** No ladder
  method, gate or constant changes meaning. Every change to shared code is
  listed in [Shared changes](#shared-changes) with its effect on a rung, and
  the only effects a rung sees are the ones Mark decided: the dnf5 flag
  (decision 2), the stamp path (decision 3) and refusing a role-stamped host
  (decision 7).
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
- **The summary claims what did not land.** A role run that reports an item
  as planted has proved it; see [Outcomes, proofs and
  aborts](#outcomes-proofs-and-aborts).

## Constraints

- **Target OSes:** RHEL 9, RHEL 10 and current Fedora. CentOS Stream 9 and 10
  follow RHEL. EL8 is not a target (see [Decisions](#decisions), item 4).
- **Package manager:** RHEL 9 and RHEL 10 both ship dnf 4 (RHEL 10 is dnf
  4.20). dnf5 is Fedora only. Code must not assume dnf5 from an EL major
  version.
- **No `dnf module` calls.** RHEL 10 and current Fedora have no modularity.
  On RHEL 9, nginx and postgresql install as the non-modular default
  packages with a plain `dnf install`.
- **Python:** driftify is stdlib-only and single-file. Role code must not
  raise the Python floor `driftify.py` has today. This spec does not set that
  floor: the supported minimum is an open project question, decided outside
  this work, and the README's stated requirement is part of that question.
  What the script needs today, measured at `a9c4e72`: the whole file parses
  under the Python 3.6 grammar, and the one construct that needs anything
  newer is the function annotation `def _run_topology(argv: list[str]) ->
  None` (`driftify.py:4373`). With no `from __future__ import annotations`,
  it is evaluated when the module is imported, and subscripting `list` raises
  `TypeError` before Python 3.9. The other version-bound uses are older:
  `subprocess.run(..., capture_output=True, text=True)` (3.7, for example
  `driftify.py:878`), and the `dict[int, str]` and `list[str]` annotations at
  `driftify.py:3953` and `4030` annotate local variables, which are never
  evaluated. So the script runs on 3.9 and later today. Measured by parsing
  the file, not by running it under an older interpreter.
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
They call the generic helpers (`_write_managed_text`, `_apply_directives`,
`_append_managed_block`, `_ensure_dir`, `_try_install`, `run_cmd`,
`_write_venv_requirements`) and two of the ladder's own sub-helpers,
`_set_tuned_profile` and `_add_selinux_fcontext`, and no `drift_*` method.
A future ladder edit to either sub-helper changes `webapp` too; the
[recorded-run manifest](#unit-tests-teststest_driftifypy) fails when that
happens, so the change is seen.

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
  but would hide the bug. The real-run-only call in `_drift_unit_states`
  (`driftify.py:1615`) is in a ladder method; the
  [recorded run](#unit-tests-teststest_driftifypy) exercises the role's
  real-run branches, which a dry run does not reach.

### The role runner

`run()` gets one branch after the [run start](#run-start-refusals-stamp-and-confirmation):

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

Order matters, as it does in the ladder: the rpm step installs what later
steps check for, users comes before `app.env`, whose group is `myapp`
(config), and before the unit that runs as `myapp` (services), the
static tree exists before SELinux labels it, the labels and the boolean are
set before nginx starts, and services come last so `systemctl enable --now`
starts units whose files, accounts and labels already exist. A comment above
the list says so.

`webapp` has no `containers` or `secrets` step. Its two secrets (the TLS key
and the database password) are part of its config, because nginx and the app
need them to start. `--skip-containers` and `--skip-secrets` are accepted and
have no effect under `webapp`.

### Run start: refusals, stamp and confirmation

The stamp moves to `/var/lib/driftify.stamp` for every profile (see
[Fix 3](#3-the-stamp-ends-up-in-the-image)). `StampFile.start()` adds a
`kind` field, `"ladder"` or `"role"`, so a reader can tell the two apart
without knowing the role names. A stamp written by an older driftify has no
`kind`; its kind is read from `profile` (a name in `PROFILES` is a ladder
stamp, a name in `ROLES` a role stamp). A stamp whose `kind` disagrees with
its `profile` is unreadable.

`run()` does these in this order, for every profile:

1. **EL8 refusal (role only).** On RHEL or CentOS 8, `--profile webapp`
   stops with `"webapp supports RHEL 9, RHEL 10, CentOS Stream 9 and 10, and
   Fedora"` ([Decisions](#decisions), item 4). The check lives here, in
   `run()`, where `os_id` and `os_major` are already known, and not in
   `main()`, whose root check (`driftify.py:4409`) would otherwise stop a
   non-root test first.
2. **Read the existing stamp.** `STAMP_PATH` if it exists, otherwise
   `LEGACY_STAMP_PATH`. The stamp is unreadable when it cannot be opened, is
   not valid JSON, is not a JSON object, or has no `profile` that names a
   ladder rung or a role.
3. **Apply the refusals.**

   | This run | Stamp found | Result |
   |---|---|---|
   | role | none | proceed |
   | role | same role | warn `Existing stamp file at <path> will be overwritten`, proceed |
   | role | a ladder rung or another role | refuse: `this host already ran driftify --profile standard; revert the VM snapshot before running webapp` |
   | role | unreadable | refuse: `cannot read the driftify stamp at <path>; revert the VM snapshot before running webapp` |
   | ladder | none | proceed, as today |
   | ladder | any ladder rung | warn and proceed, as today |
   | ladder | unreadable | warn and proceed, as today (today's ladder never reads the stamp's content) |
   | ladder | a role, finished or not | refuse: `this host already ran driftify --profile webapp; revert the VM snapshot before running standard` |

   A refusal prints the message with `_error` and exits 1. It applies to a
   dry run too, so the preview stops where the real run would.
4. **Confirm.** `_confirm()`, skipped under `-y` and `--dry-run` as today. A
   declined prompt or an interrupt at the prompt exits 0 as today.
5. **Save the new stamp** (real run only): `stamp.start()` writes
   `STAMP_PATH`. `StampFile.save()` writes a temp file and renames it
   (`driftify.py:549-556`), so the stamp is never half-written.
6. **Remove the legacy stamp** (real run only), if it exists, with one info
   line. In a dry run, print `[DRY RUN] remove legacy stamp
   /etc/driftify.stamp` instead when the file exists.
7. Run the steps.

Every way out before step 5 (a refusal, a declined prompt, an interrupt, a
dry run) leaves both files as they were. An interrupt between steps 5 and 6
leaves both files; the next run reads the new one first and then removes
the legacy one. The legacy file is removed only after its replacement
exists.

Re-running the same role is allowed (every role step is idempotent, as the
ladder's are). An interrupted `webapp` run leaves a stamp with
`finished: null` and profile `webapp`; a rerun of `webapp` is accepted, and a
ladder run is refused.

**The fleet test is unaffected.** `run-fleet-test.sh` runs
`minimal`, `standard` and `kitchen-sink` in that order on one host
(`PROFILES=(minimal standard kitchen-sink)` at line 48, the loop at lines
69-73, each `sudo "$DRIFTIFY_SCRIPT" -yq --profile "$profile"`). The first run
finds no stamp, and the next two find a ladder stamp and keep today's
warn-and-proceed. The script's stated precondition is a fresh or reverted VM
(the comment at lines 66-67); only a host that breaks it by carrying a role
stamp would now make the first run refuse, and `set -euo pipefail` (line 10)
would stop the script there.

### Outcomes, proofs and aborts

Role methods record outcomes with `self._role_record(section, status,
text)`, where status is `planted` or `skipped`, into `self._role_log`. An
item is recorded `planted` only after its proof passes. Proofs run on a real
run only, through one read-only probe method, `_probe(argv)`, which calls
`subprocess.run(argv, capture_output=True, text=True, check=False)` directly
(no `Running:` echo), returns `(returncode, stdout)` and maps
`FileNotFoundError` to `(127, "")`. File existence goes through a second
role-only probe, `_path_exists(path)`. Both exist so the test harness can
stub every proof in one place.

| Item | Proof | If the proof fails |
|---|---|---|
| Package | `rpm -q <name>` exits 0, one query per package, after each `_try_install` group. The install's exit code is not used: under `--skip-broken` (and `--skip-unavailable` on dnf5) a transaction can exit 0 with names missing | `nginx`, `openssl`, `policycoreutils-python-utils`: abort. Any other: recorded skipped |
| `myapp` account and group | `id myapp` and `getent group myapp` exit 0 | abort |
| `deploy` account | `id deploy` exits 0 | abort |
| File the role writes | `_path_exists(path)` after the write. The write helpers either write, raise (which ends the run with a traceback, as in the ladder) or skip with a warning on a dangling symlink | abort |
| `chown`, `chgrp`, `chmod` through `run_cmd` | exit 0 | abort |
| TLS pair | `openssl` exits 0 and both files exist; a rerun that finds both files compares their public keys first and re-signs the certificate from the existing key on a mismatch | abort |
| `python3 -m venv`, `pip install` | exit 0 | abort |
| venv | `/opt/myapp/venv/bin/gunicorn --version` exits 0, and every pin in `WEBAPP_PIP_PACKAGES` appears in `pip freeze --local` (an earlier install can leave a working gunicorn at another version) | abort |
| SELinux boolean | `getsebool httpd_can_network_connect` prints `on` | abort |
| Static tree label | `stat -c %C /srv/www/myapp/static` contains `httpd_sys_content_t` | abort |
| firewalld services | `firewall-cmd --query-service=http` and `--query-service=https` print `yes` | recorded skipped (nginx still answers locally) |
| tuned profile | `tuned-adm active` names `throughput-performance` | recorded skipped |
| nginx | `nginx -t` exits 0 before `systemctl enable --now nginx` (failure aborts), then `systemctl reload-or-restart nginx` exits 0 so an nginx that was already running picks up the role's configuration, then `systemctl is-enabled nginx` prints `enabled` and `systemctl is-active nginx` prints `active` | abort |
| myapp | the `systemctl enable --now myapp` exit code is 0, `is-enabled` prints `enabled` and `is-active` prints `active`; then `curl -sf http://127.0.0.1:8000/health` exits 0 and its body equals `WEBAPP_HEALTH_BODY` (`myapp ok`) within 5 tries 1 s apart, each try with a connect timeout and a total timeout so a hung listener cannot stall the run. `is-active` alone is not proof: the unit has no `Type=`, so it is `simple` and reads `active` as soon as gunicorn is forked (recalled), and another listener on port 8000 can answer 200. After myapp is proved, `curl -skf https://127.0.0.1/health` through nginx must return the same body | abort |
| `certbot-renew.timer` | `systemctl list-unit-files certbot-renew.timer` output names `certbot-renew.timer` (the output, not the exit code), then enabled and active as for nginx | not named (certbot is an EPEL extra and may not install): recorded skipped. Named but not enabled and active: recorded skipped |

**Abort** means `_role_abort(reason)`: print an error naming the item and
the failed proof, print the summary of what was recorded so far, and exit 1.
The stamp's `finished` stays `null`. A rerun of `webapp` after fixing the
cause is accepted. A role is one fixed host: a run that cannot produce it
says so instead of leaving a host whose export the
[expected totals](#expected-totals) do not describe.

**Prerequisites removed by a skip flag.** When the operator passes
`--skip-<section>`, the role does not abort for what that section would have
provided. Before each dependent item the role checks its prerequisite with
the proof above; if it is missing, the item is recorded skipped with the
reason (for example `app.env group not set: myapp account absent (users
skipped)`), and the step continues. A prerequisite provided by a step that
aborts on failure (users, nonrpm, config, storage, and the rpm step for its
critical packages) cannot be missing because that step failed, because the
failure aborted the run. `postgresql` and `certbot` are not critical
packages, so they can be missing after an rpm step that completed.

| Dependent item | Prerequisite | Provided by |
|---|---|---|
| `nginx.conf` directive, `conf.d/myapp.conf`, the nginx drop-in, the nginx enable | `nginx` package | rpm |
| TLS pair | `openssl` | rpm |
| fcontext rule | `semanage` (`policycoreutils-python-utils`) | rpm |
| `certbot-renew.timer` | `certbot` package | rpm |
| `app.env` group | `myapp` account and `myapp` group (`id myapp`, `getent group myapp`) | users |
| starting `myapp.service` | `myapp` account | users |
| starting `myapp.service` | the venv's `gunicorn` | nonrpm |
| starting `myapp.service` | `/etc/myapp/app.env` (`EnvironmentFile=` has no `-` prefix) | config |
| starting `nginx`, when `conf.d/myapp.conf` was written | the TLS pair that file names | config, through `openssl` from rpm |
| `/etc/cron.d/myapp-maintenance` | `myapp` account (the jobs' user) | users |
| `/etc/cron.d/myapp-maintenance` | the venv (its `gunicorn --version` and pin proofs; the first job runs its `python`) | nonrpm |
| `/etc/cron.d/myapp-maintenance` | `postgresql` package (the second job runs `psql`) | rpm |
| static tree label | `/srv/www/myapp/static` | storage |
| static tree label | the fcontext rule (`semanage`) | rpm |

When `nginx` or `myapp.service` cannot start for a missing prerequisite, the
unit is still enabled without `--now` (for `myapp.service`, its unit file is
still written), and the start is recorded skipped. A started `nginx` without
the app answers with a gateway error, which is what that operator asked for.
When a prerequisite of the cron file is missing, the file is not written and
is recorded skipped with the first missing prerequisite as the reason: a cron
job whose user, interpreter or client does not exist fails every night and
would be carried and converted anyway.

**Dry run** makes no proofs, checks no prerequisites and records nothing.
Each item's helper prints its `[DRY RUN]` line, and the role prints the
commands a fresh host would get (the probes are not run, so every account
and file is taken as absent).

Role enables do not go through `_apply_unit_state`: that helper records into
`self._unit_cases`, which the role summary does not read. The role runs the
`systemctl` commands with `run_cmd` and proves them with `_probe` as above.

### Plan text and summary

The role path does not add a prose mirror:

- **Plan (shown before the confirm prompt):** the first line of each role
  step method's docstring is its plan line. `_run_description()` returns
  those lines for the non-skipped steps when `self.is_role`. The branch is
  the first statement of the method, before `_rpm_package_counts()`, and the
  ladder branch below it is untouched. The plan line sits next to the code it
  describes, so it gets edited with it.
- **Summary (after the run):** `_print_summary()` gets one early branch,
  before `_rpm_package_counts()` (`driftify.py:4087`): under a role it prints
  the banner, then each section's recorded lines, then the stamp path and the
  inspectah hint, and returns. Under a role the hint is `sudo inspectah scan`
  only, because `--run-inspectah` alone selects the standard rung, which the
  role's stamp refuses. In a dry run it prints `Dry run: nothing was
  planted` and the plan lines instead of recorded lines. The ladder summary
  below the branch is untouched.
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
  RHEL and `16 packages` on Fedora. The summary lists each package as planted
  or skipped by its `rpm -q` proof, so it reports what landed, not what was
  asked for. `_rpm_package_counts()` is not called on the role path.

### Flags, dry run and inspectah handoff

- `--skip-<section>` works per role step as described above.
- `--dry-run` is an operation preview. It prints a `[DRY RUN]` line for each
  file write (`create file <path>` or `update file <path>`, with no content
  and no mode, `driftify.py:730-733`) and each command (`_try_install` prints
  `dnf install -y <names>` with no flags, `driftify.py:1221-1222`). Some
  helpers probe the real host even in a dry run: `_apply_directives` skips
  when its file is missing, `_add_selinux_fcontext` returns when `semanage`
  is absent, `_set_tuned_profile` prints the tuned install only when
  `tuned-adm` is missing, and `_write_managed_text` prints nothing when the
  host already holds identical content. So dry-run output depends on the
  machine it runs on, and no test treats it as a content record. The run
  start refusals apply to a dry run as to a real run.
- `-y`, `-q` and `--verbose` work unchanged.
- `--run-inspectah` runs `inspectah scan --preserve all --ack-sensitive -o
  ...` (`driftify.py:4014`), which carries the sensitive files instead of
  redacting them. Its output therefore differs from the
  [expected totals](#expected-totals) in `secrets-review.md` and in the
  carried key, certificate and `app.env`. The expected totals and the
  acceptance check describe a plain `sudo inspectah scan` only. `webapp`
  keeps everything inside inspectah's default scan roots, so neither scan
  needs `--scan-path` or `--include-unmanaged`.

### Shared changes

Everything outside the role's own methods that this work changes, and what
a rung sees:

| Change | Effect on a rung |
|---|---|
| `--profile` choices, help and epilog | help text only |
| `needs_profile()` raises under a role | none |
| `run()`: run start order, refusals, role branch | refuses a host whose stamp records a role (decision 7); otherwise today's warn-and-proceed |
| `_run_description()`, `_print_summary()`: one early role branch each | none |
| `_total` from the role's steps under a role | none |
| `STAMP_PATH` moves, `LEGACY_STAMP_PATH` and its removal | stamp at the new path, legacy file removed after the new one is saved (decision 3) |
| `StampFile.start()` adds `kind` | the ladder stamp gains `"kind": "ladder"` |
| `_try_install()` flags and `_dnf_is_v5()` | on Fedora, a group with one missing name installs the rest (decision 2) |
| `ROLES`, `WEBAPP_PACKAGES`, `_probe()`, `_path_exists()`, `_role_*` and `_webapp_*` methods | none: new, and called only on the role path |

### The fleet test and the architect demo

- `run-fleet-test.sh` takes no profile argument. Its profile list is
  hard-coded (`PROFILES=(minimal standard kitchen-sink)`), so a role cannot
  reach it, and the run start refusals leave its ladder-on-ladder sequence
  as it is today (see
  [Run start](#run-start-refusals-stamp-and-confirmation)). **The script is
  not edited.** The README's role section says roles are not part of the
  fleet test.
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
- **code** means read from inspectah's renderer or collector at the commit in
  the header, with no export seen.
- **recalled** means from packaging or systemd knowledge, not checked in code
  or on a host.

**Modes and owners are host facts.** The export writes every carried file at
mode 0644 and every directory at 0755 (`crates/pipeline/src/render/
tarball.rs:80`), and a Containerfile `COPY` makes them root-owned. So the
modes and group the role sets below apply to the host only. No expectation in
this spec depends on a mode or owner reaching the image.

**Role code touches the filesystem only through the helpers**
(`_write_managed_text`, `_append_managed_block`, `_apply_directives`,
`_ensure_dir`, and `_path_exists` to test for a file). File modes are set
only through `_write_managed_text(mode=...)`; directory modes and all
ownership only through `run_cmd(["chmod" | "chown" | "chgrp", ...])`. No
`os.chmod`, `os.chown` or `Path` call on an absolute host path: that is what
lets the [test harness](#harness) redirect a whole real run into a temp tree.
The one exception is the TLS helper's private temp directory, which is a
real temp directory by design.

### rpm

Plan line: `Enable EPEL (RHEL), install nginx, PostgreSQL client, certbot and
admin tools`.

| Item | Outcome | Evidence |
|---|---|---|
| EPEL from `EPEL_URLS[os_major]` on RHEL; nothing extra on Fedora | Clean: repo-enabling narration and its `dnf install` | measured (RHEL 10) |
| `_try_install` per group: `["nginx"]`, `["postgresql"]`, the admin tools, `["certbot", "python3-certbot-nginx"]`, `["htop"]`, each followed by `rpm -q` per package | Clean: packages in one `dnf install` | measured |
| No RPM Fusion, no ghost package, no module stream, no version lock, no mixed arch | n/a | |

On RHEL 9, nginx and postgresql install as the non-modular default packages
(recalled), so no module stream is enabled and inspectah renders no
`dnf module enable` line. If one appears, it carries no marker
(`containerfile.rs:744-790`), so the marker counts do not change; the
acceptance check still expects none.

### users

Plan line: `Create the myapp service account from a sysusers.d file and a
deploy login user with sudo rights for app restarts`.

| Item | Outcome | Evidence |
|---|---|---|
| `/etc/sysusers.d/myapp.conf` (0644): `u myapp - "myapp web application" /var/lib/myapp`, then `systemd-sysusers /etc/sysusers.d/myapp.conf` | Clean: the file in the config tree. The account is not in `inspectah-users.toml` or `.ks` | code (see [The `myapp` account](#the-myapp-account)) |
| Login user `deploy`, UID 1100, created with `useradd -m -u 1100 -s /bin/bash deploy` when `id deploy` fails, with `~/.ssh/authorized_keys` (0600, `.ssh` 0700, both `chown deploy:deploy`) holding an obviously fake public key, in the same style as the ladder's `appuser` key | Clean: `inspectah-users.toml` and `.ks` | measured (users render there, not in the Containerfile) |
| `/etc/sudoers.d/deploy` (0440): `deploy ALL=(root) NOPASSWD: /usr/bin/systemctl restart myapp, /usr/sbin/nginx -s reload` | Clean: config tree | measured |

#### The `myapp` account

**On the host.** The role writes `/etc/sysusers.d/myapp.conf` with one `u`
line, which also creates a group of the same name, and runs
`systemd-sysusers /etc/sysusers.d/myapp.conf`. systemd allocates a UID and
GID from the system range, below 1000. The proof is `id myapp` and
`getent group myapp`. A rerun is a no-op: `systemd-sysusers` leaves an
existing account alone.

**In inspectah (read from code).** The account and its group are outside the
ranges the users inspector collects (`NON_SYSTEM_UID_MIN` 1000 and
`NON_SYSTEM_UID_MAX` 60000 at `crates/collect/src/inspectors/users.rs:28,
35`, applied to users at line 290 and to groups at line 425), so neither
appears in `inspectah-users.toml` or `inspectah-users.ks`. That is expected:
the account travels as configuration, not as a user record. The sysusers file
is an unowned file under `/etc` that none of the unowned-file exclusion lists
names (`crates/collect/src/inspectors/config/walk.rs:44-188`), so it is
carried in the config tree and copied into the image by the `COPY
config/etc/ /etc/` line (`crates/pipeline/src/render/containerfile.rs:1594`).
No collector or renderer reads `sysusers.d`: the only matches for `sysusers`
in `crates/` are in one renderer test about skip-strategy users
(`crates/pipeline/tests/smoke_render_2b.rs:145-400`), which reads no file. So
the file produces no FIXME, advisory or `RUN` line.

**When the account exists in the migrated image: not at build; at first boot
is unverified.** The rendered Containerfile copies the file after the package
install and runs nothing that reads it, so the built image's `/etc/passwd`
has no `myapp` (code, above). Whether the account is created at first boot of
the migrated image is **unverified** and rests on recalled systemd behavior:
that `systemd-sysusers.service` runs before `sysinit.target`, so before
`myapp.service`, and only when `ConditionNeedsUpdate=/etc` holds. That
condition compares `/etc/.updated` with `/usr`. The bootc base image may
carry its own `/etc/.updated`, and an ostree deployment normalizes `/usr`
timestamps, so the condition may be false on first boot even though the
export adds no `/etc/.updated`. If it is false, the account is never created
and `myapp.service` fails on its unknown `User=`. The
[acceptance check](#acceptance-on-a-real-host) gates on the build half (the
built image has the file and no account, and `systemd-sysusers` run in a
container from it creates the account) and records, without gating, how
`ConditionNeedsUpdate=/etc` evaluates in the built image. Only booting an
image built from a `webapp` export closes the boot half.

**What that means for ownership.** Nothing the image carries or builds may
need `myapp` at build time, because it does not exist then:

- **`/var/lib/myapp` and `/var/log/myapp`:** the role does not create them.
  systemd creates them from `StateDirectory=myapp` and `LogsDirectory=myapp`
  when `myapp.service` starts, owned by the unit's `User=`, resolved at that
  moment. That works on the host and in the image alike, whatever UID the
  account gets on each.
- **`/opt/myapp`:** root-owned on the host (directories 0755, files 0644).
  The service only reads it. The role sets `chmod 0755` on the app directories after creating them, and `chmod -R go+rX` on the venv after `pip install`, so root's umask does not decide whether `myapp` can read them. In the image the venv is built by a `RUN` line,
  as root, and the app code is the operator's to ship, so it is root-owned
  there too, and host and image agree.
- **`/srv/www/myapp/static`:** root-owned, read by nginx. Host data, not
  carried.
- **`/etc/myapp/app.env`:** `root:myapp` 0640 on the host. In the image it is
  root-owned 0644 (the export modes above). systemd reads `EnvironmentFile=`
  as root before it drops to `User=myapp`, so the service starts either way.
  The value is redacted in the export, so the operator replaces the file in
  any case.

The account's UID differs between host and image. Nothing carried records
the number.

### config

Plan line: `Configure nginx with TLS in front of the app, app settings, sshd
hardening, chrony, journald, logrotate and limits`.

| Item | Outcome | Evidence |
|---|---|---|
| `/etc/nginx/nginx.conf`: `worker_connections 4096;` via `_apply_directives` | Clean: modified RPM config in the config tree | measured |
| `/etc/nginx/conf.d/myapp.conf`: redirect 80 to 443; TLS server on 443 using the cert and key below; `client_max_body_size 20m`; `location /static/` from `/srv/www/myapp/static`; `location /` proxied to `http://127.0.0.1:8000` | Clean: config tree | measured |
| Self-signed pair from the [TLS helper](#the-tls-pair): `/etc/pki/tls/certs/myapp.crt` (0644), `/etc/pki/tls/private/myapp.key` (0600) | Both redacted inline in `secrets-review.md` (privatekey and certificate patterns). No Containerfile marker | measured |
| `/etc/myapp/settings.toml`: bind address, worker count, static path, log level | Clean: config tree | measured |
| `/etc/myapp/app.env` (0640, then `chgrp myapp`): `DATABASE_HOST=db.internal`, `DATABASE_USER=myapp`, `DATABASE_PASSWORD=<fake>`, `CACHE_URL=redis://cache.internal:6379/0` | `DATABASE_PASSWORD` redacted in `secrets-review.md` | measured (the `password` pattern on similar lines) |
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

#### The TLS pair

`openssl req -x509 -newkey ... -nodes` makes the key and the certificate in
one run, so the pair has its own helper, `_webapp_tls_pair()`, instead of two
independent writes:

1. Both files exist and carry the same public key (`openssl pkey -pubout`
   on the key equals `openssl x509 -pubkey -noout` on the certificate): do
   nothing (a rerun keeps the pair).
2. The key exists and the certificate does not, or the two public keys
   differ (an interrupt between writing a new key and its certificate leaves
   the old certificate): sign a new certificate from
   the existing key, `openssl req -new -x509 -key
   /etc/pki/tls/private/myapp.key -days 365 -subj /CN=<hostname> -out
   <tmp>/myapp.crt`, and write it.
3. Otherwise (neither exists, or only the certificate): generate a new pair,
   `openssl req -x509 -newkey rsa:2048 -nodes -days 365 -subj /CN=<hostname>
   -keyout <tmp>/myapp.key -out <tmp>/myapp.crt`, and write the key first,
   then the certificate.

`<tmp>` is a 0700 directory from `tempfile.mkdtemp(prefix="driftify-tls-")`,
removed afterwards. The files are written through `_write_managed_text` with
their modes. `<hostname>` comes from `socket.gethostname()`. An interrupt
after the key is written and before the certificate leaves case 2 for the
rerun, which produces a certificate that matches the key. In a dry run the
helper prints one line, `[DRY RUN] generate TLS pair
/etc/pki/tls/private/myapp.key and /etc/pki/tls/certs/myapp.crt`.

### network

Plan line: `Open http and https in firewalld and add backend hosts to
/etc/hosts`.

| Item | Outcome | Evidence |
|---|---|---|
| `firewall-cmd --permanent --add-service=http --add-service=https`, then `--reload` (skipped and recorded when `firewall-cmd` is absent) | Clean: zone file in the config tree | measured |
| `/etc/hosts` managed block: `10.0.20.15 db.internal`, `10.0.20.16 cache.internal` | **Operator FIXME expected:** `# FIXME: These /etc/hosts entries need to be added to the image:` (`containerfile.rs:1336`). Honest: image mode wants these in the image or in DNS | measured |

### storage

Plan line: `Create the static file tree under /srv/www/myapp`.

| Item | Outcome | Evidence |
|---|---|---|
| `/srv/www/myapp/static/` with `style.css`, `app.js`, `robots.txt` (starting `User-agent: *`), root-owned | Not carried: no Containerfile output on a plain scan. `/srv` is a symlink to `/var/srv` on the bootc base, so this is host data, which is the honest answer for deployed static files. This is the workload exception in the [content rule](#what-belongs-in-a-role-profile) | code (nonrpm scans `/srv` for software, unmanaged files need `--include-unmanaged`) |

`/var/lib/myapp` and `/var/log/myapp` are made by systemd from
`StateDirectory=` and `LogsDirectory=` (see services and
[The `myapp` account](#the-myapp-account)). Because the unit file is in
`/etc/systemd/system`, inspectah counts it as carried config and classifies
the directories as carried: no FIXME (code: `var_dirs.rs`, the
`/etc/systemd/system` rule and `UnresolvedReason::UnownedUnit`). This is the
fix for the ladder's `/var/lib/myapp` FIXME, which comes from putting the
unit in `/usr/lib/systemd/system`.

### nonrpm

Plan line: `Deploy the app under /opt/myapp with a gunicorn venv`.

| Item | Outcome | Evidence |
|---|---|---|
| `/opt/myapp/app/` with a small Flask app (`wsgi.py`, `myapp/__init__.py`, a template, and `cleanup.py`, the nightly session cleanup the first cron job runs), root-owned | Not carried: the operator ships app code. This is the workload exception in the content rule | measured (code under `/opt` not rendered for kitchen-sink) |
| `/opt/myapp/venv` from `python3 -m venv`, then `pip install` of `flask`, `gunicorn`, `psycopg[binary]` at pinned versions | Active venv `RUN` block (high confidence) plus the C-extension `# WARNING:` (`psycopg-binary` and `markupsafe` ship compiled modules), and the `python3 not found in RPM package list` `# WARNING:` when `python3` is not in the snapshot's added packages (P in [Expected totals](#expected-totals)) | measured (both warnings for kitchen-sink venvs on RHEL 10), code for the condition (`language_packages.rs:187-191`) |
| `/opt/myapp/requirements.txt` from `_write_venv_requirements` with a pinned fallback | Makes the venv high confidence, so it renders active rather than commented out | code and measured |

No deploy script. A shell script under `/usr/local/bin` is collected only as
an unmanaged file under `--include-unmanaged`: the default walk there
classifies ELF binaries only (`crates/collect/src/inspectors/nonrpm.rs:
520-575`), and scripts are classified in the unmanaged pass
(`nonrpm.rs:2054-2075`, run from `crates/cli/src/commands/scan.rs:737`). So a
plain scan would not see it, and it fails the content rule's second
question. The `deploy` user restarts the app through its sudo rule.

The python3 warning is likely a false alarm on any base that ships python3
for dnf. It is listed because it will appear where P is 1, not because the
host deserves it.

### kernel

Plan line: `Tune network sysctls for a busy web server and select the
throughput-performance tuned profile`.

| Item | Outcome | Evidence |
|---|---|---|
| `/etc/sysctl.d/90-webapp.conf`: `net.core.somaxconn = 4096`, `net.ipv4.tcp_tw_reuse = 1`, `net.ipv4.ip_local_port_range = 10240 65000`, `fs.file-max = 2097152` | Clean: config tree | measured |
| tuned `throughput-performance` via the ladder's `_set_tuned_profile` helper (`tuned` is already in the rpm step's list; the helper installs it again only if `tuned-adm` is missing) | Clean: `RUN echo` lines | measured |
| No GRUB or kernel argument changes, no modules-load or modprobe files | n/a | |

### selinux

Plan line: `Let nginx reach the app (httpd_can_network_connect) and label the
static tree httpd_sys_content_t`.

| Item | Outcome | Evidence |
|---|---|---|
| `setsebool -P httpd_can_network_connect on` (nginx proxying to port 8000 needs it) | Today: **nothing rendered**, because inspectah does not yet report persistently set booleans. Once it does: **operator FIXME expected** (`# FIXME: 1 non-default boolean(s) detected`) followed by `RUN setsebool -P ...` | measured (dropped on RHEL 10), code (`containerfile.rs:2027-2031`) |
| `semanage fcontext -a -t httpd_sys_content_t '/srv/www(/.*)?'` and `restorecon -Rv /srv/www`, through the ladder's `_add_selinux_fcontext` helper, called only after the role has checked for `semanage` | Clean commands, wrapped in inspectah's build-time guard. The guard's own text contains the word FIXME 6 times (4 `printf` messages that fire only on a conflict at build time, 2 preamble comments). No operator action needed | measured (identical rule, RHEL 10) |

### scheduled

Plan line: `Add nightly session cleanup and a weekly database maintenance job
in /etc/cron.d`.

| Item | Outcome | Evidence |
|---|---|---|
| `/etc/cron.d/myapp-maintenance`: `15 3 * * * myapp /opt/myapp/venv/bin/python /opt/myapp/app/cleanup.py` and `30 4 * * 0 myapp /usr/bin/psql -h db.internal -U myapp -c 'VACUUM ANALYZE'` | Clean: converted to systemd timers | measured (all kitchen-sink cron jobs converted) |
| No at jobs, no per-user crontab, no `@reboot` | n/a | |

### services

Plan line: `Enable and start nginx, the myapp gunicorn service and the
certbot renewal timer`.

| Item | Outcome | Evidence |
|---|---|---|
| `/etc/systemd/system/myapp.service`: `User=myapp`, `EnvironmentFile=/etc/myapp/app.env`, `ExecStart=/opt/myapp/venv/bin/gunicorn -w 4 -b 127.0.0.1:8000 wsgi:app`, `WorkingDirectory=/opt/myapp/app`, `StateDirectory=myapp`, `LogsDirectory=myapp`, `[Install] WantedBy=multi-user.target` | Clean `enable` row; unit file in the config tree | code: the "holds a redacted value" omission applies to template instances only (`InstanceConfigNotStaged` in `unit_plan.rs`), and this unit is not one. No renderer reads `User=` |
| `systemctl enable --now nginx myapp`, each proved as in [Outcomes](#outcomes-proofs-and-aborts) (nginx after `nginx -t` and a reload, `myapp` by its health route, directly and through nginx) | Clean `enable` rows | measured |
| `systemctl enable --now certbot-renew.timer` when `list-unit-files` names it (shipped by the certbot package), proved enabled and active; recorded skipped otherwise | Clean `enable` row | code |
| No masks, no `Also=` pairs, no static units, no socket and service splits, no `.upholds`, no template instances, no SysVinit or xinetd | n/a | |

### Starting host

Every count below assumes this starting host. The acceptance script checks
the first three and the scan-root rule, and stops when one does not hold.

- driftify has never run on it: no `/var/lib/driftify.stamp` and no
  `/etc/driftify.stamp`.
- `/etc/hostname` is non-empty.
- SELinux is enforcing.
- A fresh install of the target OS from its standard installer or cloud
  image, registered (RHEL) with BaseOS and AppStream, with firewalld running,
  and nothing else changed except podman, installed before driftify runs.
- The driftify checkout and the inspectah binary sit outside inspectah's
  default scan roots (`/opt`, `/srv`, `/usr/local`, `/var/www`,
  `nonrpm.rs:68`), for example under `/root`. Inside them, the binary or the
  git checkout is collected as non-RPM software and adds a `# WARNING:`
  block (`containerfile.rs:1828-1850`).
- DHCP networking: no static NetworkManager connections, no `route-*` files,
  no non-default `ip rule` entries. The stock contents of `/etc/iproute2`
  are counted by R below, not assumed away.
- Network access to the distro repos, EPEL (RHEL) and PyPI, and, for the
  build, a `podman login` to the registry that serves the bootc base image
  named in the Containerfile's `FROM` (for RHEL, `registry.redhat.io`).

### Expected totals

Four facts of the starting host and of inspectah's version enter the counts.
The acceptance script reads each from the export's `inspection-snapshot.json`,
so every count below is a number, not a judgment:

- **B** is 1 when the snapshot holds an included non-default SELinux boolean
  (`.selinux.boolean_overrides`), else 0. It is 0 until inspectah reports
  persistently set booleans (measured: dropped on RHEL 10).
- **P** is 1 when `python3` is not among `.rpm.packages_added` (arch suffix
  stripped, as the renderer does, `language_packages.rs:103-118`), else 0.
  Measured 1 on RHEL 10.
- **H** is 1 when `.meta.hostname` is non-empty, which inspectah reads from
  `/etc/hostname` (`crates/pipeline/src/collect.rs:216-226`). 1 on the
  starting host.
- **R** is the length of `.network.static_routes`. inspectah counts every
  entry of `/etc/iproute2` as a static route file
  (`crates/collect/src/inspectors/network.rs:542-553`); `webapp` plants no
  route. Measured 1 on RHEL 10 (the stock `README`).

Counts for the rendered `Containerfile` unless stated.

| Marker | Expected | Predicted today, RHEL 10 | Evidence |
|---|---|---|---|
| `^# FIXME:` lines | 1 + B | 1 | `/etc/hosts` line: measured. Boolean line: code (`containerfile.rs:2027-2031`) |
| Lines containing FIXME | 7 + B | 7 | the operator lines above, plus the fcontext guard's 6: measured (identical rule, RHEL 10) |
| `^# Advisory:` | 0 | 0 | measured analog plus inference: every kitchen-sink advisory came from a unit-state case, and `webapp` plants none |
| `^# Omitted:` | 0 | 0 | code plus inference: every `# Omitted:` line is a unit-plan row (`unit_plan.rs:882`), and `webapp`'s units are all `enable` rows whose unit files are carried |
| `^# WARNING:` | 1 + P | 2 | C-extension line: measured analog. python3 line: code for the condition, measured firing on RHEL 10 |
| `^RUN dnf module` | 0 | 0 | recalled (non-modular defaults on RHEL 9); no module stream on RHEL 10 or Fedora |
| Lines containing FIXME in `kickstart-suggestion.ks` | 2H + R | 3 | code: the hostname pair (`kickstart.rs:63-75`) and one line per route file (`kickstart.rs:111-114`). R measured on RHEL 10 only. The two hostname lines are expected and honest: they ask the operator to set the target's hostname at deploy time |
| `name = "myapp"` in `inspectah-users.toml` | 0 | 0 | code (`users.rs:28, 35, 290, 425`) |
| `name = "deploy"` in `inspectah-users.toml` | present | present | measured analog |
| `config/etc/sysusers.d/myapp.conf` in the export | present | present | code (`walk.rs:44-188`, `containerfile.rs:1594`) |
| `secrets-review.md` | names the TLS key, the certificate and `DATABASE_PASSWORD` | same | measured |
| Files naming `driftify.stamp` in the export | none | none | code (see [Fix 3](#3-the-stamp-ends-up-in-the-image)) |
| `podman build` of the export | succeeds | succeeds | not measured: no export has been built. Steps that can fail it (code): EPEL, the venv's PyPI fetch, the fcontext guard (`selinux.rs:725`), `bootc container lint` (`containerfile.rs:2648`) |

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
| Modularity | nginx and postgresql as non-modular defaults, no `dnf module` | none | none |
| Python in the venv | 3.9 | 3.12 | 3.13 or later |
| `tuned` | usually preinstalled | usually preinstalled | installed by the role |
| P (python3 warning) | not measured | 1, measured | not measured |
| R (`/etc/iproute2` entries) | not measured | 1, measured | not measured |
| Measured at all | no | kitchen-sink analogs | no |

Where a value is not measured, the acceptance script reads it from the
snapshot, and the first run records it in `docs/coverage-detail.md`.

Every pinned Python package must have wheels for all three Python versions
on both x86_64 and aarch64. The builder checks this when choosing pins.

## What belongs in a role profile

A contributor proposing a new item for `webapp`, or any role, applies this
test. Every answer must be yes.

1. **Would an administrator setting up this role do it?** Name the part of
   the host that uses it. "nginx reads it" is a yes; "inspectah should handle
   it" is a no.
2. **Does a plain `sudo inspectah scan` see it?** It must sit inside the
   default scan roots and need no scan flags. One exception: the workload the
   role exists to run (for `webapp`, the app code and the static files it
   serves). A migration does not carry it and the operator ships it; its rows
   say "Not carried" and name this exception. Nothing else qualifies for it:
   a helper script or tool around the workload is not the workload.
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
`/usr/local`, compiled binaries, GRUB or kernel arguments, modules-load or
modprobe files, custom SELinux modules, NFS or CIFS mounts, static
NetworkManager connections, identity stacks (SSSD, IPA, Kerberos, winbind),
and units configured to fail. Each of those belongs in the ladder, where
corner cases are the point. The test suite encodes this list as
`ROLE_FORBIDDEN_PATTERNS` (see [Unit tests](#unit-tests-teststest_driftifypy),
test 5); a change to the list here changes that constant in the same commit.

## Testing

### Baseline and pass criterion

The suite is red before this work starts. Measured at `fdc8e62` on macOS
with Python 3.15.2: `Ran 171 tests`, `FAILED (failures=1, errors=9)`:

- `TestHelpersAndDryRun.test_ghost_package_dry_run_shows_orphaned_config` (2 errors)
- `TestMissingCoverageFixtures.test_services_standard_creates_backup_timer_files`
- `TestRunOrdering.test_users_before_scheduled_containers_secrets` (subtests `standard` and `kitchen-sink`)
- `TestServices.test_services_dropin_content`
- `TestUsers.test_users_standard_dry_run_creates_dbuser_and_sudoers` (2 errors, one in `tearDown`)
- `test_multi_fleet` (fails to import `pytest`)
- `TestPrintSummary.test_summary_nonzero_counts_on_real_run` (failure)

Repairing them is not part of this work; the suite has its own backlog
item. The causes seen: the ladder's raw `os.chmod` at `driftify.py:1488`, the
missing `pytest`, the nested stdout redirect in the base class, a stale
count (`TestPrintSummary` asserts `2 enabled`, the summary prints `3
enabled`), and four `PermissionError`s from a dry run reading the macOS host's
root-only `/etc/krb5.keytab` (`driftify.py:2873`), which make `TestRunOrdering`
red. None of these is on the role path, so none blocks a new test. But
`TestRunOrdering` and `TestPrintSummary` are the existing guards on `run()`
and `_print_summary()`, the two shared functions this work changes most, so
a baseline taken on macOS alone would let a ladder regression in either pass.
The keytab cause is host-specific: in a Linux container with no
`/etc/krb5.keytab`, `TestRunOrdering` should pass (inferred, not run). Two
harness changes are needed for the new tests and are in scope; see
[Harness](#harness).

The pass criterion, applied separately on macOS and in a Linux container
running the RHEL 9 Python (3.9), for example UBI 9:

1. Before writing code, the builder records the failing test IDs at the
   starting commit.
2. After the work, every failing test ID is on that platform's list. A
   baseline failure that starts passing is fine.
3. Every new test passes.

New tests that capture stdout use the exit-then-enter pattern of
`test_write_managed_text_skips_a_dangling_symlink`
(`tests/test_driftify.py:175-181`), never a nested `redirect_stdout`, which
is what produces the `tearDown` `IndexError` above.

### Harness

1. **`DriftifyTestCase.setUp`** creates a per-test temp directory and points
   both `driftify.STAMP_PATH` and `driftify.LEGACY_STAMP_PATH` into it, and
   registers their restore with `addCleanup`, which runs even when
   `tearDown` raises (it does in the known-bad `TestUsers` test,
   `tests/test_driftify.py:27`). Without this, every existing test that calls
   `run()` reads, and on a root Linux host could remove, the real stamps.
   Tests that already set `STAMP_PATH` themselves keep working.
2. **`RoleRunTestCase`**, a new subclass of `RedirectedFixtureTestCase`, runs
   a whole real (non-dry) role run into a temp tree. On top of the three
   helpers the base class already redirects (`_write_managed_text`,
   `_append_managed_block`, `_ensure_dir`), it redirects `_apply_directives`,
   `_write_if_absent`, `_ensure_symlink` and `_path_exists`, which today read
   the real path (`driftify.py:761-768`, `844-845`, `862`, `870`). Existing
   tests keep the base class unchanged. It also:
   - seeds the tree with minimal stock copies of the files the role edits:
     `etc/nginx/nginx.conf` (with `worker_connections 1024;`),
     `etc/chrony.conf` and `etc/hosts`;
   - replaces `run_cmd` with a recorder that appends each argv and returns a
     `CompletedProcess` with exit 0. Canned side effects: for `openssl`, it
     writes fixed PEM text to the `-keyout` and `-out` paths in the argv; for
     `pip freeze`, it returns the pinned packages as fixed stdout;
   - stubs `_probe` with a table of passing answers (each `rpm -q`,
     `getsebool` printing `on`, `stat -c %C` printing `httpd_sys_content_t`,
     `tuned-adm active`, `firewall-cmd --query-service`, `systemctl
     is-enabled` and `is-active`, `systemctl list-unit-files
     certbot-renew.timer` naming the timer, the gunicorn `--version`, the
     health `curl`, which answers with the health body), which a negative test overrides for one key. The `id`
     and `getent` answers are stateful: a name fails until the recorder has
     seen the `useradd` or `systemd-sysusers` that creates it, and passes
     afterwards, so test 4 records the fresh-host `useradd` and test 6's
     second run records none;
   - patches `shutil.which` to report every tool present,
     `socket.gethostname` to return `webapp-test`, `time.sleep` to return at
     once, and `_dnf_is_v5` to `lambda: os_id == "fedora"` for the OS under
     test;
   - patches `detect_os` to the OS under test and calls `run()` with `-y`.

   Every patch is undone with `addCleanup`. The recorded run is the run a
   real host takes after its rpm step, with no dependence on the machine
   running the test.

### Unit tests (`tests/test_driftify.py`)

New class `TestWebappRole`, on `DriftifyTestCase` and `RoleRunTestCase`:

1. **Selection.** `build_parser()` accepts `--profile webapp`; the default is
   still `standard`; `ROLES` and `PROFILES` are disjoint.
2. **Ladder guard.** Under `webapp`, `needs_profile(level)` raises
   `RuntimeError` for every rung. The existing rank tests stay unmodified and
   pass.
3. **Dry run completes.** With `detect_os` patched to `("rhel", 9)`,
   `("rhel", 10)` and `("fedora", 43)`, a `webapp` dry run completes, and
   every `drift_*` method is patched to fail the test if called. That is all
   this test claims.
4. **Recorded-run manifest: the staleness guard.** For each of the three
   OSes, a recorded run produces a manifest: the sorted list of
   `(path relative to the temp root, mode, sha256 of content)` for every file
   in the tree except the stamp, with a symlink listed as `(path, "link",
   target)`, and the ordered list of recorded argv, with the TLS helper's
   temp directory replaced by `<tmp>`. The test compares it with an explicit
   expected manifest per OS; Fedora's dnf argv carry `--skip-unavailable`. Any change to a file's content
   or mode, a new or removed file, or a changed command fails it, including a
   change made inside `_set_tuned_profile` or `_add_selinux_fcontext`. The
   test's docstring says how to regenerate the manifest and to update the
   role's table in `docs/coverage-detail.md` in the same commit.
5. **Anti-corner-case check.** `ROLE_FORBIDDEN_PATTERNS`, a module-level
   constant in the test module, holds one entry per item of the content
   rule's no-list. The patterns are word-bounded or anchored regexes and run
   over each recorded argv (joined with spaces), each written path and each
   written file's content from test 4's runs. No pattern may match:

   | Content-rule item | Patterns |
   |---|---|
   | masks | `\bsystemctl\s+mask\b`, `\btmp\.mount\b` |
   | `Also=` pairs | `(?m)^\s*Also=` |
   | `.upholds` | `\bUpholds=`, `\.upholds\b` |
   | hand links to static units | `\.(wants\|requires)/` |
   | socket and service splits | `\.socket\b` |
   | at jobs | `^at\s` (on argv), `\batd\b` |
   | SysVinit, xinetd | `/etc/(rc\.d/)?init\.d/`, `\bchkconfig\b`, `\bxinetd\b` |
   | module streams | `\bdnf\s+module\b` |
   | version locks | `\bversionlock\b` |
   | ghost packages | `--justdb\b` |
   | mixed arch | `\.i686\b` |
   | writes under `/usr` outside `/usr/local` | written paths matching `^/?usr/(?!local/)` |
   | compiled binaries | argv[0] in `gcc`, `cc`, `make`, `cmake` |
   | GRUB, kernel arguments | `\bgrubby\b`, `\bgrub2-(editenv\|mkconfig)\b`, `/etc/default/grub\b`, `\bkargs\.d\b`, `/etc/kernel/cmdline\b` |
   | modules-load, modprobe | `\bmodules-load\.d\b`, `\bmodprobe\.d\b` |
   | custom SELinux modules | `\bsemodule\b`, `\bcheckmodule\b` |
   | NFS, CIFS | `\bnfs\b`, `\bcifs\b` |
   | static NetworkManager connections | `\.nmconnection\b`, `\bnmcli\b` |
   | identity stacks | `\bsssd\b`, `\bipa\b`, `(?i)\bkrb5\b`, `(?i)\bkerberos\b`, `\bwinbind\b`, `\brealm\b` |
   | units configured to fail | `ExecStart=/(usr/)?bin/(true\|false)\b` |

   The hostname is patched (harness above), so the CN in the openssl argv
   cannot match by accident.
6. **Content and idempotence.** From test 4's RHEL 10 run: `myapp.conf`
   proxies to `127.0.0.1:8000` and names the cert and key paths;
   `myapp.service` sits under `etc/systemd/system` with `User=myapp` and
   `StateDirectory=myapp`; `etc/sysusers.d/myapp.conf` holds the `u` line and
   the argv includes `systemd-sysusers /etc/sysusers.d/myapp.conf`;
   `app.env` is mode 0640 and the argv includes `chgrp myapp
   /etc/myapp/app.env`; the key is 0600; no file under `opt/myapp` or
   `srv/www` has a `chown` in the argv. A second recorded run on the same tree
   leaves every hash unchanged and makes no `openssl` call.
7. **TLS pair.** (a) Key present, certificate absent: the argv holds
   `openssl req -new -x509 -key /etc/pki/tls/private/myapp.key`, the key's
   hash is unchanged and the certificate is written. (b) Both present: no
   `openssl` call. (c) The same as (a) with the real `openssl` in a temp
   tree, skipped when `openssl` is not on PATH. The runner maps every argv
   element under `/etc/` through the harness's `map_path` before running
   `openssl`, so it never reads the host's `/etc`, and the production helper
   is unchanged. The certificate's public key
   (`openssl x509 -pubkey -noout`) equals the key's (`openssl pkey -pubout`).
8. **Proofs and aborts.** (a) The dnf call exits 0 and `rpm -q htop` exits 1:
   the run completes and the summary records `htop` as skipped. (b) `rpm -q
   nginx` exits 1: `run()` exits 1, the stamp's `finished` is `null`, and the
   summary printed before exit lists the outcomes recorded so far. (c)
   `systemctl is-active myapp` prints `active` and the health `curl` fails
   or returns another body on every try: `run()` exits 1. (d)
   `list-unit-files` does not name `certbot-renew.timer`: the timer is recorded skipped and the
   run completes.
9. **Skipped prerequisites.** `--skip-users` with `id myapp` failing: the
   recorded run completes with exit 0, raises nothing, makes no `chgrp`
   call, and records the `app.env` group and the `myapp.service` start as
   skipped. `--skip-rpm` with `semanage` absent: the run completes with exit
   0 and records the fcontext rule and the static tree label as skipped.
10. **Plan and summary.** The plan lists one line per non-skipped role step,
    taken from docstrings; `--skip-selinux` removes that line; the summary
    prints recorded outcomes and never a ladder line; a dry-run summary says
    nothing was planted. Package counts fold `extra` into `base` on Fedora.
11. **Run start and stamp.** Each with stamps in the per-test temp directory:
    - `test_stamp_kind`: `kind` is `"role"` for `webapp`, `"ladder"` for a
      rung, and a ladder stamp's keys are today's plus `kind`;
    - `test_stamp_role_refused_on_legacy_ladder_stamp`: a legacy-only stamp
      recording `standard`; a `webapp` run exits 1, the legacy file is
      unchanged and no new stamp exists;
    - `test_stamp_role_refused_on_unreadable_stamp`: invalid JSON at
      `STAMP_PATH`; a `webapp` run exits 1 with a message naming the path,
      and the file is unchanged;
    - `test_stamp_ladder_refused_on_role_stamp`: a role stamp with
      `finished` set, and one with `finished: null`; a `standard` run exits 1
      and the file is unchanged;
    - `test_stamp_ladder_sequence_accepted`: `minimal`, `standard`,
      `kitchen-sink` in turn on one stamp, as `run-fleet-test.sh` runs them:
      each proceeds with the warning;
    - `test_stamp_role_rerun_accepted`: a stamp recording `webapp`;
    - `test_stamp_declined_prompt_keeps_legacy`: a legacy-only stamp, a
      ladder run, `input` returns `n`: exit 0, legacy unchanged, no new
      stamp;
    - `test_stamp_interrupt_keeps_legacy`: `input` raises
      `KeyboardInterrupt`, and separately `StampFile.save` raises it: legacy
      unchanged in both;
    - `test_stamp_dry_run_keeps_both`: both stamps present, a dry run: both
      unchanged and the legacy removal printed as a `[DRY RUN]` line; a dry
      ladder run on a role stamp prints the refusal and exits 1;
    - `test_stamp_completed_run_replaces_legacy`: a legacy-only stamp, a
      ladder run with every `drift_*` method patched to a no-op: the new
      stamp exists with `kind: "ladder"` and the legacy file is gone;
    - `test_stamp_legacy_without_kind`: a stamp without `kind` recording
      `standard` reads as a ladder stamp.
12. **EL8 refusal.** `main()` with `--profile webapp --dry-run` and
    `detect_os` patched to `("rhel", 8)` exits 1 and prints the refusal
    message. The converse, `("rhel", 9)`, does not refuse (with `_run_role`
    patched to a no-op).
13. **Shared real-run paths.** With a non-dry `run_cmd` recorder:
    `_try_install` passes exactly `["dnf", "install", "-y",
    "--skip-broken", ...]` when `_dnf_is_v5()` is false and adds
    `--skip-unavailable` when it is true; `_dnf_is_v5()` returns false on
    `FileNotFoundError` and is never called in a dry run.

### Ladder unchanged

Before writing any role code, the builder captures the dry-run output of
each rung on `("rhel", 9)`, `("rhel", 10)` and `("fedora", 43)` and diffs it
against the same capture after the work. The capture runs on Linux (a host
or a container), on the same machine before and after, with `shutil.which`
patched to report every tool present so the gated ladder branches print, and
with the elapsed time in the summary banner masked. The only allowed
difference is the stamp path in the summary. Any other difference is a
regression.

A dry run cannot show the shared changes that act only on a real run: the
stamp's `kind`, the run start order, the legacy removal and the `_try_install`
flags (dry run returns before it builds the dnf argv, `driftify.py:1221-1223`).
Tests 11 and 13 pin those.

### Acceptance on a real host

Before the dnf fix ships, the builder runs `dnf install` with one unknown
package name beside a real one, with `--skip-broken` alone, on Fedora, and
records the exit code and whether the real package installed (see
[Fix 1](#1-the-dnf-version-comment)). A current Fedora container is enough
for that check ([Decisions](#decisions), item 10); the role's acceptance
below still needs real hosts.

The builder then runs this script as root, from a driftify checkout, on a
fresh snapshot of each of RHEL 9, RHEL 10 and Fedora that meets the
[starting host](#starting-host), and records B, P, H, R, every count, the
inspectah version, the `ConditionNeedsUpdate=/etc` result and the date in the
role's table in `docs/coverage-detail.md`. The script exits non-zero at the
first check that fails.

A failed `podman build` fails acceptance, including one caused by an
inspectah defect, which the builder reports against inspectah
([Decisions](#decisions), item 9). What the script gates on in the built
image is in [The `myapp` account](#the-myapp-account).

```bash
#!/usr/bin/env bash
set -euo pipefail

fail()   { echo "FAIL: $*" >&2; exit 1; }
count()  { grep -c -- "$1" "$2" || true; }
expect() { [ "$2" -eq "$3" ] || fail "$1: got $2, want $3"; echo "ok   $1 = $2"; }
in_scan_root() { case "$1" in /opt/*|/srv/*|/usr/local/*|/var/www/*) return 0;; esac; return 1; }

# Starting host
[ ! -e /var/lib/driftify.stamp ] && [ ! -e /etc/driftify.stamp ] || fail "host already ran driftify"
[ -s /etc/hostname ] || fail "/etc/hostname is empty"
[ "$(getenforce)" = Enforcing ] || fail "SELinux is not enforcing"
if [ -x ./inspectah ]; then INSPECTAH="$PWD/inspectah"
else INSPECTAH=$(command -v inspectah) || fail "inspectah not found"; fi
! in_scan_root "$PWD/" || fail "driftify checkout is inside a scan root"
! in_scan_root "$INSPECTAH" || fail "$INSPECTAH is inside a scan root"

./driftify.py --profile webapp -y

# The host works
[ "$(systemctl is-active nginx)" = active ] || fail "nginx is not active"
[ "$(systemctl is-active myapp)" = active ] || fail "myapp is not active"
curl -skf https://localhost/ | grep -q myapp || fail "the app does not answer through nginx"
curl -skf https://localhost/static/robots.txt | grep -q '^User-agent' || fail "static file not served"
getent passwd myapp >/dev/null || fail "myapp account missing"

# A plain scan, unpacked the way run-fleet-test.sh finds its tarball
work=$(mktemp -d) && cd "$work"
"$INSPECTAH" scan
tarball=$(ls -1t ./*.tar.gz | head -1)
mkdir export && tar -xzf "$tarball" -C export --strip-components=1 && cd export

snap=inspection-snapshot.json
B=$(jq '[.selinux.boolean_overrides[]? | select(.non_default == true and .include != false)] | if length > 0 then 1 else 0 end' "$snap")
P=$(jq '[.rpm.packages_added[].name | sub("\\.[^.]*$"; "")] | if any(. == "python3") then 0 else 1 end' "$snap")
H=$(jq '(.meta.hostname // "") | if length > 0 then 1 else 0 end' "$snap")
R=$(jq '.network.static_routes | length' "$snap")
echo "B=$B P=$P H=$H R=$R"

expect "operator FIXMEs"     "$(count '^# FIXME:' Containerfile)"         $((1 + B))
expect "lines with FIXME"    "$(count FIXME Containerfile)"               $((7 + B))
expect "advisories"          "$(count '^# Advisory:' Containerfile)"      0
expect "omitted units"       "$(count '^# Omitted:' Containerfile)"       0
expect "warnings"            "$(count '^# WARNING:' Containerfile)"       $((1 + P))
expect "module stream lines" "$(count '^RUN dnf module' Containerfile)"   0
expect "kickstart FIXMEs"    "$(count FIXME kickstart-suggestion.ks)"     $((2 * H + R))
expect "myapp user records"  "$(count '^name = "myapp"' inspectah-users.toml)" 0
grep -q '^name = "deploy"' inspectah-users.toml || fail "deploy missing from inspectah-users.toml"
[ -f config/etc/sysusers.d/myapp.conf ] || fail "sysusers file not carried"
for s in myapp.key myapp.crt DATABASE_PASSWORD; do
    grep -q "$s" secrets-review.md || fail "$s not in secrets-review.md"
done
[ -z "$(grep -rl driftify.stamp . || true)" ] || fail "an export file names driftify.stamp"

# The export builds (goal 5)
podman build -t localhost/webapp-accept . || fail "podman build failed"

# The build half of the myapp account: carried, absent at build, created by sysusers
podman run --rm localhost/webapp-accept test -f /etc/sysusers.d/myapp.conf || fail "sysusers file not in the image"
if podman run --rm localhost/webapp-accept getent passwd myapp >/dev/null; then
    fail "myapp exists at build time"
fi
podman run --rm localhost/webapp-accept sh -c 'systemd-sysusers && getent passwd myapp' >/dev/null \
    || fail "the sysusers file does not create myapp"

# Recorded, not gated: does systemd-sysusers.service's condition hold on first boot?
echo "ConditionNeedsUpdate=/etc in the image:"
podman run --rm localhost/webapp-accept systemd-analyze condition 'ConditionNeedsUpdate=/etc' || true

echo PASS
```

A number that differs from this spec is a driftify bug, an inspectah
change, or an expectation that was wrong. The builder says which in the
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
split, recalled and **unverified**: it has not been checked on Fedora.
Confirming it on Fedora, with the exit code recorded, is the first step of
the fix's commit, and a current Fedora container is enough for it (see
[Decisions](#decisions), items 2 and 10).

**Fix.**

- Rewrite the comment to state the real split: dnf 4 (RHEL 8, 9, 10) skips
  unmatched names under `--skip-broken`; dnf5 (Fedora 41 and later) needs
  `--skip-unavailable` as well.
- Add `_dnf_is_v5()`, cached on the instance, which runs
  `subprocess.run(["dnf", "--version"], capture_output=True, text=True,
  check=False)` directly, not through `run_cmd` (which would echo
  `Running:` and take its quiet-mode dnf branch), returns true when the
  output names dnf5, and returns false on `FileNotFoundError`. It is never
  called in a dry run: `_try_install` returns before it builds the argv.
  Probing the binary is used instead of `_is_fedora() and os_major >= 41`
  because it is what decides the flag's meaning, and it stays right on a
  host where dnf5 is installed on purpose.
- `_try_install()` passes `--skip-broken --skip-unavailable` when
  `_dnf_is_v5()`, and `--skip-broken` otherwise.
- Test 13 patches the probe both ways and checks the argv with a non-dry
  `run_cmd` recorder.
- If the Fedora check shows dnf5 already skips unknown names under
  `--skip-broken`, the fix reduces to correcting the comment: no
  `_dnf_is_v5()`, no flag change, no ladder difference on Fedora.

**What a rung sees on Fedora.** Today, a ladder group with one name that has
no match on Fedora installs nothing. After the fix the rest of the group
installs, and later ladder steps that probe for those tools plant items they
used to skip: `semanage` (from `policycoreutils-python-utils`) gates the
fcontext rules and `at` gates the at job, both in
`BASE_PACKAGES["standard"]` (`driftify.py:44-46`). So the Fedora ladder's
real-run export can gain those items. That is a fix, not a change in what the
ladder asks for, and it is accepted under [Decisions](#decisions), item 2.

The exit code stays what it was: `_try_install` still returns false only on
a non-zero exit, and the ladder still uses that return as it does today. The
role does not: it proves each package with `rpm -q` (see
[Outcomes, proofs and aborts](#outcomes-proofs-and-aborts)).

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
stays out of the export (code; the acceptance check's stamp `grep` confirms
it).

**Fix.**

- `STAMP_PATH = Path("/var/lib/driftify.stamp")`.
- `LEGACY_STAMP_PATH = Path("/etc/driftify.stamp")`.
- `run()` reads the stamp from the new path, falling back to the legacy one,
  applies the refusals, confirms, saves the new stamp and only then removes
  the legacy file, in the order and with the dry-run behavior given in
  [Run start](#run-start-refusals-stamp-and-confirmation). A host stamped by
  an older driftify is still recognized, and its record is never lost before
  its replacement is saved.
- `StampFile.start()` adds `kind`.
- Update the `StampFile` docstring, README ("Run record"), `design.md`
  (Stamp File section, the file list and the sample summary output) and the
  summary line that prints the path.
- The test harness points both paths into a temp directory
  ([Harness](#harness)), and test 11 covers each path through the run start.

## Companion fixes in inspectah

These belong to inspectah and are a separate change there. Nothing in this
spec edits inspectah.

### Version locks read twice through the yum compatibility link

- **Where:** `crates/collect/src/inspectors/rpm/modules.rs`,
  `parse_version_locks()` (lines 81-110).
- **What happens:** both config paths are read, and on RHEL
  `/etc/yum/pluginconf.d` resolves to `/etc/dnf/plugins`, so every lock is
  collected twice and `render_containerfile` (`crates/pipeline/src/render/
  containerfile.rs`, the Version Locks block around lines 1183-1196) emits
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

### Scope of both: dnf 4 only

Both fixes are for the dnf 4 versionlock plugin on RHEL 9 and RHEL 10. They
do not add dnf5 lock support. The collector reads only the two dnf 4 plugin
paths (`modules.rs:85-88`), and the renderer installs the dnf 4 plugin
package by name, `python3-dnf-plugin-versionlock`
(`containerfile.rs:1191`). dnf5 keeps its locks in a structured
`/etc/dnf/versionlock.toml` (recalled, unverified), so locks on a Fedora host
are not collected today and stay uncollected after these fixes. That is a
known limit, not part of this work.

### Not companion fixes, listed for context

`webapp`'s expected totals include three inspectah behaviors that are already
known on inspectah's side and are not part of this work: persistently set
SELinux booleans are not reported (B), every entry of `/etc/iproute2` is
reported as a static route file (R), and "python3 not found in RPM package
list" fires when `python3` is part of the base image rather than added (P).
When each is fixed, the role's expected totals change through B, R or P as
[Expected totals](#expected-totals) says.

## Docs touched

- **README.md:** a "Role profiles" subsection after "Profiles": what a role
  is, that roles are not cumulative and are not part of the fleet test, that
  a role refuses a host stamped by another profile and a ladder run refuses a
  host stamped by a role; a one-row table for `webapp`; the new usage line;
  the `--profile` row in the CLI reference; the "Run record" bullet with the
  new stamp path.
- **docs/coverage-detail.md:** a "Role profiles" section after the ladder
  sections, with a `webapp` table (item, expected outcome, evidence), the
  starting-host facts B, P, H and R and the measured totals per OS with the
  inspectah version and date. The ladder sections are unchanged.
- **design.md:** a "Role profiles" section after "Profiles" summarizing this
  spec's design and content rule; the Stamp File section and file list for
  the new path and the `kind` field; the Profile column of the coverage map
  stays ladder-only.
- **CHANGELOG.md `[Unreleased]`:** Added: the `webapp` role profile. Changed:
  the stamp moves to `/var/lib/driftify.stamp` (the legacy file is removed
  once the new one is saved), and a ladder run refuses a host stamped by a
  role profile. Fixed: `_try_install` on dnf5 skips only the unavailable
  package, not its group (unless the Fedora check in
  [Decisions](#decisions), item 2 shows no flag change is needed).

## Left to the builder

- Exact pins for `flask`, `gunicorn` and `psycopg[binary]` (wheels on every
  target, as above) and the fallback `requirements.txt`.
- The Flask app's content, kept small: one page that names the app, and the
  `/health` route the `myapp` proof calls (it returns the body `myapp ok`), and `cleanup.py`, a few lines that
  remove expired session files and exit 0 when there are none.
- The exact text of `settings.toml`, the cron commands, the canned PEM text
  in the test recorder, and the plan and summary lines, within what this spec
  states.
- Whether the role methods live in one block of `Driftify` or after the
  ladder sections; one block with a heading comment is suggested.
- The format check in `_dnf_is_v5()`, confirmed against `dnf --version`
  output on Fedora and RHEL 10.
- Splitting the work into commits: the three folded-in fixes each go in
  their own commit before the role.

## Decisions

Mark made all ten on 2026-11-16. The design above assumes each.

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
   dnf5 behavior is unverified, so confirming it on Fedora (in a container,
   item 10) is the first step of that commit, before any code changes. If
   the check shows dnf5 already skips unknown names under `--skip-broken`,
   the fix reduces to correcting the comment. Ruled out: a comment-only fix now and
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
7. **The stamp refusal works in both directions** (Mark, 2026-11-16). This
   extends item 5: a role refuses a host stamped by a different profile, and
   a ladder run refuses a host stamped by a role. Ladder-on-ladder reruns
   keep working exactly as today, so `run-fleet-test.sh` is unaffected. It
   replaces refusing role runs only.
8. **Create the `myapp` service account from `/etc/sysusers.d/myapp.conf`,
   not `useradd -r`** (Mark, 2026-11-16). Ruled out: keeping `useradd -r`
   and accepting that the account is missing from the output, and giving the
   account a UID in the login range.
9. **A `webapp` export building into an image is a goal, and acceptance
   fails if the build fails** (Mark, 2026-11-16), including a failure caused
   by an inspectah defect, which is reported against inspectah. Ruled out:
   building only a minimal check image for the sysusers account, and running
   the full build without gating on it.
10. **The dnf5 check that gates the dnf fix may run in a Fedora container**
    (Mark, 2026-11-16). How dnf treats a package name with no match is
    userspace behavior, so a container shows it. The fix commits still land
    before the role ([Left to the builder](#left-to-the-builder)), and the
    role's acceptance still runs on real hosts. Ruled out: holding the fix
    and all role work for a Fedora VM, and relaxing the rule that the fix
    commits land before the role.
