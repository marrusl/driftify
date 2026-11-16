# Role Profiles: `webapp` Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add the `webapp` role profile to driftify, a fixed web application server host whose plain `inspectah scan` reads as a typical migration, together with the two driftify-side folded-in fixes (dnf5 install flags, stamp move with two-direction refusal), leaving the ladder's behavior unchanged except where the spec says.

**Architecture:** Everything lives in the single file `driftify.py` (it stays one file). `--profile webapp` sets `Driftify.is_role`; `run()` applies the stamp refusals, then branches to `_run_role()`, which walks ten `_webapp_<section>()` methods built only on the generic helpers plus `_set_tuned_profile` and `_add_selinux_fcontext`. Every planted item is proved by a read-only probe on a real run and recorded; the summary prints those records, not a hand-kept mirror.

**Tech Stack:** Python 3 stdlib only (`argparse`, `subprocess`, `json`, `tempfile`, `socket`, `hashlib` in tests), `unittest`, dnf 4 / dnf5, systemd, nginx, gunicorn, podman for acceptance.

**Spec:** `docs/specs/proposed/2026-11-16-role-profiles-webapp-design.md`. Executors read both. Section names below in the form "spec § X" refer to it.

**Not in this plan: the inspectah companion fixes.** Spec § Companion fixes in inspectah (version locks read twice, version lock names parsing empty) are a separate change in inspectah, planned and reviewed separately. No acceptance check in Task 12 depends on them: `webapp` plants no version lock, so every count is the same with or without them. Acceptance does depend on inspectah in two other ways, both covered in Task 12: the B, P and R terms (inspectah behaviors that are not part of this work), and the `podman build`, which fails acceptance even when inspectah causes the failure.

## Global Constraints

- Targets: RHEL 9, RHEL 10, current Fedora; CentOS Stream 9 and 10 follow RHEL. `webapp` refuses EL8 with `"webapp supports RHEL 9, RHEL 10, CentOS Stream 9 and 10, and Fedora"`.
- RHEL 9 and RHEL 10 ship dnf 4 (RHEL 10 is dnf 4.20); dnf5 is Fedora only. No code infers dnf5 from an EL major version.
- No `dnf module` calls anywhere in the role.
- stdlib only, single file. `driftify.py` is not split.
- Role code must not raise the Python floor `driftify.py` has today (measured 3.9 by spec § Constraints). The suite runs in UBI 9's Python 3.9 in Task 11, which catches a raise.
- Role code touches the host filesystem only through `_write_managed_text`, `_append_managed_block`, `_apply_directives`, `_ensure_dir` and `_path_exists`. File modes only through `_write_managed_text(mode=...)`; directory modes and all ownership only through `run_cmd(["chmod" | "chown" | "chgrp", ...])`. No `os.chmod`, `os.chown` or `Path` I/O on an absolute host path. Only exception: the TLS helper's own `tempfile.mkdtemp` directory.
- Role code never calls a `drift_*` method or `needs_profile()`; `needs_profile()` raises under a role.
- No ladder method, gate or constant changes meaning. The only rung-visible effects allowed: the dnf5 flag (Task 2), the stamp path and `kind` (Task 3), refusing a role-stamped host (Task 3), help text (Task 4).
- `run-fleet-test.sh` and `run-architect-test.sh` are not edited.
- New tests that capture stdout use the exit-then-enter pattern of `test_write_managed_text_skips_a_dangling_symlink` (`tests/test_driftify.py:175-181`), never a nested `redirect_stdout`.
- The suite is red at the start (spec § Baseline and pass criterion: on macOS `Ran 171 tests`, `FAILED (failures=1, errors=9)`). "Tests pass" in every task means: every failing test ID is on the BASE list for that platform (Task 1), and every new test passes. Do not repair baseline failures.
- Commits: conventional `type(scope): description`, imperative, body says why. Trailer `Assisted-by: Claude Code (<model>)`. Never a `Co-Authored-By:` trailer (`.githooks/commit-msg` refuses it; run `git config core.hooksPath .githooks` once per clone). Never push. Public repo: no people's names, no private repo names or paths.
- CHANGELOG: each user-visible change adds its entry under `## [Unreleased]` per `process-docs/changelog-policy.md` (`- **Short label**: what changed and why it matters.`, no em dash), in the task that makes the change.
- New prose (README, `design.md`, `docs/coverage-detail.md`, CHANGELOG) uses no em dashes.
- **Order: the folded-in fixes land before the role** (spec § Left to the builder; decisions 2 and 10). Task 1 first. Tasks 2 and 3 in either order. Task 4 starts only once both Task 2's commit (full or reduced fix) and Task 3's commit are in. No role commit (Tasks 4 to 10) lands before them.
- **Coverage rows travel with their items** (spec § What belongs in a role profile, question 3). Each of Tasks 6 to 9 adds its items' rows to the `webapp` table in `docs/coverage-detail.md` in the commit that plants them.

## Review Focus

1. **firewalld installed but not running** (common on cloud images): `firewall-cmd --permanent` exits 252 and `--query-service` prints `no`. Expected: the run completes with exit 0, firewalld recorded skipped, nginx still starts. Test `test_firewalld_not_running_is_recorded_skipped` in Task 8.
2. **No EPEL access on RHEL** (EPEL install fails, the extras never install): expected exit 0 with `certbot`, `python3-certbot-nginx` and `htop` recorded skipped and nothing aborted. Test `test_no_epel_records_extras_skipped` in Task 6.
3. **Rerun after an abort** (PyPI unreachable, so `gunicorn --version` fails): first run exits 1 with `finished: null`; a rerun with the network back completes, makes no `useradd`, no `systemd-sysusers`, no `openssl`, and sets `finished`. Test `test_rerun_after_abort_completes` in Task 8.
4. **tuned present but on another profile** (VMs default to `virtual-guest`, and `tuned-adm profile` fails when tuned is stopped): expected exit 0, tuned recorded skipped. Test `test_tuned_not_active_is_recorded_skipped` in Task 8.
5. **`--skip-config` or `--skip-rpm` leaving a unit with a missing file**: `myapp.service` has `EnvironmentFile=/etc/myapp/app.env` (no `-` prefix), so with config skipped the unit cannot start; `conf.d/myapp.conf` names the TLS pair, so with `openssl` absent nginx cannot start. Expected, by the spec's prerequisite table: exit 0 with the start recorded skipped, never an abort. Tests `test_skip_config_records_myapp_start_skipped` and `test_missing_tls_pair_records_nginx_start_skipped` in Task 9.
6. **A skip that leaves part of a prerequisite**: with users skipped, `id myapp` can pass while `getent group myapp` fails, and the maintenance cron jobs need the `myapp` account, the venv and `psql`. Expected, by the spec's prerequisite table: exit 0, the dependent item recorded skipped, no `chgrp` and no cron file. Tests `test_app_env_group_skipped_without_myapp_group` in Task 7 and `test_scheduled_prereqs_record_cron_skipped` in Task 8.

---

## File structure

| File | Change | Responsibility |
|---|---|---|
| `driftify.py` | modify | constants (`ROLES`, `LEGACY_STAMP_PATH`, `WEBAPP_*`), `StampFile` (`kind`, `read_existing_stamp()`), `Driftify` (role flag, run start, role runner, proof helpers, ten `_webapp_*` steps, TLS helper, `_dnf_is_v5`), `build_parser()` |
| `tests/test_driftify.py` | modify | `DriftifyTestCase.setUp` stamp redirect; new `RoleRunTestCase`, `ROLE_FORBIDDEN_PATTERNS`, `TestDnfFlags`, `TestStampRunStart`, `TestWebappRole` |
| `tests/capture_ladder_dry_run.py` | create | captures each rung's dry run for a given `driftify.py`, for the ladder-unchanged diff. Not matched by unittest discovery (`test*.py`) |
| `tests/fixtures/webapp-manifest-{rhel9,rhel10,fedora43}.json` | create | expected recorded-run manifests (test 4) |
| `README.md` | modify | Run record bullet (Task 3); Role profiles subsection, usage line, `--profile` row (Task 10) |
| `design.md` | modify | Stamp File section, sample summary, file list (Task 3); Role profiles section (Task 10) |
| `docs/coverage-detail.md` | modify | Role profiles section and `webapp` table header (Task 6), each item's row (Tasks 6 to 9), content rule, B/P/H/R, totals and the rerun rule (Task 10), measured totals (Task 12) |
| `CHANGELOG.md` | modify | Fixed (Task 2), Changed (Task 3), Added (Task 10) |

### Names every task shares

Module level in `driftify.py`:

```python
STAMP_PATH = Path("/var/lib/driftify.stamp")          # Task 3
LEGACY_STAMP_PATH = Path("/etc/driftify.stamp")       # Task 3
ROLES = ("webapp",)                                   # Task 3, beside PROFILES
WEBAPP_PACKAGES = {...}                               # Task 4, verbatim from spec § Plan text and summary
WEBAPP_PIP_PACKAGES = [...]                           # Task 8: pinned flask, gunicorn, psycopg[binary]
WEBAPP_REQUIREMENTS_FALLBACK = "..."                  # Task 8
def read_existing_stamp() -> tuple                    # Task 3: (path or None, kind, profile)
```

`Driftify` attributes and methods:

| Name | Task | Contract |
|---|---|---|
| `is_role: bool` | 4 | `profile in ROLES` |
| `_dnf_is_v5() -> bool` | 2 | cached in `self._dnf_v5` (init `None`) |
| `_run_role() -> None` | 4 | walks `_role_steps()` |
| `_role_steps() -> list` | 4 | `[(section, bound_method), ...]`, order and names as spec § The role runner |
| `_role_log: list` | 4 | `(section, status, text)`, status `"planted"` or `"skipped"` |
| `_role_record(section, status, text) -> None` | 4 | appends; never called in a dry run |
| `_role_abort(reason) -> None` | 4 | `_error(reason)`, `_print_role_summary(stopped=True)`, `sys.exit(1)` |
| `_role_prove(section, text, check, on_fail="abort") -> bool` | 4 | dry run: return `True`, call nothing. Real: `check()` true records `planted`; false records `skipped` (`on_fail="skip"`) or aborts with `f"{text}: proof failed"` |
| `_role_prereq(section, item, check, reason) -> bool` | 4 | dry run: `True`. Real: false records `skipped` with `f"{item}: {reason}"`, returns `False`. Chained with `and`, so the first missing prerequisite is the one recorded |
| `_role_cmd(section, text, argv) -> bool` | 4 | `run_cmd(argv, check=False)`; real run proves `returncode == 0` via `_role_prove` (abort) |
| `_role_write(section, text, path, content, mode=0o644) -> None` | 4 | `_write_managed_text` then `_role_prove(..., lambda: self._path_exists(path))` |
| `_role_install(section, names, critical=()) -> None` | 6 | `_try_install(names)`, then per name `_role_prove(section, f"package {n}", lambda: self._probe(["rpm","-q",n])[0] == 0, on_fail="abort" if n in critical else "skip")` |
| `_probe(argv: list) -> tuple` | 4 | `(returncode, stdout)`, `subprocess.run(argv, capture_output=True, text=True, check=False)`, `FileNotFoundError` gives `(127, "")`, no echo |
| `_path_exists(path_str: str) -> bool` | 4 | `Path(path_str).exists()`; the harness redirects it |
| `_role_package_counts() -> tuple` | 4 | `(13, 3, 16)` on RHEL, `(16, 0, 16)` on Fedora |
| `_role_plan_lines() -> list` | 4 | first docstring line per non-skipped step |
| `_print_role_summary(stopped=False) -> None` | 4 | banner, records, the `PermitRootLogin` warning only when the hardening file's record is `planted`, stamp path, inspectah hint |
| `_webapp_tls_pair() -> None` | 7 | spec § The TLS pair |

### Probe argv (exact; the harness keys on `" ".join(argv)`)

| Probe | Passing answer |
|---|---|
| `rpm -q <name>` | `(0, "<name>-1.0-1.x86_64")` |
| `id myapp`, `getent group myapp`, `id deploy` | stateful, see Task 5 |
| `/opt/myapp/venv/bin/gunicorn --version` | `(0, "gunicorn (version 23.0.0)")` |
| `getsebool httpd_can_network_connect` | `(0, "httpd_can_network_connect --> on")` |
| `stat -c %C /srv/www/myapp/static` | `(0, "system_u:object_r:httpd_sys_content_t:s0")` |
| `firewall-cmd --query-service=http`, `firewall-cmd --query-service=https` | `(0, "yes")` |
| `tuned-adm active` | `(0, "Current active profile: throughput-performance")` |
| `systemctl is-enabled <unit>` for `nginx`, `myapp`, `certbot-renew.timer` | `(0, "enabled")` |
| `systemctl is-active <unit>`, same units | `(0, "active")` |
| `systemctl list-unit-files certbot-renew.timer` | `(0, "certbot-renew.timer enabled enabled")` |
| `curl -sf http://127.0.0.1:8000/health` | `(0, "ok")` |

Tool prerequisites use `shutil.which` (`semanage`, `firewall-cmd`); the harness patches it.

---

### Task 1: Baselines and the ladder capture

No production code. Everything later is judged against what this task records.

**Files:**
- Create: `tests/capture_ladder_dry_run.py`

**Interfaces:**
- Produces: `python3 tests/capture_ladder_dry_run.py <driftify.py path> <out dir>` writes `<rung>-<os_id><os_major>.txt` for rungs `minimal`, `standard`, `kitchen-sink` on `("rhel", 9)`, `("rhel", 10)`, `("fedora", 43)` (9 files). BASE is the commit that adds this file: `git log --diff-filter=A --format=%H -- tests/capture_ladder_dry_run.py`.

- [ ] **Step 1: Write the capture script.** Load the given file with `importlib.util.spec_from_file_location("driftify", path)`. Read the loaded module's own `STAMP_PATH`, and its `LEGACY_STAMP_PATH` when it has one, before redirecting anything. For each rung and OS: set `detect_os` to return the OS; set `STAMP_PATH` and `LEGACY_STAMP_PATH` (`setattr` both, the older file ignores the second) to paths in a fresh temp dir; patch `shutil.which` to `lambda name: f"/usr/bin/{name}"`; run `Driftify(rung, dry_run=True, skip_sections=[], yes=True).run()` with stdout captured. Normalize the text: replace each redirected stamp path with the module's own value read above (so the summary line reads `Stamp file: /etc/driftify.stamp` for an older file and `/var/lib/driftify.stamp` for a newer one), and replace `r"\d+m \d{2}s"` with `<elapsed>`. Write the file.
- [ ] **Step 2: Prove the capture is repeatable,** in UBI 9 (the platform Task 11 diffs on):

  ```bash
  podman run --rm -v "$PWD":/src:Z -w /src registry.access.redhat.com/ubi9/ubi:latest sh -c \
    'python3 tests/capture_ladder_dry_run.py driftify.py /tmp/c1 &&
     python3 tests/capture_ladder_dry_run.py driftify.py /tmp/c2 &&
     ls /tmp/c1 | wc -l && grep -h "Stamp file:" /tmp/c1/* | sort -u && diff -r /tmp/c1 /tmp/c2'
  ```

  Expected: `9`, the single line `Stamp file: /etc/driftify.stamp` (with its icon), no `diff` output, exit 0. Any difference between two captures of the same file is a field the script does not normalize yet: normalize it in Step 1, name it in the task report, and repeat this step until it passes. Task 11's diff means nothing until it does.
- [ ] **Step 3: Commit** `git add tests/capture_ladder_dry_run.py` / `test(ladder): add the dry-run capture for the ladder-unchanged check`
- [ ] **Step 4: Record the macOS failing-ID baseline.** `python3 -m unittest discover -s tests -v > /tmp/driftify-base-macos.log 2>&1; grep -E '^(FAIL|ERROR):' /tmp/driftify-base-macos.log | sort -u > /tmp/driftify-base-macos.txt`. Expected: the 10 IDs in spec § Baseline and pass criterion. A different list is not a stop, but say so in the task report.
- [ ] **Step 5: Record the Linux baseline in UBI 9's Python 3.9.** Keep the whole log, so the interpreter version stays on record, and derive the ID list from it:

  ```bash
  podman run --rm -v "$PWD":/src:Z -w /src registry.access.redhat.com/ubi9/ubi:latest sh -c \
    'python3 --version && python3 -m unittest discover -s tests -v' > /tmp/driftify-base-ubi9.log 2>&1
  head -1 /tmp/driftify-base-ubi9.log
  grep -E '^(FAIL|ERROR):' /tmp/driftify-base-ubi9.log | sort -u > /tmp/driftify-base-ubi9.txt
  ```

  Expected: `Python 3.9.x` on the first line; `test_multi_fleet` still fails on `pytest`; `TestRunOrdering` expected to pass (spec: inferred, not run). Record what it is. These two `base` files are the reference for the rest of the plan and are never written again; later runs write `head` files beside them. If `/tmp` loses them, regenerate them from a `git worktree` of BASE with the same commands.

---

### Task 2: dnf5 install flags (spec Fix 1, decision 2)

**Needs podman with network access to `registry.fedoraproject.org`, the Fedora repos and `registry.access.redhat.com`. Steps 1 and 1b run in containers (spec decision 10); no host or VM is needed. Steps 2 to 8 follow Step 1's outcome. Task 4 waits for this task's commit (Global Constraints, Order).**

**Files:**
- Modify: `driftify.py:1219-1233` (`_try_install`), `driftify.py:584-613` (`__init__`: `self._dnf_v5 = None`)
- Modify: `CHANGELOG.md`
- Test: `tests/test_driftify.py` (new class `TestDnfFlags`)

**Interfaces:**
- Produces: `Driftify._dnf_is_v5() -> bool`. Task 5's harness patches it per OS.

- [ ] **Step 1: Gate, in a current Fedora container.** How dnf treats a name with no match is userspace behavior, so a container shows it (spec decision 10). The container runs as root and starts without `tree`:

  ```bash
  podman run --rm --pull=newer registry.fedoraproject.org/fedora:latest bash -c '
    grep ^VERSION_ID= /etc/os-release
    dnf --version 2>/dev/null | head -1
    rpm -q tree >/dev/null && { echo "tree present: pick another absent package"; exit 2; }
    dnf install -y --skip-broken driftify-no-such-package tree; echo "exit=$?"
    rpm -q tree >/dev/null; echo "installed=$?"
    dnf install -y --skip-broken --skip-unavailable driftify-no-such-package tree; echo "both_exit=$?"
    rpm -q tree >/dev/null; echo "both_installed=$?"'
  ```

  `installed` and `both_installed` are `rpm -q`'s exit code: `0` means `tree` is installed, `1` means it is not. The first pair decides the outcome; the second pair confirms the fix's flag does what the fix needs.
  - `exit` non-zero, `installed=1`, `both_exit=0`, `both_installed=0`: dnf5 fails the group under `--skip-broken` alone and `--skip-unavailable` repairs it. **Fix proceeds**, Steps 2 to 6.
  - `exit=0` and `installed=0` (the second pair then finds `tree` already installed): dnf5 already skips unknown names. **The fix reduces to the comment correction**: do only Step 5's comment, no `_dnf_is_v5()`, no flag change, no Fixed entry, and in Task 5 drop the `_dnf_is_v5` patch and Fedora's `--skip-unavailable`.
  - Any other combination: stop and report to Mark with the full output.

  Record for the commit body: the `VERSION_ID`, the `dnf --version` first line, and all four values.
- [ ] **Step 1b: Record RHEL's `dnf --version` first line, in UBI containers.** UBI 10 and UBI 9 install RHEL 10's and RHEL 9's own `dnf` packages, so their `dnf --version` is what those releases print (inferred from UBI being built from RHEL content, not run). `rpm -q dnf` beside it names the build that answered.

  ```bash
  for v in 10 9; do
    podman run --rm --pull=newer registry.access.redhat.com/ubi$v/ubi:latest sh -c \
      'dnf --version 2>/dev/null | head -1; rpm -q dnf'
  done
  ```

  Expected: a dnf 4 version line on both (`4.20.x` on UBI 10). Put both outputs in the commit body with Step 1's. These outputs, with Step 1's Fedora line, are the inputs to `test_dnf_is_v5_reads_version_output` in Step 2 and fix the format check in Step 4.
- [ ] **Step 2: Write the failing tests** (test 13), with a non-dry drifter whose `run_cmd` is a recorder returning `CompletedProcess(argv, 0)`:

  ```python
  def test_try_install_dnf4_flags(self):      # _dnf_is_v5 patched -> False
      self.assertEqual(rec[0], ["dnf", "install", "-y", "--skip-broken", "nginx", "htop"])
  def test_try_install_dnf5_flags(self):      # patched -> True
      self.assertEqual(rec[0], ["dnf", "install", "-y", "--skip-broken", "--skip-unavailable", "nginx", "htop"])
  def test_dnf_is_v5_false_when_dnf_missing(self):   # subprocess.run raises FileNotFoundError
      self.assertFalse(d._dnf_is_v5())
  def test_dnf_is_v5_not_called_in_dry_run(self):    # dry run, _dnf_is_v5 replaced by a mock
      mock.assert_not_called()
  def test_dnf_is_v5_reads_version_output(self):     # subprocess.run returns the Step 1/1b outputs
      # Fedora output -> True, RHEL 10 output -> False; called twice, subprocess.run called once
  ```
- [ ] **Step 3: Run** `python3 -m unittest tests.test_driftify.TestDnfFlags -v`. Expected: errors (`_dnf_is_v5` missing) and the dnf5 flag assertion failing.
- [ ] **Step 4: Implement `_dnf_is_v5(self) -> bool`.** `subprocess.run(["dnf", "--version"], capture_output=True, text=True, check=False)` directly, not `run_cmd`; true when the first line of stdout names dnf5 per Step 1/1b; `FileNotFoundError` gives false; cache in `self._dnf_v5`. In `_try_install`, after the dry-run return: flags `["--skip-broken"]`, plus `"--skip-unavailable"` when `self._dnf_is_v5()`.
- [ ] **Step 5: Rewrite the comment** at `driftify.py:1224-1225` to: dnf 4 (RHEL 8, 9, 10) skips unmatched names under `--skip-broken`; dnf5 (Fedora 41 and later) needs `--skip-unavailable` as well.
- [ ] **Step 6: CHANGELOG** under `### Fixed`: `- **dnf5 installs**: on Fedora, a package group with one unavailable name now installs the rest instead of nothing.`
- [ ] **Step 7: Run** `make test`. Expected: `TestDnfFlags` passes; every other failure is on the BASE list.
- [ ] **Step 8: Commit** `git add driftify.py tests/test_driftify.py CHANGELOG.md` / `fix(rpm): pass --skip-unavailable to dnf5 so one missing name does not skip a group` (or `docs(rpm): correct the dnf version comment in _try_install` for the reduced fix).

---

### Task 3: Stamp move and two-direction refusal (spec Fix 3, decisions 3, 5, 7)

**Files:**
- Modify: `driftify.py:22` (paths), `:24-25` (add `ROLES`), `:543-571` (`StampFile`), `:1171-1185` (`run()` start), `:4282` (summary path line needs no edit: it reads `STAMP_PATH`)
- Modify: `tests/test_driftify.py:18-30` (`DriftifyTestCase.setUp`)
- Modify: `README.md:127`, `design.md:554-569`, `design.md:641`, `design.md:680`, `CHANGELOG.md`
- Test: `tests/test_driftify.py` (new class `TestStampRunStart`)

**Interfaces:**
- Produces: `STAMP_PATH`, `LEGACY_STAMP_PATH`, `ROLES`; `read_existing_stamp() -> tuple` returning `(path, kind, profile)` where `path` is the file read or `None`, `kind` is `None` (no stamp), `"ladder"`, `"role"` or `"unreadable"`, `profile` the recorded name or `None`. `StampFile.start()` signature unchanged; writes `"kind": "role" if profile in ROLES else "ladder"`. `Driftify._run_start() -> None` holds run-start steps 2 to 6; Task 4 inserts step 1 (EL8) before it.

- [ ] **Step 1: Harness change 1.** In `DriftifyTestCase.setUp`, after the existing saves: make a `tempfile.TemporaryDirectory()` and `addCleanup` its cleanup; then start `mock.patch.object(driftify, "STAMP_PATH", Path(td) / "var-lib-driftify.stamp")` and `mock.patch.object(driftify, "LEGACY_STAMP_PATH", Path(td) / "etc-driftify.stamp", create=True)`, each with `addCleanup(patcher.stop)`. `create=True` is needed because production does not define `LEGACY_STAMP_PATH` until Step 4; stopping that patcher deletes the attribute again while production lacks it, and restores the module's value once production has it. Leave `tearDown` as is. Run `make test`: same failing IDs as BASE.
- [ ] **Step 2: Write the failing tests** (spec test 11 minus `test_stamp_role_rerun_accepted`, which needs the role runner and lands in Task 4). Names and assertions exactly as spec § Unit tests item 11. Construct `Driftify("webapp", ...)` directly (the parser does not accept it until Task 4); every refusal exits before any drift step. Assert refusal text verbatim, e.g. `this host already ran driftify --profile standard; revert the VM snapshot before running webapp` and `cannot read the driftify stamp at <path>; revert the VM snapshot before running webapp`. Every test in the class patches every `drift_*` method to a no-op (a ladder dry run reads host files, `driftify.py:2873`, which fails on macOS). `test_stamp_kind` asserts a ladder stamp's keys are exactly `{"started", "finished", "profile", "os_id", "os_major", "kind"}`.
- [ ] **Step 3: Run** `python3 -m unittest tests.test_driftify.TestStampRunStart -v`. Expected: errors on `read_existing_stamp` (missing), and failures on `kind`, the refusals and the legacy removal. None on `LEGACY_STAMP_PATH`: the harness creates it.
- [ ] **Step 4: Implement.** `read_existing_stamp()` reads `STAMP_PATH` if it exists else `LEGACY_STAMP_PATH`, looked up at call time. Unreadable: cannot open, not JSON, not an object, `profile` names neither a rung nor a role, or `kind` present and disagreeing with `profile`. Without `kind`, kind comes from `profile`. `_run_start()` applies spec § Run start steps 2 to 6 and the refusal table verbatim: refusal is `_error(msg)` then `sys.exit(1)`, also in a dry run; ladder on ladder or unreadable keeps today's `_warn(f"Existing stamp file at {path} will be overwritten")`; then `_confirm()`; then (real run) `self.stamp.start(...)`; then remove `LEGACY_STAMP_PATH` if it exists with `_info(f"Removed legacy stamp {LEGACY_STAMP_PATH}")`, or in a dry run `_dry(f"remove legacy stamp {LEGACY_STAMP_PATH}")` when it exists. `run()` keeps its banner first and calls `_run_start()` where the old stamp warning, `_confirm()` and `stamp.start()` were. Update the `StampFile` docstring path.
- [ ] **Step 5: Docs.** README Run record bullet: `/var/lib/driftify.stamp`, with `kind`, legacy file removed once the new one is saved, a ladder run refuses a role-stamped host. `design.md` Stamp File section, sample summary line `Stamp file: /var/lib/driftify.stamp`, and file list.
- [ ] **Step 6: CHANGELOG** under `### Changed`: `- **Stamp location**: the run record moves to /var/lib/driftify.stamp, so inspectah no longer carries it into the image; an older /etc/driftify.stamp is removed once the new one is saved.` and `- **Role-stamped hosts**: a ladder run refuses a host that ran a role profile.`
- [ ] **Step 7: Run** `make test`. Expected: `TestStampRunStart` passes; others on the BASE list. Then the ladder diff exactly as Task 11 Step 1. Expected: the only differences are the stamp path lines.
- [ ] **Step 8: Commit** `git add driftify.py tests/test_driftify.py README.md design.md CHANGELOG.md` / `fix(stamp): keep the run record out of /etc so exports do not carry it`

---

### Task 4: Role selection, runner, plan and summary

The role's step methods land here as stubs whose docstrings are their final plan lines; Tasks 6 to 9 fill their bodies.

**Files:**
- Modify: `driftify.py`: constants (`WEBAPP_PACKAGES`, `SECTION_SKIP_NAMES`), `__init__` (`is_role`, `_role_log`, `_total`), `needs_profile` (`:615-617`), `_run_description` (`:941`), `run()`, `_print_summary` (`:4078`), `build_parser` (`:4290-4316`); new role block after `_print_summary` under a `# ── Role profiles ──` heading comment
- Test: `tests/test_driftify.py` (new class `TestWebappRole`)

**Interfaces:**
- Consumes: `ROLES`, `_run_start()`, `read_existing_stamp()` (Task 3).
- Produces: every name in "Names every task shares" marked Task 4; `_webapp_rpm`, `_webapp_users`, `_webapp_config`, `_webapp_network`, `_webapp_storage`, `_webapp_nonrpm`, `_webapp_kernel`, `_webapp_selinux`, `_webapp_scheduled`, `_webapp_services`, each `(self) -> None`.

- [ ] **Step 1: Write the failing tests** in `TestWebappRole(DriftifyTestCase)`: spec tests 1, 2, 3, 10, 12 and `test_stamp_role_rerun_accepted`. Key assertions:

  ```python
  self.assertEqual(build_parser().parse_args(["--profile", "webapp"]).profile, "webapp")
  self.assertTrue(set(driftify.ROLES).isdisjoint(driftify.PROFILES))
  with self.assertRaises(RuntimeError): d.needs_profile(level)        # each rung
  # test 3: drift_* patched to self.fail on Driftify; ("rhel",9), ("rhel",10), ("fedora",43); run() returns
  #         and _probe (patched to a mock) is never called
  # --skip-containers --skip-secrets under webapp: 10 plan lines, d._total == 10
  self.assertEqual(d._role_plan_lines()[0], "Enable EPEL (RHEL), install nginx, PostgreSQL client, certbot and admin tools (EPEL + 16 packages)")
  # Fedora: "... (16 packages)"; --skip-selinux removes the selinux line; 10 lines, else 9
  self.assertEqual(d._role_package_counts(), (13, 3, 16))   # rhel; (16, 0, 16) fedora
  # dry-run summary contains "Dry run: nothing was planted", not "packages requested", not "ghost package", not "PermitRootLogin"
  # test 12: main() with sys.argv [..., "--profile", "webapp", "--dry-run"], detect_os ("rhel", 8): SystemExit 1, message in output
  ```
- [ ] **Step 2: Run** `python3 -m unittest tests.test_driftify.TestWebappRole -v`. Expected: parser rejects `webapp`, attributes missing.
- [ ] **Step 3: Implement selection.** `--profile` `choices=PROFILES + ROLES`, help `drift profile. Ladder (cumulative): minimal, standard (default), kitchen-sink. Role (one host type): webapp`, epilog line `  sudo ./driftify.py --profile webapp   # a typical web app server`. `self.is_role = profile in ROLES`. `needs_profile` first statement raises `RuntimeError(f"needs_profile({level!r}) called under role profile {self.profile!r}")` when `self.is_role`. `WEBAPP_PACKAGES` verbatim from the spec.
- [ ] **Step 4: Implement run start and runner.** In `run()`, before `_run_start()`: when `self.is_role and self.is_el8`, `_error(<EL8 message>)`, `sys.exit(1)`. After `_run_start()`: `if self.is_role: self._run_role()` else the existing `drift_*` sequence unchanged; `stamp.finish()` and `_print_summary()` follow as today. `_role_steps()` exactly as the spec's code block, with the ordering comment above the list. `_run_role()` per step: in `self.skip` gives `_skip(f"Skipping {SECTION_SKIP_NAMES[s]} section (--skip-{s})")` (names as the ladder prints them: `RPM`, `Users`, `Config`, `Network`, `Storage`, `Non-RPM`, `Kernel`, `SELinux`, `Scheduled`, `Services`); otherwise `_next_step(s)` then the method. `_total` under a role counts the non-skipped steps.
- [ ] **Step 5: Implement helpers** `_role_record`, `_role_abort`, `_role_prove`, `_role_prereq`, `_role_cmd`, `_role_write`, `_probe`, `_path_exists`, `_role_package_counts` per the contracts table.
- [ ] **Step 6: Implement plan and summary.** `_run_description()` first statement: `if self.is_role: return self._role_plan_lines()`. Plan line = first docstring line; the rpm line gets ` (EPEL + 16 packages)` on RHEL or ` (16 packages)` on Fedora from `_role_package_counts()` (the spec states both the docstring rule and this count; this joins them). `_print_summary()` first statement: `if self.is_role: self._print_role_summary(); return`. `_print_role_summary(stopped=False)`: banner `driftify complete (webapp profile, Xm YYs)` or `driftify stopped (...)`; dry run: `Dry run: nothing was planted` and the plan lines; real run: per section, each record as `planted: <text>` or `skipped: <text>`; then, only when `_role_log` holds a `planted` record whose text names `/etc/ssh/sshd_config.d/00-hardening.conf` (the record `_role_write` makes after that file's proof passes), `_warn` `WARNING: PermitRootLogin no was written to /etc/ssh/sshd_config.d/00-hardening.conf.` and the ladder's second line verbatim. Gating on the record, not on `"config" not in self.skip`, keeps an abort before the config step (an rpm abort, say) from claiming a file it never wrote; a dry run prints no such warning, since nothing was written. Then the stamp path and inspectah hint lines as the ladder prints them.
- [ ] **Step 7: Stub the ten step methods**, each a docstring whose first line is the spec's plan line for that section (spec § What `webapp` plants) and a body of `pass`.
- [ ] **Step 8: Run** `make test`. Expected: `TestWebappRole` passes; the existing rank tests unmodified and passing; others on the BASE list.
- [ ] **Step 9: Commit** `git add driftify.py tests/test_driftify.py` / `feat(roles): select role profiles and run them through their own steps`

---

### Task 5: Recorded-run harness and the forbidden-pattern check

**Files:**
- Modify: `tests/test_driftify.py` (new `RoleRunTestCase`, `RoleRun`, `ROLE_FORBIDDEN_PATTERNS`; `TestWebappRole` now subclasses `RoleRunTestCase`)

**Interfaces:**
- Consumes: Task 4's role path and helpers.
- Produces, for Tasks 6 to 10:

  ```python
  RoleRun = namedtuple("RoleRun", "code argv probes calls root stdout drifter")   # code: 0 or SystemExit code
  class RoleRunTestCase(RedirectedFixtureTestCase):
      def role_run(self, os_pair=("rhel", 10), skip=(), probe=None, cmd_rc=None,
                   missing_tools=(), root=None, run_openssl=False) -> RoleRun
      def map_path(self, path_str) -> Path
      def manifest(self, run) -> dict    # {"files": [[rel, "0o644"|"link", sha256|target], ...], "argv": [[...], ...]}
  ```

  Three transcripts, each a list of `str` argv lists in call order: `argv` holds every `run_cmd` call (commands the role runs, and the manifest's `argv`); `probes` holds every `_probe` call (`rpm -q`, `id`, `getent`, `systemctl is-*`, `curl` and the other read-only proofs in the Probe argv table); `calls` holds both interleaved as `("cmd", argv)` or `("probe", argv)`, for assertions about order across the two. A test asserts on `argv` for commands, on `probes` for proofs, and on `calls` only when the order between a command and a proof matters. `probe`: overrides keyed by joined argv, value `(rc, stdout)`, taking precedence over the table and the stateful `id`/`getent` answers. `cmd_rc`: return codes for `run_cmd`, keyed by a joined-argv prefix. `root`: reuse a tree for a second run. `run_openssl`: test 7c.

- [ ] **Step 1: Write the failing tests:** `test_recorded_run_smoke` (each of the three OSes: `code == 0`, no `drift_*` called, stamp in the per-test temp dir with `kind == "role"`, no file outside `root` touched) and `test_role_avoids_forbidden_patterns` (spec test 5: the patterns table verbatim as `ROLE_FORBIDDEN_PATTERNS`, a list of `(item, pattern, scope)` with scope `"argv"`, `"path"`, `"content"`, `"argv0"` or `"all"`; run over all three OSes' recorded runs).
- [ ] **Step 2: Run** `python3 -m unittest tests.test_driftify.TestWebappRole -v`. Expected: `RoleRunTestCase` missing.
- [ ] **Step 3: Implement `RoleRunTestCase`** per spec § Harness item 2, with these exact choices: build its own non-dry `Driftify("webapp", dry_run=False, skip_sections=list(skip), yes=True)` (do not call `_build_redirected_drifter`, which starts a stamp); redirect `_write_managed_text`, `_append_managed_block`, `_ensure_dir`, `_apply_directives`, `_write_if_absent`, `_ensure_symlink`, `_path_exists` through `map_path`; seed `etc/nginx/nginx.conf` (use `STOCK_NGINX_CONF` at `tests/test_driftify.py:1687`, which holds `worker_connections 1024;`), `etc/chrony.conf` (`pool 2.rhel.pool.ntp.org iburst\n`), `etc/hosts` (the two localhost lines); `run_cmd` recorder appending to `argv` and `calls` (argv as `str` list; `openssl` writes fixed PEM text `-----BEGIN PRIVATE KEY-----\nWEBAPPTESTKEY\n-----END PRIVATE KEY-----\n` and `-----BEGIN CERTIFICATE-----\nWEBAPPTESTCERT\n-----END CERTIFICATE-----\n` to the `-keyout` and `-out` paths; `pip freeze` returns `flask==<pin>\n`); `_probe` recorder appending to `probes` and `calls`, answering from the Probe argv table plus overrides; `id`/`getent` for `myapp` fail until the recorder has seen `systemd-sysusers`, for `deploy` until `useradd`; patch `shutil.which` (`unittest.mock.patch("shutil.which")`, absent for `missing_tools`), `socket.gethostname` to `"webapp-test"`, `time.sleep` to a no-op, `driftify.detect_os`, and `d._dnf_is_v5 = lambda: os_id == "fedora"`. Every patch undone by `addCleanup`. Account state persists across `role_run` calls that share `root`, so a second run sees the accounts the first created. The manifest excludes the stamp and replaces the TLS temp dir with `<tmp>`.
- [ ] **Step 4: Run** `make test`. Expected: both new tests pass; others on the BASE list.
- [ ] **Step 5: Commit** `git add tests/test_driftify.py` / `test(roles): record whole role runs into a temp tree`

---

### Task 6: rpm and users steps

**Files:**
- Modify: `driftify.py` (`_webapp_rpm`, `_webapp_users`, `_role_install`)
- Modify: `docs/coverage-detail.md` (new `## Role profiles` section after the last ladder section, a `### webapp` table with columns item, expected outcome, evidence, and the rpm and users rows)
- Test: `tests/test_driftify.py` (`TestWebappRole`)

**Interfaces:**
- Consumes: `role_run`, `_role_prove`, `_role_cmd`, `_role_write`, `_try_install`.
- Produces: `_role_install(section, names, critical=()) -> None`; the `webapp` table Tasks 7 to 9 add rows to. After this task a real run on a fresh host has nginx, openssl, `semanage`, `myapp` and `deploy`.

- [ ] **Step 1: Write the failing tests:**
  - `test_rpm_installs_groups_in_order`: the `dnf install` entries in `run.argv`, in order, are the groups `["nginx"]`, `["postgresql"]`, the 11 admin tools in `WEBAPP_PACKAGES["base"]` order, `["certbot", "python3-certbot-nginx"]`, `["htop"]`; RHEL's start with `dnf install -y <EPEL_URLS[major]>`; Fedora has no EPEL argv; in `run.calls`, each group's `("cmd", ...)` is followed by one `("probe", ["rpm", "-q", name])` per name before the next group.
  - `test_missing_htop_recorded_skipped` (8a): probe `rpm -q htop` gives `(1, "")`; `code == 0`; summary has `skipped: package htop`.
  - `test_missing_nginx_aborts` (8b): probe `rpm -q nginx` gives `(1, "")`; `code == 1`; stamp `finished is None`; output lists the records so far and does not contain `PermitRootLogin` (the run stopped before the hardening file).
  - `test_no_epel_records_extras_skipped` (Review Focus 2): `cmd_rc` makes the EPEL install exit 1 and the three extras' `rpm -q` give `(1, "")`; `code == 0`, all three skipped.
  - `test_users_content`: `etc/sysusers.d/myapp.conf` is `u myapp - "myapp web application" /var/lib/myapp\n` at 0644; argv holds `systemd-sysusers /etc/sysusers.d/myapp.conf` and `useradd -m -u 1100 -s /bin/bash deploy`; `etc/sudoers.d/deploy` is `deploy ALL=(root) NOPASSWD: /usr/bin/systemctl restart myapp, /usr/sbin/nginx -s reload\n` at 0440; `home/deploy/.ssh/authorized_keys` at 0600; argv holds `chmod 0700 /home/deploy/.ssh` and `chown deploy:deploy /home/deploy/.ssh /home/deploy/.ssh/authorized_keys`.
- [ ] **Step 2: Run** `python3 -m unittest tests.test_driftify.TestWebappRole -v`. Expected: the five new tests fail.
- [ ] **Step 3: Implement `_webapp_rpm`.** EPEL on non-Fedora: `run_cmd(["dnf", "install", "-y", EPEL_URLS[self.os_major]], check=False)`, no proof (the extras' `rpm -q` carry it). Then `_role_install` per group, `critical=("nginx", "openssl", "policycoreutils-python-utils")`.
- [ ] **Step 4: Implement `_webapp_users`.** sysusers file through `_role_write`; when `_probe(["id", "myapp"])` fails, `_role_cmd("users", "myapp account from sysusers", ["systemd-sysusers", "/etc/sysusers.d/myapp.conf"])`; prove `id myapp` and `getent group myapp` (abort). When `id deploy` fails, `_role_cmd("users", "deploy account", ["useradd", "-m", "-u", "1100", "-s", "/bin/bash", "deploy"])`; prove `id deploy` (abort). `.ssh` through `_ensure_dir`, `chmod`, `authorized_keys` with `ssh-ed25519 AAAAC3NzaC1lZDI1NTE5DRIFTIFYFAKEKEY0000EXAMPLEONLY deploy@webapp\n` at `0o600`, `chown`. Sudoers through `_role_write(..., mode=0o440)`.
- [ ] **Step 5: Coverage rows.** Create the `## Role profiles` section and the `### webapp` table in `docs/coverage-detail.md`, with one row per item of spec § What `webapp` plants, rpm and users: item, expected outcome, evidence, as the spec's tables state them.
- [ ] **Step 6: Run** `make test`. Expected: new tests pass; others on the BASE list.
- [ ] **Step 7: Commit** `git add driftify.py tests/test_driftify.py docs/coverage-detail.md` / `feat(roles): install the webapp packages and create its accounts`

---

### Task 7: config step and the TLS pair

**Files:**
- Modify: `driftify.py` (`_webapp_config`, `_webapp_tls_pair`)
- Modify: `docs/coverage-detail.md` (config rows)
- Test: `tests/test_driftify.py` (`TestWebappRole`)

**Interfaces:**
- Consumes: Task 6's accounts and packages (proved in a real run), `role_run`, Task 6's `webapp` table.
- Produces: the files later steps and `myapp.service` read: `/etc/myapp/app.env`, `/etc/pki/tls/certs/myapp.crt`, `/etc/pki/tls/private/myapp.key`, `/etc/nginx/conf.d/myapp.conf`.

- [ ] **Step 1: Write the failing tests:**
  - `test_config_content`: `myapp.conf` contains `proxy_pass http://127.0.0.1:8000`, `ssl_certificate /etc/pki/tls/certs/myapp.crt`, `ssl_certificate_key /etc/pki/tls/private/myapp.key`, `client_max_body_size 20m`, `return 301 https://`; `nginx.conf` has `worker_connections 4096;` and no `1024`; `app.env` holds the four keys from the spec at 0640 and argv has `chgrp myapp /etc/myapp/app.env`; `00-hardening.conf` at 0600 with the four directives and no `PasswordAuthentication`, and the summary carries the `PermitRootLogin no was written to /etc/ssh/sshd_config.d/00-hardening.conf.` warning; `chrony.conf` holds a managed block with two `server` lines; journald, logrotate, limits and nginx drop-in files at their spec paths with their spec values; key 0600, cert 0644.
  - spec test 7 (a), (b), (c) as `test_tls_cert_from_existing_key`, `test_tls_pair_kept`, `test_tls_real_openssl_pair_matches` (skip unless `shutil.which("openssl")` before patching; `run_openssl=True` maps argv elements under `/etc/` through `map_path`).
  - `test_app_env_group_skipped_without_myapp`: probe `id myapp` fails throughout and `skip=("users",)`; `code == 0`; no `chgrp` in `run.argv`; `skipped: app.env group not set: myapp account absent (users skipped)`.
  - `test_app_env_group_skipped_without_myapp_group`: probe `id myapp` gives `(0, "uid=990(myapp) gid=990(myapp) groups=990(myapp)")` and `getent group myapp` gives `(2, "")` throughout, `skip=("users",)`; `code == 0`; no `chgrp` in `run.argv`; `skipped: app.env group not set: myapp group absent (users skipped)`.
- [ ] **Step 2: Run** the class. Expected: these fail.
- [ ] **Step 3: Implement `_webapp_tls_pair(self) -> None`** per spec § The TLS pair: the three cases on `_path_exists`, the two `openssl` argv verbatim with `-subj /CN={socket.gethostname()}`, a `tempfile.mkdtemp(prefix="driftify-tls-")` dir removed in `finally`, reads the temp outputs with `open()`, writes through `_role_write` (key `0o600` first, then cert `0o644`), dry run prints only `[DRY RUN] generate TLS pair /etc/pki/tls/private/myapp.key and /etc/pki/tls/certs/myapp.crt`. The `openssl` call goes through `_role_cmd`. Prerequisite: `rpm -q openssl` via `_role_prereq`.
- [ ] **Step 4: Implement `_webapp_config`** in the spec table's order. nginx items gated by `_role_prereq` on `rpm -q nginx`. `nginx.conf` via `_apply_directives(path, {"worker_connections": "    worker_connections 4096;"})`, proved by `_path_exists` (abort), like every other write. `chrony.conf` via `_append_managed_block(path, "webapp", "server ntp1.internal iburst\nserver ntp2.internal iburst", create_if_missing=False)`. sshd mode from `SSHD_DROPIN_MODE`. `app.env` group: two `_role_prereq` calls chained with `and`, item `app.env group not set`: `id myapp` with reason `myapp account absent (users skipped)`, then `getent group myapp` with reason `myapp group absent (users skipped)` (spec § Outcomes, proofs and aborts, prerequisite table); when both hold, `_role_cmd("config", "app.env group myapp", ["chgrp", "myapp", "/etc/myapp/app.env"])`. `DATABASE_PASSWORD` value: an obviously fake string, e.g. `driftify-fake-db-password`.
- [ ] **Step 5: Coverage rows.** Add the config rows (spec § config table, and the TLS pair) to the `webapp` table in `docs/coverage-detail.md`.
- [ ] **Step 6: Run** `make test`. Expected: new tests pass (7c skipped where no `openssl`); others on the BASE list.
- [ ] **Step 7: Commit** `git add driftify.py tests/test_driftify.py docs/coverage-detail.md` / `feat(roles): configure nginx with TLS and the webapp settings`

---

### Task 8: network, storage, nonrpm, kernel, selinux and scheduled steps

**Files:**
- Modify: `driftify.py` (six `_webapp_*` methods; constants `WEBAPP_PIP_PACKAGES`, `WEBAPP_REQUIREMENTS_FALLBACK`)
- Modify: `docs/coverage-detail.md` (network, storage, nonrpm, kernel, selinux and scheduled rows)
- Test: `tests/test_driftify.py` (`TestWebappRole`)

**Interfaces:**
- Consumes: `_set_tuned_profile()` (`driftify.py:3800`), `_add_selinux_fcontext()` (`:3925`), `_write_venv_requirements(app_dir, venv_path, fallback)` (`:3334`), `MYAPP_DIR`, `MYAPP_VENV` (`:132-133`, same paths as the spec).
- Produces: `/opt/myapp/venv/bin/gunicorn` and `/opt/myapp/app/wsgi.py` exposing `app`, `/opt/myapp/app/cleanup.py` with routes `/` (body contains `myapp`) and `/health`; `/srv/www/myapp/static/robots.txt` starting `User-agent: *`.

- [ ] **Step 1: Choose the pins.** For each candidate of `flask`, `gunicorn`, `psycopg[binary]`, run `python3 -m pip download --only-binary=:all: -d /tmp/w --python-version <V> --platform <P> flask==A gunicorn==B "psycopg[binary]==C"` for `V` in `3.9 3.12 3.13 3.14` and `P` in `manylinux2014_x86_64 manylinux2014_aarch64`. All eight must succeed. Put the pins in `WEBAPP_PIP_PACKAGES` and the resolved set (including `markupsafe`, `psycopg-binary`) in `WEBAPP_REQUIREMENTS_FALLBACK`.
- [ ] **Step 2: Write the failing tests:**
  - `test_steps_content`: `etc/hosts` block has `10.0.20.15 db.internal` and `10.0.20.16 cache.internal`; argv `firewall-cmd --permanent --add-service=http --add-service=https` then `firewall-cmd --reload`; `srv/www/myapp/static/{style.css,app.js,robots.txt}`; `opt/myapp/app/wsgi.py`, `opt/myapp/app/myapp/__init__.py`, a template, `opt/myapp/app/cleanup.py`; argv `python3 -m venv /opt/myapp/venv` and `/opt/myapp/venv/bin/pip install --quiet <WEBAPP_PIP_PACKAGES>`; `opt/myapp/requirements.txt`; `etc/sysctl.d/90-webapp.conf` with the four values; argv `tuned-adm profile throughput-performance`, `setsebool -P httpd_can_network_connect on`, `semanage fcontext -a -t httpd_sys_content_t /srv/www(/.*)?`, `restorecon -Rv /srv/www`; `etc/cron.d/myapp-maintenance` holds the two spec lines; no `chown` with a path under `/opt/myapp` or `/srv/www`.
  - `test_firewalld_not_running_is_recorded_skipped` (Review Focus 1), `test_firewalld_absent_is_recorded_skipped` (`missing_tools=("firewall-cmd",)`, no `firewall-cmd` argv), `test_tuned_not_active_is_recorded_skipped` (Review Focus 4: probe `tuned-adm active` gives `Current active profile: virtual-guest`), `test_rerun_after_abort_completes` (Review Focus 3: run 1 probe gunicorn `(1, "")` gives `code == 1`; run 2 on the same `root` with defaults gives `code == 0`, no `useradd`, `systemd-sysusers` or `openssl` argv, stamp `finished` set), `test_venv_failure_aborts`.
  - `test_scheduled_prereqs_record_cron_skipped` (Review Focus 6, spec prerequisite table), one subtest per prerequisite, each `code == 0`, no `etc/cron.d/myapp-maintenance` in the tree, and the record shown:
    - `skip=("users",)`, `id myapp` failing: `skipped: /etc/cron.d/myapp-maintenance: myapp account absent (users skipped)`;
    - `skip=("nonrpm",)`, probe `/opt/myapp/venv/bin/gunicorn --version` `(1, "")`: `skipped: /etc/cron.d/myapp-maintenance: venv absent (nonrpm skipped)`;
    - probe `rpm -q postgresql` `(1, "")`: `skipped: /etc/cron.d/myapp-maintenance: postgresql not installed`.
- [ ] **Step 3: Run** the class. Expected: these fail.
- [ ] **Step 4: Implement** each step in its spec table's order. Proof outcomes per spec § Outcomes, proofs and aborts: firewalld `skip`, tuned `skip`, venv `abort`, boolean `abort`, static label `abort`. The static label is guarded by two `_role_prereq` calls (static dir via `_path_exists`, `semanage` via `shutil.which`), and `_add_selinux_fcontext` is called only after the `semanage` check passes. Directories via `_ensure_dir`; files root-owned, no `chown`. App content: one page naming the app and `/health` returning `ok`, and `cleanup.py` removing expired session files and exiting 0 when there are none; keep it to a few lines each. Scheduled: three `_role_prereq` calls chained with `and`, item `/etc/cron.d/myapp-maintenance`, in this order: `id myapp` (`myapp account absent (users skipped)`), `/opt/myapp/venv/bin/gunicorn --version` (`venv absent (nonrpm skipped)`), `rpm -q postgresql` (`postgresql not installed`); only when all three hold, `_role_write` the cron file.
- [ ] **Step 5: Coverage rows.** Add the network, storage, nonrpm, kernel, selinux and scheduled rows (spec § What `webapp` plants) to the `webapp` table in `docs/coverage-detail.md`.
- [ ] **Step 6: Run** `make test`. Expected: new tests pass; others on the BASE list.
- [ ] **Step 7: Commit** `git add driftify.py tests/test_driftify.py docs/coverage-detail.md` / `feat(roles): plant the webapp network, storage, app, kernel, SELinux and cron items`

---

### Task 9: services step and the skip prerequisites

**Files:**
- Modify: `driftify.py` (`_webapp_services`)
- Modify: `docs/coverage-detail.md` (services rows)
- Test: `tests/test_driftify.py` (`TestWebappRole`)

**Interfaces:**
- Consumes: everything earlier; the TLS pair and `app.env` on disk, checked with `_path_exists`.
- Produces: the completed role. After this task a real run on a target host ends with nginx, myapp and (where certbot installed) the timer enabled and active.

- [ ] **Step 1: Write the failing tests:**
  - `test_services_content`: `etc/systemd/system/myapp.service` holds every key in the spec row, no `Type=`; argv `systemctl daemon-reload` before `systemctl enable --now nginx`, then `systemctl enable --now myapp`, then `systemctl enable --now certbot-renew.timer`.
  - spec 8c `test_myapp_health_failure_aborts` (probe curl `(7, "")`, `is-active myapp` `active`; `code == 1`; `run.probes` holds exactly five `curl -sf http://127.0.0.1:8000/health` entries), 8d `test_certbot_timer_absent_recorded_skipped`.
  - spec test 9 as `test_skip_users_records_dependents_skipped` and `test_skip_rpm_without_semanage_records_label_skipped`, assertions verbatim from the spec; for the first, argv holds `systemctl enable myapp` without `--now`.
  - `test_skip_config_records_myapp_start_skipped` and `test_missing_tls_pair_records_nginx_start_skipped` (Review Focus 5): `skip=("config",)` gives `code == 0`, `systemctl enable myapp` without `--now` in `run.argv`, `skipped: starting myapp.service: /etc/myapp/app.env absent (config skipped)`; probe `rpm -q openssl` `(1, "")` with `skip=("rpm",)` gives `code == 0`, `systemctl enable nginx` without `--now` in `run.argv`, `skipped: starting nginx: TLS pair absent (openssl not installed)`.
- [ ] **Step 2: Run** the class. Expected: these fail.
- [ ] **Step 3: Implement `_webapp_services`.** Write `myapp.service` via `_role_write`, `systemctl daemon-reload`. nginx: prerequisite `rpm -q nginx` (whole item skipped when absent); start prerequisite, item `starting nginx`: when `conf.d/myapp.conf` exists, both TLS files exist (reason `TLS pair absent (openssl not installed)`). With every prerequisite, `enable --now` and prove enabled plus active (abort); without a start prerequisite, `enable` alone and record the start skipped. myapp: start prerequisites, item `starting myapp.service`, chained in this order: `id myapp` (`myapp account absent (users skipped)`), gunicorn `--version` (`venv absent (nonrpm skipped)`), `_path_exists("/etc/myapp/app.env")` (`/etc/myapp/app.env absent (config skipped)`); proof enabled, then `curl` up to 5 tries with `time.sleep(1)` between (abort). Timer: `list-unit-files` stdout names the timer, else record skipped; then `enable --now` and prove enabled plus active with `on_fail="skip"`. These prerequisites are the spec's table rows for `nginx` and `myapp.service`.
- [ ] **Step 4: Coverage rows.** Add the services rows (spec § services table) to the `webapp` table in `docs/coverage-detail.md`.
- [ ] **Step 5: Run** `make test`. Expected: new tests pass; others on the BASE list.
- [ ] **Step 6: Commit** `git add driftify.py tests/test_driftify.py docs/coverage-detail.md` / `feat(roles): enable and prove the webapp services`

---

### Task 10: Recorded-run manifest, idempotence and the role docs

**Files:**
- Create: `tests/fixtures/webapp-manifest-rhel9.json`, `-rhel10.json`, `-fedora43.json`
- Modify: `tests/test_driftify.py`, `README.md` (after `## Profiles` at `:90`, usage at `:38`, CLI reference at `:55`), `design.md` (after `## Profiles` at `:65`), `docs/coverage-detail.md` (new `## Role profiles` after the last ladder section), `CHANGELOG.md`

**Interfaces:**
- Consumes: `role_run`, `manifest` (Task 5); the finished role (Tasks 6 to 9).

- [ ] **Step 1: Write the failing tests:** spec test 4 as `test_recorded_run_manifest` (subtest per OS, compares `self.manifest(run)` with the fixture; when `DRIFTIFY_REGEN_MANIFESTS=1`, writes the fixture instead and fails with "regenerated"; the docstring gives that command and says to update the `webapp` table in `docs/coverage-detail.md` in the same commit); spec test 6 as `test_content_and_idempotence` with its assertions verbatim (second run on the same `root`: every hash unchanged, no `openssl` argv, no `useradd`, no `systemd-sysusers`).
- [ ] **Step 2: Run** them. Expected: fixtures missing.
- [ ] **Step 3: Generate** `DRIFTIFY_REGEN_MANIFESTS=1 python3 -m unittest tests.test_driftify.TestWebappRole.test_recorded_run_manifest`, then read each fixture: every file and every argv must match the spec's tables (Fedora's `dnf install` argv carry `--skip-unavailable` unless Task 2 reduced). Rerun without the variable: passes.
- [ ] **Step 4: Docs** per spec § Docs touched. `docs/coverage-detail.md`, around the `webapp` table Tasks 6 to 9 filled: check the table has one row per item of spec § What `webapp` plants; add the content rule's five questions and no-list, B, P, H, R with their meaning, and a totals table per OS with `not yet measured` cells for Task 12.
- [ ] **Step 5: The rerun rule.** In the same `docs/coverage-detail.md` section, directly above the totals table, write the standing rule from spec § Acceptance on a real host: rerun the acceptance check on RHEL 9, RHEL 10 and Fedora for each inspectah release that changes the renderer, and record the new totals, inspectah version and date in the table. Say in one line where the check lives (spec § Acceptance on a real host) and that a number that moves is classed as a driftify bug, an inspectah change or a wrong expectation in the commit that records it. No automation.
- [ ] **Step 6: CHANGELOG** under `### Added`: `- **webapp role profile**: --profile webapp sets up a typical web application server (nginx with TLS, a gunicorn app, certbot, a deploy user), so a plain inspectah scan shows a typical migration rather than every corner case.`
- [ ] **Step 7: Run** `make test`. Expected: new tests pass; others on the BASE list.
- [ ] **Step 8: Commit** `git add tests/test_driftify.py tests/fixtures/webapp-manifest-rhel9.json tests/fixtures/webapp-manifest-rhel10.json tests/fixtures/webapp-manifest-fedora43.json README.md design.md docs/coverage-detail.md CHANGELOG.md` / `test(roles): pin the webapp recorded run and document the role`

---

### Task 11: Ladder unchanged and the pass criterion on both platforms

No code. A failure here goes back to the task that caused it.

- [ ] **Step 1: Ladder diff.** From the checkout:

  ```bash
  git worktree add ../driftify-base "$BASE"
  podman run --rm -v "$PWD/..":/w:Z -w "/w/$(basename "$PWD")" registry.access.redhat.com/ubi9/ubi:latest sh -c \
    'python3 tests/capture_ladder_dry_run.py ../driftify-base/driftify.py /tmp/b &&
     python3 tests/capture_ladder_dry_run.py driftify.py /tmp/a && diff -r /tmp/b /tmp/a'
  ```

  Expected: only `Stamp file: /etc/driftify.stamp` versus `Stamp file: /var/lib/driftify.stamp`. Anything else is a regression.
- [ ] **Step 2: macOS.** Write HEAD's results beside the baseline, never over it:

  ```bash
  python3 -m unittest discover -s tests -v > /tmp/driftify-head-macos.log 2>&1
  grep -E '^(FAIL|ERROR):' /tmp/driftify-head-macos.log | sort -u > /tmp/driftify-head-macos.txt
  comm -13 /tmp/driftify-base-macos.txt /tmp/driftify-head-macos.txt
  ```

  Expected: `comm` prints nothing (every failing ID at HEAD is on the BASE list, so every new test passes). Regenerate the `base` file from the BASE worktree with Task 1 Step 4's command if it is gone.
- [ ] **Step 3: UBI 9, Python 3.9.** Task 1 Step 5's `podman run` on HEAD, writing `/tmp/driftify-head-ubi9.log` instead, then:

  ```bash
  head -1 /tmp/driftify-head-ubi9.log
  grep -E '^(FAIL|ERROR):' /tmp/driftify-head-ubi9.log | sort -u > /tmp/driftify-head-ubi9.txt
  comm -13 /tmp/driftify-base-ubi9.txt /tmp/driftify-head-ubi9.txt
  ```

  Expected: `Python 3.9.x` on the first line, and `comm` prints nothing.
- [ ] **Step 4: Report** both platforms' `base` and `head` ID lists, the HEAD Python version line and the ladder diff in the task report. No commit.

---

### Task 12: Acceptance on real hosts (spec § Acceptance on a real host, decision 9)

**Needs three real hosts (fresh snapshots of RHEL 9, RHEL 10, Fedora meeting spec § Starting host), RHEL registration with BaseOS and AppStream, and a `podman login` to the registry serving the `FROM` image (`registry.redhat.io` for RHEL). The login is Mark's to do. Schedule accordingly.**

**Files:**
- Modify: `docs/coverage-detail.md` (measured totals)

- [ ] **Step 1: Extract the script** verbatim from the spec, outside any scan root: `python3 -c 'import re,sys; t=open(sys.argv[1]).read(); s=t.index("### Acceptance on a real host"); print(re.search(r"```bash\n(.*?)```", t[s:], re.S).group(1), end="")' docs/specs/proposed/2026-11-16-role-profiles-webapp-design.md > /root/webapp-accept.sh`.
- [ ] **Step 2: Run per host**, as root in bash from a checkout under `/root` with the inspectah binary outside `/opt`, `/srv`, `/usr/local`, `/var/www`. The script's own `set -o pipefail` does not reach a pipe around it, so read its status from `PIPESTATUS`:

  ```bash
  bash /root/webapp-accept.sh 2>&1 | tee /root/webapp-accept-$(hostname).log; rc=${PIPESTATUS[0]}; echo "accept_exit=$rc"
  ```

  Expected `accept_exit=0`, a last line of `PASS`, and these counts, with B, P, H, R as the script prints them:

  | Check | Expected | RHEL 10 prediction |
  |---|---|---|
  | `^# FIXME:` | 1 + B | 1 |
  | lines with FIXME | 7 + B | 7 |
  | `^# Advisory:` | 0 | 0 |
  | `^# Omitted:` | 0 | 0 |
  | `^# WARNING:` | 1 + P | 2 |
  | `^RUN dnf module` | 0 | 0 |
  | kickstart FIXME lines | 2H + R | 3 |
  | `myapp` in users TOML | 0 | 0 |
  | `deploy` in users TOML, sysusers file carried, three secrets named, no `driftify.stamp` | present | present |
  | `podman build` | succeeds | succeeds |
  | sysusers build half (file present, no account, `systemd-sysusers` creates it) | holds | holds |

  None of these depends on the inspectah companion fixes. The two outcomes:
  - **Pass:** `accept_exit=0` and `PASS` on all three hosts. Acceptance is complete; go to Step 3.
  - **Fail:** `accept_exit` non-zero on any host, whatever the cause, including a failed `podman build` that inspectah causes. Acceptance is incomplete: keep every host's log, record nothing in `docs/coverage-detail.md`, make no commit, and report to Mark the host, the `FAIL:` line, the log path and whether the failure is a driftify bug, an inspectah change or a wrong expectation. An inspectah-caused failure is also reported against inspectah with the log. Rerun from a fresh snapshot once the cause is fixed.
- [ ] **Step 3: Record** (pass only) in `docs/coverage-detail.md`, per OS: B, P, H, R, every count, the inspectah version (`inspectah --version`), the `ConditionNeedsUpdate=/etc` output (recorded, not gated) and the date.
- [ ] **Step 4: Commit** `git add docs/coverage-detail.md` / `docs(coverage): record the webapp acceptance results`
