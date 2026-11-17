# driftify

Apply synthetic drift to a fresh RHEL, CentOS Stream, or Fedora system so that [inspectah](https://github.com/marrusl/inspectah) has something to detect.

## Why?

driftify creates controlled, reproducible drift for testing inspectah inspectors without needing access to production infrastructure. It validates the full migration workflow end-to-end: scan, refine, architect. It also lets you reproduce specific edge cases (SELinux modules, compiled binaries, stacked containers) by toggling profiles and skip flags.

> **Intended use:** driftify is designed to run on throwaway VMs. It makes significant system-wide changes and provides no cleanup mechanism. Use VM snapshots to restore prior state.

## Quick start

```bash
curl -LO https://raw.githubusercontent.com/marrusl/driftify/main/driftify.py
chmod +x driftify.py
sudo ./driftify.py          # standard profile (interactive confirm)
```

No dependencies beyond Python 3 (ships on every RHEL, CentOS Stream, and Fedora minimal install).

## Complete workflow

driftify is the fixture half of the inspectah development workflow. Apply drift, then run inspectah to inspect what changed:

```bash
# 1. Apply synthetic drift
sudo ./driftify.py --profile standard -y

# 2. Run inspectah to inspect the drifted system
sudo inspectah scan

# Or use driftify's built-in handoff:
sudo ./driftify.py --profile standard -y --run-inspectah
```

The `--run-inspectah` flag runs `inspectah scan` immediately after drift is applied, writing artifacts to `--inspectah-output` (default: `./inspectah-output`). The output includes an inspection snapshot, HTML report, and Containerfile ready for `inspectah refine` and `inspectah architect`.

## Usage

```bash
sudo ./driftify.py                          # standard profile (interactive confirm)
sudo ./driftify.py -y                       # skip confirmation prompt
sudo ./driftify.py -q                       # quiet output
sudo ./driftify.py --profile minimal        # CI-friendly, fast
sudo ./driftify.py --profile kitchen-sink   # everything
sudo ./driftify.py --profile webapp         # a typical web application server (role)
sudo ./driftify.py --skip-nonrpm            # standard minus non-RPM software
sudo ./driftify.py --dry-run                # preview without changes
sudo ./driftify.py --run-inspectah             # apply drift then run inspectah
```

Run driftify on a throwaway VM. Reverting the VM snapshot is how you get a clean host back.

## CLI reference

### Main subcommand (default)

| Flag | Description |
|------|-------------|
| `--profile PROFILE` | Ladder: `minimal`, `standard` (default), or `kitchen-sink`. Role: `webapp` |
| `--skip-SECTION` | Skip a section (e.g. `--skip-rpm`, `--skip-services`, `--skip-nonrpm`) |
| `--dry-run` | Print commands without executing them |
| `-y`, `--yes` | Skip interactive confirmation prompt |
| `-q`, `--quiet` | Show only section banners, warnings, and errors |
| `--verbose` | Reserved for future use |
| `--run-inspectah` | After applying drift, run `inspectah scan` to inspect the system |
| `--inspectah-output DIR` | Output directory for inspectah artifacts (default: `./inspectah-output`) |

#### Sections

Each `--skip-SECTION` flag controls one drift category:

`rpm` `services` `config` `network` `storage` `scheduled` `containers` `nonrpm` `kernel` `selinux` `users` `secrets`

### `topology` subcommand

Generate fleet topology fixture directories for testing `inspectah architect`.

```bash
./driftify.py topology --list                              # list available topologies
./driftify.py topology three-role-overlap /tmp/fixtures/    # generate fixture directory
./driftify.py topology hardware-split /tmp/hw-fixtures/     # another topology
```

| Argument / Flag | Description |
|-----------------|-------------|
| `topology_name` | Name of the topology (e.g., `three-role-overlap`, `hardware-split`) |
| `output_dir` | Directory to write fleet fixture subdirectories into |
| `--list` | List available topologies and exit |

## Profiles

| Profile | What it does | Time |
|---------|-------------|------|
| **minimal** | Just enough to light up every inspectah inspector with at least one finding. No heavy downloads. Good for CI. | ~1-2 min |
| **standard** | A realistic "moderately customized app server." Multiple findings per inspector, enough for a compelling demo. | ~2-4 min |
| **kitchen-sink** | Everything: dev tools, compiled binaries, complex configs, edge cases. Exercises inspectah's deep-scan paths. | ~5-10 min |

Profiles are cumulative: `standard` includes everything in `minimal`, and `kitchen-sink` includes everything in `standard`.

### Role profiles

The profiles above form a ladder of corner cases: each one plants more of what inspectah has to handle. A role profile instead sets up one typical kind of host the way an administrator would, so a plain `sudo inspectah scan` of it shows what a typical migration looks like rather than every corner case.

| Role | What it does |
|------|-------------|
| **webapp** | A typical web application server: nginx with a self-signed TLS pair in front of a gunicorn Flask app under `/opt/myapp`, a `myapp` service account from `sysusers.d`, a `deploy` login user with a narrow sudo rule, certbot's renewal timer, firewalld, sysctl and tuned settings, an SELinux boolean and file label, and two cron jobs. |

- **Not cumulative.** A role shares no steps with the ladder and does not include any ladder profile.
- **Not part of the fleet test.** `run-fleet-test.sh` runs the ladder only.
- **One profile per host.** A role run refuses a host stamped by a different profile, and a ladder run refuses a host stamped by a role. Rerunning the same role on the same host is fine and changes nothing that is already in place.
- **Targets.** RHEL 9, RHEL 10, CentOS Stream 9 and 10, and Fedora. A role refuses EL8.
- **Proved, not assumed.** Each step checks its result on the host (for example `rpm -q`, `id`, `systemctl is-enabled`, the app's `/health` route) and stops the run with the reason when a required item did not take. The summary lists every item as planted or skipped.

`webapp` assumes a fresh install with firewalld running, and two tools it does not install:

- `curl`, which the `myapp` health check calls.
- `chrony`, whose `/etc/chrony.conf` the config step edits but does not create.

The expected inspectah outcome of every `webapp` item is in [docs/coverage-detail.md](docs/coverage-detail.md#role-profiles).

## Coverage map

| Section | inspectah inspector | What driftify plants |
|---------|-----------------|---------------------|
| rpm | Package inspector | Repo setup, base + extra-repo packages, ghost packages, monitoring packages |
| services | Service inspector | Enabled/disabled/masked services, drop-in overrides, unit shadows, legacy init scripts, a masked mount unit, template instances, hand-made and `Also=` links, sockets set apart from their services or their preset, an `.upholds` link, the default target |
| config | Config inspector | Modified RPM-owned configs, unowned app configs, orphaned configs, auth/identity files, tmpfiles.d, tuned profiles, logging configs, cross-tree symlinks, legacy network configs |
| network | Network inspector | Firewalld rules, custom zones, /etc/hosts, NM profiles |
| storage | Storage inspector | NFS/CIFS fstab entries, app data dirs, unbacked /var dirs |
| scheduled | Scheduled inspector | Cron jobs, systemd timers, at jobs |
| containers | Container inspector | Quadlet units, docker-compose.yml |
| nonrpm | Non-RPM inspector | pip venvs, npm projects, Go binaries, git repos, files in /usr |
| kernel | Kernel inspector | Sysctl overrides, modules-load.d, dracut, GRUB args, performance tuning |
| platform | Platform inspector | EL8 support detection and safe wrappers |
| selinux | SELinux inspector | Booleans, audit rules, custom policy modules |
| users | User inspector | App users/groups, sudoers, SSH keys |
| secrets | Secrets inspector | Fake AWS keys, PEM blocks, DB strings, API tokens |

For per-profile breakdowns of each section, see [docs/coverage-detail.md](docs/coverage-detail.md).

## Features

- **Single file, stdlib-only Python 3** -- `curl` it onto a VM and run it. No pip, no venv, no bootstrapping.
- **Profiles** -- minimal for CI, standard for demos, kitchen-sink for stress testing.
- **Per-section skip flags** -- `--skip-SECTION` to leave individual categories untouched.
- **Dry-run mode** -- `--dry-run` prints every command without executing anything.
- **Snapshot restore** -- built for throwaway VMs; revert the VM snapshot to get a clean host back.
- **Run record** -- writes `/var/lib/driftify.stamp` with profile, OS, timestamps, and `kind` (ladder or role). An older `/etc/driftify.stamp` is removed once the new one is saved. A ladder run refuses a host that ran a role profile.
- **OS auto-detection** -- reads `/etc/os-release` to adapt for EL9, EL10, and Fedora.
- **Idempotent** -- safe to run twice without breaking the system.
- **Fake secrets** -- plants realistic-looking but obviously synthetic credentials to exercise inspectah's redaction.
- **Human-readable output** -- colored section banners with step counters. Degrades to plain text when stdout is not a TTY.
- **inspectah handoff** -- `--run-inspectah` runs `inspectah scan` immediately after drift is applied.

## Fleet testing

`run-fleet-test.sh` automates the full fleet test loop: applies all three driftify profiles in sequence, runs `inspectah scan` after each with a unique hostname, then aggregates the results into a fleet tarball. It prefers an `inspectah` binary in the current directory; otherwise it uses the one in `$PATH`.

```bash
curl -fsSL https://raw.githubusercontent.com/marrusl/driftify/main/run-fleet-test.sh -o run-fleet-test.sh
sudo bash run-fleet-test.sh
```

Since profiles are cumulative (minimal < standard < kitchen-sink), each successive tarball captures more drift. The fleet aggregation naturally stratifies: minimal items appear on 3/3 hosts, standard-only on 2/3, kitchen-sink-only on 1/3.

The output is a fleet tarball with Containerfile, HTML report (with prevalence badges), and merged snapshot -- ready to open in a browser or pass to `inspectah refine`.

Use driftify's multi-fleet topology fixtures to test `inspectah architect` layer decomposition:

```bash
./driftify.py topology three-role-overlap /tmp/fixtures/
```

Each topology generates fleet-ready tarballs containing merged inspection snapshots with controlled inter-fleet variance, designed to exercise `inspectah architect`'s base/derived layer decomposition.

## Requirements

- Python 3.6+ (present on all supported platforms)
- Root access
- Network access (for dnf repos, EPEL, pip packages, binary downloads)

### Supported platforms

| Platform | Status |
|---|---|
| RHEL 8.x / CentOS Stream 8 | Supported (EL8-specific fixtures and safe wrappers) |
| CentOS Stream 9 | Tested |
| CentOS Stream 10 | Tested |
| RHEL 9.6+ | Tested |
| RHEL 10 | Tested |
| Fedora | Tested (RPM Fusion Free instead of EPEL) |

## Running tests

```bash
make test
```

## Git hooks

```bash
git config core.hooksPath .githooks
```

Once per clone. Git only runs hooks from `.git/hooks`, which is not version
controlled, so the tracked `.githooks/` directory does nothing until
`core.hooksPath` points at it, and nothing sets that for you. Skip this and
nothing visible happens: no warning, no error, commits just go unchecked.

`.githooks/commit-msg` refuses any commit message carrying a
`Co-Authored-By:` trailer. Attribution here is a single `Assisted-by:` line.

## See also

- [inspectah](https://github.com/marrusl/inspectah) -- the inspection, refinement, and architect tool that driftify is built to exercise
- [inspectah container image](https://github.com/marrusl/inspectah/pkgs/container/inspectah) -- pre-built container for running inspectah without local setup
