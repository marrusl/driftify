#!/usr/bin/python3
"""driftify — apply synthetic drift to a fresh RHEL/CentOS Stream or Fedora system.

Companion tool to inspectah.  Runs on a clean host and applies curated system
modifications so that every inspectah inspector has something to detect.
"""

import argparse
import io
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

# ── Constants ────────────────────────────────────────────────────────────────

STAMP_PATH = Path("/var/lib/driftify.stamp")
LEGACY_STAMP_PATH = Path("/etc/driftify.stamp")

PROFILES = ("minimal", "standard", "kitchen-sink")
PROFILE_RANK = {p: i for i, p in enumerate(PROFILES)}
ROLES = ("webapp",)

SECTIONS = [
    "rpm", "services", "config", "network", "storage",
    "scheduled", "containers", "nonrpm", "kernel", "selinux",
    "users", "secrets",
]

EPEL_URLS = {
    9: "https://dl.fedoraproject.org/pub/epel/epel-release-latest-9.noarch.rpm",
    10: "https://dl.fedoraproject.org/pub/epel/epel-release-latest-10.noarch.rpm",
}

BASE_PACKAGES = {
    "minimal": [
        "httpd", "nginx", "vim-enhanced", "tmux", "jq",
        "python3-pip", "git", "wget", "curl", "bind-utils",
    ],
    "standard": [
        "rsync", "lsof", "strace", "tcpdump", "nmap-ncat",
        "bash-completion", "man-pages", "info", "tree", "unzip", "at",
        "nodejs", "policycoreutils-python-utils",
    ],
    "kitchen-sink": [
        "gcc", "make", "kernel-devel", "gdb", "valgrind",
        "cmake", "autoconf", "automake", "libtool", "pkgconfig",
        "checkpolicy",
    ],
}

EPEL_PACKAGES = {
    "minimal": ["htop", "bat"],
    "standard": ["the_silver_searcher", "fd-find"],
    "kitchen-sink": ["fzf", "ripgrep", "hyperfine"],
}

WEBAPP_PACKAGES = {
    "base": ["nginx", "postgresql", "policycoreutils-python-utils",
             "openssl", "logrotate", "rsync", "vim-enhanced", "tmux",
             "jq", "bash-completion", "tar", "git", "tuned"],
    # EPEL on RHEL; Fedora ships these in its own repos.
    "extra": ["certbot", "python3-certbot-nginx", "htop"],
}

# The sshd drop-in the webapp config step writes.  The role summary warns
# about PermitRootLogin only once this file is recorded planted.
WEBAPP_SSHD_HARDENING = "/etc/ssh/sshd_config.d/00-hardening.conf"

# The webapp TLS pair: nginx's myapp.conf names both, the TLS helper writes them.
WEBAPP_TLS_KEY = "/etc/pki/tls/private/myapp.key"
WEBAPP_TLS_CERT = "/etc/pki/tls/certs/myapp.crt"

# The static tree nginx serves and the selinux step labels.
WEBAPP_STATIC_DIR = "/srv/www/myapp/static"

# myapp's health route and how long the services step waits for it: the unit
# has no Type=, so it reads active as soon as gunicorn forks.
WEBAPP_HEALTH_URL = "http://127.0.0.1:8000/health"
# The same route through nginx's TLS server; curl takes -k for the self-signed pair.
WEBAPP_HEALTH_TLS_URL = "https://127.0.0.1/health"
WEBAPP_HEALTH_TRIES = 5
WEBAPP_HEALTH_INTERVAL = 1
# Seconds each health request may take, so a listener that accepts and never
# answers cannot hold the run.
WEBAPP_HEALTH_CONNECT_TIMEOUT = 2
WEBAPP_HEALTH_MAX_TIME = 5
# What myapp's /health returns.  The planted app and the proof share it, so
# another listener on port 8000 cannot pass for myapp.
WEBAPP_HEALTH_BODY = "myapp ok"

# The webapp venv's pins.  Each has wheels for Python 3.9 (RHEL 9), 3.12
# (RHEL 10), 3.13 and 3.14 (Fedora) on x86_64 and aarch64.
WEBAPP_PIP_PACKAGES = ["flask==3.1.3", "gunicorn==23.0.0", "psycopg[binary]==3.2.13"]
# What those pins resolve to on Python 3.9.  importlib-metadata, zipp and
# typing-extensions are needed only there and below 3.13, but install anywhere.
WEBAPP_REQUIREMENTS_FALLBACK = (
    "blinker==1.9.0\n"
    "click==8.1.8\n"
    "flask==3.1.3\n"
    "gunicorn==23.0.0\n"
    "importlib-metadata==8.7.1\n"
    "itsdangerous==2.2.0\n"
    "jinja2==3.1.6\n"
    "markupsafe==3.0.4\n"
    "packaging==26.3\n"
    "psycopg==3.2.13\n"
    "psycopg-binary==3.2.13\n"
    "typing-extensions==4.16.0\n"
    "werkzeug==3.1.9\n"
    "zipp==3.23.1\n"
)

# Marks every fake vendor credential, so a reader and a grep both see it.
FAKE_MARK = "DRIFTIFYFAKE"


def fake_vendor_tokens() -> dict:
    """Fake vendor credentials in each vendor's published form, by key name.

    Each is joined from parts at run time: GitHub's push protection can
    block a push whose source holds a format-valid token. No key name here
    is one a credential key list knows, so only the form can be what
    inspectah matches.
    """
    def body(length: int) -> str:
        return FAKE_MARK.ljust(length, "x")

    # {"alg":"HS256"} and {"sub":"fake"}, as a JWT encodes them.
    jwt_header, jwt_claims = "eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiJmYWtlIn0"
    return {
        "gitlab_pat": "-".join(["glpat", body(20)]),
        "cluster_login": "~".join(["sha256", body(43)]),
        "vault_auth": ".".join(["hvs", body(24)]),
        "aws_session_id": "".join(["ASIA", FAKE_MARK, "0000"]),
        "chat_bot": "-".join(["xoxb", "111", "222", body(24)]),
        "chat_hook": "/".join(["https://hooks.slack.com", "services",
                               "T0FAKE", "B0FAKE", body(24)]),
        "artifact_repo": "".join(["AKCp", body(69)]),
        "backup_identity": "-".join(["AGE", "SECRET", "KEY",
                                     "1" + body(58).upper()]),
        "web_session": ".".join([jwt_header, jwt_claims, body(43)]),
        "upstream_header": " ".join(["Authorization:", "Bearer", body(32)]),
    }


# Section names as the ladder's "Skipping <name> section" lines print them.
SECTION_SKIP_NAMES = {
    "rpm": "RPM", "users": "Users", "config": "Config", "network": "Network",
    "storage": "Storage", "nonrpm": "Non-RPM", "kernel": "Kernel",
    "selinux": "SELinux", "scheduled": "Scheduled", "services": "Services",
}

RPMFUSION_URL = "https://mirrors.rpmfusion.org/free/fedora/rpmfusion-free-release-{major}.noarch.rpm"

RPMFUSION_PACKAGES = {
    "minimal": ["x264", "x265"],
    "standard": ["chromaprint-tools", "unrar"],
    "kitchen-sink": ["ffmpeg"],
}

_RHEL_ONLY_PACKAGES = {
    "epel-release",
    "initscripts-rename-device",
    "initscripts-service",
    "insights-client",
    "rhc",
}

GHOST_PACKAGE = "words"

GRUB_DEFAULT_PATH = "/etc/default/grub"

# standard moves nginx's managed server block to this port and labels it
# http_port_t. It is not in the stock http_port_t set, so the label is a
# custom SELinux port label for inspectah to render as `semanage port`.
NGINX_DRIFT_PORT = 8081

# minimal's managed nginx server block listens here. 81 is in the stock
# http_port_t set, so it needs no label, and it stays clear of httpd's drifted
# Listen 8080 and nginx's own stock server on 80.
NGINX_MINIMAL_PORT = 81

# standard writes PermitRootLogin no here as well as in sshd_config. The stock
# sshd_config includes sshd_config.d/*.conf before its own directives and sshd
# keeps the first value it reads, so on a host whose installer wrote
# 01-permitrootlogin.conf the sshd_config line alone is ignored. 00- sorts
# before every stock drop-in. Mode matches the stock drop-ins (0600 on RHEL 9).
SSHD_DRIFTIFY_DROPIN = "/etc/ssh/sshd_config.d/00-driftify.conf"
SSHD_DROPIN_MODE = 0o600

# ── systemd unit-state fixtures ──────────────────────────────────────────────
SYSTEMD_ETC = "/etc/systemd/system"

# UpheldBy= in [Install], and the .upholds/ directories it fills, arrived in
# systemd 254 (NEWS, "CHANGES WITH 254"). RHEL 9's systemd 252 prints "no
# installation config" for such a unit, exits 0 and makes no link.
SYSTEMD_UPHELDBY_MIN = 254

# wg-quick@wg0 reads this file. Its private key is generated at plant time
# with `wg genkey` and kept on a re-run, so no key is committed here.
WG_CONF_PATH = "/etc/wireguard/wg0.conf"
WG_CONF_MODE = 0o600

# Packages the unit-state cases in the Services section need. Installed in
# the RPM section, one dnf call per case, so one missing package skips only
# its own case.
UNIT_CASE_PACKAGES = {
    "standard": [["cockpit"]],
    "kitchen-sink": [
        ["cups"],
        ["iscsi-initiator-utils"],
        ["libvirt-daemon-driver-network", "libvirt-daemon-log", "libvirt-daemon-lock"],
        ["wireguard-tools"],
        ["device-mapper-multipath"],
    ],
}

# ── Python environment fixtures ──────────────────────────────────────────────
# inspectah rates a venv "high confidence" only when a requirements.txt sits
# in the venv's parent directory or the venv root, and only high-confidence
# venvs render as active Containerfile COPY/RUN lines instead of a
# commented-out block. Every venv driftify wants rendered gets one.

MYAPP_DIR = "/opt/myapp"
MYAPP_VENV = f"{MYAPP_DIR}/venv"
MYAPP_PACKAGES = ["flask", "gunicorn", "requests"]
MYAPP_REQUIREMENTS_FALLBACK = (
    "flask==3.0.3\n"
    "gunicorn==22.0.0\n"
    "requests==2.32.3\n"
)

# Legacy app: --system-site-packages plus a requirements.txt. Packages are
# pure Python so the venv has no .so files, which is the no-C-extension side
# of inspectah's multi-stage build hint.
LEGACY_APP_DIR = "/opt/legacy-app"
LEGACY_APP_VENV = f"{LEGACY_APP_DIR}/venv"
LEGACY_APP_PACKAGES = ["python-dateutil", "pytz", "six"]
LEGACY_APP_REQUIREMENTS_FALLBACK = (
    "python-dateutil==2.9.0.post0\n"
    "pytz==2024.1\n"
    "six==1.16.0\n"
)

# Reporting app: lives outside inspectah's default scan roots (/opt, /srv,
# /usr/local, /var/www), so it only shows up when the scan adds
# `--scan-path /apps/reporting`. No requirements.txt — this one stays at
# medium confidence on purpose.
REPORTING_DIR = "/apps/reporting"
REPORTING_VENV = f"{REPORTING_DIR}/venv"
REPORTING_PACKAGES = ["tabulate", "humanize"]

# Matches dnf repo-metadata download progress lines, e.g.:
#   "CentOS Stream 9 - BaseOS    3.2 MB/s |  8.1 MB  00:02"
_DNF_REPO_PAT = re.compile(
    r"^(?P<repo>.+)\s+[\d.,]+\s+(?:[kMGTPE]?i?B)/s\s*\|",
    re.IGNORECASE,
)

# ── Multi-fleet topology fixtures ────────────────────────────────────────────

_SHARED_BASE_PACKAGES = [
    "bash-5.1.8-9.el9.x86_64",
    "coreutils-8.32-35.el9.x86_64",
    "glibc-2.34-83.el9.x86_64",
    "systemd-252-32.el9.x86_64",
    "openssl-libs-3.0.7-27.el9.x86_64",
    "curl-7.76.1-29.el9.x86_64",
    "rpm-4.16.1.3-27.el9.x86_64",
    "dnf-4.14.0-9.el9.x86_64",
    "python3-3.9.18-3.el9.x86_64",
    "NetworkManager-1.44.0-5.el9.x86_64",
    "firewalld-1.2.5-2.el9.noarch",
    "vim-minimal-8.2.2637-20.el9.x86_64",
    "openssh-clients-8.7p1-38.el9.x86_64",
    "openssh-server-8.7p1-38.el9.x86_64",
    "sudo-1.9.5p2-10.el9.x86_64",
    "tar-1.34-6.el9.x86_64",
    "gzip-1.12-1.el9.x86_64",
    "xz-5.2.5-8.el9.x86_64",
    "sed-4.8-9.el9.x86_64",
    "grep-3.7-3.el9.x86_64",
    "findutils-4.8.0-6.el9.x86_64",
    "procps-ng-3.3.17-13.el9.x86_64",
    "iproute-6.2.0-5.el9.x86_64",
    "util-linux-2.37.4-18.el9.x86_64",
    "dbus-1.12.20-8.el9.x86_64",
    "chrony-4.3-1.el9.x86_64",
    "audit-3.0.7-104.el9.x86_64",
    "rsyslog-8.2102.0-117.el9.x86_64",
    "polkit-0.117-11.el9.x86_64",
    "sssd-2.9.1-4.el9.x86_64",
]

FLEET_TOPOLOGIES = {
    "three-role-overlap": {
        "description": "Three fleets (web, app, db) with ~85% shared base and role-specific extras",
        "fleets": [
            {
                "name": "web",
                "hosts": ["web-prod-01", "web-prod-02", "web-prod-03", "web-prod-04"],
                "shared_packages": list(_SHARED_BASE_PACKAGES),
                "exclusive_packages": [
                    "httpd-2.4.57-5.el9.x86_64",
                    "mod_ssl-2.4.57-5.el9.x86_64",
                    "nginx-1.22.1-4.el9.x86_64",
                    "certbot-2.6.0-1.el9.noarch",
                    "varnish-7.3.0-1.el9.x86_64",
                ],
            },
            {
                "name": "app",
                "hosts": ["app-prod-01", "app-prod-02", "app-prod-03"],
                "shared_packages": list(_SHARED_BASE_PACKAGES),
                "exclusive_packages": [
                    "java-17-openjdk-headless-17.0.9.0.9-2.el9.x86_64",
                    "tomcat-9.0.62-6.el9.noarch",
                    "nodejs-18.18.2-1.el9.x86_64",
                    "redis-7.0.12-1.el9.x86_64",
                ],
            },
            {
                "name": "db",
                "hosts": ["db-prod-01", "db-prod-02", "db-prod-03"],
                "shared_packages": list(_SHARED_BASE_PACKAGES),
                "exclusive_packages": [
                    "postgresql-server-15.4-1.el9.x86_64",
                    "postgresql-contrib-15.4-1.el9.x86_64",
                    "pgaudit-1.7.0-1.el9.x86_64",
                    "barman-3.7.0-1.el9.noarch",
                ],
            },
        ],
    },
    "hardware-split": {
        "description": "Two fleets split by hardware: GPU compute nodes vs standard nodes",
        "fleets": [
            {
                "name": "gpu",
                "hosts": ["gpu-node-01", "gpu-node-02", "gpu-node-03"],
                "shared_packages": list(_SHARED_BASE_PACKAGES),
                "exclusive_packages": [
                    "nvidia-driver-535.104.05-1.el9.x86_64",
                    "cuda-toolkit-12-2-12.2.1-1.x86_64",
                    "nvidia-fabric-manager-535.104.05-1.el9.x86_64",
                    "libnccl-2.18.3-1.el9.x86_64",
                ],
            },
            {
                "name": "standard",
                "hosts": ["std-node-01", "std-node-02", "std-node-03"],
                "shared_packages": list(_SHARED_BASE_PACKAGES),
                "exclusive_packages": [
                    "tuned-2.20.0-1.el9.noarch",
                    "pcp-6.0.5-3.el9.x86_64",
                    "smartmontools-7.3-2.el9.x86_64",
                ],
            },
        ],
    },
}


def generate_fleet_topology(topology_name, output_dir):
    """Generate one .tar.gz per fleet, each containing inspection-snapshot.json.

    Each tarball is a fleet-level artifact ready for ``inspectah architect``,
    with fleet metadata (source hosts, total count) embedded in the snapshot.

    Args:
        topology_name: Key into FLEET_TOPOLOGIES.
        output_dir: Path where fleet tarballs will be written.

    Raises:
        ValueError: If topology_name is not a known topology.
    """
    if topology_name not in FLEET_TOPOLOGIES:
        raise ValueError(
            f"Unknown topology '{topology_name}'. "
            f"Available: {', '.join(sorted(FLEET_TOPOLOGIES))}"
        )

    topo = FLEET_TOPOLOGIES[topology_name]
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    for fleet in topo["fleets"]:
        all_packages = fleet["shared_packages"] + fleet["exclusive_packages"]
        packages_added = []
        for pkg_nvra in all_packages:
            # Parse NVRA: name-version-release.arch
            # Split from the right to handle names with hyphens
            parts = pkg_nvra.rsplit("-", 2)
            if len(parts) == 3:
                name, version, release_arch = parts
                release, arch = release_arch.rsplit(".", 1) if "." in release_arch else (release_arch, "x86_64")
            else:
                name = pkg_nvra
                version = "0"
                release_arch = "0.el9.x86_64"
                release, arch = release_arch.rsplit(".", 1)

            packages_added.append({
                "name": name,
                "version": version,
                "release": release,
                "arch": arch,
                "nvra": pkg_nvra,
            })

        fleet_name = fleet["name"]
        snapshot = {
            "schema_version": 10,
            "meta": {
                "hostname": fleet_name,
                "fleet": {
                    "source_hosts": fleet["hosts"],
                    "total_hosts": len(fleet["hosts"]),
                },
                "topology": topology_name,
                "generated_by": "driftify",
            },
            "os_release": {
                "id": "rhel",
                "version_id": "9.4",
                "name": "Red Hat Enterprise Linux",
            },
            "rpm": {
                "base_image": "registry.redhat.io/rhel9/rhel-bootc:9.4",
                "packages_added": packages_added,
            },
        }

        snapshot_json = json.dumps(snapshot, indent=2) + "\n"
        tarball_path = output_dir / f"{fleet_name}.tar.gz"
        with tarfile.open(tarball_path, "w:gz") as tf:
            data = snapshot_json.encode("utf-8")
            info = tarfile.TarInfo(name="inspection-snapshot.json")
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))


# ── Nerd Font icons ──────────────────────────────────────────────────────────

class _I:
    ROCKET   = "\uf135"
    SAILBOAT = "💨"
    CHECK    = "\uf058"   # check-circle
    OK       = "\uf00c"   # check
    WARN     = "\uf071"   # exclamation-triangle
    ERROR    = "\uf057"   # times-circle
    EYE      = "\uf06e"   # eye (dry-run)
    SKIP     = "\uf04e"   # forward
    PACKAGE  = "\uf187"   # archive
    COGS     = "\uf085"   # cogs
    WRENCH   = "\uf0ad"   # wrench
    GLOBE    = "\uf0ac"   # globe
    DATABASE = "\uf1c0"   # database
    CLOCK    = "\uf017"   # clock
    CUBES    = "\uf1b3"   # cubes (containers)
    PUZZLE   = "\uf12e"   # puzzle-piece
    LINUX    = "\uf17c"   # tux
    SHIELD   = "\uf132"   # shield
    USERS    = "\uf0c0"   # users
    KEY      = "\uf084"   # key
    DOWNLOAD = "\uf019"   # download
    TOGGLE   = "\uf205"   # toggle-on
    BAN      = "\uf05e"   # ban (disable)
    MASK     = "\uf070"   # eye-slash
    RECYCLE  = "\uf1b8"   # recycle (ghost)
    STAMP    = "\uf249"   # id-badge
    LINK     = "\uf0c1"   # link
    FILE     = "\uf15b"   # file
    FOLDER   = "\uf07b"   # folder

SECTION_ICONS = {
    "rpm":        _I.PACKAGE,
    "services":   _I.COGS,
    "config":     _I.WRENCH,
    "network":    _I.GLOBE,
    "storage":    _I.DATABASE,
    "scheduled":  _I.CLOCK,
    "containers": _I.CUBES,
    "nonrpm":     _I.PUZZLE,
    "kernel":     _I.LINUX,
    "selinux":    _I.SHIELD,
    "users":      _I.USERS,
    "secrets":    _I.KEY,
}

SECTION_LABELS = {
    "rpm":        "RPM / Packages",
    "services":   "Services",
    "config":     "Config Files",
    "network":    "Network",
    "storage":    "Storage",
    "scheduled":  "Scheduled Tasks",
    "containers": "Containers",
    "nonrpm":     "Non-RPM Software",
    "kernel":     "Kernel / Boot",
    "selinux":    "SELinux / Security",
    "users":      "Users / Groups",
    "secrets":    "Secrets",
}


# ── ANSI helpers ─────────────────────────────────────────────────────────────

class _C:
    BOLD   = "\033[1m"
    DIM    = "\033[2m"
    GREEN  = "\033[32m"
    YELLOW = "\033[33m"
    RED    = "\033[31m"
    CYAN   = "\033[36m"
    RESET  = "\033[0m"

# TTY check runs once at import time against the real stdout.
# Tests that redirect stdout via io.StringIO will still see ANSI codes
# in captured output — this is harmless since no test asserts on colors.
if not sys.stdout.isatty():
    _C.BOLD = _C.DIM = _C.GREEN = _C.YELLOW = _C.RED = ""
    _C.CYAN = _C.RESET = ""


def _banner(title: str) -> None:
    print(f"\n{_C.BOLD}{_C.CYAN}{'─' * 60}")
    print(f"  {title}")
    print(f"{'─' * 60}{_C.RESET}")


def _section(icon: str, title: str, step: int, total: int) -> None:
    tag = f"{_C.DIM}[{step}/{total}]{_C.RESET}"
    print(f"\n{_C.BOLD}{_C.CYAN}{'─' * 60}")
    print(f"  {icon}  {title}  {tag}")
    print(f"{'─' * 60}{_C.RESET}")


def _info(msg: str) -> None:
    print(f"  {_C.GREEN}{_I.OK}{_C.RESET}  {msg}")


def _warn(msg: str) -> None:
    print(f"  {_C.YELLOW}{_I.WARN}{_C.RESET}  {msg}")


_NGINX_QUOTED_RE = re.compile(r"\"[^\"]*\"|'[^']*'")
_NGINX_TOKEN_RE = re.compile(r"[^\s{};]+|[{};]")


def _nginx_block_close_line(lines: list, name: str):
    """Return the index of the line whose } closes the top-level `name {` block.

    Comments and quoted strings are ignored. Returns None when there is no such
    block, it is never closed, or its } shares a line with other directives, so
    the caller can refuse rather than write a config nginx will reject.
    """
    depth = 0
    words = []
    inside = False
    for idx, line in enumerate(lines):
        code = _NGINX_QUOTED_RE.sub('""', line).split("#", 1)[0]
        for token in _NGINX_TOKEN_RE.findall(code):
            if token == "{":
                if depth == 0 and words == [name]:
                    inside = True
                depth += 1
                words = []
            elif token == "}":
                depth -= 1
                words = []
                if depth < 0:
                    return None
                if depth == 0 and inside:
                    return idx if code.strip() == "}" else None
            elif token == ";":
                words = []
            else:
                words.append(token)
    return None


def _error(msg: str) -> None:
    print(f"  {_C.RED}{_I.ERROR}{_C.RESET}  {msg}", file=sys.stderr)


def _skip(msg: str) -> None:
    print(f"  {_C.DIM}{_I.SKIP}  {msg}{_C.RESET}")


def _sub(msg: str) -> None:
    """Subdued progress line — visible even in quiet mode."""
    print(f"  {_C.DIM}     ↳ {msg}{_C.RESET}")


def _dry(msg: str) -> None:
    print(f"  {_C.YELLOW}{_I.EYE}  [DRY RUN]{_C.RESET} {msg}")


# ── OS detection ─────────────────────────────────────────────────────────────

def detect_os() -> tuple:
    """Parse /etc/os-release → (os_id, os_major)."""
    info = {}
    try:
        with open("/etc/os-release") as fh:
            for line in fh:
                line = line.strip()
                if "=" in line:
                    key, _, val = line.partition("=")
                    info[key] = val.strip('"')
    except FileNotFoundError:
        _error("/etc/os-release not found — cannot detect OS")
        sys.exit(1)

    os_id = info.get("ID", "unknown")
    version_id = info.get("VERSION_ID", "0")

    try:
        os_major = int(version_id.split(".")[0])
    except (ValueError, IndexError):
        _error(f"Cannot parse VERSION_ID '{version_id}' from /etc/os-release")
        sys.exit(1)

    if os_id == "fedora":
        pass  # any recent Fedora release is fine
    elif os_id not in ("rhel", "centos") or os_major not in (8, 9, 10):
        _warn(f"Detected {os_id} {version_id} — driftify targets RHEL/CentOS Stream 8/9/10 or Fedora")

    return os_id, os_major


# ── StampFile ────────────────────────────────────────────────────────────────

class StampFile:
    """Run record written to /var/lib/driftify.stamp after a successful apply."""

    def __init__(self, path=None):
        self.path = path or STAMP_PATH
        self.data: dict = {}

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        with open(tmp, "w") as fh:
            json.dump(self.data, fh, indent=2)
            fh.write("\n")
        tmp.rename(self.path)

    def start(self, profile: str, os_id: str, os_major: int) -> None:
        self.data = {
            "started": datetime.now(timezone.utc).isoformat(),
            "finished": None,
            "profile": profile,
            "os_id": os_id,
            "os_major": os_major,
            "kind": "role" if profile in ROLES else "ladder",
        }
        self.save()

    def finish(self) -> None:
        self.data["finished"] = datetime.now(timezone.utc).isoformat()
        self.save()


def read_existing_stamp() -> tuple:
    """Return (path, kind, profile) for the stamp on this host.

    Reads STAMP_PATH, falling back to LEGACY_STAMP_PATH.  *path* is the file
    read, or None when neither exists.  *kind* is None (no stamp), "ladder",
    "role" or "unreadable".  A stamp without "kind" takes it from "profile".
    """
    path = STAMP_PATH if STAMP_PATH.exists() else LEGACY_STAMP_PATH
    if not path.exists():
        return None, None, None
    try:
        with open(path) as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return path, "unreadable", None
    if not isinstance(data, dict):
        return path, "unreadable", None
    profile = data.get("profile")
    if profile in PROFILES:
        kind = "ladder"
    elif profile in ROLES:
        kind = "role"
    else:
        return path, "unreadable", None
    if data.get("kind", kind) != kind:
        return path, "unreadable", None
    return path, kind, profile



# ── Driftify ─────────────────────────────────────────────────────────────────

class Driftify:

    _IMPLEMENTED = {
        "rpm", "services", "config", "network", "storage",
        "scheduled", "containers", "nonrpm", "kernel", "selinux",
        "users", "secrets",
    }

    def __init__(self, profile: str, dry_run: bool, skip_sections: list,
                 yes: bool = False,
                 quiet: bool = False, verbose: bool = False,
                 run_inspectah: bool = False, inspectah_output: str = "./inspectah-output"):
        self.profile = profile
        self.dry_run = dry_run
        self.skip = set(skip_sections)
        self.yes = yes
        self.quiet = quiet
        # verbose: reserved for future use when capture=True calls are added;
        # subprocess output currently passes through directly so --verbose
        # has no additional effect today.
        self.verbose = verbose
        self.run_inspectah = run_inspectah
        self.inspectah_output = inspectah_output
        self.stamp = StampFile()
        self.os_id, self.os_major = detect_os()
        # run() resets this; set here so a summary printed before run() works.
        self._t0 = time.monotonic()
        self._step = 0
        self._total = sum(
            1 for s in SECTIONS
            if s not in self.skip and s in self._IMPLEMENTED
        )
        self.is_role = profile in ROLES
        # (section, status, text) per role item: "planted" or "skipped".
        self._role_log = []
        if self.is_role:
            self._total = sum(1 for s, _step in self._role_steps() if s not in self.skip)
        self._appuser_created = True  # cleared if useradd appuser fails at runtime
        self._dbuser_created  = True  # cleared if useradd dbuser fails at runtime
        # (status, text) per unit-state case: "planted" or "skipped".
        # The summary reports these as outcomes, not as the profile's plan.
        self._unit_cases = []
        self._dnf_v5 = None  # cached by _dnf_is_v5()

    # ── helpers ───────────────────────────────────────────────────────────

    def needs_profile(self, level: str) -> bool:
        """True when the active profile includes *level*."""
        if self.is_role:
            raise RuntimeError(f"needs_profile({level!r}) called "
                               f"under role profile {self.profile!r}")
        return PROFILE_RANK[self.profile] >= PROFILE_RANK[level]

    def run_cmd(self, cmd, check=True, capture=False):
        """Execute *cmd*, or print it if --dry-run.

        With --quiet the "Running:" echo is suppressed and all subprocess
        output is captured and discarded so it doesn't reach the terminal.
        The caller can re-run without --quiet to see diagnostic detail.
        Warnings on non-zero exit and [DRY RUN] lines are never suppressed.
        """
        pretty = " ".join(str(c) for c in cmd)
        if self.dry_run:
            _dry(pretty)
            return None
        if not self.quiet:
            _info(f"Running: {pretty}")
        elif str(cmd[0]) == "dnf":
            # Show subdued progress in quiet mode so the user knows dnf is working
            if not hasattr(self, "_dnf_meta_shown"):
                self._dnf_meta_shown = True
                _sub("fetching repository metadata (may take a moment)")
            parts = [str(c) for c in cmd[1:] if not str(c).startswith("-")]
            _sub(f"dnf {' '.join(parts[:4])}{'...' if len(parts) > 4 else ''}")
        # capture=True means the caller needs stdout; quiet=True means we
        # want to suppress terminal noise — both cases use capture_output=True.
        # Exception: dnf in quiet mode — stream stdout line-by-line and surface
        # repo metadata download progress as subdued _sub() messages.
        # Merge stderr into stdout: dnf prints progress to stderr when stdout
        # is not a TTY (common under sudo). Reading only stdout misses it; a
        # full stderr pipe with no reader can also deadlock the subprocess.
        is_dnf = str(cmd[0]) == "dnf"
        try:
            if self.quiet and is_dnf and not capture:
                # Set COLUMNS to prevent dnf from truncating package names in progress output
                env = os.environ.copy()
                env["COLUMNS"] = "999"
                proc = subprocess.Popen(
                    cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                    text=True, bufsize=1, env=env,
                )
                diagnostic_lines = []
                for raw in proc.stdout:
                    line = raw.rstrip("\n")
                    match = _DNF_REPO_PAT.match(line)
                    if match:
                        repo_name = match.group("repo").rstrip()
                        _sub(f"fetching {repo_name}")
                    elif line:
                        diagnostic_lines.append(line)
                proc.wait()
                result = subprocess.CompletedProcess(cmd, proc.returncode)
                if proc.returncode != 0:
                    for line in diagnostic_lines:
                        _warn(f"  ↳ {line}")
                if check and proc.returncode != 0:
                    raise subprocess.CalledProcessError(proc.returncode, cmd)
            else:
                capture_out = capture or self.quiet
                result = subprocess.run(
                    cmd, check=check,
                    capture_output=capture_out, text=capture_out,
                )
        except FileNotFoundError:
            _warn(f"command not found: {cmd[0]}")
            result = subprocess.CompletedProcess(cmd, 127)
        if not check and result.returncode != 0:
            _warn(f"  ↳ exited {result.returncode}: {pretty}")
        return result

    def _ensure_dir(self, path: Path) -> None:
        """Create directory when needed."""
        if path.exists():
            return
        if self.dry_run:
            _dry(f"mkdir -p {path}")
            return
        path.mkdir(parents=True, exist_ok=True)
        _info(f"Created dir {path}")

    def _user_exists(self, username: str) -> bool:
        """Check if a user exists on the system (silent probe)."""
        if self.dry_run:
            return False
        return subprocess.run(
            ["id", username], capture_output=True, check=False,
        ).returncode == 0

    def _group_exists(self, groupname: str) -> bool:
        """Check if a group exists on the system (silent probe)."""
        if self.dry_run:
            return False
        return subprocess.run(
            ["getent", "group", groupname], capture_output=True, check=False,
        ).returncode == 0

    def _write_managed_text(self, path_str: str, content: str, mode: int = 0o644) -> None:
        """Write a text file idempotently.

        NOTE: reads existing content in text mode for change-detection.
        Only suitable for text files — binary paths would raise
        UnicodeDecodeError.  All files driftify manages are text.
        """
        path = Path(path_str)
        if path.exists():
            with open(path) as fh:
                if fh.read() == content:
                    if not self.quiet:
                        _info(f"No change needed: {path}")
                    return
        elif path.is_symlink():
            # The O_EXCL create below would refuse the link and abort the run.
            _warn(f"{path} is a dangling symlink, not writing through it")
            return
        if self.dry_run:
            action = "update" if path.exists() else "create"
            _dry(f"{action} file {path}")
            return
        self._ensure_dir(path.parent)
        if path.exists():
            with open(path, "w") as fh:
                fh.write(content)
        else:
            # Create at the final mode so a secret is never readable more
            # widely than *mode*, even briefly. The umask can only narrow it,
            # and the chmod below makes it exact.
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
            with os.fdopen(fd, "w") as fh:
                fh.write(content)
        os.chmod(path, mode)
        if not self.quiet:
            _info(f"Wrote {path}")

    def _set_or_append_directive(self, path_str: str, key: str, line: str) -> None:
        """Set a config directive by key or append when missing (single directive)."""
        self._apply_directives(path_str, {key: line})

    def _apply_directives(self, path_str: str,
                          directives: dict) -> None:
        """Apply multiple key→line directive replacements to a file in one pass.

        Each key is matched against live lines only; the first match is
        replaced with the supplied line.  Commented examples are left alone,
        so a key with no live line is appended.
        """
        path = Path(path_str)
        if not path.exists():
            for key in directives:
                _warn(f"{path} not found — skipping directive '{key}'")
            return

        with open(path) as fh:
            text = fh.read()
        lines = text.splitlines()
        remaining = dict(directives)

        for idx, existing in enumerate(lines):
            for key, line in list(remaining.items()):
                key_re = re.compile(
                    r"^\s*" + re.escape(key) + r"(\s|=)"
                )
                if key_re.match(existing):
                    lines[idx] = line
                    del remaining[key]
                    break

        for line in remaining.values():
            lines.append(line)

        out = "\n".join(lines) + "\n"
        self._write_managed_text(path_str, out)

    def _append_managed_block(self, path_str: str, marker: str, block: str,
                              mode: int = 0o644, create_if_missing: bool = True,
                              inside_block: str = None) -> None:
        """Append an idempotent driftify-managed block to a file.

        With *inside_block* (an nginx block name such as "http"), the block is
        inserted just before that top-level block's closing brace instead of at
        the end of the file; if that brace cannot be found, nothing is written.
        """
        path = Path(path_str)
        begin = f"# BEGIN DRIFTIFY {marker}"
        end = f"# END DRIFTIFY {marker}"
        wrapped = f"{begin}\n{block.rstrip()}\n{end}\n"

        if path.exists():
            with open(path) as fh:
                current = fh.read()
        else:
            if not create_if_missing:
                _warn(f"{path} not found — skipping block '{marker}'")
                return
            current = ""

        if begin in current:
            _info(f"Block already present in {path}: {marker}")
            return

        if inside_block:
            lines = current.splitlines(keepends=True)
            close = _nginx_block_close_line(lines, inside_block)
            if close is None:
                _warn(f"{path}: no top-level '{inside_block} {{ }}' block with its "
                      f"closing brace on its own line, skipping block '{marker}'")
                return
            text = "".join(lines[:close]) + wrapped + "".join(lines[close:])
            self._write_managed_text(path_str, text, mode=mode)
            return

        prefix = current
        if prefix and not prefix.endswith("\n"):
            prefix += "\n"
        if prefix and not prefix.endswith("\n\n"):
            prefix += "\n"

        self._write_managed_text(path_str, prefix + wrapped, mode=mode)

    def _check_command(self, cmd: str) -> bool:
        """Return True if *cmd* is available on PATH; warn and return False otherwise."""
        import shutil
        if shutil.which(cmd):
            return True
        _warn(f"{cmd} not found — skipping (install the required package if needed)")
        return False

    def _ensure_symlink(self, link_str: str, target: str) -> None:
        """Create *link_str* -> *target*, leaving an existing link alone."""
        link = Path(link_str)
        if link.is_symlink():
            if not self.quiet:
                _info(f"No change needed: {link}")
            return
        if self.dry_run:
            _dry(f"ln -s {target} {link}")
            return
        self._ensure_dir(link.parent)
        link.symlink_to(target)
        _info(f"Linked {link} -> {target}")

    def _write_if_absent(self, path_str: str, make_content, mode: int = 0o644) -> bool:
        """Write make_content() to *path_str* only when the file does not exist.

        Returns False when nothing was written: make_content() returned None,
        or the write was skipped with a warning (a dangling symlink, say).
        """
        if Path(path_str).exists():
            if not self.quiet:
                _info(f"Keeping existing {path_str}")
            return True
        content = make_content()
        if content is None:
            return False
        self._write_managed_text(path_str, content, mode=mode)
        return Path(path_str).exists()

    # ── systemd queries (read-only, never run in --dry-run) ───────────────

    def _systemctl_query(self, args: list):
        """Return the stdout of a read-only systemctl query, or None."""
        try:
            r = subprocess.run(["systemctl"] + args,
                               capture_output=True, text=True, check=False)
        except FileNotFoundError:
            return None
        return r.stdout

    def _unit_file_state(self, unit: str):
        """Return (state, preset) from list-unit-files, or None if absent.

        preset is None where systemd prints no preset column (EL8's 239).
        """
        out = self._systemctl_query(
            ["list-unit-files", "--no-pager", "--no-legend", unit])
        for line in (out or "").splitlines():
            fields = line.split()
            if len(fields) >= 2 and fields[0] == unit:
                return fields[1], (fields[2] if len(fields) > 2 else None)
        return None

    def _is_enabled(self, unit: str):
        out = self._systemctl_query(["is-enabled", unit])
        lines = (out or "").split()
        return lines[0] if lines else None

    def _systemd_version(self):
        m = re.match(r"systemd (\d+)", self._systemctl_query(["--version"]) or "")
        return int(m.group(1)) if m else None

    # ── unit-state case bookkeeping ───────────────────────────────────────

    def _unit_skip(self, text: str, action: str = "skipping") -> None:
        _warn(f"{text}, {action}")
        self._unit_cases.append(("skipped", text))

    def _units_present(self, label: str, units: list, hint: str) -> bool:
        """True when every unit file exists (always True in --dry-run)."""
        if self.dry_run:
            return True
        for unit in units:
            if self._unit_file_state(unit) is None:
                self._unit_skip(f"{label}: {unit} not found ({hint})")
                return False
        return True

    def _apply_unit_state(self, label: str, cmds: list, expect: list,
                          planted: list) -> None:
        """Run *cmds*, confirm each (unit, state) in *expect*, record *planted*.

        A case whose state did not take is recorded as skipped, so the
        summary never claims it.
        """
        for cmd in cmds:
            self.run_cmd(cmd, check=False)
        if not self.dry_run:
            for unit, want in expect:
                got = self._is_enabled(unit)
                if got != want:
                    self._unit_skip(f"{label}: {unit} is {got or 'unknown'} "
                                    f"after the change, expected {want}", "not counted")
                    return
        self._unit_cases.extend(("planted", text) for text in planted)

    # ── confirmation ──────────────────────────────────────────────────────

    def _run_description(self) -> list:
        """Return bullet-point lines describing what this run will do.

        NOTE: this method is a prose mirror of the drift_* methods.
        When adding or changing what a section does at a given profile
        level, update this method AND _print_summary() to match.
        """
        if self.is_role:
            return self._role_plan_lines()
        lines = []
        active = [s for s in SECTIONS
                  if s in self._IMPLEMENTED and s not in self.skip]

        if "rpm" in active:
            _base, _extra, total = self._rpm_package_counts()
            repo_label = "RPM Fusion" if self._is_fedora() else "EPEL"
            tiers = " + standard" if self.needs_profile("standard") else ""
            ghost = ", ghost entry" if self.needs_profile("standard") else ""
            dnf_extra = ""
            if self.needs_profile("kitchen-sink"):
                dnf_extra = (
                    ", postgresql:15 module stream, curl version lock"
                    ", glibc.i686, duplicate package"
                )
            lines.append(
                f"Install ~{total} packages "
                f"({repo_label} + base{tiers}{ghost}{dnf_extra})"
            )

        if "services" in active:
            svcs = "Enable httpd, nginx; disable kdump; mask kdump.service"
            if self.needs_profile("standard"):
                svcs += (
                    "; tuned\u2192throughput-performance"
                    "; mask bluetooth (if present)"
                    "; drop-in overrides for httpd (override.conf, limits.conf=8192)"
                    "; driftify-backup timer/service pair"
                    "; node_exporter service"
                    "; legacy SysVinit script"
                    "; systemd unit shadow for sshd"
                )
            if self.needs_profile("kitchen-sink"):
                svcs += (
                    ", nginx; limits.conf overwritten (LimitNOFILE=65535, LimitNPROC=4096)"
                    "; xinetd service"
                )
            svcs += "; mask tmp.mount; enable getty@tty2.service"
            if self.needs_profile("standard"):
                svcs += (
                    "; local static unit with a hand-made wants link"
                    "; local Also= pair enabled"
                    "; cockpit.socket set against its preset"
                )
            if self.needs_profile("kitchen-sink"):
                svcs += (
                    "; cups.service on, cups.socket off"
                    "; iscsid.service on, iscsid.socket off"
                    "; virtnetworkd.service on, its sockets off"
                    "; wg-quick@wg0 enabled"
                    "; multipathd.socket enabled (where it has [Install])"
                    f"; local UpheldBy= unit (systemd {SYSTEMD_UPHELDBY_MIN}+)"
                    "; default target graphical.target"
                )
            lines.append(svcs)

        if "config" in active:
            cfgs = "Locale\u2192en_GB.UTF-8, tz\u2192America/Chicago"
            cfgs += "; modify RPM-owned configs (httpd, nginx"
            if self.needs_profile("standard"):
                cfgs += (
                    f", nginx listen\u2192{NGINX_DRIFT_PORT} + http_port_t label"
                    ", sshd PermitRootLogin, chrony; create /etc/myapp/database.conf"
                    "; nsswitch +sss, SSSD/Kerberos, alternatives python3"
                    "; IPA certs, keytabs, SSSD cache"
                    "; PAM faillock, custom PAM drop-in, authselect"
                    "; tmpfiles.d entries (appone, cleanup)"
                    "; rsyslog forwarding, journald config"
                    "; custom tuned profile, hugepages/THP sysctl"
                    "; cross-tree symlinks /etc\u2192/var, /opt\u2192/usr"
                )
            if self.needs_profile("kitchen-sink"):
                cfgs += (
                    "; sshd cipher/MAC/kex overrides"
                    "; chrony corp NTP servers; httpd MaxRequestWorkers 512"
                    "; database.conf overwritten; limits, auditd"
                    "; nsswitch +winbind, AD/winbind smb.conf, LDAP cert"
                    "; AIDE config, logrotate config, audit rules"
                    "; tmpfiles.d age-based cleanup"
                    "; nested symlink chains"
                    "; xinetd config, anacrontab entries, cron.allow"
                )
            cfgs += ") + drop /etc/myapp/ configs"
            lines.append(cfgs)
            if self.needs_profile("standard"):
                lines.append(
                    f"{_I.WARN}  PermitRootLogin \u2192 no in sshd_config and in an early "
                    f"drop-in, {SSHD_DRIFTIFY_DROPIN}, so sshd enforces it "
                    "from its next restart or reboot"
                )

        if "network" in active:
            fw = "http, https, 8080/tcp"
            if self.needs_profile("standard"):
                fw += f", {NGINX_DRIFT_PORT}/tcp"
            net = f"Add firewall rules ({fw}), /etc/hosts entries"
            if self.needs_profile("standard"):
                net += ", NM profile, proxy, ifcfg-eth1"
            if self.needs_profile("kitchen-sink"):
                net += ", static route, direct.xml"
            lines.append(net)

        if "storage" in active:
            sto = "Create /var/lib/myapp/, /var/log/myapp/ dirs"
            if self.needs_profile("standard"):
                sto += "; add NFS/CIFS entries to /etc/fstab"
                sto += "; /var/lib/myapp backed by StateDirectory= in myapp.service"
            if self.needs_profile("kitchen-sink"):
                sto += "; multipath.conf block, LVM thin profile"
            lines.append(sto)

        if "scheduled" in active:
            sch = "Create cron jobs (/etc/cron.d, /etc/cron.daily)"
            if self.needs_profile("standard"):
                sch += ", /etc/crontab entry, systemd timer pair, at job, per-user crontab"
            if self.needs_profile("kitchen-sink"):
                sch += ", anacrontab entries, cron.allow"
            lines.append(sch)

        if "nonrpm" in active:
            nrpm = "Create Python venv (/opt/myapp/venv) with flask/gunicorn/requests"
            nrpm += " + requirements.txt"
            nrpm += f", venv outside the default scan roots ({REPORTING_VENV})"
            nrpm += ", download yq Go binary (/usr/local/bin/driftify-probe)"
            if self.needs_profile("standard"):
                nrpm += ", npm project (/opt/webapp/), git repo (/opt/tools/some-tool/)"
                nrpm += f", legacy-app venv ({LEGACY_APP_VENV}, --system-site-packages)"
                nrpm += ", deploy.sh script"
                nrpm += ", files in /usr (/usr/bin/custom-tool, /usr/lib/systemd/system/myapp.service, /usr/share/myapp/)"
            if self.needs_profile("kitchen-sink"):
                nrpm += ", ruby + gems (bundler, sinatra), mystery binary (stripped)"
                nrpm += ", more /usr files (/usr/sbin/custom-daemon, /usr/lib64/libcustom.so, /usr/libexec/myapp-helper)"
            lines.append(nrpm)

        if "containers" in active:
            ctr = "Drop webapp.container quadlet in /etc/containers/systemd/"
            if self.needs_profile("standard"):
                ctr += ", redis.container, myapp.network, docker-compose.yml"
            if self.needs_profile("kitchen-sink"):
                ctr += ", user-level quadlet (~appuser)"
            lines.append(ctr)

        if "kernel" in active:
            ker = "Apply 6 sysctl overrides (/etc/sysctl.d/99-driftify.conf)"
            if self.needs_profile("standard"):
                ker += ", load br_netfilter, modprobe.d options, dracut config, grub audit=1"
                ker += ", hugepages sysctl, THP disable (live+GRUB+sysctl)"
            if self.needs_profile("kitchen-sink"):
                ker += " + panic=60, CPU isolation GRUB args, IRQ affinity, NUMA sysctl"
            lines.append(ker)

        if "selinux" in active:
            sel = "Set httpd_can_network_connect=on"
            if self.needs_profile("standard"):
                sel += (
                    ", httpd_can_network_relay=on"
                    ", fcontext httpd_sys_content_t on /srv/www"
                    ", custom audit rules, file-watch audit rules"
                )
            if self.needs_profile("kitchen-sink"):
                sel += ", install custom SELinux module"
            lines.append(sel)

        if "users" in active:
            usr = "Create appuser (UID 1001) + appgroup (GID 1001)"
            if self.needs_profile("standard"):
                usr += ", dbuser (UID 1002), shared developers group, sudoers rule, SSH key"
            if self.needs_profile("kitchen-sink"):
                usr += ", subuid/subgid maps"
            lines.append(usr)

        if "secrets" in active:
            sec = "Plant fake credentials in /etc/myapp/ (AWS, PEM"
            if self.needs_profile("standard"):
                sec += ", GitHub token, other vendor tokens, Redis URL"
            if self.needs_profile("kitchen-sink"):
                sec += ", MongoDB URL, .env"
            sec += ")"
            lines.append(sec)

        return lines

    def _confirm(self) -> None:
        """Print a description of what will happen and ask for confirmation.

        Exits immediately if the user declines.  Skipped when --yes or
        --dry-run are active.
        """
        if self.yes or self.dry_run:
            return

        print()
        print(f"  {_C.BOLD}About to apply {self.profile} profile drift "
              f"on {self.os_id} {self.os_major}:{_C.RESET}")
        for line in self._run_description():
            print(f"    • {line}")
        print()

        print()
        try:
            answer = input("  Proceed? [y/N] ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            print()
            _info("Aborted.")
            sys.exit(0)

        if answer != "y":
            _info("Aborted.")
            sys.exit(0)

        print()

    # ── apply entry point ─────────────────────────────────────────────────

    def _next_step(self, section_name: str) -> None:
        """Print a section banner with icon and step counter."""
        self._step += 1
        _section(
            SECTION_ICONS[section_name],
            SECTION_LABELS[section_name],
            self._step, self._total,
        )

    def _run_start(self) -> None:
        """Check the existing stamp, confirm, save the new stamp, drop the legacy one.

        A refusal exits 1 before anything is written, in a dry run too.  The
        legacy stamp is removed only after its replacement is saved.
        """
        path, kind, recorded = read_existing_stamp()
        if kind == "unreadable" and self.is_role:
            _error(f"cannot read the driftify stamp at {path}; "
                   f"revert the VM snapshot before running {self.profile}")
            sys.exit(1)
        if kind in ("ladder", "role") and (self.is_role or kind == "role") \
                and recorded != self.profile:
            _error(f"this host already ran driftify --profile {recorded}; "
                   f"revert the VM snapshot before running {self.profile}")
            sys.exit(1)
        if path is not None:
            _warn(f"Existing stamp file at {path} will be overwritten")

        self._confirm()

        if not self.dry_run:
            self.stamp.start(self.profile, self.os_id, self.os_major)

        if LEGACY_STAMP_PATH.exists():
            if self.dry_run:
                _dry(f"remove legacy stamp {LEGACY_STAMP_PATH}")
            else:
                LEGACY_STAMP_PATH.unlink()
                _info(f"Removed legacy stamp {LEGACY_STAMP_PATH}")

    def run(self) -> None:
        self._t0 = time.monotonic()

        _banner(f"{_I.SAILBOAT}  driftify — {self.profile} profile on "
                f"{self.os_id} {self.os_major}")

        if self.is_role and self.is_el8:
            _error("webapp supports RHEL 9, RHEL 10, CentOS Stream 9 and 10, and Fedora")
            sys.exit(1)

        self._run_start()

        if self.is_role:
            self._run_role()
        else:
            self.drift_rpm()
            self.drift_services()
            self.drift_config()
            self.drift_network()
            self.drift_storage()
            self.drift_users()
            # WARNING: drift_scheduled(), drift_containers(), and drift_secrets()
            # must all run after drift_users().  drift_scheduled() writes crontabs
            # owned by appuser; drift_containers() chowns files under /home/appuser/;
            # drift_secrets() writes into /home/appuser/.  Reordering breaks silently.
            self.drift_scheduled()
            self.drift_containers()
            self.drift_kernel()
            self.drift_selinux()
            self.drift_nonrpm()
            self.drift_secrets()

        if not self.dry_run:
            self.stamp.finish()

        self._print_summary()

        if self.run_inspectah:
            self._launch_inspectah()

    # ── RPM / Packages ────────────────────────────────────────────────────

    def _is_fedora(self) -> bool:
        return self.os_id == "fedora"

    @property
    def is_el8(self) -> bool:
        return self.os_id in ("rhel", "centos") and self.os_major == 8

    # First line of `dnf --version`: "dnf5 version 5.4.8.0" on Fedora 45,
    # a bare "4.20.0" on RHEL 10 and "4.14.0" on RHEL 9.
    _DNF5_VERSION_PREFIX = "dnf5"

    def _dnf_is_v5(self) -> bool:
        """True when the host's dnf is dnf5, read once from `dnf --version`."""
        if self._dnf_v5 is None:
            try:
                result = subprocess.run(["dnf", "--version"], capture_output=True,
                                        text=True, check=False)
            except FileNotFoundError:
                self._dnf_v5 = False
            else:
                lines = result.stdout.splitlines()
                self._dnf_v5 = bool(lines) and lines[0].startswith(self._DNF5_VERSION_PREFIX)
        return self._dnf_v5

    def _try_install(self, packages: list, label: str = "") -> bool:
        """Install packages if available, skip gracefully if not."""
        if self.dry_run:
            _dry(f"dnf install -y {' '.join(packages)}")
            return True
        # dnf 4 (RHEL 8, 9, 10) skips unmatched names under --skip-broken;
        # dnf5 (Fedora 41 and later) needs --skip-unavailable as well.
        flags = ["--skip-broken"]
        if self._dnf_is_v5():
            flags.append("--skip-unavailable")
        result = self.run_cmd(
            ["dnf", "install", "-y"] + flags + packages,
            check=False,
        )
        if result is not None and result.returncode != 0:
            _warn(f"Some packages unavailable{f' ({label})' if label else ''} — skipping")
            return False
        return True

    def _el8_safe_tmpfiles(self, directive: str) -> str:
        """On EL8 (systemd 239), replace unsupported tmpfiles.d directives.

        - 'D' (create-or-cleanup) → 'd' (create only) on EL8
        - Age-based cleanup (e.g. '30d') → '-' (no cleanup) on EL8
        """
        if not self.is_el8:
            return directive
        # Replace 'D' type with 'd' — systemd 239 supports 'd' but 'D'
        # cleanup behavior may differ
        if directive.startswith("D "):
            directive = "d" + directive[1:]
        return directive

    def _rpm_package_counts(self) -> tuple:
        """Return (base, extra_repo, total) package counts for the active profile.

        On RHEL/CentOS, extra_repo is the EPEL package count.
        On Fedora, extra_repo is the RPM Fusion count (EPEL packages are
        folded into base, RHEL-only packages are subtracted).
        """
        active_levels = [lvl for lvl in PROFILES if self.needs_profile(lvl)]
        if self._is_fedora():
            base = sum(
                len([p for p in BASE_PACKAGES.get(lvl, [])
                     if p not in _RHEL_ONLY_PACKAGES])
                + len(EPEL_PACKAGES.get(lvl, []))
                for lvl in active_levels
            )
            extra = sum(
                len(RPMFUSION_PACKAGES.get(lvl, []))
                for lvl in active_levels
            )
        else:
            base = sum(len(BASE_PACKAGES.get(lvl, [])) for lvl in active_levels)
            extra = sum(len(EPEL_PACKAGES.get(lvl, [])) for lvl in active_levels)
        return base, extra, base + extra

    def drift_rpm(self) -> None:
        if "rpm" in self.skip:
            _skip("Skipping RPM section (--skip-rpm)")
            return

        self._next_step("rpm")

        if self._is_fedora():
            rpmfusion_url = RPMFUSION_URL.format(major=self.os_major)
            _info(f"{_I.GLOBE}  Enabling RPM Fusion Free for Fedora {self.os_major}")
            self.run_cmd(["dnf", "install", "-y", rpmfusion_url], check=False)
        else:
            epel_url = EPEL_URLS.get(self.os_major)
            if epel_url:
                _info(f"{_I.GLOBE}  Enabling EPEL for EL{self.os_major}")
                self.run_cmd(["dnf", "install", "-y", epel_url], check=False)
            else:
                _warn(f"No EPEL URL for EL{self.os_major} — skipping EPEL")

        # Base-repo packages, cumulative across profile levels.
        # On Fedora the EPEL package list is folded in (they ship in the
        # default repos) and RHEL-only packages are filtered out.
        for level in PROFILES:
            if not self.needs_profile(level):
                break
            pkgs = list(BASE_PACKAGES.get(level, []))
            if self._is_fedora():
                pkgs = [p for p in pkgs if p not in _RHEL_ONLY_PACKAGES]
                pkgs += EPEL_PACKAGES.get(level, [])
            if pkgs:
                _info(f"{_I.DOWNLOAD}  Installing base packages ({level}): "
                      f"{', '.join(pkgs)}")
                self.run_cmd(
                    ["dnf", "install", "-y", "--setopt=strict=0"] + pkgs,
                    check=False,
                )

        if self._is_fedora():
            # RPM Fusion packages, cumulative
            for level in PROFILES:
                if not self.needs_profile(level):
                    break
                pkgs = RPMFUSION_PACKAGES.get(level, [])
                if pkgs:
                    _info(f"{_I.DOWNLOAD}  Installing RPM Fusion packages ({level}): "
                          f"{', '.join(pkgs)}")
                    self.run_cmd(
                        ["dnf", "install", "-y", "--setopt=strict=0"] + pkgs,
                        check=False,
                    )
        else:
            # EPEL packages, cumulative
            for level in PROFILES:
                if not self.needs_profile(level):
                    break
                pkgs = EPEL_PACKAGES.get(level, [])
                if pkgs:
                    _info(f"{_I.DOWNLOAD}  Installing EPEL packages ({level}): "
                          f"{', '.join(pkgs)}")
                    self.run_cmd(
                        ["dnf", "install", "-y", "--setopt=strict=0"] + pkgs,
                        check=False,
                    )

        # Ghost package: install, drop orphaned config, remove (standard+)
        # This creates a dnf history entry AND an unowned /etc config file,
        # both of which inspectah's RPM inspector is expected to detect.
        if self.needs_profile("standard"):
            _info(f"{_I.RECYCLE}  Ghost package: install + orphaned config "
                  f"+ remove '{GHOST_PACKAGE}'")
            self.run_cmd(["dnf", "install", "-y", GHOST_PACKAGE], check=False)
            self._write_managed_text(
                "/etc/words.conf",
                "# Simulated orphaned config — driftify synthetic fixture\n"
                "# This file is left behind after 'words' is removed,\n"
                "# exercising inspectah unowned-file and dnf-ghost detection.\n"
                "dictionary = /usr/share/dict/words\n"
                "max_suggestions = 10\n",
            )
            self.run_cmd(["dnf", "remove", "-y", GHOST_PACKAGE], check=False)

            self._try_install(
                ["golang-github-prometheus-node_exporter"],
                label="node_exporter",
            )

        # Packages behind the Services section's unit-state cases
        for level in PROFILES:
            if not self.needs_profile(level):
                break
            for pkgs in UNIT_CASE_PACKAGES.get(level, []):
                self._try_install(pkgs, label=pkgs[0])

        # DNF module streams and version locks (kitchen-sink)
        # Exercises inspectah's detection of enabled module streams and version locks
        if self.needs_profile("kitchen-sink"):
            self._try_install(["aide"], label="AIDE")

            # Check if dnf module streams are available before enabling
            if self.dry_run:
                _info(f"{_I.PUZZLE}  Enabling DNF module stream: postgresql:15")
                self.run_cmd(["dnf", "module", "enable", "-y", "postgresql:15"], check=False)
            else:
                mod_check = subprocess.run(
                    ["dnf", "module", "list", "postgresql"],
                    capture_output=True, text=True, check=False,
                )
                if mod_check.returncode == 0 and "postgresql" in mod_check.stdout:
                    _info(f"{_I.PUZZLE}  Enabling DNF module stream: postgresql:15")
                    self.run_cmd(["dnf", "module", "enable", "-y", "postgresql:15"], check=False)
                else:
                    _sub("dnf module streams not available — skipping postgresql:15")

            _info(f"{_I.PACKAGE}  Installing DNF version lock plugin")
            self.run_cmd(["dnf", "install", "-y", "dnf-plugin-versionlock"], check=False)

            _info(f"{_I.PACKAGE}  Adding version lock for curl")
            self.run_cmd(["dnf", "versionlock", "add", "curl"], check=False)

            # Mixed 32/64-bit and duplicate package scenarios
            self._install_mixed_arch()
            self._install_duplicate_package()

    # ── Services ──────────────────────────────────────────────────────────

    def drift_services(self) -> None:
        if "services" in self.skip:
            _skip("Skipping Services section (--skip-services)")
            return

        self._next_step("services")

        # Enable non-default services (minimal)
        for svc in ("httpd", "nginx"):
            _info(f"{_I.TOGGLE}  Enabling {svc}")
            self.run_cmd(["systemctl", "enable", svc], check=False)

        # Disable kdump if it exists (not present on Fedora or minimal installs)
        _KDUMP_UNIT_PATHS = [
            Path("/usr/lib/systemd/system/kdump.service"),
            Path("/lib/systemd/system/kdump.service"),
        ]
        if self.dry_run:
            kdump_exists = any(p.exists() for p in _KDUMP_UNIT_PATHS)
        else:
            r = subprocess.run(
                ["systemctl", "cat", "kdump"],
                capture_output=True, text=True,
            )
            kdump_exists = r.returncode == 0

        if kdump_exists:
            _info(f"{_I.BAN}  Disabling kdump")
            self.run_cmd(["systemctl", "disable", "kdump"], check=False)
        else:
            _warn("kdump unit not found — skipping disable")

        mask_path = Path("/etc/systemd/system/kdump.service")
        if not mask_path.exists():
            if self.dry_run:
                _dry(f"ln -s /dev/null {mask_path}")
            else:
                self._ensure_dir(mask_path.parent)
                mask_path.symlink_to("/dev/null")
                _info(f"{_I.MASK}  Masked kdump.service")

        # Tuned performance profile (standard+)
        if self.needs_profile("standard"):
            self._set_tuned_profile()

        # Mask bluetooth if it exists (standard+)
        if self.needs_profile("standard"):
            _BT_UNIT_PATHS = [
                Path("/usr/lib/systemd/system/bluetooth.service"),
                Path("/lib/systemd/system/bluetooth.service"),
            ]
            if self.dry_run:
                bt_exists = any(p.exists() for p in _BT_UNIT_PATHS)
            else:
                r = subprocess.run(
                    ["systemctl", "cat", "bluetooth"],
                    capture_output=True, text=True,
                )
                bt_exists = r.returncode == 0

            if bt_exists:
                _info(f"{_I.MASK}  Masking bluetooth")
                self.run_cmd(["systemctl", "mask", "bluetooth"], check=False)
            else:
                _warn("bluetooth unit not found — skipping mask")

            # SysVinit legacy script
            _info(f"{_I.WARN}  Planting SysVinit legacy script")
            self._ensure_dir(Path("/etc/init.d"))
            self._write_managed_text(
                "/etc/init.d/legacy-app",
                "#!/bin/bash\n"
                "# chkconfig: 2345 95 05\n"
                "# description: Legacy application — driftify fixture\n"
                "### BEGIN INIT INFO\n"
                "# Provides:          legacy-app\n"
                "# Required-Start:    $network $syslog\n"
                "# Required-Stop:     $network $syslog\n"
                "# Default-Start:     2 3 4 5\n"
                "# Default-Stop:      0 1 6\n"
                "# Short-Description: Legacy app service\n"
                "### END INIT INFO\n\n"
                "case \"$1\" in\n"
                "  start)   echo 'Starting legacy-app' ;;\n"
                "  stop)    echo 'Stopping legacy-app' ;;\n"
                "  restart) echo 'Restarting legacy-app' ;;\n"
                "  *)       echo 'Usage: $0 {start|stop|restart}' ;;\n"
                "esac\n",
            )
            if not self.dry_run:
                os.chmod("/etc/init.d/legacy-app", 0o755)

            # Drop-in override for httpd: increased startup timeout and file
            # descriptor limit, representative of a high-traffic deployment.
            _info(f"{_I.WRENCH}  Writing httpd.service.d/override.conf drop-in")
            self._ensure_dir(Path("/etc/systemd/system/httpd.service.d"))
            self._write_managed_text(
                "/etc/systemd/system/httpd.service.d/override.conf",
                "[Service]\n"
                "TimeoutStartSec=600\n"
                "LimitNOFILE=65535\n",
            )

            _info(f"{_I.TOGGLE}  Enabling node_exporter")
            self.run_cmd(
                ["systemctl", "enable", "node_exporter"],
                check=False,
            )

            # limits.conf drop-in: establishes a baseline fd limit that
            # kitchen-sink will overwrite, creating a cross-profile variant.
            _info(f"{_I.WRENCH}  Writing httpd.service.d/limits.conf drop-in")
            self._write_managed_text(
                "/etc/systemd/system/httpd.service.d/limits.conf",
                "[Service]\nLimitNOFILE=8192\n",
            )
            _info(f"{_I.CLOCK}  Writing driftify-backup timer/service pair")
            self._write_managed_text(
                "/etc/systemd/system/driftify-backup.timer",
                "[Unit]\n"
                "Description=Daily backup job\n\n"
                "[Timer]\n"
                "OnCalendar=*-*-* 03:00:00\n"
                "Persistent=true\n\n"
                "[Install]\n"
                "WantedBy=timers.target\n",
            )
            self._write_managed_text(
                "/etc/systemd/system/driftify-backup.service",
                "[Unit]\n"
                "Description=Run backup script\n\n"
                "[Service]\n"
                "Type=oneshot\n"
                "ExecStart=/usr/local/bin/backup.sh\n",
            )

            # Full unit shadow (contrasts with existing drop-in pattern)
            _info(f"{_I.TOGGLE}  Creating full sshd.service shadow")
            if not self.dry_run:
                result = self.run_cmd(
                    ["cat", "/usr/lib/systemd/system/sshd.service"],
                    check=False, capture=True,
                )
                if result is not None and result.returncode == 0:
                    unit_content = result.stdout
                    modified = unit_content.replace(
                        "ExecStart=/usr/sbin/sshd",
                        "ExecStart=/usr/sbin/sshd -o LogLevel=VERBOSE",
                    )
                    if modified != unit_content:
                        self._write_managed_text(
                            "/etc/systemd/system/sshd.service",
                            modified,
                        )
                        _sub("Full shadow: /etc/systemd/system/sshd.service")
                    else:
                        self._write_managed_text(
                            "/etc/systemd/system/sshd.service",
                            "[Unit]\n"
                            "Description=OpenSSH server daemon (driftify shadow)\n"
                            "After=network.target\n\n"
                            "[Service]\n"
                            "Type=notify\n"
                            "ExecStart=/usr/sbin/sshd -D -o LogLevel=VERBOSE\n"
                            "ExecReload=/bin/kill -HUP $MAINPID\n"
                            "Restart=on-failure\n\n"
                            "[Install]\n"
                            "WantedBy=multi-user.target\n",
                        )
                        _sub("Full shadow (fallback): /etc/systemd/system/sshd.service")
                else:
                    _warn("Shipped sshd.service not found — skipping full shadow")
            else:
                _dry("Write full unit shadow to /etc/systemd/system/sshd.service")

            if not self.dry_run:
                self.run_cmd(["systemctl", "daemon-reload"], check=False)

        if self.needs_profile("kitchen-sink"):
            # Drop-in override for nginx: higher fd limit and a post-start
            # deploy notification hook.
            _info(f"{_I.WRENCH}  Writing nginx.service.d/override.conf drop-in")
            self._ensure_dir(Path("/etc/systemd/system/nginx.service.d"))
            self._write_managed_text(
                "/etc/systemd/system/nginx.service.d/override.conf",
                "[Service]\n"
                "LimitNOFILE=131072\n"
                "ExecStartPost=/usr/local/bin/notify-deploy.sh\n",
            )

            # Overwrite standard's limits.conf with higher limits — this is
            # the cross-profile collision that lets inspectah detect 2 variants
            # for httpd.service.d/limits.conf in fleet aggregation.
            self._ensure_dir(Path("/etc/systemd/system/httpd.service.d"))
            _info(f"{_I.WRENCH}  Overwriting httpd.service.d/limits.conf drop-in (kitchen-sink)")
            self._write_managed_text(
                "/etc/systemd/system/httpd.service.d/limits.conf",
                "[Service]\nLimitNOFILE=65535\nLimitNPROC=4096\n",
            )

        self._drift_unit_states()

    def _drift_unit_states(self) -> None:
        """Unit state beyond .service enablement: a storage mask, template
        instances, hand-made links, Also= closures, sockets set against their
        preset, an .upholds link and the default target.

        Profiles are cumulative and the fleet test runs them in sequence on
        one host, so every case sets a fixed end state: a re-run, or a higher
        profile on the same host, leaves it as it was. enable and disable
        follow Also=, so each "service on, socket off" pair runs its enable
        before its disable, at the same profile level. No case uses --now.
        """
        self._plant_unit_states()
        # standard and up write local unit files and a hand-made link that no
        # systemctl call created. Reload once, after the last of them, so the
        # manager loads what is on disk whichever cases ran or were skipped.
        if self.needs_profile("standard") and not self.dry_run:
            self.run_cmd(["systemctl", "daemon-reload"], check=False)

    def _plant_unit_states(self) -> None:
        E = SYSTEMD_ETC

        # ── minimal ──
        if self._units_present("tmp.mount mask", ["tmp.mount"], "no vendor unit"):
            _info(f"{_I.MASK}  Masking tmp.mount")
            self._apply_unit_state(
                "tmp.mount mask",
                [["systemctl", "mask", "tmp.mount"]],
                [("tmp.mount", "masked")],
                [f"tmp.mount masked ({E}/tmp.mount -> /dev/null)"],
            )

        if self._units_present("getty@tty2", ["getty@.service"], "no getty template"):
            _info(f"{_I.TOGGLE}  Enabling template instance getty@tty2.service")
            self._apply_unit_state(
                "getty@tty2",
                [["systemctl", "enable", "getty@tty2.service"]],
                [("getty@tty2.service", "enabled")],
                [f"getty@tty2.service enabled "
                 f"({E}/getty.target.wants/getty@tty2.service)"],
            )

        if not self.needs_profile("standard"):
            return

        # ── standard ──
        # A static unit (no [Install]) that only a hand-made link pulls in.
        # systemctl enable would refuse it, so the link is made with ln -s.
        _info(f"{_I.WRENCH}  Writing static unit driftify-static.service + hand-made link")
        self._write_managed_text(
            f"{E}/driftify-static.service",
            "[Unit]\n"
            "Description=driftify static unit pulled in by a hand-made link\n\n"
            "[Service]\n"
            "Type=oneshot\n"
            "ExecStart=/bin/true\n",
        )
        static_link = f"{E}/multi-user.target.wants/driftify-static.service"
        self._ensure_symlink(static_link, f"{E}/driftify-static.service")
        self._apply_unit_state(
            "driftify-static.service", [],
            [("driftify-static.service", "enabled")],
            [f"driftify-static.service enabled by a hand-made link, no [Install] "
             f"({static_link})"],
        )

        # A local Also= pair: enabling the main unit links the member too.
        _info(f"{_I.TOGGLE}  Writing and enabling the Also= pair driftify-also-main/-member")
        self._write_managed_text(
            f"{E}/driftify-also-main.service",
            "[Unit]\n"
            "Description=driftify unit whose [Install] names an Also= member\n\n"
            "[Service]\n"
            "Type=oneshot\n"
            "ExecStart=/bin/true\n\n"
            "[Install]\n"
            "WantedBy=multi-user.target\n"
            "Also=driftify-also-member.service\n",
        )
        self._write_managed_text(
            f"{E}/driftify-also-member.service",
            "[Unit]\n"
            "Description=driftify Also= member of driftify-also-main.service\n\n"
            "[Service]\n"
            "Type=oneshot\n"
            "ExecStart=/bin/true\n\n"
            "[Install]\n"
            "WantedBy=multi-user.target\n",
        )
        self._apply_unit_state(
            "Also= pair",
            [["systemctl", "enable", "driftify-also-main.service"]],
            [("driftify-also-main.service", "enabled"),
             ("driftify-also-member.service", "enabled")],
            [f"driftify-also-main.service enabled "
             f"({E}/multi-user.target.wants/driftify-also-main.service)",
             f"driftify-also-member.service enabled through Also= "
             f"({E}/multi-user.target.wants/driftify-also-member.service)"],
        )

        self._cockpit_against_preset()

        if not self.needs_profile("kitchen-sink"):
            return

        # ── kitchen-sink ──
        # "Service on, socket off": enable follows Also= and turns the socket
        # on, then disable turns it off again. A re-run repeats both steps.
        cups_wants = (f"{E}/printer.target.wants/cups.service, "
                      f"{E}/multi-user.target.wants/cups.service")
        if self._units_present("cups pair", ["cups.service", "cups.socket", "cups.path"],
                               "cups not installed"):
            _info(f"{_I.TOGGLE}  cups.service on, cups.socket off")
            self._apply_unit_state(
                "cups pair",
                [["systemctl", "enable", "cups.service"],
                 ["systemctl", "disable", "cups.socket"]],
                [("cups.service", "enabled"), ("cups.socket", "disabled"),
                 ("cups.path", "enabled")],
                [f"cups.service enabled ({cups_wants})",
                 f"cups.path enabled through Also= "
                 f"({E}/multi-user.target.wants/cups.path)",
                 f"cups.socket disabled (no {E}/sockets.target.wants/cups.socket)"],
            )

        if self._units_present("iscsid pair", ["iscsid.service", "iscsid.socket"],
                               "iscsi-initiator-utils not installed"):
            _info(f"{_I.TOGGLE}  iscsid.service on, iscsid.socket off")
            self._apply_unit_state(
                "iscsid pair",
                [["systemctl", "enable", "iscsid.service"],
                 ["systemctl", "disable", "iscsid.socket"]],
                [("iscsid.service", "enabled"), ("iscsid.socket", "disabled")],
                [f"iscsid.service enabled ({E}/multi-user.target.wants/iscsid.service)",
                 f"iscsid.socket disabled (no {E}/sockets.target.wants/iscsid.socket)"],
            )

        # The three virtnetworkd sockets name each other in Also=, so
        # disabling the -ro socket switches off all three.
        vnet_ro = "virtnetworkd-ro.socket"
        vnet_sockets = ["virtnetworkd.socket", vnet_ro, "virtnetworkd-admin.socket"]
        if self._units_present("virtnetworkd pair",
                               ["virtnetworkd.service"] + vnet_sockets,
                               "libvirt-daemon-driver-network not installed"):
            _info(f"{_I.TOGGLE}  virtnetworkd.service on, its three sockets off")
            self._apply_unit_state(
                "virtnetworkd pair",
                [["systemctl", "enable", "virtnetworkd.service"],
                 ["systemctl", "disable", vnet_ro]],
                [("virtnetworkd.service", "enabled")]
                + [(s, "disabled") for s in vnet_sockets],
                [f"virtnetworkd.service enabled "
                 f"({E}/multi-user.target.wants/virtnetworkd.service)",
                 f"{vnet_ro} disabled (no {E}/sockets.target.wants/{vnet_ro})"]
                + [f"{s} disabled through Also= on {vnet_ro} "
                   f"(no {E}/sockets.target.wants/{s})"
                   for s in vnet_sockets if s != vnet_ro],
            )

        self._wireguard_instance()
        self._multipathd_socket()
        self._upheld_unit()

        _info(f"{_I.TOGGLE}  Setting the default target to graphical.target")
        self.run_cmd(["systemctl", "set-default", "graphical.target"], check=False)
        got = None if self.dry_run else (
            self._systemctl_query(["get-default"]) or "").strip()
        if self.dry_run or got == "graphical.target":
            self._unit_cases.append(
                ("planted", f"default.target -> graphical.target ({E}/default.target)"))
        else:
            self._unit_skip(f"default target is {got or 'unknown'}, expected "
                            "graphical.target", "not counted")

    def _cockpit_against_preset(self) -> None:
        """Set cockpit.socket to the opposite of its preset.

        The preset is disable on RHEL 9 and enable on RHEL 10. Reading it at
        run time covers CentOS Stream and Fedora too, and the end state
        depends only on the preset, so a re-run never flips it back.
        """
        link = f"{SYSTEMD_ETC}/sockets.target.wants/cockpit.socket"
        if self.dry_run:
            _dry("systemctl enable cockpit.socket where its preset is disable, "
                 "systemctl disable cockpit.socket where it is enable")
            self._unit_cases.append(("planted", f"cockpit.socket set against its preset ({link})"))
            return
        found = self._unit_file_state("cockpit.socket")
        if found is None:
            self._unit_skip("cockpit.socket not found (cockpit not installed)")
            return
        preset = found[1]
        if preset not in ("enabled", "disabled"):
            self._unit_skip(f"cockpit.socket has no enable/disable preset "
                            f"({preset or 'no preset column'})")
            return
        verb, want = ("enable", "enabled") if preset == "disabled" else ("disable", "disabled")
        _info(f"{_I.TOGGLE}  cockpit.socket: preset {preset}, setting {want}")
        where = link if want == "enabled" else f"no {link}"
        self._apply_unit_state(
            "cockpit.socket",
            [["systemctl", verb, "cockpit.socket"]],
            [("cockpit.socket", want)],
            [f"cockpit.socket {want} against its {preset[:-1]} preset ({where})"],
        )

    def _wireguard_instance(self) -> None:
        """Enable wg-quick@wg0 with a config holding a throwaway key.

        Enable only: the interface is not brought up.
        """
        unit = "wg-quick@wg0.service"
        if not self._units_present("wg-quick@wg0", ["wg-quick@.service"],
                                   "wireguard-tools not installed"):
            return
        _info(f"{_I.TOGGLE}  Enabling {unit} with {WG_CONF_PATH}")
        if self.dry_run:
            _dry(f"wg genkey into {WG_CONF_PATH} (mode 0600, kept if present)")
        else:
            generated = []

            def wg_conf():
                r = self.run_cmd(["wg", "genkey"], check=False, capture=True)
                key = (r.stdout or "").strip() if r is not None and r.returncode == 0 else ""
                if not key:
                    return None
                generated.append(True)
                return ("# driftify fixture: throwaway key generated at plant time\n"
                        "[Interface]\n"
                        f"PrivateKey = {key}\n"
                        "Address = 10.200.200.1/24\n"
                        "ListenPort = 51820\n")
            if not self._write_if_absent(WG_CONF_PATH, wg_conf, mode=WG_CONF_MODE):
                if generated:
                    self._unit_skip(f"wg-quick@wg0: {WG_CONF_PATH} could not be written, "
                                    "see the warning above")
                else:
                    self._unit_skip(f"wg-quick@wg0: wg genkey failed, no {WG_CONF_PATH}")
                return
        self._apply_unit_state(
            "wg-quick@wg0",
            [["systemctl", "enable", unit]],
            [(unit, "enabled")],
            [f"{unit} enabled ({SYSTEMD_ETC}/multi-user.target.wants/{unit}), "
             f"config {WG_CONF_PATH}"],
        )

    def _multipathd_socket(self) -> None:
        """Enable multipathd.socket against its disable preset, through the
        Also= on multipathd.service.

        On RHEL 10 multipathd.service carries no Also= and multipathd.socket
        has no [Install], so the socket cannot be enabled there: the unit
        file state, not the release, decides.
        """
        link = f"{SYSTEMD_ETC}/sockets.target.wants/multipathd.socket"
        if self.dry_run:
            _dry("systemctl enable multipathd.service, where multipathd.socket "
                 "has an [Install] section and a disable preset")
            self._unit_cases.append(
                ("planted", f"multipathd.socket enabled through Also= ({link})"))
            return
        if not self._units_present("multipathd.socket",
                                   ["multipathd.service", "multipathd.socket"],
                                   "device-mapper-multipath not installed"):
            return
        state, preset = self._unit_file_state("multipathd.socket")
        if state == "static":
            self._unit_skip("multipathd.socket has no [Install] section here, so it "
                            "cannot be enabled (on RHEL 10 multipathd.service carries "
                            "no Also=multipathd.socket)")
            return
        if preset != "disabled":
            self._unit_skip(f"multipathd.socket preset is {preset or 'unknown'}, "
                            "not disable, so enabling it is not drift")
            return
        _info(f"{_I.TOGGLE}  Enabling multipathd.service (Also= enables multipathd.socket)")
        self._apply_unit_state(
            "multipathd.socket",
            [["systemctl", "enable", "multipathd.service"]],
            [("multipathd.service", "enabled"), ("multipathd.socket", "enabled")],
            [f"multipathd.socket enabled against its disable preset, "
             f"through Also= on multipathd.service ({link})"],
        )

    def _upheld_unit(self) -> None:
        """A local unit with UpheldBy=multi-user.target, on systemd 254+.

        Unlike the other cases this one runs: the manager starts an upheld
        unit as soon as the .upholds link exists, so it is a oneshot that
        stays active after /bin/true exits.
        """
        unit = "driftify-upheld.service"
        link = f"{SYSTEMD_ETC}/multi-user.target.upholds/{unit}"
        if self.dry_run:
            _dry(f"write {SYSTEMD_ETC}/{unit} and systemctl enable {unit} "
                 f"(systemd {SYSTEMD_UPHELDBY_MIN}+ only)")
            self._unit_cases.append(("planted", f"{unit} enabled ({link})"))
            return
        version = self._systemd_version()
        if version is None or version < SYSTEMD_UPHELDBY_MIN:
            self._unit_skip(f"{unit}: systemd {version or 'unknown'} does not support "
                            f"UpheldBy= (needs {SYSTEMD_UPHELDBY_MIN}+)")
            return
        _info(f"{_I.TOGGLE}  Writing and enabling {unit} (UpheldBy=multi-user.target)")
        self._write_managed_text(
            f"{SYSTEMD_ETC}/{unit}",
            "[Unit]\n"
            "Description=driftify unit upheld by multi-user.target\n\n"
            "[Service]\n"
            # The target restarts an upheld unit whenever it is inactive; a
            # oneshot that went inactive on exit would loop into start-limit-hit.
            "Type=oneshot\n"
            "RemainAfterExit=yes\n"
            "ExecStart=/bin/true\n\n"
            "[Install]\n"
            "UpheldBy=multi-user.target\n",
        )
        self._apply_unit_state(
            unit,
            [["systemctl", "enable", unit]],
            [(unit, "enabled")],
            [f"{unit} enabled ({link})"],
        )

    # ── Config Files ───────────────────────────────────────────────────────

    def drift_config(self) -> None:
        if "config" in self.skip:
            _skip("Skipping Config section (--skip-config)")
            return

        self._next_step("config")

        # Minimal: locale/timezone
        self._set_locale_timezone()

        # Minimal: modify RPM-owned configs (batch directives per file)
        self._apply_directives("/etc/httpd/conf/httpd.conf", {
            "Listen":            "Listen 8080",
            "ServerName":        "ServerName driftify.local",
            "MaxRequestWorkers": "MaxRequestWorkers 256",
        })

        self._apply_directives("/etc/nginx/nginx.conf", {
            "worker_processes": "worker_processes 2;",
        })
        # standard moves nginx to a port outside the stock http_port_t set,
        # which needs a custom SELinux port label; minimal uses a stock one.
        # nginx only accepts a server block inside http {}.
        nginx_port = (NGINX_DRIFT_PORT if self.needs_profile("standard")
                      else NGINX_MINIMAL_PORT)
        self._append_managed_block(
            "/etc/nginx/nginx.conf",
            "nginx-server-block",
            f"""server {{
    listen {nginx_port} default_server;
    server_name _;
    location / {{
        return 200 "driftify nginx config drift\\n";
    }}
}}""",
            create_if_missing=False,
            inside_block="http",
        )
        if self.needs_profile("standard") and self._check_command("semanage"):
            _info(f"{_I.SHIELD}  Adding http_port_t SELinux label for port "
                  f"{NGINX_DRIFT_PORT}")
            self.run_cmd(
                ["semanage", "port", "-a", "-t", "http_port_t", "-p", "tcp",
                 str(NGINX_DRIFT_PORT)],
                check=False,
            )

        # Minimal: unowned configs in /etc
        self._ensure_dir(Path("/etc/myapp"))
        self._write_managed_text(
            "/etc/myapp/app.conf",
            """[app]
name = driftify-demo
environment = production
log_level = info
""",
        )
        self._write_managed_text(
            "/etc/myapp/database.yml",
            """production:
  adapter: postgresql
  host: db.internal
  port: 5432
  database: myapp
  username: appuser
""",
        )

        if self.needs_profile("standard"):
            self._apply_directives("/etc/ssh/sshd_config", {
                "PermitRootLogin": "PermitRootLogin no",
            })
            self._write_managed_text(
                SSHD_DRIFTIFY_DROPIN,
                "# Written by driftify: disables root login ahead of other drop-ins\n"
                "PermitRootLogin no\n",
                mode=SSHD_DROPIN_MODE,
            )
            self._append_managed_block(
                "/etc/chrony.conf",
                "chrony-servers",
                """server 0.pool.ntp.org iburst
server 1.pool.ntp.org iburst""",
                create_if_missing=False,
            )
            self._write_managed_text(
                "/etc/profile.d/custom-env.sh",
                """#!/bin/sh
export APP_ENV=production
export LOG_LEVEL=info
""",
                mode=0o644,
            )
            self._write_managed_text(
                "/etc/logrotate.d/myapp",
                """/var/log/myapp/*.log {
    daily
    rotate 7
    compress
    missingok
    notifempty
    copytruncate
}
""",
            )
            # database.conf baseline — kitchen-sink will overwrite this with
            # different values, creating a cross-profile variant for fleet testing.
            self._write_managed_text(
                "/etc/myapp/database.conf",
                "[database]\n"
                "host = localhost\n"
                "port = 5432\n"
                "max_connections = 50\n"
                "log_level = info\n"
                "pool_size = 10\n",
            )

            # rsyslog forwarding
            _info(f"{_I.FILE}  Planting rsyslog forwarding config")
            self._ensure_dir(Path("/etc/rsyslog.d"))
            self._write_managed_text(
                "/etc/rsyslog.d/forward-to-siem.conf",
                "# Remote log forwarding — driftify fixture\n"
                "*.* @@siem.internal.example.com:514\n",
            )

            # journald customization
            _info(f"{_I.FILE}  Planting custom journald config")
            self._ensure_dir(Path("/etc/systemd/journald.conf.d"))
            self._write_managed_text(
                "/etc/systemd/journald.conf.d/custom.conf",
                "[Journal]\n"
                "Storage=persistent\n"
                "SystemMaxUse=2G\n"
                "RateLimitIntervalSec=60s\n"
                "RateLimitBurst=10000\n",
            )

            # Identity stack: nsswitch + SSSD/Kerberos
            self._modify_nsswitch()
            self._install_sssd_kerberos()

            # Python alternatives: pick a non-default version if available
            self._set_alternatives()

            # PAM faillock config
            _info(f"{_I.SHIELD}  Planting PAM faillock config")
            self._write_managed_text(
                "/etc/security/faillock.conf",
                "# PAM faillock — driftify synthetic fixture\n"
                "deny = 5\n"
                "unlock_time = 900\n"
                "fail_interval = 900\n"
                "audit\n"
                "even_deny_root\n",
            )

            # Custom PAM drop-in (exercises inspectah pam_configs collection)
            _info(f"{_I.SHIELD}  Planting custom PAM config")
            self._write_managed_text(
                "/etc/pam.d/custom-sshd",
                "#%PAM-1.0\n"
                "# Custom SSH PAM stack — driftify fixture\n"
                "auth       required     pam_sepermit.so\n"
                "auth       substack     password-auth\n"
                "auth       required     pam_faillock.so preauth\n"
                "account    required     pam_nologin.so\n"
                "account    include      password-auth\n"
                "password   include      password-auth\n"
                "session    required     pam_loginuid.so\n"
                "session    include      password-auth\n",
            )

            # authselect: run if available, plant files directly if not
            import shutil as _shutil_authselect
            if _shutil_authselect.which("authselect"):
                _info(f"{_I.SHIELD}  Setting authselect profile to sssd")
                self.run_cmd(
                    ["authselect", "select", "sssd", "with-faillock", "--force"],
                    check=False,
                )
            else:
                _info(f"{_I.SHIELD}  authselect not found — planting profile files directly")
                self._ensure_dir(Path("/etc/authselect"))
                self._write_managed_text(
                    "/etc/authselect/authselect.conf",
                    "profile-id = sssd\n"
                    "features = with-faillock\n",
                )

            # tmpfiles.d fixtures: exercises ConfigCategory::Tmpfiles
            _info(f"{_I.FILE}  Planting tmpfiles.d drop-ins")
            self._write_managed_text(
                "/etc/tmpfiles.d/appone.conf",
                "# tmpfiles.d — driftify fixture (backed dir)\n"
                + self._el8_safe_tmpfiles(
                    "d /var/lib/appone/cache 0750 appuser appgroup 30d\n"
                ),
            )
            self._write_managed_text(
                "/etc/tmpfiles.d/cleanup.conf",
                "# tmpfiles.d — driftify fixture (volatile runtime dir)\n"
                + self._el8_safe_tmpfiles(
                    "D /run/myapp 0755 root root -\n"
                ),
            )
            # Create the dir that tmpfiles.d would manage
            self._ensure_dir(Path("/var/lib/appone/cache"))
            if not self.dry_run:
                try:
                    import pwd, grp
                    uid = pwd.getpwnam("appuser").pw_uid
                    gid = grp.getgrnam("appgroup").gr_gid
                    os.chown("/var/lib/appone/cache", uid, gid)
                    os.chmod("/var/lib/appone/cache", 0o750)
                except KeyError:
                    # appuser/appgroup not yet created (drift_users runs later)
                    # tmpfiles.d entry text is still correct
                    pass

            # Cross-tree symlinks (exercises inspectah advisory)
            _info(f"{_I.LINK}  Creating cross-tree symlinks")
            # /etc -> /var: config externalized to persistent storage
            self._ensure_dir(Path("/var/lib/mydb"))
            self._write_managed_text(
                "/var/lib/mydb/config.yaml",
                "# Database config — lives in /var (persistent)\n"
                "host: localhost\n"
                "port: 5432\n"
                "max_connections: 100\n",
            )
            self._ensure_dir(Path("/etc/mydb"))
            if not self.dry_run:
                link = Path("/etc/mydb/config.yaml")
                if not link.exists():
                    link.symlink_to("/var/lib/mydb/config.yaml")
                    _sub("Created /etc/mydb/config.yaml -> /var/lib/mydb/config.yaml")
            else:
                _dry("ln -s /var/lib/mydb/config.yaml /etc/mydb/config.yaml")

            # /opt -> /usr: application linking into immutable tree
            self._ensure_dir(Path("/usr/lib64/myapp"))
            self._write_managed_text(
                "/usr/lib64/myapp/libhelper.so",
                "# Stub library — driftify fixture\n",
            )
            self._ensure_dir(Path("/opt/myapp"))
            if not self.dry_run:
                link = Path("/opt/myapp/lib")
                if not link.exists():
                    link.symlink_to("/usr/lib64/myapp")
                    _sub("Created /opt/myapp/lib -> /usr/lib64/myapp/")
            else:
                _dry("ln -s /usr/lib64/myapp /opt/myapp/lib")

        if self.needs_profile("kitchen-sink"):
            self._append_managed_block(
                "/etc/security/limits.conf",
                "limits-nofile",
                """* soft nofile 65535
* hard nofile 65535""",
                create_if_missing=False,
            )
            self._set_or_append_directive("/etc/audit/auditd.conf", "max_log_file", "max_log_file = 64")

            # TLS certs externalized to /var (spec path: /etc/app/ssl)
            self._ensure_dir(Path("/var/lib/app/ssl"))
            self._write_managed_text(
                "/var/lib/app/ssl/cert.pem",
                "-----BEGIN CERTIFICATE-----\n"
                "MIICfTCCAeagAwIBAgIJAKDriftifyFakeTLS\n"
                "-----END CERTIFICATE-----\n",
            )
            self._ensure_dir(Path("/etc/app"))
            if not self.dry_run:
                link = Path("/etc/app/ssl")
                if not link.exists():
                    link.symlink_to("/var/lib/app/ssl")
                    _sub("Created /etc/app/ssl -> /var/lib/app/ssl/")
            else:
                _dry("ln -s /var/lib/app/ssl /etc/app/ssl")

            # Nested symlink chain: /opt -> /usr/local -> /usr
            _info(f"{_I.LINK}  Creating nested symlink chain")
            self._write_managed_text(
                "/usr/bin/actual-tool",
                "#!/bin/bash\necho 'actual-tool'\n",
            )
            if not self.dry_run:
                os.chmod("/usr/bin/actual-tool", 0o755)
                # /usr/local/bin/run-tool -> /usr/bin/actual-tool
                self._ensure_dir(Path("/usr/local/bin"))
                link1 = Path("/usr/local/bin/run-tool")
                if not link1.exists():
                    link1.symlink_to("/usr/bin/actual-tool")
                    _sub("Created /usr/local/bin/run-tool -> /usr/bin/actual-tool")
                # /opt/tool/bin/run -> /usr/local/bin/run-tool
                self._ensure_dir(Path("/opt/tool/bin"))
                link2 = Path("/opt/tool/bin/run")
                if not link2.exists():
                    link2.symlink_to("/usr/local/bin/run-tool")
                    _sub("Created /opt/tool/bin/run -> /usr/local/bin/run-tool")
            else:
                _dry("ln -s /usr/bin/actual-tool /usr/local/bin/run-tool")
                _dry("ln -s /usr/local/bin/run-tool /opt/tool/bin/run")

            # AIDE config with custom rules
            _info(f"{_I.SHIELD}  Planting custom AIDE config and initializing")
            self._write_managed_text(
                "/etc/aide.conf",
                "# AIDE config — driftify fixture\n"
                "@@define DBDIR /var/lib/aide\n"
                "@@define LOGDIR /var/log/aide\n"
                "database_in=file:@@{DBDIR}/aide.db.gz\n"
                "database_out=file:@@{DBDIR}/aide.db.new.gz\n"
                "database_new=file:@@{DBDIR}/aide.db.new.gz\n"
                "gzip_dbout=yes\n\n"
                "# Custom rules — driftify fixture\n"
                "DRIFTIFY_WEB = p+u+g+sha256\n"
                "/var/www DRIFTIFY_WEB\n"
                "/opt/myapp DRIFTIFY_WEB\n\n"
                "# Standard rules\n"
                "/etc NORMAL\n"
                "/boot NORMAL\n",
            )
            import shutil as _shutil_aide
            if _shutil_aide.which("aide"):
                self.run_cmd(["aide", "--init"], check=False)
                if not self.dry_run and Path("/var/lib/aide/aide.db.new.gz").exists():
                    self.run_cmd(
                        ["cp", "/var/lib/aide/aide.db.new.gz",
                         "/var/lib/aide/aide.db.gz"],
                        check=False,
                    )
            else:
                _warn("aide not found — skipping AIDE init")

            # Custom logrotate
            self._write_managed_text(
                "/etc/logrotate.d/myapp",
                "/var/log/myapp/*.log {\n"
                "    daily\n"
                "    rotate 14\n"
                "    compress\n"
                "    missingok\n"
                "    notifempty\n"
                "    create 0640 root root\n"
                "}\n",
            )

            # Custom auditd rules
            self._ensure_dir(Path("/etc/audit/rules.d"))
            self._write_managed_text(
                "/etc/audit/rules.d/custom.rules",
                "# Custom audit rules — driftify fixture\n"
                "-w /etc/shadow -p wa -k shadow-changes\n"
                "-w /etc/passwd -p wa -k passwd-changes\n"
                "-w /etc/sudoers -p wa -k sudoers-changes\n",
            )

            # Additional NTP servers (different from standard's public pool) —
            # distinct marker keeps both blocks present, making the file differ
            # from the standard-only version.
            self._append_managed_block(
                "/etc/chrony.conf",
                "chrony-servers-ks",
                "server time1.internal.corp iburst\n"
                "server time2.internal.corp iburst",
                create_if_missing=False,
            )

            # Append additional httpd directives — makes kitchen-sink httpd.conf
            # content-hash distinct from standard/minimal for fleet comparison.
            self._append_managed_block(
                "/etc/httpd/conf/httpd.conf",
                "httpd-ks",
                "MaxRequestWorkers 512\n"
                "ExtendedStatus On",
                create_if_missing=False,
            )

            # Overwrite database.conf with production-tuned values.
            self._write_managed_text(
                "/etc/myapp/database.conf",
                "[database]\n"
                "host = db.internal.corp\n"
                "port = 5432\n"
                "max_connections = 200\n"
                "log_level = debug\n"
                "pool_size = 50\n"
                "connection_timeout = 30\n",
            )

            # nsswitch fleet variant: add winbind after sss on passwd/group lines.
            # Standard profile has sss-only; kitchen-sink adds winbind, producing
            # a content-hash difference that exercises fleet aggregation UI.
            self._modify_nsswitch_winbind()

            # tmpfiles.d with age-based cleanup on persistent dirs
            _info(f"{_I.FILE}  Planting kitchen-sink tmpfiles.d fixtures")
            self._write_managed_text(
                "/etc/tmpfiles.d/apptwo-cleanup.conf",
                "# tmpfiles.d — driftify fixture (persistent dir with cleanup)\n"
                + self._el8_safe_tmpfiles(
                    "d /var/lib/apptwo/sessions 0755 root root 7d\n"
                )
                + self._el8_safe_tmpfiles(
                    "d /var/lib/apptwo/cache 0755 root root 1d\n"
                ),
            )
            self._ensure_dir(Path("/var/lib/apptwo/sessions"))
            self._ensure_dir(Path("/var/lib/apptwo/cache"))

            self._write_managed_text(
                "/etc/tmpfiles.d/mixed-app.conf",
                "# tmpfiles.d — driftify fixture (mixed backing)\n"
                "d /var/lib/mixed-app 0755 root root -\n"
                "d /var/lib/mixed-app/data 0755 root root -\n"
                "# /var/lib/mixed-app/data/uploads/ intentionally unbacked\n",
            )

            # xinetd service config
            self._try_install(["xinetd"], label="xinetd")
            self._ensure_dir(Path("/etc/xinetd.d"))
            self._write_managed_text(
                "/etc/xinetd.d/custom-service",
                "# xinetd service — driftify fixture\n"
                "service custom-echo\n"
                "{\n"
                "    disable     = no\n"
                "    type        = UNLISTED\n"
                "    socket_type = stream\n"
                "    protocol    = tcp\n"
                "    port        = 9999\n"
                "    wait        = no\n"
                "    user        = nobody\n"
                "    server      = /bin/echo\n"
                "}\n",
            )

    # ── Secrets ────────────────────────────────────────────────────────────

    def drift_secrets(self) -> None:
        if "secrets" in self.skip:
            _skip("Skipping Secrets section (--skip-secrets)")
            return

        self._next_step("secrets")
        self._ensure_dir(Path("/etc/myapp"))

        self._append_managed_block(
            "/etc/myapp/app.conf",
            "fake-secrets-app",
            """aws_access_key_id = AKIAIOSFODNN7EXAMPLE
aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY""",
        )
        self._append_managed_block(
            "/etc/myapp/database.yml",
            "fake-secrets-db",
            """  password: SuperSecret123!
  url: postgresql://dbuser:s3cret@db.internal:5432/myapp""",
        )
        self._write_managed_text(
            "/etc/myapp/server.key",
            """-----BEGIN RSA PRIVATE KEY-----
MIIEowIBAAKCAQEAzDRIFTIFYFAKEKEYMATERIALONLY
THISISNOTAREALPRIVATEKEYDRIFTIFYEXAMPLEONLY
-----END RSA PRIVATE KEY-----
""",
            mode=0o600,
        )

        if self.needs_profile("standard"):
            self._append_managed_block(
                "/etc/myapp/app.conf",
                "fake-secrets-standard",
                """github_pat = ghp_xxxxxxxxxxxxDRIFTIFYFAKExxxxxxxxxxxx""",
            )
            tokens = fake_vendor_tokens()
            self._write_managed_text(
                "/etc/myapp/vendor-tokens.conf",
                "# driftify: fake credentials, each in its vendor's form\n"
                + "".join(f"{name} = {value}\n"
                          for name, value in tokens.items())
                + f"# old gitlab_pat = {tokens['gitlab_pat']}\n",
            )
            # Token-like values that are no credential, which a scan must
            # carry unchanged.
            self._write_managed_text(
                "/etc/myapp/build-info.conf",
                "# driftify: a digest and an identifier, no credentials\n"
                f"artifact_sha256 = {'0123456789abcdef' * 4}\n"
                "build_id = 6f1c2d3e-4a5b-4c6d-8e7f-0123456789ab\n",
            )
            self._append_managed_block(
                "/etc/profile.d/custom-env.sh",
                "fake-secrets-env",
                """export REDIS_URL=redis://:p4ssw0rd@redis.internal:6379""",
            )

        if self.needs_profile("kitchen-sink"):
            self._ensure_dir(Path("/opt/myapp"))
            self._write_managed_text(
                "/opt/myapp/.env",
                """API_TOKEN=DRIFTIFY_FAKE_TOKEN_12345
MONGODB_URL=mongodb://admin:m0ng0pass@mongo.internal:27017/admin
""",
                mode=0o600,
            )

    # ── Network ────────────────────────────────────────────────────────────

    def drift_network(self) -> None:
        if "network" in self.skip:
            _skip("Skipping Network section (--skip-network)")
            return

        self._next_step("network")

        # Minimal: firewalld allowances
        fw_services = ["http", "https"]
        fw_ports = ["8080/tcp"]
        if self.needs_profile("standard"):
            fw_ports.append(f"{NGINX_DRIFT_PORT}/tcp")
        _info(f"{_I.GLOBE}  Adding firewalld rules "
              f"({', '.join(fw_services + fw_ports)})")
        for svc in fw_services:
            self.run_cmd(["firewall-cmd", "--permanent", f"--add-service={svc}"],
                         check=False)
        for port in fw_ports:
            self.run_cmd(["firewall-cmd", "--permanent", f"--add-port={port}"],
                         check=False)
        self.run_cmd(["firewall-cmd", "--reload"], check=False)

        # Minimal: /etc/hosts additions
        self._append_managed_block(
            "/etc/hosts",
            "hosts-entries",
            """10.10.10.10 app.internal app
10.10.10.11 db.internal db""",
            create_if_missing=False,
        )

        if self.needs_profile("standard"):
            # ifcfg network config — plant on all platforms for inspectah detection
            # On EL9+/Fedora: ifcfg is deprecated (inspectah emits modernization advisory)
            # On EL8: ifcfg is standard format (inspectah emits no advisory)
            _info(f"{_I.GLOBE}  Planting ifcfg network config")
            self._ensure_dir(Path("/etc/sysconfig/network-scripts"))
            self._write_managed_text(
                "/etc/sysconfig/network-scripts/ifcfg-eth1",
                "TYPE=Ethernet\n"
                "BOOTPROTO=static\n"
                "NAME=eth1\n"
                "DEVICE=eth1\n"
                "ONBOOT=yes\n"
                "IPADDR=10.0.1.100\n"
                "NETMASK=255.255.255.0\n"
                "GATEWAY=10.0.1.1\n",
            )

            # Standard: custom firewalld zone
            self._write_managed_text(
                "/etc/firewalld/zones/myapp.xml",
                """<?xml version="1.0" encoding="utf-8"?>
<zone>
  <short>myapp</short>
  <description>Driftify demo zone</description>
  <service name="http"/>
  <service name="https"/>
  <port port="8080" protocol="tcp"/>
</zone>
""",
            )

            # Standard: static NM profile
            self._write_managed_text(
                "/etc/NetworkManager/system-connections/mgmt.nmconnection",
                """[connection]
id=mgmt
type=ethernet
interface-name=eth0
autoconnect=true

[ipv4]
method=manual
addresses=192.168.122.50/24,192.168.122.1
dns=9.9.9.9;1.1.1.1;

[ipv6]
method=ignore
""",
                mode=0o600,
            )

            # Standard: proxy config
            self._write_managed_text(
                "/etc/profile.d/proxy.sh",
                """#!/bin/sh
export HTTP_PROXY=http://proxy.internal:3128
export HTTPS_PROXY=http://proxy.internal:3128
export NO_PROXY=localhost,127.0.0.1,.internal,github.com,githubusercontent.com,ghcr.io,quay.io,registry.redhat.io
""",
                mode=0o644,
            )

        if self.needs_profile("kitchen-sink"):
            # Kitchen-sink: static route + firewalld direct.xml
            self._write_managed_text(
                "/etc/sysconfig/network-scripts/route-eth0",
                """10.20.0.0/16 via 192.168.122.1 dev eth0
172.16.30.0/24 via 192.168.122.1 dev eth0
""",
            )
            self._write_managed_text(
                "/etc/firewalld/direct.xml",
                """<?xml version="1.0" encoding="utf-8"?>
<direct>
  <rule ipv="ipv4" table="filter" chain="INPUT" priority="0">-p tcp --dport 8443 -j ACCEPT</rule>
</direct>
""",
            )

    # ── Storage ────────────────────────────────────────────────────────────

    def drift_storage(self) -> None:
        if "storage" in self.skip:
            _skip("Skipping Storage section (--skip-storage)")
            return

        self._next_step("storage")

        # Minimal: app state directories
        self._ensure_dir(Path("/var/lib/myapp"))
        self._ensure_dir(Path("/var/lib/myapp/data"))
        self._ensure_dir(Path("/var/log/myapp"))

        if self.needs_profile("standard"):
            # Hand-created /var dirs WITHOUT any backing mechanism
            # inspectah should flag these as unbacked — advisory
            _info(f"{_I.FOLDER}  Creating unbacked /var app directories")
            for d in [
                "/var/lib/pgsql/data",
                "/var/log/myapp",
                "/var/cache/myapp",
            ]:
                self._ensure_dir(Path(d))

            # Ownership on pgsql data dir (postgres user may not exist yet)
            if not self.dry_run:
                try:
                    import pwd
                    pw = pwd.getpwnam("postgres")
                    os.chown("/var/lib/pgsql/data", pw.pw_uid, pw.pw_gid)
                except KeyError:
                    pass  # postgres user not installed — dir stays root-owned
            else:
                _dry("chown postgres:postgres /var/lib/pgsql/data")

            # Standard: non-functional noauto fstab entries
            self._append_managed_block(
                "/etc/fstab",
                "nfs-entry",
                """nfs.internal:/exports/myapp /mnt/myapp-nfs nfs defaults,noauto,_netdev 0 0""",
                create_if_missing=False,
            )
            self._append_managed_block(
                "/etc/fstab",
                "cifs-entry",
                """//files.internal/myshare /mnt/myapp-cifs cifs credentials=/etc/myapp/cifs.creds,noauto,_netdev,vers=3.0 0 0""",
                create_if_missing=False,
            )
            self._write_managed_text(
                "/etc/myapp/cifs.creds",
                """username=myapp
password=DRIFTIFY_FAKE_CIFS_PASS
domain=INTERNAL
""",
                mode=0o600,
            )

        if self.needs_profile("kitchen-sink"):
            # Nested /var tree with mixed backing:
            # /var/lib/mixed-app/ — has tmpfiles.d
            # /var/lib/mixed-app/data/ — has tmpfiles.d
            # /var/lib/mixed-app/data/uploads/ — NO backing (hand-created)
            # /var/lib/mixed-app/data/uploads/tmp/ — NO backing (hand-created)
            _info(f"{_I.FOLDER}  Creating mixed-backing /var directory tree")
            for d in [
                "/var/lib/mixed-app",
                "/var/lib/mixed-app/data",
                "/var/lib/mixed-app/data/uploads",
                "/var/lib/mixed-app/data/uploads/tmp",
            ]:
                self._ensure_dir(Path(d))

            # Kitchen-sink: autofs map
            self._write_managed_text(
                "/etc/auto.master.d/app.autofs",
                """/- /etc/auto.app
""",
            )
            self._write_managed_text(
                "/etc/auto.app",
                """/mnt/auto-app -fstype=nfs4,rw,soft,intr nfs.internal:/exports/auto-app
""",
            )
            self._append_managed_block(
                "/etc/multipath.conf",
                "multipath-config",
                """defaults {
    user_friendly_names yes
    find_multipaths yes
    polling_interval 10
}""",
            )
            self._write_managed_text(
                "/etc/lvm/profile/driftify-thin.profile",
                "allocation {\n"
                "    thin_pool_autoextend_threshold = 70\n"
                "    thin_pool_autoextend_percent = 20\n"
                "}\n",
            )

    # ── Scheduled Tasks ────────────────────────────────────────────────────

    def drift_scheduled(self) -> None:
        if "scheduled" in self.skip:
            _skip("Skipping Scheduled section (--skip-scheduled)")
            return

        self._next_step("scheduled")

        # Minimal: cron job in /etc/cron.d
        self._write_managed_text(
            "/etc/cron.d/backup-daily",
            "# Daily backup — driftify synthetic fixture\n"
            "# inspectah should carry this file, and cron runs it in the image\n"
            "0 2 * * * root /usr/local/bin/backup.sh"
            " >> /var/log/myapp/backup.log 2>&1\n",
        )

        # Minimal: cron daily drop-in script
        self._write_managed_text(
            "/etc/cron.daily/cleanup.sh",
            "#!/bin/sh\n"
            "# Cleanup script — driftify synthetic fixture\n"
            "find /tmp -name 'myapp-*' -mtime +7 -delete\n",
            mode=0o755,
        )

        if self.needs_profile("standard"):
            # System crontab entry — exercises inspectah's /etc/crontab parsing
            # path (distinct from /etc/cron.d/ which is covered at minimal)
            self._append_managed_block(
                "/etc/crontab",
                "logrotate",
                "30 2 * * * root /usr/bin/logrotate /etc/logrotate.conf",
                create_if_missing=False,
            )

            # Per-user crontab written directly to spool dir
            # appuser is created later in drift_users; crond picks it up then
            self._write_managed_text(
                "/var/spool/cron/appuser",
                "# appuser crontab — driftify synthetic fixture\n"
                "*/15 * * * * /opt/myapp/scripts/health-check.sh"
                " >> /var/log/myapp/health.log 2>&1\n",
                mode=0o600,
            )

            # Systemd timer + service pair
            self._write_managed_text(
                "/etc/systemd/system/myapp-report.service",
                "[Unit]\n"
                "Description=MyApp Daily Report\n"
                "After=network.target\n\n"
                "[Service]\n"
                "Type=oneshot\n"
                "User=root\n"
                "ExecStart=/usr/local/bin/generate-report.sh\n"
                "StandardOutput=journal\n",
            )
            self._write_managed_text(
                "/etc/systemd/system/myapp-report.timer",
                "[Unit]\n"
                "Description=MyApp Daily Report Timer\n\n"
                "[Timer]\n"
                "OnCalendar=daily\n"
                "Persistent=true\n\n"
                "[Install]\n"
                "WantedBy=timers.target\n",
            )
            self.run_cmd(["systemctl", "daemon-reload"], check=False)
            _info(f"{_I.TOGGLE}  Enabling myapp-report.timer")
            self.run_cmd(["systemctl", "enable", "myapp-report.timer"],
                         check=False)

            # Queue an at job
            _info(f"{_I.CLOCK}  Starting atd and queuing at job")
            self.run_cmd(["systemctl", "start", "atd"], check=False)
            self._queue_at_job()

        if self.needs_profile("kitchen-sink"):
            # Cron job with MAILTO and env vars — exercises edge-case parsing
            self._write_managed_text(
                "/etc/cron.d/complex-job",
                "# Complex cron with env deps — driftify kitchen-sink fixture\n"
                "MAILTO=ops@example.com\n"
                "APP_ENV=production\n"
                "30 6 * * 1-5 appuser /opt/myapp/scripts/weekday-report.sh\n",
            )

            # anacrontab entries
            _info(f"{_I.CLOCK}  Planting anacrontab entries")
            self._append_managed_block(
                "/etc/anacrontab",
                "driftify-anacron",
                "# Custom anacron job — driftify fixture\n"
                "7\t15\tcron.driftify-weekly\t/usr/local/bin/weekly-maintenance.sh\n",
            )

            # cron.allow for access control
            self._write_managed_text(
                "/etc/cron.allow",
                "# Restricted cron access — driftify fixture\n"
                "root\n"
                "appuser\n",
            )

    def _queue_at_job(self) -> None:
        """Queue an at job so inspectah has a pending at job to detect."""
        if self.dry_run:
            _dry("echo 'touch /tmp/driftify-at-probe' | at now + 1 hour")
            return
        import shutil as _shutil
        if not _shutil.which("at"):
            _warn("at not found — skipping at job fixture")
            return
        r = subprocess.run(
            ["at", "now", "+", "1", "hour"],
            input="touch /tmp/driftify-at-probe\n",
            capture_output=True, text=True, check=False,
        )
        if r.returncode != 0:
            _warn(f"at job failed: {r.stderr.strip()}")
            return
        match = re.search(r"job\s+(\d+)", r.stderr)
        if match:
            job_id = int(match.group(1))
            _info(f"{_I.CLOCK}  Queued at job {job_id}")
        else:
            _warn(f"Could not parse at job ID from: {r.stderr.strip()}")

    # ── Users / Groups ─────────────────────────────────────────────────────

    def drift_users(self) -> None:
        if "users" in self.skip:
            _skip("Skipping Users section (--skip-users)")
            return

        self._next_step("users")

        # Minimal: create appgroup then appuser with that primary group
        if self._group_exists("appgroup"):
            _sub("appgroup already exists — skipping")
        else:
            _info(f"{_I.USERS}  Creating group appgroup (GID 1001)")
            self.run_cmd(["groupadd", "-g", "1001", "appgroup"], check=False)
        if self._user_exists("appuser"):
            _sub("appuser already exists — skipping creation")
        else:
            _info(f"{_I.USERS}  Creating user appuser (UID 1001, primary: appgroup)")
            result = self.run_cmd(
                ["useradd", "-u", "1001", "-g", "appgroup", "-m",
                 "-c", "App User", "appuser"],
                check=False,
            )
            if not self.dry_run and result is not None and result.returncode != 0:
                _warn("useradd appuser failed — skipping SSH keys, chown, and sudoers")
                self._appuser_created = False

        if self.needs_profile("standard"):
            if self._user_exists("dbuser"):
                _sub("dbuser already exists — skipping creation")
            else:
                _info(f"{_I.USERS}  Creating user dbuser (UID 1002, nologin)")
                result = self.run_cmd(
                    ["useradd", "-u", "1002", "-s", "/sbin/nologin", "-M",
                     "-c", "DB Service Account", "dbuser"],
                    check=False,
                )
                if not self.dry_run and result is not None and result.returncode != 0:
                    _warn("useradd dbuser failed")
                    self._dbuser_created = False

            # Shared developers group with supplementary membership
            if self._group_exists("developers"):
                _sub("developers group already exists — skipping")
            else:
                _info(f"{_I.USERS}  Creating group developers (GID 1050) with appuser, dbuser")
                self.run_cmd(["groupadd", "-g", "1050", "developers"], check=False)
            if self._appuser_created:
                self.run_cmd(
                    ["usermod", "-a", "-G", "developers", "appuser"],
                    check=False,
                )
            if self._dbuser_created:
                self.run_cmd(
                    ["usermod", "-a", "-G", "developers", "dbuser"],
                    check=False,
                )

            if self._appuser_created:
                # Sudoers rule
                self._write_managed_text(
                    "/etc/sudoers.d/appusers",
                    "# sudoers rules — driftify synthetic fixture\n"
                    "appuser ALL=(ALL) NOPASSWD: /usr/bin/systemctl restart myapp\n"
                    "appuser ALL=(ALL) NOPASSWD: /usr/bin/systemctl status myapp\n",
                    mode=0o440,
                )

                # SSH authorized_keys for appuser
                ssh_dir = Path("/home/appuser/.ssh")
                self._ensure_dir(ssh_dir)
                if not self.dry_run:
                    self.run_cmd(["chown", "appuser:appgroup", str(ssh_dir)],
                                 check=False)
                    self.run_cmd(["chmod", "0700", str(ssh_dir)], check=False)
                self._write_managed_text(
                    "/home/appuser/.ssh/authorized_keys",
                    "# Driftify synthetic SSH key — NOT a real key\n"
                    "ssh-rsa AAAAB3NzaC1yc2EDRIFTIFYFAKEKEY0000EXAMPLEONLY"
                    "0000000000 appuser@driftify-demo\n",
                    mode=0o600,
                )
                if not self.dry_run:
                    self.run_cmd(
                        ["chown", "appuser:appgroup",
                         "/home/appuser/.ssh/authorized_keys"],
                        check=False,
                    )

            # Identity infrastructure: IPA client enrollment artifacts
            _info(f"{_I.SHIELD}  Planting IPA client enrollment artifacts")
            self._ensure_dir(Path("/etc/ipa"))
            self._write_managed_text(
                "/etc/ipa/ca.crt",
                "-----BEGIN CERTIFICATE-----\n"
                "MIIDfTCCAmWgAwIBAgIJAKDriftifyFakeCA0DQELBQAwXzELMAkGA1UE\n"
                "BhMCVVMxDTALBgNVBAoMBERFTU8xGDAWBgNVBAsMD0RyaWZ0aWZ5IFRl\n"
                "c3QgQ0ExEzARBgNVBAMMCmlwYS5sb2NhbA==\n"
                "-----END CERTIFICATE-----\n",
            )
            self._ensure_dir(Path("/var/lib/ipa-client/sysrestore"))
            self._write_managed_text(
                "/var/lib/ipa-client/sysrestore/sysrestore.state",
                "[authconfig]\nprofile = sssd\n",
            )

            # Kerberos keytab (synthetic, non-functional)
            self._write_managed_text(
                "/etc/krb5.keytab",
                "# Synthetic keytab — driftify fixture\n"
                "# inspectah should detect keytab presence\n",
            )

            # SSSD config
            self._ensure_dir(Path("/etc/sssd"))
            self._write_managed_text(
                "/etc/sssd/sssd.conf",
                "[sssd]\n"
                "services = nss, pam, sudo\n"
                "domains = ipa.local\n"
                "config_file_version = 2\n\n"
                "[domain/ipa.local]\n"
                "id_provider = ipa\n"
                "auth_provider = ipa\n"
                "ipa_server = ipa.local\n"
                "ipa_domain = ipa.local\n",
                mode=0o600,
            )

            # SSSD cache dirs
            for d in ("db", "mc", "pipes", "pipes/private"):
                self._ensure_dir(Path(f"/var/lib/sss/{d}"))

        if self.needs_profile("kitchen-sink"):
            # Rootless container user mappings
            self._append_managed_block(
                "/etc/subuid",
                "appuser-subuid",
                "appuser:100000:65536",
                create_if_missing=False,
            )
            self._append_managed_block(
                "/etc/subgid",
                "appuser-subgid",
                "appuser:100000:65536",
                create_if_missing=False,
            )

            _info(f"{_I.SHIELD}  Planting AD/winbind artifacts")
            self._ensure_dir(Path("/etc/samba"))
            self._write_managed_text(
                "/etc/samba/smb.conf",
                "[global]\n"
                "workgroup = DRIFTIFY\n"
                "realm = AD.DRIFTIFY.LOCAL\n"
                "security = ads\n"
                "kerberos method = secrets and keytab\n"
                "template shell = /bin/bash\n"
                "template homedir = /home/%U\n"
                "idmap config * : backend = tdb\n"
                "idmap config * : range = 10000-999999\n\n"
                "# Winbind/SSSD hybrid — driftify fixture\n"
                "[homes]\n"
                "browseable = no\n"
                "writable = yes\n",
            )

            # Machine keytab for AD join
            self._write_managed_text(
                "/etc/krb5.keytab.ad",
                "# AD machine keytab — driftify fixture\n"
                "# Synthetic keytab for AD-joined host\n",
            )

            self._ensure_dir(Path("/etc/openldap/certs"))
            self._write_managed_text(
                "/etc/openldap/certs/ldap-client.pem",
                "-----BEGIN CERTIFICATE-----\n"
                "MIICfTCCAeagAwIBAgIJAKDriftifyFakeLDAP\n"
                "-----END CERTIFICATE-----\n",
            )

            # Winbind/SSSD hybrid: SSSD config referencing AD domain
            self._write_managed_text(
                "/etc/sssd/conf.d/ad-domain.conf",
                "[domain/ad.driftify.local]\n"
                "id_provider = ad\n"
                "auth_provider = ad\n"
                "ad_server = dc.ad.driftify.local\n"
                "ad_domain = ad.driftify.local\n"
                "ldap_id_mapping = true\n"
                "fallback_homedir = /home/%u@%d\n",
                mode=0o600,
            )

    # ── Containers ─────────────────────────────────────────────────────────

    def drift_containers(self) -> None:
        if "containers" in self.skip:
            _skip("Skipping Containers section (--skip-containers)")
            return

        self._next_step("containers")

        # Minimal: webapp quadlet — exercises Image, ports, env (with secret),
        # volumes with :Z, Network reference, AutoUpdate
        self._ensure_dir(Path("/etc/containers/systemd"))
        self._write_managed_text(
            "/etc/containers/systemd/webapp.container",
            "[Unit]\n"
            "Description=Web Application\n"
            "After=network-online.target\n"
            "\n"
            "[Container]\n"
            "Image=registry.example.com/myorg/webapp:v2.1.3\n"
            "PublishPort=8080:8080\n"
            "PublishPort=8443:8443\n"
            "Environment=APP_ENV=production\n"
            "Environment=LOG_LEVEL=info\n"
            "# This fake secret should trigger inspectah's redaction\n"
            "Environment=DATABASE_URL=postgresql://dbuser:s3cret@db.internal:5432/myapp\n"
            "Volume=/var/lib/myapp/data:/app/data:Z\n"
            "Volume=/var/log/myapp:/app/logs:Z\n"
            "Network=myapp.network\n"
            "AutoUpdate=registry\n"
            "\n"
            "[Service]\n"
            "Restart=always\n"
            "TimeoutStartSec=300\n"
            "\n"
            "[Install]\n"
            "WantedBy=multi-user.target default.target\n",
        )

        if self.needs_profile("standard"):
            # redis quadlet — exercises docker.io registry, localhost port
            # binding, named volume, healthcheck fields
            self._write_managed_text(
                "/etc/containers/systemd/redis.container",
                "[Unit]\n"
                "Description=Redis Cache\n"
                "Before=webapp.service\n"
                "\n"
                "[Container]\n"
                "Image=docker.io/library/redis:7-alpine\n"
                "PublishPort=127.0.0.1:6379:6379\n"
                "Volume=redis-data.volume:/data:Z\n"
                "Environment=REDIS_PASSWORD=DRIFTIFY_FAKE_r3d1s_p4ss\n"
                "# Exercises healthcheck detection\n"
                "HealthCmd=/usr/local/bin/redis-cli ping\n"
                "HealthInterval=10s\n"
                "\n"
                "[Service]\n"
                "Restart=always\n"
                "\n"
                "[Install]\n"
                "WantedBy=multi-user.target default.target\n",
            )

            # network quadlet — exercises .network unit type, subnet config
            self._write_managed_text(
                "/etc/containers/systemd/myapp.network",
                "[Unit]\n"
                "Description=Application Network\n"
                "\n"
                "[Network]\n"
                "Subnet=10.89.1.0/24\n"
                "Gateway=10.89.1.1\n"
                "Label=app=myapp\n",
            )

            # docker-compose.yml — exercises compose detection in /opt,
            # multi-service image: extraction, secret in env
            self._ensure_dir(Path("/opt/myapp"))
            self._write_managed_text(
                "/opt/myapp/docker-compose.yml",
                "# Legacy compose file — should be converted to quadlets\n"
                "version: \"3.8\"\n"
                "services:\n"
                "  app:\n"
                "    image: registry.example.com/myorg/webapp:v2.1.3\n"
                "    ports:\n"
                "      - \"9090:8080\"\n"
                "    environment:\n"
                "      - APP_ENV=staging\n"
                "    volumes:\n"
                "      - ./data:/app/data\n"
                "    depends_on:\n"
                "      - db\n"
                "  db:\n"
                "    image: docker.io/library/postgres:16\n"
                "    environment:\n"
                "      POSTGRES_PASSWORD: DRIFTIFY_FAKE_pgpass123\n"
                "    volumes:\n"
                "      - pgdata:/var/lib/postgresql/data\n"
                "volumes:\n"
                "  pgdata:\n",
            )

        if self.needs_profile("kitchen-sink"):
            # User-level quadlet — exercises UID 1000-59999 path scan,
            # %h specifier, quay.io as third registry variant
            user_quadlet_dir = Path("/home/appuser/.config/containers/systemd")
            self._ensure_dir(user_quadlet_dir)
            self._write_managed_text(
                str(user_quadlet_dir / "dev-tools.container"),
                "[Unit]\n"
                "Description=Development tools (user-level)\n"
                "\n"
                "[Container]\n"
                "Image=quay.io/toolbox/toolbox:latest\n"
                "Volume=%h/projects:/projects:Z\n"
                "\n"
                "[Install]\n"
                "WantedBy=default.target\n",
            )
            if not self.dry_run and self._appuser_created:
                self.run_cmd(
                    ["chown", "-R", "appuser:appgroup",
                     str(user_quadlet_dir.parent.parent.parent)],
                    check=False,
                )

    # ── Non-RPM Software ──────────────────────────────────────────────────────

    def drift_nonrpm(self) -> None:
        if "nonrpm" in self.skip:
            _skip("Skipping Non-RPM section (--skip-nonrpm)")
            return

        self._next_step("nonrpm")

        # Minimal: Python venv with flask, gunicorn, requests
        _info(f"{_I.PUZZLE}  Creating Python venv at {MYAPP_VENV}")
        self.run_cmd(["python3", "-m", "venv", MYAPP_VENV], check=False)
        self.run_cmd(
            [f"{MYAPP_VENV}/bin/pip", "install", "--quiet", *MYAPP_PACKAGES],
            check=False,
        )
        # requirements.txt beside the venv is what lifts it to high
        # confidence, which is what renders active Containerfile lines.
        self._write_venv_requirements(
            MYAPP_DIR, MYAPP_VENV, MYAPP_REQUIREMENTS_FALLBACK,
        )

        # Minimal: venv outside every default scan root — only reachable
        # with --scan-path
        self._create_scan_path_venv()

        # Minimal: download yq as a real Go binary (gives inspectah a
        # .note.go.buildid ELF section to detect)
        self._download_go_probe()

        if self.needs_profile("standard"):
            # npm project — nodejs installed via BASE_PACKAGES
            self._create_npm_project()

            # npm global packages — unscoped and scoped, multi-prefix
            self._create_npm_globals()

            # C-extension .so files in pip site-packages
            self._create_pip_c_extensions()

            # Legacy app venv — --system-site-packages plus a requirements.txt
            self._create_legacy_app_venv()

            # Git-initialised dir with a remote URL
            git_dir = "/opt/tools/some-tool"
            _info(f"{_I.PUZZLE}  Initialising git repo at {git_dir}")
            self._ensure_dir(Path(git_dir))
            self.run_cmd(["git", "-C", git_dir, "init", "--quiet"],
                         check=False)
            # Check if remote already exists before adding (silent probe)
            remote_check = subprocess.run(
                ["git", "-C", git_dir, "remote", "get-url", "origin"],
                capture_output=True, check=False,
            )
            if remote_check.returncode == 0:
                _sub("git remote 'origin' already exists — skipping")
            else:
                self.run_cmd(
                    ["git", "-C", git_dir, "remote", "add", "origin",
                     "https://github.com/example/some-tool.git"],
                    check=False,
                )

            # Shell script at /usr/local/bin — non-binary script detection
            self._write_managed_text(
                "/usr/local/bin/deploy.sh",
                "#!/bin/sh\n"
                "# Deploy script — driftify synthetic fixture\n"
                "# inspectah should detect this as a non-RPM script\n"
                "APP_DIR=/opt/myapp\n"
                "VENV=${APP_DIR}/venv\n"
                'echo "[deploy] Stopping service..."\n'
                "systemctl stop myapp || true\n"
                'echo "[deploy] Pulling latest code..."\n'
                "git -C ${APP_DIR} pull\n"
                'echo "[deploy] Installing dependencies..."\n'
                "${VENV}/bin/pip install -r ${APP_DIR}/requirements.txt\n"
                'echo "[deploy] Starting service..."\n'
                "systemctl start myapp\n",
                mode=0o755,
            )

            # Files in RPM-owned /usr tree (image-mode violation)
            _info(f"{_I.WARN}  Planting non-RPM files in /usr (image-mode violation fixtures)")
            self._write_managed_text(
                "/usr/bin/custom-tool",
                "#!/bin/bash\n"
                "# Non-RPM script in /usr/bin — driftify fixture\n"
                "# In image mode, /usr is read-only (composefs). This file\n"
                "# must be COPY'd into the image at build time.\n"
                'echo "custom-tool running"\n',
            )
            if not self.dry_run:
                os.chmod("/usr/bin/custom-tool", 0o755)

            self._write_managed_text(
                "/usr/lib/systemd/system/myapp.service",
                "[Unit]\n"
                "Description=Custom App Service (driftify fixture)\n"
                "After=network.target\n\n"
                "[Service]\n"
                "Type=simple\n"
                "ExecStart=/usr/bin/custom-tool\n"
                # StateDirectory gives /var/lib/myapp a declarative backing.
                # inspectah's storage inspector greps the unit directories
                # for StateDirectory=/CacheDirectory=/LogsDirectory= and
                # classifies the /var dir as StateDirectory-backed rather
                # than unbacked; without a unit like this, that backing
                # class has no fixture.
                "StateDirectory=myapp\n"
                "Restart=on-failure\n\n"
                "[Install]\n"
                "WantedBy=multi-user.target\n",
            )

            self._ensure_dir(Path("/usr/share/myapp"))
            self._write_managed_text(
                "/usr/share/myapp/config.default",
                "# Shared data — driftify fixture\n"
                "default_timeout=30\n",
            )
            self._write_managed_text(
                "/usr/share/myapp/templates.json",
                '{"version": 1, "templates": ["base", "extended"]}\n',
            )

        if self.needs_profile("kitchen-sink"):
            # Ruby + gems: exercises non-RPM language package detection
            self._install_ruby_gems()

            # scan-home and /var/www fixtures — language environments in simulated user homes
            self._create_scan_home_fixtures()

            # system_site_packages venv — venv with include-system-site-packages
            self._create_system_site_packages_venv()

            # Mystery binary: stripped copy of /usr/bin/true — no metadata,
            # no build ID; inspectah should flag this as unknown provenance
            mystery = "/usr/local/bin/mystery-tool"
            _info(f"{_I.PUZZLE}  Creating mystery binary at {mystery}")
            if not self.dry_run:
                import shutil as _shutil
                _shutil.copy2("/usr/bin/true", mystery)
                os.chmod(mystery, 0o755)
                self.run_cmd(["strip", mystery], check=False)
            else:
                _dry(f"cp /usr/bin/true {mystery} && strip {mystery}")

            _info(f"{_I.WARN}  Planting deep /usr fixtures (kitchen-sink)")
            self._write_managed_text(
                "/usr/sbin/custom-daemon",
                "#!/bin/bash\n# Daemon stub — driftify fixture\nexit 0\n",
            )
            if not self.dry_run:
                os.chmod("/usr/sbin/custom-daemon", 0o755)

            # Stub library in /usr/lib64
            self._write_managed_text(
                "/usr/lib64/libcustom.so",
                "# Stub .so — driftify fixture\n"
                "# Not a real ELF binary; exercises /usr unmanaged file detection\n",
            )

            # Helper script at spec-exact path
            self._write_managed_text(
                "/usr/libexec/myapp-helper",
                "#!/bin/bash\n# Helper script — driftify fixture\nexit 0\n",
            )
            if not self.dry_run:
                os.chmod("/usr/libexec/myapp-helper", 0o755)

    def _download_go_probe(self) -> None:
        """Download yq from GitHub releases as a real Go binary."""
        import platform
        import urllib.request

        dest = "/usr/local/bin/driftify-probe"
        arch_map = {"x86_64": "amd64", "aarch64": "arm64", "arm64": "arm64"}
        arch = arch_map.get(platform.machine())

        if arch is None:
            _warn(f"Unsupported arch {platform.machine()} — skipping Go probe download")
            return

        url = (
            f"https://github.com/mikefarah/yq/releases/latest/download/"
            f"yq_linux_{arch}"
        )

        if self.dry_run:
            _dry(f"download {url} → {dest}")
            return

        _info(f"{_I.DOWNLOAD}  Downloading yq ({arch}) → {dest}")
        try:
            with urllib.request.urlopen(url, timeout=60) as resp:
                with open(dest, "wb") as fh:
                    fh.write(resp.read())
            os.chmod(dest, 0o755)
            _info(f"  Go binary written to {dest}")
        except Exception as exc:
            _warn(f"yq download failed: {exc}")

    def _create_npm_project(self) -> None:
        """Create a minimal npm project at /opt/webapp/."""
        npm_dir = "/opt/webapp"
        _info(f"{_I.PUZZLE}  Creating npm project at {npm_dir}")
        self._ensure_dir(Path(npm_dir))
        self._write_managed_text(
            f"{npm_dir}/package.json",
            '{\n'
            '  "name": "myapp-web",\n'
            '  "version": "1.0.0",\n'
            '  "description": "Driftify synthetic npm project",\n'
            '  "main": "index.js",\n'
            '  "scripts": {\n'
            '    "start": "node index.js"\n'
            '  },\n'
            '  "dependencies": {\n'
            '    "express": "^4.18.0",\n'
            '    "lodash": "^4.17.21"\n'
            '  }\n'
            '}\n',
        )
        self.run_cmd(
            ["npm", "install", "--prefix", npm_dir, "--quiet"],
            check=False,
        )

    def _create_npm_globals(self) -> None:
        """Create npm global packages — unscoped and scoped, multi-prefix."""
        _info(f"{_I.PUZZLE}  Installing npm global packages")

        # Install to /usr/lib/node_modules (system default)
        self.run_cmd(
            ["npm", "install", "-g", "--quiet", "pm2", "typescript"],
            check=False,
        )

        # Install scoped packages to /usr/local/lib/node_modules
        self.run_cmd(
            ["npm", "install", "-g", "--prefix", "/usr/local", "--quiet",
             "@angular/cli", "@types/node"],
            check=False,
        )

    def _write_venv_requirements(self, app_dir: str, venv_path: str,
                                 fallback: str) -> None:
        """Write requirements.txt beside a venv, from `pip freeze` when possible.

        `--local` keeps system site-packages out of the listing, which
        matters for the --system-site-packages venv: without it the file
        would inventory the host's RPM-installed Python packages too.
        """
        result = self.run_cmd(
            [f"{venv_path}/bin/pip", "freeze", "--local"],
            check=False, capture=True,
        )
        frozen = ""
        if result is not None and result.returncode == 0:
            frozen = result.stdout or ""
        if not frozen.strip():
            if not self.dry_run:
                _sub("pip freeze produced nothing — writing static requirements")
            frozen = fallback
        self._write_managed_text(f"{app_dir}/requirements.txt", frozen)

    def _create_scan_path_venv(self) -> None:
        """Create a venv outside inspectah's default scan roots."""
        _info(f"{_I.PUZZLE}  Creating venv at {REPORTING_VENV} "
              f"(needs --scan-path {REPORTING_DIR})")
        self.run_cmd(["python3", "-m", "venv", REPORTING_VENV], check=False)
        self.run_cmd(
            [f"{REPORTING_VENV}/bin/pip", "install", "--quiet",
             *REPORTING_PACKAGES],
            check=False,
        )

    def _create_legacy_app_venv(self) -> None:
        """Create a --system-site-packages venv that has a requirements.txt.

        The kitchen-sink /opt/shared-venv already covers the flag without a
        manifest; this one pairs the flag with high confidence, which is the
        combination that renders an active
        `RUN python3 -m venv --system-site-packages ...` line.
        """
        _info(f"{_I.PUZZLE}  Creating legacy-app venv at {LEGACY_APP_VENV}")
        self.run_cmd(
            ["python3", "-m", "venv", "--system-site-packages", LEGACY_APP_VENV],
            check=False,
        )
        # --ignore-installed forces the packages into the venv's own
        # site-packages. Without it pip treats anything already present in
        # the visible system site-packages as satisfied and installs
        # nothing, leaving the venv with an empty package inventory.
        self.run_cmd(
            [f"{LEGACY_APP_VENV}/bin/pip", "install", "--quiet",
             "--ignore-installed", *LEGACY_APP_PACKAGES],
            check=False,
        )
        self._write_venv_requirements(
            LEGACY_APP_DIR, LEGACY_APP_VENV, LEGACY_APP_REQUIREMENTS_FALLBACK,
        )

    def _create_pip_c_extensions(self) -> None:
        """Create C-extension .so files in pip site-packages."""
        _info(f"{_I.PUZZLE}  Creating C-extension fixtures in site-packages")

        # Resolve actual site-packages path dynamically
        venv_base = MYAPP_VENV
        import glob
        site_packages_candidates = glob.glob(f"{venv_base}/lib/python3.*/site-packages")
        if not site_packages_candidates:
            _warn(f"No site-packages found under {venv_base}/lib/python3.*/")
            return
        site_packages = site_packages_candidates[0]

        # Create package subdirectory with C-extension
        numpy_core = f"{site_packages}/numpy/core"
        self._ensure_dir(Path(numpy_core))
        self._write_managed_text(
            f"{numpy_core}/_multiarray.so",
            "# Stub C-extension .so — driftify fixture\n"
            "# Real C-extensions are ELF binaries; this is a text stub\n"
            "# for detection testing\n",
        )

        # Create top-level C-extension
        self._write_managed_text(
            f"{site_packages}/ujson.cpython-311-x86_64-linux-gnu.so",
            "# Stub C-extension .so — driftify fixture\n"
            "# Simulates a compiled extension module\n",
        )

    def _create_scan_home_fixtures(self) -> None:
        """Create language environments under simulated user homes and /var/www."""
        _info(f"{_I.PUZZLE}  Creating scan-home and /var/www fixtures")

        # Only create if appuser exists (created in drift_users)
        if not self._user_exists("appuser"):
            _sub("appuser doesn't exist — skipping scan-home fixtures")
            return

        # Python venv in user home
        home_venv = "/home/appuser/.local/venv"
        _info(f"  Creating venv at {home_venv}")
        self.run_cmd(["python3", "-m", "venv", home_venv], check=False)
        self.run_cmd(
            [f"{home_venv}/bin/pip", "install", "--quiet", "Django", "celery"],
            check=False,
        )

        # npm project in user home
        home_npm = "/home/appuser/myproject"
        self._ensure_dir(Path(home_npm))
        self._write_managed_text(
            f"{home_npm}/package.json",
            '{\n'
            '  "name": "user-project",\n'
            '  "version": "0.1.0",\n'
            '  "dependencies": {\n'
            '    "react": "^18.0.0"\n'
            '  }\n'
            '}\n',
        )
        self.run_cmd(
            ["npm", "install", "--prefix", home_npm, "--quiet"],
            check=False,
        )

        # Fix ownership for user home fixtures
        if not self.dry_run:
            self.run_cmd(
                ["chown", "-R", "appuser:appgroup", "/home/appuser/.local"],
                check=False,
            )
            self.run_cmd(
                ["chown", "-R", "appuser:appgroup", home_npm],
                check=False,
            )

        # /var/www Node deployment
        www_app = "/var/www/webapp"
        self._ensure_dir(Path(www_app))
        self._write_managed_text(
            f"{www_app}/package.json",
            '{\n'
            '  "name": "www-webapp",\n'
            '  "version": "1.0.0",\n'
            '  "dependencies": {\n'
            '    "express": "^4.18.0",\n'
            '    "helmet": "^7.0.0"\n'
            '  }\n'
            '}\n',
        )
        self.run_cmd(
            ["npm", "install", "--prefix", www_app, "--quiet"],
            check=False,
        )

        # /var/www Django venv
        www_django = "/var/www/django-app"
        www_venv = f"{www_django}/venv"
        _info(f"  Creating Django venv at {www_venv}")
        self._ensure_dir(Path(www_django))
        self.run_cmd(["python3", "-m", "venv", www_venv], check=False)
        self.run_cmd(
            [f"{www_venv}/bin/pip", "install", "--quiet", "Django==4.2"],
            check=False,
        )

    def _create_system_site_packages_venv(self) -> None:
        """Create a venv with include-system-site-packages = true."""
        _info(f"{_I.PUZZLE}  Creating venv with system-site-packages enabled")

        venv_path = "/opt/shared-venv"
        self.run_cmd(
            ["python3", "-m", "venv", "--system-site-packages", venv_path],
            check=False,
        )
        self.run_cmd(
            [f"{venv_path}/bin/pip", "install", "--quiet", "pytest", "black"],
            check=False,
        )

        # Verify pyvenv.cfg has the flag
        pyvenv_cfg = Path(f"{venv_path}/pyvenv.cfg")
        if pyvenv_cfg.exists() and not self.dry_run:
            with open(pyvenv_cfg) as fh:
                content = fh.read()
                if "include-system-site-packages = true" in content:
                    _info("  ✓ system-site-packages enabled in pyvenv.cfg")
                else:
                    _warn("  system-site-packages not found in pyvenv.cfg")

    # ── Kernel / Boot ──────────────────────────────────────────────────────

    def drift_kernel(self) -> None:
        if "kernel" in self.skip:
            _skip("Skipping Kernel section (--skip-kernel)")
            return

        self._next_step("kernel")

        # Minimal: sysctl overrides
        self._write_managed_text(
            "/etc/sysctl.d/99-driftify.conf",
            "# Network performance tuning — driftify synthetic fixture\n"
            "# inspectah should detect these as non-default sysctl values\n"
            "net.core.somaxconn = 4096\n"
            "net.ipv4.tcp_max_syn_backlog = 8192\n"
            "net.ipv4.ip_local_port_range = 1024 65535\n"
            "vm.swappiness = 10\n"
            "fs.file-max = 2097152\n"
            "net.ipv4.tcp_keepalive_time = 600\n",
        )
        _info(f"{_I.LINUX}  Applying sysctls live")
        self.run_cmd(["sysctl", "-p", "/etc/sysctl.d/99-driftify.conf"],
                     check=False)

        if self.needs_profile("standard"):
            # Module load config
            self._write_managed_text(
                "/etc/modules-load.d/driftify.conf",
                "# Kernel modules — driftify synthetic fixture\n"
                "# inspectah should flag br_netfilter as explicitly configured\n"
                "br_netfilter\n",
            )
            _info(f"{_I.LINUX}  Loading br_netfilter")
            self.run_cmd(["modprobe", "br_netfilter"], check=False)

            # modprobe.d options — persistent per-module parameter;
            # exercises inspectah's modprobe.d config capture path
            self._write_managed_text(
                "/etc/modprobe.d/driftify.conf",
                "# Module parameters — driftify synthetic fixture\n"
                "# inspectah should detect this as a persistent modprobe.d config\n"
                "options br_netfilter nf_conntrack_max=131072\n",
            )

            # Dracut config
            self._write_managed_text(
                "/etc/dracut.conf.d/driftify.conf",
                "# Custom dracut config — driftify synthetic fixture\n"
                'add_drivers+=" overlay "\n'
                'compress="gzip"\n',
            )

            # Custom tuned profile directory
            _info(f"{_I.LINUX}  Creating custom tuned profile")
            self._ensure_dir(Path("/etc/tuned/myapp"))
            self._write_managed_text(
                "/etc/tuned/myapp/tuned.conf",
                "[main]\n"
                "summary=Custom app server profile — driftify fixture\n"
                "include=throughput-performance\n\n"
                "[sysctl]\n"
                "vm.dirty_ratio=15\n"
                "vm.dirty_background_ratio=5\n\n"
                "[disk]\n"
                "readahead=>4096\n\n"
                "[cpu]\n"
                "governor=performance\n"
                "energy_perf_bias=performance\n",
            )

            # Hugepages sysctl
            self._write_managed_text(
                "/etc/sysctl.d/hugepages.conf",
                "# Hugepages — driftify fixture\n"
                "vm.nr_hugepages = 128\n",
            )
            self.run_cmd(
                ["sysctl", "-p", "/etc/sysctl.d/hugepages.conf"],
                check=False,
            )

            # Disable transparent hugepages: live runtime change + persisted config
            _info(f"{_I.LINUX}  Disabling transparent hugepages")
            thp_path = "/sys/kernel/mm/transparent_hugepage/enabled"
            if not self.dry_run:
                try:
                    with open(thp_path, "w") as f:
                        f.write("never")
                except (OSError, IOError):
                    _warn(f"Could not write to {thp_path}")
            else:
                _dry(f"echo never > {thp_path}")
            # Persist via GRUB arg
            self._append_kernel_cmdline_arg("transparent_hugepage=never")
            # Also persist via sysctl for the defrag side
            self._write_managed_text(
                "/etc/sysctl.d/thp.conf",
                "# Disable THP defrag — driftify fixture\n"
                "vm.compaction_proactiveness = 0\n",
            )

            # GRUB hardening — add audit=1 at standard profile so inspectah's
            # GRUB defaults detection fires without requiring kitchen-sink
            if not self.needs_profile("kitchen-sink"):
                self._append_kernel_cmdline_arg("audit=1")

        if self.needs_profile("kitchen-sink"):
            _info(f"{_I.LINUX}  Adding CPU isolation GRUB args")
            self._append_kernel_cmdline_arg(
                "isolcpus=2-3 nohz_full=2-3 rcu_nocbs=2-3"
            )

            self._write_managed_text(
                "/etc/sysconfig/irqbalance",
                '# IRQ affinity — driftify fixture\n'
                'IRQBALANCE_BANNED_CPULIST=2-3\n'
                '#IRQBALANCE_ARGS=\n',
            )

            self._write_managed_text(
                "/etc/sysctl.d/numa.conf",
                "# NUMA tuning — driftify fixture\n"
                "vm.zone_reclaim_mode = 1\n",
            )
            self.run_cmd(
                ["sysctl", "-p", "/etc/sysctl.d/numa.conf"],
                check=False,
            )

            self._write_managed_text(
                "/etc/udev/rules.d/60-scheduler.rules",
                '# Disk scheduler — driftify fixture\n'
                'ACTION=="add|change", KERNEL=="sd[a-z]", '
                'ATTR{queue/scheduler}="mq-deadline"\n',
            )

            self._append_kernel_cmdline_arg("panic=60 audit=1")

    def _append_kernel_cmdline_arg(self, args: str) -> None:
        """Append args to GRUB_CMDLINE_LINUX in /etc/default/grub (idempotent)."""
        grub_path = GRUB_DEFAULT_PATH
        path = Path(grub_path)
        if not path.exists():
            _warn(f"{grub_path} not found — skipping grub modification")
            return
        with open(path) as fh:
            content = fh.read()

        def _append(m):
            existing = m.group(1).rstrip()
            existing_args = existing.split() if existing else []
            new_args = [a for a in args.split() if a not in existing_args]
            if not new_args:
                return m.group(0)
            sep = " " if existing else ""
            return f'GRUB_CMDLINE_LINUX="{existing}{sep}{" ".join(new_args)}"'

        new_content, n = re.subn(
            r'GRUB_CMDLINE_LINUX="([^"]*)"', _append, content
        )
        if n == 0:
            _warn("GRUB_CMDLINE_LINUX not found — skipping grub modification")
            return
        self._write_managed_text(grub_path, new_content)

    # ── SELinux / Security ─────────────────────────────────────────────────

    def drift_selinux(self) -> None:
        if "selinux" in self.skip:
            _skip("Skipping SELinux section (--skip-selinux)")
            return

        self._next_step("selinux")

        # Minimal: non-default SELinux boolean
        _info(f"{_I.SHIELD}  Setting httpd_can_network_connect on")
        self.run_cmd(
            ["setsebool", "-P", "httpd_can_network_connect", "on"],
            check=False,
        )

        if self.needs_profile("standard"):
            _info(f"{_I.SHIELD}  Setting httpd_can_network_relay on")
            self.run_cmd(
                ["setsebool", "-P", "httpd_can_network_relay", "on"],
                check=False,
            )

            # Custom SELinux file context for /srv/www
            self._add_selinux_fcontext()

            # Custom audit rules
            self._ensure_dir(Path("/etc/audit/rules.d"))
            self._write_managed_text(
                "/etc/audit/rules.d/driftify.rules",
                "# Custom audit rules — driftify synthetic fixture\n"
                "-a always,exit -F arch=b64 -S open"
                " -F dir=/etc/myapp -F success=1 -k myapp-config\n"
                "-a always,exit -F arch=b64 -S execve"
                " -F uid=1001 -k appuser-exec\n",
            )
            self._write_managed_text(
                "/etc/audit/rules.d/driftify-file-watch.rules",
                "-w /etc/shadow -p wa -k shadow-changes\n"
                "-w /etc/passwd -p wa -k passwd-changes\n"
                "-a always,exit -F arch=b64 -S execve -F euid=0 -k root-commands\n",
            )

        if self.needs_profile("kitchen-sink"):
            self._install_selinux_module()

    def _install_selinux_module(self) -> None:
        """Compile and install a minimal custom SELinux policy module."""
        import shutil
        import tempfile

        for tool in ("checkmodule", "semodule_package"):
            if not shutil.which(tool):
                _warn(f"{tool} not found — skipping SELinux module install")
                return

        te_src = (
            "module myapp 1.0;\n\n"
            "require {\n"
            "    type httpd_t;\n"
            "    type http_port_t;\n"
            "    class tcp_socket name_connect;\n"
            "}\n\n"
            "allow httpd_t http_port_t:tcp_socket name_connect;\n"
        )

        if self.dry_run:
            _dry("compile + semodule -i myapp.pp")
            return

        td = tempfile.mkdtemp(prefix="driftify-selinux-")
        try:
            te  = os.path.join(td, "myapp.te")
            mod = os.path.join(td, "myapp.mod")
            pp  = os.path.join(td, "myapp.pp")
            with open(te, "w") as fh:
                fh.write(te_src)
            r = subprocess.run(
                ["checkmodule", "-M", "-m", "-o", mod, te],
                check=False, capture_output=True, text=True,
            )
            if r.returncode != 0:
                _warn(f"checkmodule failed: {r.stderr.strip()}")
                return
            r = subprocess.run(
                ["semodule_package", "-o", pp, "-m", mod],
                check=False, capture_output=True, text=True,
            )
            if r.returncode != 0:
                _warn(f"semodule_package failed: {r.stderr.strip()}")
                return
            r = subprocess.run(
                ["semodule", "-i", pp],
                check=False, capture_output=True, text=True,
            )
            if r.returncode != 0:
                _warn(f"semodule -i failed: {r.stderr.strip()}")
                return
            _info(f"{_I.SHIELD}  Installed SELinux module: myapp")
        finally:
            import shutil as _shutil
            _shutil.rmtree(td, ignore_errors=True)

    # ── Coverage gap methods (spec 2026-03-17-coverage-gaps-design) ───────────

    def _set_locale_timezone(self) -> None:
        _info(f"{_I.WRENCH}  Setting locale to en_GB.UTF-8")
        self.run_cmd(["localectl", "set-locale", "LANG=en_GB.UTF-8"], check=False)
        _info(f"{_I.CLOCK}  Setting timezone to America/Chicago")
        self.run_cmd(["timedatectl", "set-timezone", "America/Chicago"], check=False)

    def _set_tuned_profile(self) -> None:
        import shutil as _shutil_tuned
        if not _shutil_tuned.which("tuned-adm"):
            _info(f"{_I.DOWNLOAD}  tuned not found — installing")
            self.run_cmd(["dnf", "install", "-y", "tuned"], check=False)
            self.run_cmd(["systemctl", "enable", "--now", "tuned"], check=False)
        _info(f"{_I.COGS}  Setting tuned profile to throughput-performance")
        self.run_cmd(["tuned-adm", "profile", "throughput-performance"], check=False)

    def _modify_nsswitch(self) -> None:
        """Append sss to passwd/group/shadow lines in /etc/nsswitch.conf."""
        path_str = "/etc/nsswitch.conf"
        path = Path(path_str)
        if not path.exists():
            _warn(f"{path_str} not found — skipping nsswitch modification")
            return
        if not self.dry_run:
            with open(path) as fh:
                content = fh.read()
            if re.search(r"^passwd:.*\bsss\b", content, re.MULTILINE):
                _info("nsswitch.conf already has sss — skipping")
                return
        _info(f"{_I.WRENCH}  Adding sss to passwd/group/shadow in /etc/nsswitch.conf")
        for key in ("passwd", "group", "shadow"):
            self.run_cmd(
                ["sed", "-i", f"s/^{key}:.*/& sss/", path_str],
                check=False,
            )

    def _modify_nsswitch_winbind(self) -> None:
        """Append winbind after sss on passwd/group lines (kitchen-sink fleet variant)."""
        path_str = "/etc/nsswitch.conf"
        path = Path(path_str)
        if not path.exists():
            _warn(f"{path_str} not found — skipping nsswitch winbind modification")
            return
        if self.dry_run:
            _dry(f"modify {path_str}: replace sss with sss winbind on passwd/group lines")
            return
        with open(path) as fh:
            lines = fh.readlines()
        if any(re.match(r"^passwd:.*\bwinbind\b", l) for l in lines):
            _info("nsswitch.conf passwd line already has winbind — skipping")
            return
        _info(
            f"{_I.WRENCH}  Adding winbind after sss in nsswitch.conf "
            "passwd/group (kitchen-sink)"
        )
        modified = []
        for line in lines:
            if (
                re.match(r"^(passwd:|group:)", line)
                and "sss" in line
                and "winbind" not in line
            ):
                line = re.sub(r"\bsss\b", "sss winbind", line)
            modified.append(line)
        with open(path, "w") as fh:
            fh.writelines(modified)
        _info(f"Updated {path}")

    def _install_sssd_kerberos(self) -> None:
        sssd_conf = (
            "[sssd]\n"
            "domains = example.com\n"
            "services = nss, pam\n"
            "\n"
            "[domain/example.com]\n"
            "id_provider = ldap\n"
            "auth_provider = krb5\n"
            "ldap_uri = ldap://ldap.example.com\n"
            "krb5_server = kerberos.example.com\n"
            "krb5_realm = EXAMPLE.COM\n"
        )
        krb5_conf = (
            "[libdefaults]\n"
            "default_realm = EXAMPLE.COM\n"
            "dns_lookup_realm = false\n"
            "dns_lookup_kdc = true\n"
            "\n"
            "[realms]\n"
            "EXAMPLE.COM = {\n"
            "    kdc = kerberos.example.com\n"
            "    admin_server = kerberos.example.com\n"
            "}\n"
            "\n"
            "[domain_realm]\n"
            ".example.com = EXAMPLE.COM\n"
            "example.com = EXAMPLE.COM\n"
        )
        _info(f"{_I.DOWNLOAD}  Installing sssd sssd-krb5")
        self.run_cmd(["dnf", "install", "-y", "sssd", "sssd-krb5"], check=False)
        self._ensure_dir(Path("/etc/sssd"))
        self._write_managed_text("/etc/sssd/sssd.conf", sssd_conf, mode=0o600)
        self._write_managed_text("/etc/krb5.conf", krb5_conf)
        _info(f"{_I.TOGGLE}  Enabling sssd")
        self.run_cmd(["systemctl", "enable", "sssd"], check=False)

    def _set_alternatives(self) -> None:
        if not self._check_command("alternatives"):
            return
        if self.dry_run:
            _dry("alternatives --display python3")
            _dry("alternatives --set python3 /usr/bin/python3.X  # (non-default version)")
            return
        r = subprocess.run(
            ["alternatives", "--display", "python3"],
            capture_output=True, text=True, check=False,
        )
        if r.returncode != 0:
            _sub("no python3 alternatives registered — skipping")
            return
        current_match = re.search(r"link currently points to (\S+)", r.stdout)
        current = current_match.group(1) if current_match else None
        available = re.findall(
            r"^(/usr/bin/python3\S*)\s+-\s+priority", r.stdout, re.MULTILINE
        )
        non_default = [a for a in available if a != current]
        if not non_default:
            _warn("Only one python3 alternative available — skipping alternatives change")
            return
        target = non_default[0]
        _info(f"{_I.WRENCH}  Setting alternatives python3 \u2192 {target}")
        self.run_cmd(["alternatives", "--set", "python3", target], check=False)

    def _add_selinux_fcontext(self) -> None:
        if not self._check_command("semanage"):
            return
        _info(f"{_I.SHIELD}  Creating /srv/www and adding httpd_sys_content_t fcontext")
        self._ensure_dir(Path("/srv/www"))
        self.run_cmd(
            ["semanage", "fcontext", "-a", "-t", "httpd_sys_content_t",
             "/srv/www(/.*)?"],
            check=False,
        )
        self.run_cmd(["restorecon", "-Rv", "/srv/www"], check=False)

    def _install_mixed_arch(self) -> None:
        import platform
        if platform.machine() != "x86_64":
            _sub(f"skipping glibc.i686 — not available on {platform.machine()}")
            return
        _info(f"{_I.PACKAGE}  Installing glibc.i686 (32-bit compatibility)")
        self.run_cmd(["dnf", "install", "-y", "glibc.i686"], check=False)

    def _install_duplicate_package(self) -> None:
        """Force-install an older package version to create a duplicate RPM DB entry.

        Intentionally fragile — see spec item 9 for rationale.  Errors are
        logged and do not abort the profile run.
        """
        import platform
        arch = platform.machine()
        vault_urls: dict[int, str] = {
            9: (
                "https://vault.centos.org/9-stream/BaseOS/x86_64/os/Packages/"
                "zlib-1.2.11-38.el9.x86_64.rpm"
            ),
        }
        pkg_url = vault_urls.get(self.os_major)
        if pkg_url is None or arch != "x86_64":
            _warn(
                f"No duplicate-package fixture URL for "
                f"{self.os_id} {self.os_major} {arch} — skipping"
            )
            return
        _info(f"{_I.PACKAGE}  Attempting force-install of older zlib for duplicate detection")
        if self.dry_run:
            _dry(f"rpm --force --nodeps -i {pkg_url}")
            return
        try:
            result = subprocess.run(
                ["rpm", "--force", "--nodeps", "-i", pkg_url],
                check=False, capture_output=True, text=True,
            )
            if result.returncode != 0:
                _warn(
                    f"Duplicate package install failed (non-fatal): "
                    f"{result.stderr.strip()[:200]}"
                )
            else:
                _info("Older zlib installed alongside current version")
        except Exception as exc:
            _warn(f"Duplicate package install failed (non-fatal): {exc}")

    def _install_ruby_gems(self) -> None:
        _info(f"{_I.PUZZLE}  Installing ruby and gems (bundler, sinatra)")
        self.run_cmd(["dnf", "install", "-y", "ruby"], check=False)
        self.run_cmd(
            ["gem", "install", "bundler", "sinatra", "--no-document"],
            check=False,
        )

    def _find_inspectah(self):
        """Locate the inspectah binary: ./inspectah first, then $PATH."""
        import shutil as _shutil
        local = Path("./inspectah")
        if local.is_file() and os.access(local, os.X_OK):
            return str(local.resolve())
        result = _shutil.which("inspectah")
        if result:
            return result
        return None

    def _launch_inspectah(self) -> None:
        """Run 'inspectah scan' to inspect the drifted system."""
        _banner(f"{_I.ROCKET}  Launching inspectah")

        binary = self._find_inspectah()
        if binary is None:
            _warn("inspectah binary not found in current directory or $PATH.")
            _warn("Install inspectah from https://github.com/marrusl/inspectah/releases")
            return

        cmd = [binary, "scan", "--preserve", "all", "--ack-sensitive", "-o", self.inspectah_output]
        _info(f"{_I.DATABASE}  Output: {self.inspectah_output}")

        if self.dry_run:
            _dry(" ".join(cmd))
            return

        try:
            if not self.quiet:
                _info(f"Running: {' '.join(cmd)}")
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
            )
            captured_lines: list[str] = []
            if proc.stdout is None:
                _warn("inspectah subprocess produced no output")
                return
            for line in proc.stdout:
                print(line, end="", flush=True)
                captured_lines.append(line)
            proc.wait()
            captured = "".join(captured_lines)

            if proc.returncode != 0:
                _warn(f"inspectah failed with exit code {proc.returncode}")
                _AUTH_PATTERNS = (
                    "unauthorized",
                    "authentication required",
                    "login",
                    "registry.redhat.io",
                )
                if any(p in captured.lower() for p in _AUTH_PATTERNS):
                    _warn(
                        "Hint: run 'sudo podman login registry.redhat.io'"
                        " before using --run-inspectah on RHEL hosts."
                    )
            else:
                output_path = Path(self.inspectah_output).resolve()
                parent_path = output_path.parent
                tarballs = list(parent_path.glob("*.tar.gz"))
                if tarballs:
                    self._print_next_steps()
                else:
                    _warn(f"inspectah completed but no tarball found in {parent_path}")
        except Exception as exc:
            _warn(f"Could not launch inspectah: {exc}")

    def _print_next_steps(self) -> None:
        """Print a 'Next steps' block after a successful inspectah run."""
        import socket as _socket
        hostname = _socket.gethostname()
        output_path = Path(self.inspectah_output).resolve()
        parent_path = output_path.parent
        tarballs = sorted(parent_path.glob("*.tar.gz"), key=lambda p: p.stat().st_mtime)
        tarball_name = tarballs[-1].name if tarballs else f"inspectah-output-{hostname}-*.tar.gz"
        print()
        _banner(f"{_I.DOWNLOAD}  Next steps")
        _info(f"{_I.ROCKET}  Copy the tarball to your workstation and review:")
        _info(f"             scp {hostname}:{parent_path / tarball_name} .")
        _info(f"             inspectah refine {tarball_name}")

    def _print_summary_banner(self, outcome: str = "complete", icon: str = _I.CHECK) -> None:
        """Print the closing banner with the profile and the elapsed time."""
        elapsed = time.monotonic() - self._t0
        m, s = divmod(int(elapsed), 60)
        _banner(f"{icon}  driftify {outcome} "
                f"({self.profile} profile, {m}m {s:02d}s)")

    def _print_stamp_and_hint(self) -> None:
        """Print the stamp path and, unless --run-inspectah, how to run inspectah."""
        print()
        _info(f"{_I.STAMP}  Stamp file: {STAMP_PATH}")
        if not self.run_inspectah and self.is_role:
            # `--run-inspectah` alone selects the standard rung, which a role stamp refuses.
            _info(f"{_I.ROCKET}  Run inspectah: sudo inspectah scan")
        elif not self.run_inspectah:
            _info(f"{_I.ROCKET}  Run inspectah: sudo ./driftify.py --run-inspectah")
            _info(f"             or: sudo inspectah scan")

    def _print_summary(self) -> None:
        if self.is_role:
            self._print_role_summary()
            return
        self._print_summary_banner()

        # ── RPM ──────────────────────────────────────────────────────────────
        if "rpm" not in self.skip:
            _base, _extra, total = self._rpm_package_counts()
            repo_name = "RPM Fusion" if self._is_fedora() else "EPEL"
            rpm_parts = [f"{total} packages requested",
                         f"1 repo added ({repo_name})"]
            if self.needs_profile("standard"):
                rpm_parts += ["1 ghost package", "1 orphaned config"]
            if self.needs_profile("kitchen-sink"):
                rpm_parts += [
                    "postgresql:15 enabled", "curl versionlock added",
                    "glibc.i686", "duplicate package",
                ]
            rpm_str = ", ".join(rpm_parts)
        else:
            rpm_str = "skipped"
        _info(f"{SECTION_ICONS['rpm']}  RPM:        {rpm_str}")

        # ── Services ─────────────────────────────────────────────────────────
        if "services" not in self.skip:
            en  = 2 + (1 if self.needs_profile("standard") else 0)  # +node_exporter
            dis = 1
            mas = 1 + (1 if self.needs_profile("standard") else 0)
            dropin = (1 if self.needs_profile("standard") else 0) + \
                     (1 if self.needs_profile("kitchen-sink") else 0)
            timer_pair = 1 if self.needs_profile("standard") else 0
            legacy_scripts = 1 if self.needs_profile("standard") else 0
            unit_shadows = 1 if self.needs_profile("standard") else 0
            xinetd_svc = 1 if self.needs_profile("kitchen-sink") else 0
            parts = []
            if en:     parts.append(f"{en} enabled")
            if dis:    parts.append(f"{dis} disabled")
            if mas:    parts.append(f"{mas} masked")
            if dropin: parts.append(f"{dropin} drop-in override(s)")
            if timer_pair: parts.append(f"{timer_pair} timer unit pair")
            if legacy_scripts: parts.append(f"{legacy_scripts} legacy SysVinit script(s)")
            if unit_shadows: parts.append(f"{unit_shadows} unit shadow(s)")
            if xinetd_svc: parts.append(f"{xinetd_svc} xinetd service(s)")
            if self.needs_profile("standard"):
                parts.append("tuned\u2192throughput-performance")
            svc_str = ", ".join(parts) if parts else "none"
        else:
            svc_str = "skipped"
        _info(f"{SECTION_ICONS['services']}  Services:   {svc_str}")
        # Unit-state cases, as they turned out: planted with the unit, its
        # state and its link, or skipped with the reason.
        if "services" not in self.skip:
            for status, text in self._unit_cases:
                _sub(text if status == "planted" else f"skipped: {text}")

        # ── Config ───────────────────────────────────────────────────────────
        if "config" not in self.skip:
            cfg_parts = [
                "locale\u2192en_GB", "tz\u2192America/Chicago",
                "RPM + unowned config drift",
            ]
            if self.needs_profile("standard"):
                cfg_parts += [
                    f"nginx on {NGINX_DRIFT_PORT} (http_port_t label)",
                    "nsswitch +sss", "SSSD/Kerberos", "alternatives python3",
                    "auth/identity (IPA certs, keytabs, PAM, authselect)",
                    "tmpfiles.d (2 entries)", "logging/monitoring (rsyslog, journald)",
                    "performance tuning (hugepages, THP)", "cross-tree symlinks (5 entries)"
                ]
            if self.needs_profile("kitchen-sink"):
                cfg_parts += [
                    "nsswitch +winbind", "AD/winbind + LDAP cert",
                    "AIDE, logrotate, auditd", "tmpfiles.d age-based cleanup",
                    "nested symlink chains", "legacy compat (xinetd, anacrontab, cron.allow)"
                ]
            cfg_str = ", ".join(cfg_parts)
        else:
            cfg_str = "skipped"
        _info(f"{SECTION_ICONS['config']}  Config:     {cfg_str}")

        # ── Network ──────────────────────────────────────────────────────────
        if "network" not in self.skip:
            fw_rules = 4 if self.needs_profile("standard") else 3
            net_parts = [f"{fw_rules} firewall rules", "hosts entries"]
            if self.needs_profile("standard"):
                net_parts += ["zone", "NM profile", "proxy", "ifcfg-eth1"]
            net_str = ", ".join(net_parts)
        else:
            net_str = "skipped"
        _info(f"{SECTION_ICONS['network']}  Network:    {net_str}")

        # ── Storage ──────────────────────────────────────────────────────────
        if "storage" not in self.skip:
            sto_str = "fstab + /var storage drift applied"
        else:
            sto_str = "skipped"
        _info(f"{SECTION_ICONS['storage']}  Storage:    {sto_str}")

        # ── Scheduled ────────────────────────────────────────────────────────
        if "scheduled" not in self.skip:
            sch_parts = ["2 cron files"]
            if self.needs_profile("standard"):
                sch_parts += ["1 crontab entry", "1 timer", "1 at job", "1 per-user crontab"]
            if self.needs_profile("kitchen-sink"):
                sch_parts += ["anacrontab entries", "cron.allow"]
            sch_str = ", ".join(sch_parts)
        else:
            sch_str = "skipped"
        _info(f"{SECTION_ICONS['scheduled']}  Scheduled:  {sch_str}")

        # ── Containers ───────────────────────────────────────────────────────
        if "containers" not in self.skip:
            ctr_parts = ["1 quadlet (.container)"]
            if self.needs_profile("standard"):
                ctr_parts += ["redis.container", "myapp.network", "docker-compose.yml"]
            ctr_str = ", ".join(ctr_parts)
        else:
            ctr_str = "skipped"
        _info(f"{SECTION_ICONS['containers']}  Containers: {ctr_str}")

        # ── Non-RPM ──────────────────────────────────────────────────────────
        if "nonrpm" not in self.skip:
            nrpm_parts = ["Python venv + requirements.txt", "scan-path venv",
                          "Go binary (yq)"]
            if self.needs_profile("standard"):
                nrpm_parts += ["npm project", "legacy-app venv", "git repo",
                               "deploy.sh", "3 /usr files"]
            if self.needs_profile("kitchen-sink"):
                nrpm_parts += ["ruby + gems", "3 more /usr files"]
            nrpm_str = ", ".join(nrpm_parts)
        else:
            nrpm_str = "skipped"
        _info(f"{SECTION_ICONS['nonrpm']}  Non-RPM:    {nrpm_str}")

        # ── Kernel ───────────────────────────────────────────────────────────
        if "kernel" not in self.skip:
            ker_parts = ["6 sysctl values applied"]
            if self.needs_profile("standard"):
                ker_parts += ["br_netfilter loaded", "modprobe.d config",
                              "dracut config", "grub audit=1",
                              "hugepages sysctl", "THP disabled"]
            if self.needs_profile("kitchen-sink"):
                ker_parts += ["CPU isolation", "IRQ affinity", "NUMA sysctl"]
            ker_str = ", ".join(ker_parts)
        else:
            ker_str = "skipped"
        _info(f"{SECTION_ICONS['kernel']}  Kernel:     {ker_str}")

        # ── SELinux ──────────────────────────────────────────────────────────
        if "selinux" not in self.skip:
            nb      = 1 + (1 if self.needs_profile("standard") else 0)
            nm      = 1 if self.needs_profile("kitchen-sink") else 0
            audit_n = 2 if self.needs_profile("standard") else 0
            fctx_n  = 1 if self.needs_profile("standard") else 0
            sel_parts = []
            if nb:      sel_parts.append(f"{nb} boolean(s) set")
            if fctx_n:  sel_parts.append(f"{fctx_n} fcontext rule(s)")
            if audit_n: sel_parts.append(f"{audit_n} audit rule file(s)")
            if nm:      sel_parts.append(f"{nm} policy module(s)")
            sel_str = ", ".join(sel_parts) if sel_parts else "none"
        else:
            sel_str = "skipped"
        _info(f"{SECTION_ICONS['selinux']}  SELinux:    {sel_str}")

        # ── Users ────────────────────────────────────────────────────────────
        if "users" not in self.skip:
            usr_n  = 1 + (1 if self.needs_profile("standard") else 0)
            grp_n  = 1 + (1 if self.needs_profile("standard") else 0)
            sudo_n = 1 if self.needs_profile("standard") else 0
            ssh_n  = 1 if self.needs_profile("standard") else 0
            usr_parts = []
            if usr_n:  usr_parts.append(f"{usr_n} user(s)")
            if grp_n:  usr_parts.append(f"{grp_n} group(s)")
            if sudo_n: usr_parts.append(f"{sudo_n} sudoers rule(s)")
            if ssh_n:  usr_parts.append(f"{ssh_n} SSH key(s)")
            usr_str = ", ".join(usr_parts) if usr_parts else "none"
        else:
            usr_str = "skipped"
        _info(f"{SECTION_ICONS['users']}  Users:      {usr_str}")

        # ── Secrets ──────────────────────────────────────────────────────────
        if "secrets" not in self.skip:
            sec_str = "fake secrets planted"
        else:
            sec_str = "skipped"
        _info(f"{SECTION_ICONS['secrets']}  Secrets:    {sec_str}")

        # Placeholder lines for future sections
        for section in SECTIONS:
            if section in self._IMPLEMENTED:
                continue
            icon = SECTION_ICONS[section]
            label = SECTION_LABELS[section]
            _skip(f"{icon}  {label}: not yet implemented")

        if "config" not in self.skip and self.needs_profile("standard"):
            print()
            _warn("WARNING: PermitRootLogin no was written to sshd_config and to "
                  f"the early drop-in {SSHD_DRIFTIFY_DROPIN}.")
            _warn("         sshd enforces it from its next restart or reboot.")

        self._print_stamp_and_hint()

    # ── Role profiles ─────────────────────────────────────────────────────

    def _role_steps(self) -> list:
        """Return the active role's (section, method) steps, in run order."""
        # Order matters: rpm installs what later steps check for; users comes
        # before app.env, whose group is myapp (config), and before the unit
        # that runs as myapp (services); the static tree exists (storage)
        # before SELinux labels it; the labels and the boolean are set before
        # nginx starts; services come last, so `systemctl enable --now` starts
        # units whose files, accounts and labels already exist.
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

    def _run_role(self) -> None:
        """Run each role step not skipped by --skip-<section>."""
        for section, step in self._role_steps():
            if section in self.skip:
                _skip(f"Skipping {SECTION_SKIP_NAMES[section]} section (--skip-{section})")
                continue
            self._next_step(section)
            step()

    def _role_record(self, section: str, status: str, text: str) -> None:
        """Record one role item as "planted" or "skipped".  Never called in a dry run."""
        self._role_log.append((section, status, text))

    def _role_abort(self, reason: str) -> None:
        """Stop the role run: print *reason*, the summary so far, and exit 1."""
        _error(reason)
        self._print_role_summary(stopped=True)
        sys.exit(1)

    def _role_prove(self, section: str, text: str, check, on_fail: str = "abort") -> bool:
        """Record *text* planted when *check()* passes.

        On failure, record it skipped (on_fail="skip") or abort the run.  A dry
        run proves nothing and calls nothing.
        """
        if self.dry_run:
            return True
        if check():
            self._role_record(section, "planted", text)
            return True
        if on_fail == "skip":
            self._role_record(section, "skipped", text)
            return False
        self._role_abort(f"{text}: proof failed")
        return False

    def _role_prereq(self, section: str, item: str, check, reason: str) -> bool:
        """True when *item*'s prerequisite holds; otherwise record *item* skipped.

        Chain calls with `and` so only the first missing prerequisite is
        recorded.  A dry run checks nothing.
        """
        if self.dry_run or check():
            return True
        self._role_record(section, "skipped", f"{item}: {reason}")
        return False

    def _role_cmd(self, section: str, text: str, argv: list) -> bool:
        """Run *argv* and prove it by its exit code; a failure aborts."""
        result = self.run_cmd(argv, check=False)
        return self._role_prove(section, text, lambda: result.returncode == 0)

    def _role_write(self, section: str, text: str, path: str, content: str,
                    mode: int = 0o644) -> None:
        """Write *path* and prove it exists; a missing file aborts."""
        self._write_managed_text(path, content, mode=mode)
        self._role_prove(section, text, lambda: self._path_exists(path))

    def _role_install(self, section: str, names: list, critical=()) -> None:
        """Install *names* as one group, then prove each with `rpm -q`.

        The install's exit code is not used: under --skip-broken a transaction
        can exit 0 with names missing.  A missing name in *critical* aborts;
        any other is recorded skipped.
        """
        self._try_install(names, label=names[0])
        for name in names:
            self._role_prove(section, f"package {name}",
                             lambda name=name: self._probe(["rpm", "-q", name])[0] == 0,
                             on_fail="abort" if name in critical else "skip")

    def _probe(self, argv: list) -> tuple:
        """Run a read-only proof command silently; return (returncode, stdout)."""
        try:
            result = subprocess.run(argv, capture_output=True, text=True, check=False)
        except FileNotFoundError:
            return 127, ""
        return result.returncode, result.stdout

    def _path_exists(self, path_str: str) -> bool:
        """True when *path_str* exists.  A role's only file-existence probe."""
        return Path(path_str).exists()

    def _role_package_counts(self) -> tuple:
        """Return (base, extra, total) for WEBAPP_PACKAGES; Fedora folds extra into base."""
        base = len(WEBAPP_PACKAGES["base"])
        extra = len(WEBAPP_PACKAGES["extra"])
        if self._is_fedora():
            return base + extra, 0, base + extra
        return base, extra, base + extra

    def _role_plan_lines(self) -> list:
        """Return the plan line of each non-skipped role step: its docstring's first line."""
        lines = []
        for section, step in self._role_steps():
            if section in self.skip:
                continue
            line = step.__doc__.strip().splitlines()[0]
            if section == "rpm":
                _base, _extra, total = self._role_package_counts()
                repos = "" if self._is_fedora() else "EPEL + "
                line += f" ({repos}{total} packages)"
            lines.append(line)
        return lines

    def _print_role_summary(self, stopped: bool = False) -> None:
        """Print the role's banner, recorded outcomes (plan in a dry run), stamp and hint."""
        if stopped:
            self._print_summary_banner("stopped", _I.ERROR)
        else:
            self._print_summary_banner()

        if self.dry_run:
            _info("Dry run: nothing was planted")
            for line in self._role_plan_lines():
                _sub(line)
        else:
            for section, _step in self._role_steps():
                records = [(status, text) for sec, status, text in self._role_log
                           if sec == section]
                if not records:
                    continue
                _info(f"{SECTION_ICONS[section]}  {SECTION_SKIP_NAMES[section]}:")
                for status, text in records:
                    _sub(f"{status}: {text}")

        if any(status == "planted" and WEBAPP_SSHD_HARDENING in text
               for _sec, status, text in self._role_log):
            print()
            _warn(f"WARNING: PermitRootLogin no was written to {WEBAPP_SSHD_HARDENING}.")
            _warn("         sshd enforces it from its next restart or reboot.")

        self._print_stamp_and_hint()

    # Role steps.  The first docstring line of each is its plan line.

    def _webapp_rpm(self) -> None:
        """Enable EPEL (RHEL), install nginx, PostgreSQL client, certbot and admin tools"""
        if not self._is_fedora():
            # No proof of its own: the extras' rpm -q proofs show whether it worked.
            self.run_cmd(["dnf", "install", "-y", EPEL_URLS[self.os_major]], check=False)
        base = WEBAPP_PACKAGES["base"]
        critical = ("nginx", "openssl", "policycoreutils-python-utils")
        self._role_install("rpm", ["nginx"], critical)
        self._role_install("rpm", ["postgresql"], critical)
        self._role_install("rpm", [name for name in base if name not in ("nginx", "postgresql")],
                           critical)
        self._role_install("rpm", ["certbot", "python3-certbot-nginx"], critical)
        self._role_install("rpm", ["htop"], critical)

    def _webapp_users(self) -> None:
        """Create the myapp service account from a sysusers.d file and a deploy login user with sudo rights for app restarts"""
        sysusers = "/etc/sysusers.d/myapp.conf"
        self._role_write("users", sysusers, sysusers,
                         'u myapp - "myapp web application" /var/lib/myapp\n')
        # A dry run probes nothing and takes every account as absent.
        if self.dry_run or self._probe(["id", "myapp"])[0] != 0:
            self._role_cmd("users", "myapp account from sysusers",
                           ["systemd-sysusers", sysusers])
        self._role_prove("users", "myapp account (id myapp)",
                         lambda: self._probe(["id", "myapp"])[0] == 0)
        self._role_prove("users", "myapp group (getent group myapp)",
                         lambda: self._probe(["getent", "group", "myapp"])[0] == 0)

        if self.dry_run or self._probe(["id", "deploy"])[0] != 0:
            self._role_cmd("users", "deploy account",
                           ["useradd", "-m", "-u", "1100", "-s", "/bin/bash", "deploy"])
        self._role_prove("users", "deploy account (id deploy)",
                         lambda: self._probe(["id", "deploy"])[0] == 0)

        ssh_dir = "/home/deploy/.ssh"
        keys = f"{ssh_dir}/authorized_keys"
        self._ensure_dir(Path(ssh_dir))
        self._role_cmd("users", f"{ssh_dir} mode 0700", ["chmod", "0700", ssh_dir])
        self._role_write("users", keys, keys,
                         "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5DRIFTIFYFAKEKEY0000EXAMPLEONLY"
                         " deploy@webapp\n",
                         mode=0o600)
        self._role_cmd("users", f"{ssh_dir} owner deploy",
                       ["chown", "deploy:deploy", ssh_dir, keys])

        sudoers = "/etc/sudoers.d/deploy"
        self._role_write("users", sudoers, sudoers,
                         "deploy ALL=(root) NOPASSWD: /usr/bin/systemctl restart myapp,"
                         " /usr/sbin/nginx -s reload\n",
                         mode=0o440)

    def _webapp_config(self) -> None:
        """Configure nginx with TLS in front of the app, app settings, sshd hardening, chrony, journald, logrotate and limits"""
        def nginx_present(item):
            return self._role_prereq("config", item,
                                     lambda: self._probe(["rpm", "-q", "nginx"])[0] == 0,
                                     "nginx package absent (rpm skipped)")

        def prove_file(path):
            self._role_prove("config", path, lambda: self._path_exists(path))

        nginx_conf = "/etc/nginx/nginx.conf"
        if nginx_present(f"{nginx_conf} worker_connections not set"):
            self._apply_directives(nginx_conf,
                                   {"worker_connections": "    worker_connections 4096;"})
            prove_file(nginx_conf)

        site = "/etc/nginx/conf.d/myapp.conf"
        if nginx_present(f"{site} not written"):
            self._role_write("config", site, site, f"""\
server {{
    listen 80;
    listen [::]:80;
    server_name myapp.internal;
    return 301 https://$host$request_uri;
}}

server {{
    listen 443 ssl;
    listen [::]:443 ssl;
    server_name myapp.internal;

    ssl_certificate {WEBAPP_TLS_CERT};
    ssl_certificate_key {WEBAPP_TLS_KEY};

    client_max_body_size 20m;

    location /static/ {{
        alias /srv/www/myapp/static/;
    }}

    location / {{
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }}
}}
""")

        self._webapp_tls_pair()

        settings = "/etc/myapp/settings.toml"
        self._role_write("config", settings, settings,
                         'bind = "127.0.0.1:8000"\n'
                         "workers = 4\n"
                         'static_path = "/srv/www/myapp/static"\n'
                         'log_level = "info"\n')

        app_env = "/etc/myapp/app.env"
        self._role_write("config", app_env, app_env,
                         "DATABASE_HOST=db.internal\n"
                         "DATABASE_USER=myapp\n"
                         "DATABASE_PASSWORD=driftify-fake-db-password\n"
                         "CACHE_URL=redis://cache.internal:6379/0\n",
                         mode=0o640)
        group_item = "app.env group not set"
        if (self._role_prereq("config", group_item,
                              lambda: self._probe(["id", "myapp"])[0] == 0,
                              "myapp account absent (users skipped)")
                and self._role_prereq("config", group_item,
                                      lambda: self._probe(["getent", "group", "myapp"])[0] == 0,
                                      "myapp group absent (users skipped)")):
            self._role_cmd("config", "app.env group myapp", ["chgrp", "myapp", app_env])

        # PasswordAuthentication is left alone: on a VM reached by password it
        # would lock the user out at the next sshd restart.
        self._role_write("config", WEBAPP_SSHD_HARDENING, WEBAPP_SSHD_HARDENING,
                         "PermitRootLogin no\n"
                         "MaxAuthTries 3\n"
                         "ClientAliveInterval 300\n"
                         "X11Forwarding no\n",
                         mode=SSHD_DROPIN_MODE)

        chrony = "/etc/chrony.conf"
        self._append_managed_block(chrony, "webapp",
                                   "server ntp1.internal iburst\nserver ntp2.internal iburst",
                                   create_if_missing=False)
        prove_file(chrony)

        journald = "/etc/systemd/journald.conf.d/50-myapp.conf"
        self._role_write("config", journald, journald, "[Journal]\nSystemMaxUse=500M\n")

        logrotate = "/etc/logrotate.d/myapp"
        self._role_write("config", logrotate, logrotate, """\
/var/log/myapp/*.log {
    daily
    rotate 14
    missingok
    notifempty
    compress
    delaycompress
}
""")

        limits = "/etc/security/limits.d/90-myapp.conf"
        self._role_write("config", limits, limits,
                         "myapp soft nofile 65535\nmyapp hard nofile 65535\n")

        dropin = "/etc/systemd/system/nginx.service.d/override.conf"
        if nginx_present(f"{dropin} not written"):
            self._role_write("config", dropin, dropin, "[Service]\nLimitNOFILE=65535\n")

    def _webapp_tls_pair(self) -> None:
        """Write the self-signed TLS pair nginx serves: keep, complete or generate it.

        Both files present and carrying one public key: keep them.  Key only,
        or a certificate that does not match the key: sign a new certificate
        from the key.  Otherwise: generate a new pair and write the key first.
        """
        key, cert = WEBAPP_TLS_KEY, WEBAPP_TLS_CERT
        if not self._role_prereq("config", "TLS pair not generated",
                                 lambda: self._probe(["rpm", "-q", "openssl"])[0] == 0,
                                 "openssl package absent (rpm skipped)"):
            return
        if self.dry_run:
            _dry(f"generate TLS pair {key} and {cert}")
            return

        def pair_matches():
            # An interrupt between writing a new key and its certificate leaves
            # both files present with the old certificate: compare public keys.
            key_rc, key_pub = self._probe(["openssl", "pkey", "-in", key, "-pubout"])
            cert_rc, cert_pub = self._probe(["openssl", "x509", "-in", cert, "-pubkey", "-noout"])
            return key_rc == 0 and cert_rc == 0 and bool(key_pub) and key_pub == cert_pub

        have_key, have_cert = self._path_exists(key), self._path_exists(cert)
        if have_key and have_cert and pair_matches():
            for path in (key, cert):
                self._role_prove("config", path, lambda path=path: self._path_exists(path))
            return

        subject = f"/CN={socket.gethostname()}"
        tmp = tempfile.mkdtemp(prefix="driftify-tls-")
        try:
            if have_key:
                self._role_cmd("config", f"TLS certificate signed from {key}",
                               ["openssl", "req", "-new", "-x509", "-key", key,
                                "-days", "365", "-subj", subject,
                                "-out", f"{tmp}/myapp.crt"])
                self._role_prove("config", key, lambda: self._path_exists(key))
            else:
                self._role_cmd("config", "TLS pair generated",
                               ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                                "-days", "365", "-subj", subject,
                                "-keyout", f"{tmp}/myapp.key", "-out", f"{tmp}/myapp.crt"])
                with open(f"{tmp}/myapp.key") as fh:
                    self._role_write("config", key, key, fh.read(), mode=0o600)
            with open(f"{tmp}/myapp.crt") as fh:
                self._role_write("config", cert, cert, fh.read(), mode=0o644)
        finally:
            shutil.rmtree(tmp)

    def _webapp_network(self) -> None:
        """Open http and https in firewalld and add backend hosts to /etc/hosts"""
        services = "firewalld http and https services"
        if self._role_prereq("network", services,
                             lambda: shutil.which("firewall-cmd") is not None,
                             "firewall-cmd not installed"):
            # Exit codes unused: with firewalld stopped --permanent exits 252,
            # and the queries below record that as skipped, not an abort.
            self.run_cmd(["firewall-cmd", "--permanent",
                          "--add-service=http", "--add-service=https"], check=False)
            self.run_cmd(["firewall-cmd", "--reload"], check=False)
            self._role_prove(
                "network", services,
                lambda: all(self._probe(["firewall-cmd", f"--query-service={name}"])[1].strip()
                            == "yes" for name in ("http", "https")),
                on_fail="skip")

        hosts = "/etc/hosts"
        self._append_managed_block(hosts, "webapp",
                                   "10.0.20.15 db.internal\n10.0.20.16 cache.internal")
        self._role_prove("network", f"{hosts} backend entries", lambda: self._path_exists(hosts))

    def _webapp_storage(self) -> None:
        """Create the static file tree under /srv/www/myapp"""
        self._ensure_dir(Path(WEBAPP_STATIC_DIR))
        # mkdir follows root's umask; nginx must traverse the tree whatever it is.
        self._role_cmd("storage", f"{WEBAPP_STATIC_DIR} directories mode 0755",
                       ["chmod", "0755", "/srv/www", "/srv/www/myapp", WEBAPP_STATIC_DIR])
        for name, content in (
                ("style.css", "body { font-family: sans-serif; margin: 2rem; }\n"),
                ("app.js", 'document.addEventListener("DOMContentLoaded", () => {\n'
                           '  document.body.dataset.ready = "true";\n'
                           "});\n"),
                ("robots.txt", "User-agent: *\nDisallow:\n")):
            path = f"{WEBAPP_STATIC_DIR}/{name}"
            self._role_write("storage", path, path, content)

    def _webapp_nonrpm(self) -> None:
        """Deploy the app under /opt/myapp with a gunicorn venv"""
        app_dir = f"{MYAPP_DIR}/app"
        self._ensure_dir(Path(f"{app_dir}/myapp/templates"))
        # mkdir follows root's umask; myapp must traverse the tree whatever it is.
        self._role_cmd("nonrpm", f"{MYAPP_DIR} directories mode 0755",
                       ["chmod", "0755", MYAPP_DIR, app_dir, f"{app_dir}/myapp",
                        f"{app_dir}/myapp/templates"])
        for rel, content in (
                ("wsgi.py", "from myapp import create_app\n\napp = create_app()\n"),
                ("myapp/__init__.py", f"""\
from flask import Flask, render_template


def create_app():
    app = Flask(__name__)

    @app.route("/")
    def index():
        return render_template("index.html")

    @app.route("/health")
    def health():
        return "{WEBAPP_HEALTH_BODY}"

    return app
"""),
                ("myapp/templates/index.html", """\
<!doctype html>
<html>
<head>
  <title>myapp</title>
  <link rel="stylesheet" href="/static/style.css">
  <script src="/static/app.js"></script>
</head>
<body>
  <h1>myapp</h1>
  <p>myapp is running.</p>
</body>
</html>
"""),
                ("cleanup.py", """\
\"\"\"Remove session files older than a day.  Run nightly from cron.\"\"\"
import sys
import time
from pathlib import Path

SESSION_DIR = Path("/var/lib/myapp/sessions")
MAX_AGE_SECONDS = 24 * 60 * 60


def main():
    if not SESSION_DIR.is_dir():
        return 0
    cutoff = time.time() - MAX_AGE_SECONDS
    for path in SESSION_DIR.glob("*.session"):
        if path.stat().st_mtime < cutoff:
            path.unlink()
    return 0


if __name__ == "__main__":
    sys.exit(main())
""")):
            path = f"{app_dir}/{rel}"
            self._role_write("nonrpm", path, path, content)

        self._role_cmd("nonrpm", f"{MYAPP_VENV} created (python3 -m venv)",
                       ["python3", "-m", "venv", MYAPP_VENV])
        self._role_cmd("nonrpm", f"{MYAPP_VENV} packages installed (pip install)",
                       [f"{MYAPP_VENV}/bin/pip", "install", "--quiet", *WEBAPP_PIP_PACKAGES])
        # venv and pip create files under root's umask too; myapp must read them.
        self._role_cmd("nonrpm", f"{MYAPP_VENV} readable (go+rX)",
                       ["chmod", "-R", "go+rX", MYAPP_VENV])
        self._role_prove("nonrpm", f"{MYAPP_VENV} (gunicorn --version)",
                         lambda: self._probe([f"{MYAPP_VENV}/bin/gunicorn", "--version"])[0] == 0)

        def project(name):
            """A pip project name in its normalized form, without extras."""
            return re.sub(r"[-_.]+", "-", name.split("[")[0]).lower()

        def pins_installed():
            rc, frozen = self._probe([f"{MYAPP_VENV}/bin/pip", "freeze", "--local"])
            installed = {(project(name), version.strip()) for name, sep, version
                         in (line.partition("==") for line in frozen.splitlines()) if sep}
            wanted = {(project(name), version) for name, version
                      in (spec.split("==") for spec in WEBAPP_PIP_PACKAGES)}
            return rc == 0 and wanted <= installed

        # An earlier install can leave a working gunicorn at another version.
        self._role_prove("nonrpm", f"{MYAPP_VENV} pins (pip freeze)", pins_installed)

        requirements = f"{MYAPP_DIR}/requirements.txt"
        self._write_venv_requirements(MYAPP_DIR, MYAPP_VENV, WEBAPP_REQUIREMENTS_FALLBACK)
        self._role_prove("nonrpm", requirements, lambda: self._path_exists(requirements))

    def _webapp_kernel(self) -> None:
        """Tune network sysctls for a busy web server and select the throughput-performance tuned profile"""
        sysctl = "/etc/sysctl.d/90-webapp.conf"
        self._role_write("kernel", sysctl, sysctl,
                         "net.core.somaxconn = 4096\n"
                         "net.ipv4.tcp_tw_reuse = 1\n"
                         "net.ipv4.ip_local_port_range = 10240 65000\n"
                         "fs.file-max = 2097152\n")

        self._set_tuned_profile()
        self._role_prove(
            "kernel", "tuned profile throughput-performance",
            lambda: "throughput-performance" in self._probe(["tuned-adm", "active"])[1],
            on_fail="skip")

    def _webapp_selinux(self) -> None:
        """Let nginx reach the app (httpd_can_network_connect) and label the static tree httpd_sys_content_t"""
        boolean = "httpd_can_network_connect"
        self.run_cmd(["setsebool", "-P", boolean, "on"], check=False)
        self._role_prove("selinux", f"{boolean} on",
                         lambda: self._probe(["getsebool", boolean])[1].split()[-1:] == ["on"])

        label = f"{WEBAPP_STATIC_DIR} httpd_sys_content_t"
        if (self._role_prereq("selinux", label,
                              lambda: self._path_exists(WEBAPP_STATIC_DIR),
                              "static tree absent (storage skipped)")
                and self._role_prereq("selinux", label,
                                      lambda: shutil.which("semanage") is not None,
                                      "semanage not installed (rpm skipped)")):
            self._add_selinux_fcontext()
            self._role_prove(
                "selinux", label,
                lambda: "httpd_sys_content_t" in self._probe(
                    ["stat", "-c", "%C", WEBAPP_STATIC_DIR])[1])

    def _webapp_scheduled(self) -> None:
        """Add nightly session cleanup and a weekly database maintenance job in /etc/cron.d"""
        cron = "/etc/cron.d/myapp-maintenance"
        if (self._role_prereq("scheduled", cron,
                              lambda: self._probe(["id", "myapp"])[0] == 0,
                              "myapp account absent (users skipped)")
                and self._role_prereq("scheduled", cron,
                                      lambda: self._probe(
                                          [f"{MYAPP_VENV}/bin/gunicorn", "--version"])[0] == 0,
                                      "venv absent (nonrpm skipped)")
                and self._role_prereq("scheduled", cron,
                                      lambda: self._probe(["rpm", "-q", "postgresql"])[0] == 0,
                                      "postgresql not installed")):
            self._role_write("scheduled", cron, cron,
                             f"15 3 * * * myapp {MYAPP_VENV}/bin/python"
                             f" {MYAPP_DIR}/app/cleanup.py\n"
                             "30 4 * * 0 myapp /usr/bin/psql -h db.internal -U myapp"
                             " -c 'VACUUM ANALYZE'\n")

    def _webapp_services(self) -> None:
        """Enable and start nginx, the myapp gunicorn service and the certbot renewal timer"""
        # Exit codes of enable are unused except myapp's start: the proofs decide.
        def enable(unit, start):
            return self.run_cmd(["systemctl", "enable", *(["--now"] if start else []), unit],
                                check=False)

        def enabled(unit):
            return self._probe(["systemctl", "is-enabled", unit])[1].strip() == "enabled"

        def enabled_and_active(unit):
            return enabled(unit) and (
                self._probe(["systemctl", "is-active", unit])[1].strip() == "active")

        def answers(url, *flags):
            """True when *url* returns myapp's own health body within the tries."""
            argv = ["curl", "-sf", *flags,
                    "--connect-timeout", str(WEBAPP_HEALTH_CONNECT_TIMEOUT),
                    "--max-time", str(WEBAPP_HEALTH_MAX_TIME), url]
            for attempt in range(WEBAPP_HEALTH_TRIES):
                if attempt:
                    time.sleep(WEBAPP_HEALTH_INTERVAL)
                rc, body = self._probe(argv)
                if rc == 0 and body.strip() == WEBAPP_HEALTH_BODY:
                    return True
            return False

        unit_file = "/etc/systemd/system/myapp.service"
        self._role_write("services", unit_file, unit_file, f"""\
[Unit]
Description=myapp web application
After=network.target

[Service]
User=myapp
EnvironmentFile=/etc/myapp/app.env
WorkingDirectory={MYAPP_DIR}/app
ExecStart={MYAPP_VENV}/bin/gunicorn -w 4 -b 127.0.0.1:8000 wsgi:app
StateDirectory=myapp
LogsDirectory=myapp

[Install]
WantedBy=multi-user.target
""")
        # Exit code unused: the enabled proofs below cover what it is for.
        self.run_cmd(["systemctl", "daemon-reload"], check=False)

        site = "/etc/nginx/conf.d/myapp.conf"
        nginx_started = False
        if self._role_prereq("services", "nginx",
                             lambda: self._probe(["rpm", "-q", "nginx"])[0] == 0,
                             "nginx package absent (rpm skipped)"):
            # nginx refuses to start when myapp.conf names a missing cert or key.
            nginx_started = self._role_prereq(
                "services", "starting nginx",
                lambda: not self._path_exists(site) or (
                    self._path_exists(WEBAPP_TLS_KEY) and self._path_exists(WEBAPP_TLS_CERT)),
                "TLS pair absent (openssl not installed)")
            if nginx_started:
                self._role_cmd("services", "nginx configuration valid (nginx -t)",
                               ["nginx", "-t"])
            enable("nginx", nginx_started)
            if nginx_started:
                # enable --now leaves an nginx that was already running on its old configuration.
                self._role_cmd("services", "nginx reloaded with the role configuration",
                               ["systemctl", "reload-or-restart", "nginx"])
                self._role_prove("services", "nginx enabled and active",
                                 lambda: enabled_and_active("nginx"))
            else:
                self._role_prove("services", "nginx enabled", lambda: enabled("nginx"))

        start_item = "starting myapp.service"
        start = (self._role_prereq("services", start_item,
                                   lambda: self._probe(["id", "myapp"])[0] == 0,
                                   "myapp account absent (users skipped)")
                 and self._role_prereq("services", start_item,
                                       lambda: self._probe(
                                           [f"{MYAPP_VENV}/bin/gunicorn", "--version"])[0] == 0,
                                       "venv absent (nonrpm skipped)")
                 and self._role_prereq("services", start_item,
                                       lambda: self._path_exists("/etc/myapp/app.env"),
                                       "/etc/myapp/app.env absent (config skipped)"))
        started = enable("myapp", start)
        if not start:
            self._role_prove("services", "myapp.service enabled", lambda: enabled("myapp"))
        else:
            self._role_prove("services", "myapp.service started, enabled and active",
                             lambda: started.returncode == 0 and enabled_and_active("myapp"))
            self._role_prove("services", f"myapp.service answers {WEBAPP_HEALTH_URL}",
                             lambda: answers(WEBAPP_HEALTH_URL))
            through_nginx = f"nginx serves myapp at {WEBAPP_HEALTH_TLS_URL}"
            if nginx_started and self._role_prereq("services", through_nginx,
                                                   lambda: self._path_exists(site),
                                                   f"{site} absent (config skipped)"):
                self._role_prove("services", through_nginx,
                                 lambda: answers(WEBAPP_HEALTH_TLS_URL, "-k"))

        timer = "certbot-renew.timer"
        if self._role_prereq("services", timer,
                             lambda: timer in self._probe(["systemctl", "list-unit-files",
                                                           timer])[1],
                             "certbot not installed"):
            enable(timer, True)
            self._role_prove("services", f"{timer} enabled and active",
                             lambda: enabled_and_active(timer), on_fail="skip")


# ── CLI ──────────────────────────────────────────────────────────────────────

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="driftify",
        description="Apply synthetic drift to a RHEL/CentOS Stream 8/9/10 or Fedora system.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""\
examples:
  sudo ./driftify.py                          # standard profile (interactive confirm)
  sudo ./driftify.py -y                       # skip confirmation prompt
  sudo ./driftify.py -q                       # quiet — section banners + errors only
  sudo ./driftify.py --profile minimal        # CI-friendly, fast
  sudo ./driftify.py --profile kitchen-sink   # everything
  sudo ./driftify.py --profile webapp   # a typical web app server
  sudo ./driftify.py --skip-nonrpm            # standard minus non-RPM software
  sudo ./driftify.py --dry-run                # preview without changes
""",
    )
    p.add_argument(
        "--profile", choices=PROFILES + ROLES, default="standard",
        help="drift profile. Ladder (cumulative): minimal, standard (default), "
             "kitchen-sink. Role (one host type): webapp",
    )
    for section in SECTIONS:
        p.add_argument(
            f"--skip-{section}",
            dest=f"skip_{section.replace('-', '_')}",
            action="store_true",
            help=f"skip the {section} section",
        )
    p.add_argument(
        "--dry-run", action="store_true",
        help="print commands without executing them",
    )
    p.add_argument(
        "-y", "--yes", action="store_true",
        help="skip interactive confirmation prompt",
    )
    p.add_argument(
        "-q", "--quiet", action="store_true",
        help="suppress per-command and per-file output; show only section "
             "banners, warnings, and errors",
    )
    p.add_argument(
        "--verbose", action="store_true",
        help="reserved for future use (no effect today; subprocess output "
             "already passes through directly)",
    )
    p.add_argument(
        "--run-inspectah", action="store_true",
        help="after applying drift, run 'inspectah scan' to inspect the system",
    )
    p.add_argument(
        "--inspectah-output", default="./inspectah-output", metavar="DIR",
        help="output directory for inspectah artifacts (default: ./inspectah-output)",
    )
    return p


def build_topology_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="driftify topology",
        description="Generate fleet topology fixture directories for architect testing.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""\
examples:
  ./driftify.py topology three-role-overlap /tmp/fixtures/
  ./driftify.py topology hardware-split /tmp/hw-fixtures/
  ./driftify.py topology --list
""",
    )
    p.add_argument(
        "--list", action="store_true",
        help="list available topologies and exit",
    )
    p.add_argument(
        "topology_name", nargs="?",
        help="name of the topology to generate",
    )
    p.add_argument(
        "output_dir", nargs="?",
        help="directory to write fleet fixture subdirectories into",
    )
    return p


def _run_topology(argv: list[str]) -> None:
    """Handle the 'topology' subcommand."""
    parser = build_topology_parser()
    args = parser.parse_args(argv)

    if args.list:
        print("Available topologies:")
        for name, topo in sorted(FLEET_TOPOLOGIES.items()):
            n_fleets = len(topo["fleets"])
            total_hosts = sum(len(f["hosts"]) for f in topo["fleets"])
            print(f"  {name:25s} {topo['description']}")
            print(f"  {'':25s} ({n_fleets} fleets, {total_hosts} hosts)")
        return

    if not args.topology_name or not args.output_dir:
        parser.error("topology_name and output_dir are required (or use --list)")

    output_dir = Path(args.output_dir)
    generate_fleet_topology(args.topology_name, output_dir)

    topo = FLEET_TOPOLOGIES[args.topology_name]
    print(f"Generated topology '{args.topology_name}' in {output_dir}")
    for fleet in topo["fleets"]:
        n_hosts = len(fleet["hosts"])
        print(f"  {fleet['name']:20s} {n_hosts} hosts")


def main() -> None:
    # Handle 'topology' subcommand before main parser
    if len(sys.argv) >= 2 and sys.argv[1] == "topology":
        _run_topology(sys.argv[2:])
        return

    parser = build_parser()
    args = parser.parse_args()

    if os.geteuid() != 0 and not args.dry_run:
        _error("driftify must run as root (try: sudo ./driftify.py)")
        sys.exit(1)

    skipped = [
        section for section in SECTIONS
        if getattr(args, f"skip_{section.replace('-', '_')}", False)
    ]

    drifter = Driftify(
        profile=args.profile,
        dry_run=args.dry_run,
        skip_sections=skipped,
        yes=args.yes,
        quiet=args.quiet,
        verbose=args.verbose,
        run_inspectah=args.run_inspectah,
        inspectah_output=args.inspectah_output,
    )

    drifter.run()


if __name__ == "__main__":
    main()
