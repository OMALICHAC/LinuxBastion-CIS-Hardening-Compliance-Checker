# LinuxBastion — CIS Hardening & Compliance Checker

![Bash](https://img.shields.io/badge/Language-Bash-4EAA25?logo=gnu-bash&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-blue.svg)
![CIS Benchmark](https://img.shields.io/badge/CIS-Benchmark%20v8-orange)
![Platform](https://img.shields.io/badge/Platform-Ubuntu%20|%20Debian-E95420?logo=ubuntu&logoColor=white)

A set of Bash scripts that apply a security hardening baseline to Ubuntu/Debian Linux systems based on **CIS Benchmark** recommendations, then verify compliance with a colour-coded PASS/FAIL audit report. Includes dry-run mode, automatic backups, evidence capture, and full rollback capability.

---

## Table of Contents

- [Quick Start](#quick-start)
- [What Gets Hardened](#what-gets-hardened)
- [Project Structure](#project-structure)
- [Usage](#usage)
  - [Dry-Run Mode](#1-dry-run-mode-preview-changes)
  - [Apply Hardening](#2-apply-hardening)
  - [Compliance Check](#3-run-compliance-check)
  - [Rollback](#4-rollback-changes)
- [Configuration](#configuration)
- [Evidence & Audit Trail](#evidence--audit-trail)
- [Sample Output](#sample-output)
- [Adding Custom Checks](#adding-custom-checks)
- [Limitations](#limitations)
- [CIS Benchmark References](#cis-benchmark-references)
- [Disclaimer](#disclaimer)
- [License](#license)

---

## Quick Start

```bash
# Clone the repository
git clone https://github.com/OMALICHAC/LinuxBastion-CIS-Hardening-Compliance-Checker.git
cd LinuxBastion-CIS-Hardening-Compliance-Checker

# Review and customise settings
nano config.conf

# Preview what would change (safe — no modifications)
sudo ./harden.sh --check

# Apply hardening
sudo ./harden.sh

# Verify compliance
sudo ./verify.sh

# Rollback if needed
sudo ./rollback.sh
```

---

## What Gets Hardened

| Category | CIS Reference | What the Script Changes |
|---|---|---|
| **SSH Hardening** | CIS 5.2.x | Disables root login, enforces key-only auth, sets idle timeout, disables X11/TCP forwarding, configures login banner, limits auth attempts |
| **Firewall** | CIS 3.5.x | Installs/enables UFW, sets default deny incoming, allows only configured ports, enables logging |
| **Password Policy** | CIS 5.4.x | Enforces password age limits, minimum length, complexity requirements (via pam_pwquality), and account lockout after failed attempts |
| **Service Hardening** | CIS 2.x | Stops and disables unnecessary services (CUPS, Avahi, rpcbind, Telnet, vsftpd, Bluetooth) |
| **File Permissions** | CIS 6.1.x | Ensures correct ownership and permissions on `/etc/passwd`, `/etc/shadow`, `/etc/group`, `/etc/gshadow`, `sshd_config`; removes world-writable files in `/etc/` |
| **Kernel Parameters** | CIS 3.x | Disables IP forwarding, blocks ICMP redirects, enables SYN cookies, disables source routing, enables martian packet logging |
| **Audit Logging** | CIS 4.1.x | Installs/enables auditd, monitors changes to passwd/shadow/sudoers, logs root commands and failed file access |

---

## Project Structure

```
LinuxBastion-CIS-Hardening-Compliance-Checker/
├── harden.sh                # Applies hardening baseline
├── verify.sh                # Checks compliance — prints PASS/FAIL per item
├── rollback.sh              # Restores configuration from backup
├── config.conf              # Centralised settings (SSH, firewall, passwords, etc.)
├── lib/
│   ├── colors.sh            # Colour output functions (pass_msg, fail_msg, etc.)
│   ├── backup.sh            # Backup and restore functions
│   └── checks.sh            # Shared check functions used by harden.sh and verify.sh
├── evidence/                # Before/after config snapshots (generated at runtime)
├── sample_output/           # Pre-generated example verify.sh output
│   ├── full_compliance.txt  # 97% compliance — after hardening
│   └── partial_compliance.txt # 24% compliance — default Ubuntu install
├── LICENSE
├── .gitignore
└── README.md
```

---

## Usage

### 1. Dry-Run Mode (Preview Changes)

See exactly what would be changed without modifying the system:

```bash
sudo ./harden.sh --check
```

```
══════════════════════════════════════════════════════════════
  LinuxBastion — CIS Hardening Script
  Host: ubuntu-server
  Date: 2026-02-21 14:00:00
  Mode: DRY-RUN (no changes will be made)
══════════════════════════════════════════════════════════════

--- SSH Hardening (CIS 5.2.x) ---
[INFO] [DRY-RUN] Would set PermitRootLogin to 'no' (currently: 'prohibit-password')
[INFO] [DRY-RUN] Would set PasswordAuthentication to 'no' (currently: 'yes')
[SKIP] Port already set to '22'
[INFO] [DRY-RUN] Would set MaxAuthTries to '3' (currently: '6')
...
```

### 2. Apply Hardening

```bash
sudo ./harden.sh
```

The script will:
1. Create a timestamped backup in `backups/`
2. Capture "before" evidence snapshots
3. Apply all hardening changes
4. Capture "after" evidence snapshots
5. Print a summary of changes applied

### 3. Run Compliance Check

```bash
sudo ./verify.sh
```

```
====================================
  LinuxBastion Compliance Report
  Host: ubuntu-server
  Date: 2026-02-21 14:30:00
====================================

--- SSH Hardening (CIS 5.2.x) ---
[PASS] PermitRootLogin is set to 'no'
[PASS] PasswordAuthentication is set to 'no'
[PASS] SSH port is set to 22
[PASS] MaxAuthTries is set to 3
...

====================================
  OVERALL: 48/49 checks passed (97%)
====================================
```

The report is automatically saved to `reports/compliance_YYYYMMDD_HHMMSS.txt`.

### 4. Rollback Changes

```bash
sudo ./rollback.sh
```

```
Available backups:
  1) 20260221_143000
  2) 20260220_091500
Select backup to restore (1-2) or 'q' to quit:
```

After restoring, the script restarts affected services and runs a compliance check to show the system's new state.

---

## Configuration

All settings are centralised in `config.conf`. Edit this file before running `harden.sh`:

| Setting | Default | Description |
|---|---|---|
| `SSH_PORT` | `22` | SSH listen port |
| `SSH_ALLOW_ROOT` | `no` | Allow root SSH login |
| `SSH_ALLOW_PASSWORD` | `no` | Allow password authentication (set `no` for key-only) |
| `SSH_MAX_AUTH_TRIES` | `3` | Maximum SSH authentication attempts |
| `SSH_IDLE_TIMEOUT` | `300` | SSH idle timeout in seconds |
| `SSH_ALLOWED_USERS` | *(empty)* | Space-separated list of allowed SSH users |
| `UFW_ALLOWED_PORTS` | `22` | Comma-separated list of ports to allow through the firewall |
| `UFW_DEFAULT_INCOMING` | `deny` | Default firewall policy for incoming traffic |
| `PASS_MIN_LENGTH` | `12` | Minimum password length |
| `PASS_MAX_DAYS` | `90` | Maximum password age in days |
| `LOGIN_MAX_RETRIES` | `5` | Failed login attempts before account lockout |
| `LOGIN_LOCKOUT_SECONDS` | `900` | Account lockout duration (seconds) |
| `DISABLE_SERVICES` | `cups avahi-daemon rpcbind telnet.socket vsftpd bluetooth` | Services to stop and disable |
| `ENABLE_AUDITD` | `yes` | Install and configure auditd |

---

## Evidence & Audit Trail

When `harden.sh` runs, it captures the **before** and **after** state of every configuration it touches. These evidence files are saved in the `evidence/` directory:

| File | Description |
|---|---|
| `before_ssh_config.txt` | SSH config before hardening |
| `after_ssh_config.txt` | SSH config after hardening |
| `before_ufw_status.txt` | Firewall status before changes |
| `after_ufw_status.txt` | Firewall status after changes |
| `before_login_defs.txt` | Password policy before changes |
| `after_login_defs.txt` | Password policy after changes |
| `before_sysctl.txt` | Kernel parameters before tuning |
| `after_sysctl.txt` | Kernel parameters after tuning |

This produces an **audit-ready trail** that documents exactly what changed and when — valuable for compliance reporting, incident response, and security reviews.

---

## Sample Output

Pre-generated compliance reports are included so you can see what the tool produces without running it on a live system:

- **[`sample_output/full_compliance.txt`](sample_output/full_compliance.txt)** — A hardened system at 97% compliance (48/49 checks passed)
- **[`sample_output/partial_compliance.txt`](sample_output/partial_compliance.txt)** — A default Ubuntu install at 24% compliance (12/49 checks passed)

The gap between these two reports demonstrates the security improvement the hardening baseline provides.

---

## Adding Custom Checks

To extend the tool with your own checks:

1. **Add a check function** in `lib/checks.sh`:

```bash
check_my_custom_item() {
    local current
    current="$(cat /etc/myconfig 2>/dev/null)"
    if [ "$current" = "expected_value" ]; then
        pass_msg "My custom check passed"
        return 0
    else
        fail_msg "My custom check failed (got: '${current}')"
        return 1
    fi
}
```

2. **Call it from `verify.sh`** inside the appropriate section:

```bash
run_check check_my_custom_item
```

3. **Add the hardening action** in `harden.sh` if you want to auto-remediate.

Every check function follows the same contract: return `0` for pass, `1` for fail, `2` for warning.

---

## Limitations

- **Ubuntu/Debian only** — tested on Ubuntu 20.04, 22.04, 24.04, and Debian 11/12. Other distributions may require modifications.
- **Educational project** — this is a portfolio demonstration piece, not a production-grade configuration management tool. For production environments, use established tools like Ansible, Chef, or Puppet with CIS hardening roles.
- **Subset of CIS Benchmarks** — this tool covers the most impactful CIS recommendations but does not implement the entire CIS Benchmark (which contains 200+ checks).
- **Requires root** — hardening operations require root privileges. The compliance checker can run as non-root with limited results.
- **Single-system scope** — designed for individual server hardening, not fleet management.

---

## CIS Benchmark References

The checks in this tool are based on the [CIS Ubuntu Linux Benchmark](https://www.cisecurity.org/benchmark/ubuntu_linux) and [CIS Debian Linux Benchmark](https://www.cisecurity.org/benchmark/debian_linux).

Key sections referenced:

| CIS Section | Topic |
|---|---|
| 2.x | Service Configuration |
| 3.x | Network Configuration & Firewall |
| 4.1.x | Audit Logging |
| 5.2.x | SSH Server Configuration |
| 5.4.x | User Accounts & Password Policy |
| 6.1.x | File Permissions |

For the full benchmark documents, visit the [CIS Benchmarks portal](https://www.cisecurity.org/cis-benchmarks) (free registration required).

---

## Disclaimer

This tool is provided for **educational and authorised testing purposes only**. Always:

- Test in a non-production environment first
- Review `config.conf` settings before applying
- Use `--check` mode to preview changes
- Ensure you have proper authorisation before hardening any system
- Maintain backups independent of this tool

The authors are not responsible for any system disruption, data loss, or security incidents resulting from the use of this tool.

---

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE) for details.

---

**Built by [Chioma Iroka](https://github.com/OMALICHAC)**
