#!/usr/bin/env bash
# ──────────────────────────────────────────────────────────────────────
# checks.sh — Shared check functions
# Used by both harden.sh (to test current state before changing) and
# verify.sh (to audit compliance).  Each function prints a result
# message and returns 0 = pass, 1 = fail, 2 = warn.
# ──────────────────────────────────────────────────────────────────────

# ══════════════════════════════════════════════════════════════════════
# SSH CHECKS (CIS 5.2.x)
# ══════════════════════════════════════════════════════════════════════

# ── get_sshd_value ────────────────────────────────────────────────────
# Read a directive's value from sshd_config (first uncommented match).
get_sshd_value() {
    local key="$1"
    grep -iE "^\s*${key}\s+" /etc/ssh/sshd_config 2>/dev/null | head -1 | awk '{print $2}'
}

# ── check_ssh_root_login ─────────────────────────────────────────────
check_ssh_root_login() {
    local current
    current="$(get_sshd_value PermitRootLogin)"
    if [ "$current" = "no" ]; then
        pass_msg "PermitRootLogin is set to 'no'"
        return 0
    else
        fail_msg "PermitRootLogin is '${current:-not set}' (expected: 'no')"
        return 1
    fi
}

# ── check_ssh_password_auth ──────────────────────────────────────────
check_ssh_password_auth() {
    local current
    current="$(get_sshd_value PasswordAuthentication)"
    if [ "$current" = "no" ]; then
        pass_msg "PasswordAuthentication is set to 'no'"
        return 0
    else
        fail_msg "PasswordAuthentication is '${current:-not set}' (expected: 'no')"
        return 1
    fi
}

# ── check_ssh_port ────────────────────────────────────────────────────
check_ssh_port() {
    local expected="$1"
    local current
    current="$(get_sshd_value Port)"
    if [ "$current" = "$expected" ]; then
        pass_msg "SSH port is set to ${expected}"
        return 0
    else
        fail_msg "SSH port is '${current:-22/default}' (expected: '${expected}')"
        return 1
    fi
}

# ── check_ssh_max_auth_tries ─────────────────────────────────────────
check_ssh_max_auth_tries() {
    local expected="$1"
    local current
    current="$(get_sshd_value MaxAuthTries)"
    if [ "$current" = "$expected" ]; then
        pass_msg "MaxAuthTries is set to ${expected}"
        return 0
    else
        fail_msg "MaxAuthTries is '${current:-not set}' (expected: '${expected}')"
        return 1
    fi
}

# ── check_ssh_idle_timeout ────────────────────────────────────────────
check_ssh_idle_timeout() {
    local expected="$1"
    local current
    current="$(get_sshd_value ClientAliveInterval)"
    if [ "$current" = "$expected" ]; then
        pass_msg "ClientAliveInterval is set to ${expected}"
        return 0
    else
        fail_msg "ClientAliveInterval is '${current:-not set}' (expected: '${expected}')"
        return 1
    fi
}

# ── check_ssh_alive_count ─────────────────────────────────────────────
check_ssh_alive_count() {
    local current
    current="$(get_sshd_value ClientAliveCountMax)"
    if [ "$current" = "2" ]; then
        pass_msg "ClientAliveCountMax is set to 2"
        return 0
    else
        fail_msg "ClientAliveCountMax is '${current:-not set}' (expected: '2')"
        return 1
    fi
}

# ── check_ssh_x11 ────────────────────────────────────────────────────
check_ssh_x11() {
    local current
    current="$(get_sshd_value X11Forwarding)"
    if [ "$current" = "no" ]; then
        pass_msg "X11Forwarding is set to 'no'"
        return 0
    else
        fail_msg "X11Forwarding is '${current:-not set}' (expected: 'no')"
        return 1
    fi
}

# ── check_ssh_tcp_forwarding ─────────────────────────────────────────
check_ssh_tcp_forwarding() {
    local current
    current="$(get_sshd_value AllowTcpForwarding)"
    if [ "$current" = "no" ]; then
        pass_msg "AllowTcpForwarding is set to 'no'"
        return 0
    else
        fail_msg "AllowTcpForwarding is '${current:-not set}' (expected: 'no')"
        return 1
    fi
}

# ── check_ssh_empty_passwords ────────────────────────────────────────
check_ssh_empty_passwords() {
    local current
    current="$(get_sshd_value PermitEmptyPasswords)"
    if [ "$current" = "no" ]; then
        pass_msg "PermitEmptyPasswords is set to 'no'"
        return 0
    else
        fail_msg "PermitEmptyPasswords is '${current:-not set}' (expected: 'no')"
        return 1
    fi
}

# ── check_ssh_banner ─────────────────────────────────────────────────
check_ssh_banner() {
    local current
    current="$(get_sshd_value Banner)"
    if [ "$current" = "/etc/issue.net" ]; then
        pass_msg "SSH Banner is set to /etc/issue.net"
        return 0
    else
        fail_msg "SSH Banner is '${current:-not set}' (expected: '/etc/issue.net')"
        return 1
    fi
}

# ── check_ssh_allowed_users ──────────────────────────────────────────
check_ssh_allowed_users() {
    local expected="$1"
    if [ -z "$expected" ]; then
        warn_msg "AllowUsers not configured (no restriction)"
        return 2
    fi
    local current
    current="$(get_sshd_value AllowUsers)"
    if [ -n "$current" ]; then
        pass_msg "AllowUsers is configured: ${current}"
        return 0
    else
        fail_msg "AllowUsers is not set (expected: '${expected}')"
        return 1
    fi
}

# ══════════════════════════════════════════════════════════════════════
# FIREWALL CHECKS (CIS 3.5.x)
# ══════════════════════════════════════════════════════════════════════

# ── check_ufw_active ─────────────────────────────────────────────────
check_ufw_active() {
    if command -v ufw &>/dev/null && ufw status 2>/dev/null | grep -q "Status: active"; then
        pass_msg "UFW is active"
        return 0
    else
        fail_msg "UFW is not active"
        return 1
    fi
}

# ── check_ufw_default_incoming ────────────────────────────────────────
check_ufw_default_incoming() {
    local expected="$1"
    local current
    current="$(ufw status verbose 2>/dev/null | grep "Default:" | head -1 | grep -oP '(?<=incoming - )\w+')" || true
    if [ -z "$current" ]; then
        current="$(ufw status verbose 2>/dev/null | grep -i 'Default:' | head -1)"
        if echo "$current" | grep -qi "deny (incoming)"; then
            current="deny"
        elif echo "$current" | grep -qi "reject (incoming)"; then
            current="reject"
        elif echo "$current" | grep -qi "allow (incoming)"; then
            current="allow"
        else
            current="unknown"
        fi
    fi
    if [ "$current" = "$expected" ]; then
        pass_msg "Default incoming policy: ${expected}"
        return 0
    else
        fail_msg "Default incoming policy: '${current}' (expected: '${expected}')"
        return 1
    fi
}

# ── check_ufw_default_outgoing ────────────────────────────────────────
check_ufw_default_outgoing() {
    local expected="$1"
    local current
    current="$(ufw status verbose 2>/dev/null | grep "Default:" | head -1)"
    if echo "$current" | grep -qi "${expected} (outgoing)"; then
        pass_msg "Default outgoing policy: ${expected}"
        return 0
    else
        fail_msg "Default outgoing policy does not match expected '${expected}'"
        return 1
    fi
}

# ── check_ufw_port ────────────────────────────────────────────────────
check_ufw_port() {
    local port="$1"
    if ufw status 2>/dev/null | grep -qE "^${port}\s+ALLOW"; then
        pass_msg "Port ${port} is allowed through UFW"
        return 0
    else
        fail_msg "Port ${port} is not allowed through UFW"
        return 1
    fi
}

# ── check_ufw_logging ────────────────────────────────────────────────
check_ufw_logging() {
    if ufw status verbose 2>/dev/null | grep -qi "Logging: on"; then
        pass_msg "UFW logging is enabled"
        return 0
    else
        fail_msg "UFW logging is not enabled"
        return 1
    fi
}

# ══════════════════════════════════════════════════════════════════════
# PASSWORD POLICY CHECKS (CIS 5.4.x)
# ══════════════════════════════════════════════════════════════════════

# ── check_login_defs_value ────────────────────────────────────────────
# Generic check for a numeric value in /etc/login.defs.
check_login_defs_value() {
    local key="$1"
    local expected="$2"
    local label="$3"
    local current
    current="$(grep -E "^\s*${key}\s+" /etc/login.defs 2>/dev/null | awk '{print $2}')"
    if [ "$current" = "$expected" ]; then
        pass_msg "${label} is set to ${expected}"
        return 0
    else
        fail_msg "${label} is '${current:-not set}' (expected: '${expected}')"
        return 1
    fi
}

# ── check_pam_pwquality ──────────────────────────────────────────────
check_pam_pwquality() {
    local minlen="$1"
    if dpkg -s libpam-pwquality &>/dev/null 2>&1; then
        if grep -qE "^\s*minlen\s*=\s*${minlen}" /etc/security/pwquality.conf 2>/dev/null; then
            pass_msg "pam_pwquality minlen is set to ${minlen}"
            return 0
        else
            fail_msg "pam_pwquality minlen is not set to ${minlen}"
            return 1
        fi
    else
        fail_msg "libpam-pwquality is not installed"
        return 1
    fi
}

# ── check_account_lockout ────────────────────────────────────────────
check_account_lockout() {
    local max_retries="$1"
    if grep -qE "pam_faillock\.so|pam_tally2\.so" /etc/pam.d/common-auth 2>/dev/null; then
        pass_msg "Account lockout is configured in PAM"
        return 0
    else
        fail_msg "Account lockout is not configured (pam_faillock/pam_tally2 not found)"
        return 1
    fi
}

# ══════════════════════════════════════════════════════════════════════
# SERVICE CHECKS (CIS 2.x)
# ══════════════════════════════════════════════════════════════════════

# ── check_service_disabled ────────────────────────────────────────────
check_service_disabled() {
    local service="$1"
    if ! systemctl list-unit-files "${service}.service" &>/dev/null 2>&1 && \
       ! systemctl list-unit-files "${service}" &>/dev/null 2>&1; then
        pass_msg "Service '${service}' is not installed"
        return 0
    fi

    local state
    state="$(systemctl is-active "$service" 2>/dev/null)" || true
    if [ "$state" = "inactive" ] || [ "$state" = "dead" ]; then
        pass_msg "Service '${service}' is stopped/disabled"
        return 0
    elif [ "$state" = "active" ] || [ "$state" = "running" ]; then
        fail_msg "Service '${service}' is active (should be disabled)"
        return 1
    else
        pass_msg "Service '${service}' is not running (state: ${state})"
        return 0
    fi
}

# ══════════════════════════════════════════════════════════════════════
# FILE PERMISSION CHECKS (CIS 6.1.x)
# ══════════════════════════════════════════════════════════════════════

# ── check_file_perms ──────────────────────────────────────────────────
# Check owner, group, and permissions of a file.
# Usage: check_file_perms /etc/passwd root root 644
check_file_perms() {
    local file="$1"
    local expected_owner="$2"
    local expected_group="$3"
    local expected_perms="$4"

    if [ ! -f "$file" ]; then
        warn_msg "File not found: ${file}"
        return 2
    fi

    local owner group perms
    owner="$(stat -c '%U' "$file" 2>/dev/null)"
    group="$(stat -c '%G' "$file" 2>/dev/null)"
    perms="$(stat -c '%a' "$file" 2>/dev/null)"

    if [ "$owner" = "$expected_owner" ] && [ "$group" = "$expected_group" ] && [ "$perms" = "$expected_perms" ]; then
        pass_msg "${file} — owner: ${owner}:${group}, permissions: ${perms}"
        return 0
    else
        fail_msg "${file} — owner: ${owner}:${group}, perms: ${perms} (expected: ${expected_owner}:${expected_group} ${expected_perms})"
        return 1
    fi
}

# ── check_world_writable_etc ──────────────────────────────────────────
check_world_writable_etc() {
    local ww_files
    ww_files="$(find /etc -xdev -type f -perm -0002 2>/dev/null)"
    if [ -z "$ww_files" ]; then
        pass_msg "No world-writable files found in /etc/"
        return 0
    else
        local count
        count="$(echo "$ww_files" | wc -l)"
        fail_msg "Found ${count} world-writable file(s) in /etc/"
        return 1
    fi
}

# ══════════════════════════════════════════════════════════════════════
# KERNEL PARAMETER CHECKS (CIS 3.x)
# ══════════════════════════════════════════════════════════════════════

# ── check_sysctl_value ────────────────────────────────────────────────
check_sysctl_value() {
    local key="$1"
    local expected="$2"
    local current
    current="$(sysctl -n "$key" 2>/dev/null)" || true
    if [ "$current" = "$expected" ]; then
        pass_msg "Kernel: ${key} = ${expected}"
        return 0
    else
        fail_msg "Kernel: ${key} = '${current:-not set}' (expected: '${expected}')"
        return 1
    fi
}

# ══════════════════════════════════════════════════════════════════════
# AUDIT LOGGING CHECKS (CIS 4.1.x)
# ══════════════════════════════════════════════════════════════════════

# ── check_auditd_installed ────────────────────────────────────────────
check_auditd_installed() {
    if command -v auditd &>/dev/null || dpkg -s auditd &>/dev/null 2>&1; then
        pass_msg "auditd is installed"
        return 0
    else
        fail_msg "auditd is not installed"
        return 1
    fi
}

# ── check_auditd_running ─────────────────────────────────────────────
check_auditd_running() {
    if systemctl is-active auditd &>/dev/null; then
        pass_msg "auditd service is running"
        return 0
    else
        fail_msg "auditd service is not running"
        return 1
    fi
}

# ── check_audit_rule_exists ───────────────────────────────────────────
check_audit_rule_exists() {
    local description="$1"
    local pattern="$2"
    if grep -qE "$pattern" /etc/audit/rules.d/hardening.rules 2>/dev/null; then
        pass_msg "Audit rule: ${description}"
        return 0
    else
        fail_msg "Audit rule missing: ${description}"
        return 1
    fi
}
