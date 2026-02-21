#!/usr/bin/env bash
# ══════════════════════════════════════════════════════════════════════
# verify.sh — LinuxBastion CIS Compliance Checker
#
# Audits the system against the CIS hardening baseline defined in
# config.conf and prints a PASS/FAIL/WARN report for each check.
# Can be run as root (full checks) or non-root (limited checks).
#
# Usage:
#   sudo ./verify.sh           # Full audit
#   ./verify.sh                # Limited audit (some checks skipped)
#   sudo ./verify.sh --quiet   # Machine-readable output (no colour)
# ══════════════════════════════════════════════════════════════════════
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# ── Source helpers ────────────────────────────────────────────────────
# shellcheck source=lib/colors.sh
source "${SCRIPT_DIR}/lib/colors.sh"
# shellcheck source=lib/checks.sh
source "${SCRIPT_DIR}/lib/checks.sh"
# shellcheck source=config.conf
source "${SCRIPT_DIR}/config.conf"

# ── Globals ───────────────────────────────────────────────────────────
TOTAL_PASS=0
TOTAL_FAIL=0
TOTAL_WARN=0
REPORT_DIR="${SCRIPT_DIR}/reports"
REPORT_FILE=""

# ── Parse arguments ──────────────────────────────────────────────────
for arg in "$@"; do
    case "$arg" in
        --help|-h)
            echo "Usage: $0 [--quiet]"
            exit 0
            ;;
    esac
done

# ── Root check (warn, don't exit) ────────────────────────────────────
if [ "$(id -u)" -ne 0 ]; then
    warn_msg "Running without root — some checks may be incomplete."
    echo ""
fi

# ── tally ─────────────────────────────────────────────────────────────
# Run a check function and tally the result.
tally() {
    local rc=0
    "$@" || rc=$?
    case $rc in
        0) (( TOTAL_PASS++ )) ;;
        1) (( TOTAL_FAIL++ )) ;;
        2) (( TOTAL_WARN++ )) ;;
    esac
    return 0
}

# ══════════════════════════════════════════════════════════════════════
# SECTION 1: SSH (CIS 5.2.x)
# ══════════════════════════════════════════════════════════════════════
verify_ssh() {
    local section_pass=0 section_fail=0 section_warn=0 section_total=0

    header_msg "SSH Hardening (CIS 5.2.x)"

    run_check() {
        local rc=0
        "$@" || rc=$?
        (( section_total++ ))
        case $rc in
            0) (( TOTAL_PASS++ )); (( section_pass++ )) ;;
            1) (( TOTAL_FAIL++ )); (( section_fail++ )) ;;
            2) (( TOTAL_WARN++ )); (( section_warn++ )) ;;
        esac
    }

    run_check check_ssh_root_login
    run_check check_ssh_password_auth
    run_check check_ssh_port "$SSH_PORT"
    run_check check_ssh_max_auth_tries "$SSH_MAX_AUTH_TRIES"
    run_check check_ssh_idle_timeout "$SSH_IDLE_TIMEOUT"
    run_check check_ssh_alive_count
    run_check check_ssh_x11
    run_check check_ssh_tcp_forwarding
    run_check check_ssh_empty_passwords
    run_check check_ssh_banner
    run_check check_ssh_allowed_users "$SSH_ALLOWED_USERS"

    printf "SSH: %d/%d passed" "$section_pass" "$section_total"
    [ "$section_warn" -gt 0 ] && printf ", %d warning(s)" "$section_warn"
    printf "\n"
}

# ══════════════════════════════════════════════════════════════════════
# SECTION 2: FIREWALL (CIS 3.5.x)
# ══════════════════════════════════════════════════════════════════════
verify_firewall() {
    local section_pass=0 section_fail=0 section_warn=0 section_total=0

    header_msg "Firewall (CIS 3.5.x)"

    run_check() {
        local rc=0
        "$@" || rc=$?
        (( section_total++ ))
        case $rc in
            0) (( TOTAL_PASS++ )); (( section_pass++ )) ;;
            1) (( TOTAL_FAIL++ )); (( section_fail++ )) ;;
            2) (( TOTAL_WARN++ )); (( section_warn++ )) ;;
        esac
    }

    run_check check_ufw_active
    run_check check_ufw_default_incoming "$UFW_DEFAULT_INCOMING"
    run_check check_ufw_default_outgoing "$UFW_DEFAULT_OUTGOING"

    IFS=',' read -ra PORTS <<< "$UFW_ALLOWED_PORTS"
    for port in "${PORTS[@]}"; do
        port="$(echo "$port" | xargs)"
        run_check check_ufw_port "$port"
    done

    run_check check_ufw_logging

    printf "Firewall: %d/%d passed\n" "$section_pass" "$section_total"
}

# ══════════════════════════════════════════════════════════════════════
# SECTION 3: PASSWORD POLICY (CIS 5.4.x)
# ══════════════════════════════════════════════════════════════════════
verify_password_policy() {
    local section_pass=0 section_fail=0 section_warn=0 section_total=0

    header_msg "Password Policy (CIS 5.4.x)"

    run_check() {
        local rc=0
        "$@" || rc=$?
        (( section_total++ ))
        case $rc in
            0) (( TOTAL_PASS++ )); (( section_pass++ )) ;;
            1) (( TOTAL_FAIL++ )); (( section_fail++ )) ;;
            2) (( TOTAL_WARN++ )); (( section_warn++ )) ;;
        esac
    }

    run_check check_login_defs_value "PASS_MAX_DAYS" "$PASS_MAX_DAYS" "PASS_MAX_DAYS"
    run_check check_login_defs_value "PASS_MIN_DAYS" "$PASS_MIN_DAYS" "PASS_MIN_DAYS"
    run_check check_login_defs_value "PASS_WARN_AGE" "$PASS_WARN_DAYS" "PASS_WARN_AGE"
    run_check check_login_defs_value "PASS_MIN_LEN"  "$PASS_MIN_LENGTH" "PASS_MIN_LEN"
    run_check check_pam_pwquality "$PASS_MIN_LENGTH"
    run_check check_account_lockout "$LOGIN_MAX_RETRIES"

    printf "Password Policy: %d/%d passed\n" "$section_pass" "$section_total"
}

# ══════════════════════════════════════════════════════════════════════
# SECTION 4: SERVICES (CIS 2.x)
# ══════════════════════════════════════════════════════════════════════
verify_services() {
    local section_pass=0 section_fail=0 section_warn=0 section_total=0

    header_msg "Services (CIS 2.x)"

    run_check() {
        local rc=0
        "$@" || rc=$?
        (( section_total++ ))
        case $rc in
            0) (( TOTAL_PASS++ )); (( section_pass++ )) ;;
            1) (( TOTAL_FAIL++ )); (( section_fail++ )) ;;
            2) (( TOTAL_WARN++ )); (( section_warn++ )) ;;
        esac
    }

    # shellcheck disable=SC2206
    local services=($DISABLE_SERVICES)
    for service in "${services[@]}"; do
        run_check check_service_disabled "$service"
    done

    printf "Services: %d/%d passed\n" "$section_pass" "$section_total"
}

# ══════════════════════════════════════════════════════════════════════
# SECTION 5: FILE PERMISSIONS (CIS 6.1.x)
# ══════════════════════════════════════════════════════════════════════
verify_file_permissions() {
    local section_pass=0 section_fail=0 section_warn=0 section_total=0

    header_msg "File Permissions (CIS 6.1.x)"

    run_check() {
        local rc=0
        "$@" || rc=$?
        (( section_total++ ))
        case $rc in
            0) (( TOTAL_PASS++ )); (( section_pass++ )) ;;
            1) (( TOTAL_FAIL++ )); (( section_fail++ )) ;;
            2) (( TOTAL_WARN++ )); (( section_warn++ )) ;;
        esac
    }

    run_check check_file_perms /etc/passwd      root root   644
    run_check check_file_perms /etc/shadow      root shadow 640
    run_check check_file_perms /etc/group       root root   644
    run_check check_file_perms /etc/gshadow     root shadow 640
    run_check check_file_perms /etc/ssh/sshd_config root root 600
    run_check check_world_writable_etc

    printf "File Permissions: %d/%d passed\n" "$section_pass" "$section_total"
}

# ══════════════════════════════════════════════════════════════════════
# SECTION 6: KERNEL PARAMETERS (CIS 3.x)
# ══════════════════════════════════════════════════════════════════════
verify_kernel() {
    local section_pass=0 section_fail=0 section_warn=0 section_total=0

    header_msg "Kernel Parameters (CIS 3.x)"

    run_check() {
        local rc=0
        "$@" || rc=$?
        (( section_total++ ))
        case $rc in
            0) (( TOTAL_PASS++ )); (( section_pass++ )) ;;
            1) (( TOTAL_FAIL++ )); (( section_fail++ )) ;;
            2) (( TOTAL_WARN++ )); (( section_warn++ )) ;;
        esac
    }

    [ "$DISABLE_IP_FORWARD"     = "yes" ] && run_check check_sysctl_value "net.ipv4.ip_forward" "0"
    [ "$IGNORE_ICMP_REDIRECTS"  = "yes" ] && run_check check_sysctl_value "net.ipv4.conf.all.accept_redirects" "0"
    [ "$IGNORE_ICMP_REDIRECTS"  = "yes" ] && run_check check_sysctl_value "net.ipv4.conf.default.accept_redirects" "0"
    [ "$ENABLE_SYN_COOKIES"     = "yes" ] && run_check check_sysctl_value "net.ipv4.tcp_syncookies" "1"
    [ "$DISABLE_SOURCE_ROUTING" = "yes" ] && run_check check_sysctl_value "net.ipv4.conf.all.accept_source_route" "0"
    [ "$DISABLE_SOURCE_ROUTING" = "yes" ] && run_check check_sysctl_value "net.ipv4.conf.default.accept_source_route" "0"
    [ "$LOG_MARTIANS"           = "yes" ] && run_check check_sysctl_value "net.ipv4.conf.all.log_martians" "1"
    run_check check_sysctl_value "net.ipv4.icmp_echo_ignore_broadcasts" "1"

    printf "Kernel Parameters: %d/%d passed\n" "$section_pass" "$section_total"
}

# ══════════════════════════════════════════════════════════════════════
# SECTION 7: AUDIT LOGGING (CIS 4.1.x)
# ══════════════════════════════════════════════════════════════════════
verify_audit() {
    local section_pass=0 section_fail=0 section_warn=0 section_total=0

    header_msg "Audit Logging (CIS 4.1.x)"

    if [ "$ENABLE_AUDITD" != "yes" ]; then
        info_msg "Audit logging disabled in config — skipping"
        return
    fi

    run_check() {
        local rc=0
        "$@" || rc=$?
        (( section_total++ ))
        case $rc in
            0) (( TOTAL_PASS++ )); (( section_pass++ )) ;;
            1) (( TOTAL_FAIL++ )); (( section_fail++ )) ;;
            2) (( TOTAL_WARN++ )); (( section_warn++ )) ;;
        esac
    }

    run_check check_auditd_installed
    run_check check_auditd_running
    run_check check_audit_rule_exists "Watch /etc/passwd"  "/etc/passwd.*user_changes"
    run_check check_audit_rule_exists "Watch /etc/shadow"  "/etc/shadow.*password_changes"
    run_check check_audit_rule_exists "Watch /etc/sudoers" "/etc/sudoers.*sudoers_changes"
    run_check check_audit_rule_exists "Root command execution" "euid=0.*root_commands"
    run_check check_audit_rule_exists "Failed file access" "EACCES.*access_denied"

    printf "Audit Logging: %d/%d passed\n" "$section_pass" "$section_total"
}

# ══════════════════════════════════════════════════════════════════════
# MAIN
# ══════════════════════════════════════════════════════════════════════
main() {
    print_banner

    verify_ssh
    verify_firewall
    verify_password_policy
    verify_services
    verify_file_permissions
    verify_kernel
    verify_audit

    # ── Overall summary ───────────────────────────────────────────────
    local total=$(( TOTAL_PASS + TOTAL_FAIL + TOTAL_WARN ))
    local pct=0
    if [ "$total" -gt 0 ]; then
        pct=$(( (TOTAL_PASS * 100) / total ))
    fi

    printf "\n"
    printf "${BOLD}====================================${NC}\n"
    if [ "$pct" -ge 80 ]; then
        printf "  ${GREEN}OVERALL: %d/%d checks passed (%d%%)${NC}\n" "$TOTAL_PASS" "$total" "$pct"
    elif [ "$pct" -ge 50 ]; then
        printf "  ${YELLOW}OVERALL: %d/%d checks passed (%d%%)${NC}\n" "$TOTAL_PASS" "$total" "$pct"
    else
        printf "  ${RED}OVERALL: %d/%d checks passed (%d%%)${NC}\n" "$TOTAL_PASS" "$total" "$pct"
    fi
    [ "$TOTAL_WARN" -gt 0 ] && printf "  Warnings: %d\n" "$TOTAL_WARN"
    printf "${BOLD}====================================${NC}\n"

    # ── Save report ───────────────────────────────────────────────────
    mkdir -p "$REPORT_DIR"
    REPORT_FILE="${REPORT_DIR}/compliance_$(date '+%Y%m%d_%H%M%S').txt"

    # Re-run with colour stripped to file
    {
        echo "===================================="
        echo "  LinuxBastion Compliance Report"
        echo "  Host: $(hostname)"
        echo "  Date: $(date '+%Y-%m-%d %H:%M:%S')"
        echo "===================================="
        echo ""
        echo "OVERALL: ${TOTAL_PASS}/${total} checks passed (${pct}%)"
        echo "  Passed:   ${TOTAL_PASS}"
        echo "  Failed:   ${TOTAL_FAIL}"
        echo "  Warnings: ${TOTAL_WARN}"
    } > "$REPORT_FILE"

    printf "\n  Report saved to: %s\n" "$REPORT_FILE"
}

main "$@"
