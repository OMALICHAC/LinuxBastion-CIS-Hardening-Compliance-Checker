#!/usr/bin/env bash
# ══════════════════════════════════════════════════════════════════════
# harden.sh — LinuxBastion CIS Hardening Script
#
# Applies a security hardening baseline to Ubuntu/Debian systems based
# on CIS Benchmark recommendations.  Supports --check (dry-run) mode.
# Must be run as root.
#
# Usage:
#   sudo ./harden.sh            # Apply all hardening
#   sudo ./harden.sh --check    # Dry-run — show what would change
# ══════════════════════════════════════════════════════════════════════
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# ── Source helpers ────────────────────────────────────────────────────
# shellcheck source=lib/colors.sh
source "${SCRIPT_DIR}/lib/colors.sh"
# shellcheck source=lib/backup.sh
source "${SCRIPT_DIR}/lib/backup.sh"
# shellcheck source=lib/checks.sh
source "${SCRIPT_DIR}/lib/checks.sh"
# shellcheck source=config.conf
source "${SCRIPT_DIR}/config.conf"

# ── Globals ───────────────────────────────────────────────────────────
DRY_RUN=false
EVIDENCE_DIR="${SCRIPT_DIR}/evidence"
CHANGES_MADE=0
ALREADY_OK=0
FAILED=0

# ── Parse arguments ──────────────────────────────────────────────────
for arg in "$@"; do
    case "$arg" in
        --check|--dry-run) DRY_RUN=true ;;
        --help|-h)
            echo "Usage: sudo $0 [--check|--dry-run]"
            echo "  --check   Show what would change without applying (dry-run mode)"
            exit 0
            ;;
        *)
            error_msg "Unknown argument: $arg"
            exit 1
            ;;
    esac
done

# ── Root check ────────────────────────────────────────────────────────
if [ "$(id -u)" -ne 0 ]; then
    error_msg "This script must be run as root.  Use: sudo $0"
    exit 1
fi

# ── set_sshd_directive ────────────────────────────────────────────────
# Set a directive in sshd_config. If the directive exists (commented or
# not), replace it; otherwise append it.
set_sshd_directive() {
    local key="$1"
    local value="$2"
    local file="/etc/ssh/sshd_config"
    local current
    current="$(get_sshd_value "$key")"

    if [ "$current" = "$value" ]; then
        skipped_msg "${key} already set to '${value}'"
        (( ALREADY_OK++ ))
        return
    fi

    if $DRY_RUN; then
        info_msg "[DRY-RUN] Would set ${key} to '${value}' (currently: '${current:-not set}')"
        return
    fi

    # Replace existing line (commented or uncommented) or append
    if grep -qiE "^\s*#?\s*${key}\s" "$file"; then
        sed -i "s|^\s*#\?\s*${key}\s.*|${key} ${value}|I" "$file"
    else
        echo "${key} ${value}" >> "$file"
    fi

    applied_msg "Set ${key} to '${value}'"
    (( CHANGES_MADE++ ))
}

# ══════════════════════════════════════════════════════════════════════
# CATEGORY 1: SSH HARDENING (CIS 5.2.x)
# ══════════════════════════════════════════════════════════════════════
harden_ssh() {
    header_msg "SSH Hardening (CIS 5.2.x)"

    # Capture evidence — before
    if ! $DRY_RUN; then
        mkdir -p "$EVIDENCE_DIR"
        cp /etc/ssh/sshd_config "${EVIDENCE_DIR}/before_ssh_config.txt" 2>/dev/null || true
        sshd -T 2>/dev/null > "${EVIDENCE_DIR}/before_ssh_effective.txt" || true
    fi

    set_sshd_directive "PermitRootLogin"       "$SSH_ALLOW_ROOT"
    set_sshd_directive "PasswordAuthentication" "$SSH_ALLOW_PASSWORD"
    set_sshd_directive "Port"                   "$SSH_PORT"
    set_sshd_directive "MaxAuthTries"           "$SSH_MAX_AUTH_TRIES"
    set_sshd_directive "ClientAliveInterval"    "$SSH_IDLE_TIMEOUT"
    set_sshd_directive "ClientAliveCountMax"    "2"
    set_sshd_directive "Protocol"               "2"
    set_sshd_directive "X11Forwarding"          "no"
    set_sshd_directive "AllowTcpForwarding"     "no"
    set_sshd_directive "PermitEmptyPasswords"   "no"
    set_sshd_directive "Banner"                 "/etc/issue.net"

    # SSH login warning banner
    if ! $DRY_RUN; then
        cat > /etc/issue.net <<'BANNER'
*******************************************************************
*         WARNING: Authorised Users Only                          *
*                                                                 *
*  This system is for the use of authorised users only.           *
*  Individuals using this computer system without authority, or   *
*  in excess of their authority, are subject to having all of     *
*  their activities on this system monitored and recorded.        *
*                                                                 *
*  Anyone using this system expressly consents to such monitoring *
*  and is advised that if such monitoring reveals possible        *
*  evidence of criminal activity, system personnel may provide    *
*  the evidence of such monitoring to law enforcement officials.  *
*******************************************************************
BANNER
        applied_msg "Set /etc/issue.net warning banner"
    else
        info_msg "[DRY-RUN] Would set /etc/issue.net warning banner"
    fi

    # AllowUsers (optional)
    if [ -n "$SSH_ALLOWED_USERS" ]; then
        set_sshd_directive "AllowUsers" "$SSH_ALLOWED_USERS"
    fi

    # Restart sshd
    if ! $DRY_RUN && [ "$CHANGES_MADE" -gt 0 ]; then
        systemctl restart sshd 2>/dev/null || systemctl restart ssh 2>/dev/null || true
        info_msg "sshd service restarted"

        # Capture evidence — after
        cp /etc/ssh/sshd_config "${EVIDENCE_DIR}/after_ssh_config.txt" 2>/dev/null || true
        sshd -T 2>/dev/null > "${EVIDENCE_DIR}/after_ssh_effective.txt" || true
    fi
}

# ══════════════════════════════════════════════════════════════════════
# CATEGORY 2: FIREWALL (CIS 3.5.x)
# ══════════════════════════════════════════════════════════════════════
harden_firewall() {
    header_msg "Firewall Configuration (CIS 3.5.x)"

    # Evidence — before
    if ! $DRY_RUN; then
        mkdir -p "$EVIDENCE_DIR"
        ufw status verbose > "${EVIDENCE_DIR}/before_ufw_status.txt" 2>/dev/null || true
    fi

    # Install UFW if missing
    if ! command -v ufw &>/dev/null; then
        if $DRY_RUN; then
            info_msg "[DRY-RUN] Would install ufw"
        else
            info_msg "Installing ufw..."
            apt-get update -qq && apt-get install -y -qq ufw
            applied_msg "ufw installed"
            (( CHANGES_MADE++ ))
        fi
    else
        skipped_msg "ufw is already installed"
    fi

    if $DRY_RUN; then
        info_msg "[DRY-RUN] Would set default incoming: ${UFW_DEFAULT_INCOMING}"
        info_msg "[DRY-RUN] Would set default outgoing: ${UFW_DEFAULT_OUTGOING}"
        IFS=',' read -ra PORTS <<< "$UFW_ALLOWED_PORTS"
        for port in "${PORTS[@]}"; do
            port="$(echo "$port" | xargs)"
            info_msg "[DRY-RUN] Would allow port ${port}"
        done
        info_msg "[DRY-RUN] Would set logging: ${UFW_LOGGING}"
        info_msg "[DRY-RUN] Would enable ufw"
        return
    fi

    # Set defaults
    ufw default "$UFW_DEFAULT_INCOMING" incoming >/dev/null 2>&1
    applied_msg "Default incoming policy: ${UFW_DEFAULT_INCOMING}"

    ufw default "$UFW_DEFAULT_OUTGOING" outgoing >/dev/null 2>&1
    applied_msg "Default outgoing policy: ${UFW_DEFAULT_OUTGOING}"

    # Allow configured ports
    IFS=',' read -ra PORTS <<< "$UFW_ALLOWED_PORTS"
    for port in "${PORTS[@]}"; do
        port="$(echo "$port" | xargs)"
        ufw allow "$port" >/dev/null 2>&1
        applied_msg "Allowed port ${port}"
    done

    # Logging
    ufw logging "$UFW_LOGGING" >/dev/null 2>&1
    applied_msg "UFW logging: ${UFW_LOGGING}"

    # Enable UFW (non-interactive)
    echo "y" | ufw enable >/dev/null 2>&1
    applied_msg "UFW enabled"
    (( CHANGES_MADE++ ))

    # Evidence — after
    ufw status verbose > "${EVIDENCE_DIR}/after_ufw_status.txt" 2>/dev/null || true
}

# ══════════════════════════════════════════════════════════════════════
# CATEGORY 3: PASSWORD POLICY (CIS 5.4.x)
# ══════════════════════════════════════════════════════════════════════
harden_password_policy() {
    header_msg "Password Policy (CIS 5.4.x)"

    local login_defs="/etc/login.defs"

    if ! $DRY_RUN; then
        mkdir -p "$EVIDENCE_DIR"
        cp "$login_defs" "${EVIDENCE_DIR}/before_login_defs.txt" 2>/dev/null || true
    fi

    # ── login.defs settings ───────────────────────────────────────────
    local -A defs_map=(
        ["PASS_MAX_DAYS"]="$PASS_MAX_DAYS"
        ["PASS_MIN_DAYS"]="$PASS_MIN_DAYS"
        ["PASS_WARN_AGE"]="$PASS_WARN_DAYS"
        ["PASS_MIN_LEN"]="$PASS_MIN_LENGTH"
    )

    for key in "${!defs_map[@]}"; do
        local expected="${defs_map[$key]}"
        local current
        current="$(grep -E "^\s*${key}\s+" "$login_defs" 2>/dev/null | awk '{print $2}')"

        if [ "$current" = "$expected" ]; then
            skipped_msg "${key} already set to ${expected}"
            (( ALREADY_OK++ ))
        elif $DRY_RUN; then
            info_msg "[DRY-RUN] Would set ${key} to ${expected} (currently: '${current:-not set}')"
        else
            if grep -qE "^\s*#?\s*${key}\s" "$login_defs"; then
                sed -i "s|^\s*#\?\s*${key}\s.*|${key}\t${expected}|" "$login_defs"
            else
                echo -e "${key}\t${expected}" >> "$login_defs"
            fi
            applied_msg "Set ${key} to ${expected}"
            (( CHANGES_MADE++ ))
        fi
    done

    # ── pam_pwquality ─────────────────────────────────────────────────
    if ! dpkg -s libpam-pwquality &>/dev/null 2>&1; then
        if $DRY_RUN; then
            info_msg "[DRY-RUN] Would install libpam-pwquality"
        else
            apt-get install -y -qq libpam-pwquality 2>/dev/null
            applied_msg "Installed libpam-pwquality"
            (( CHANGES_MADE++ ))
        fi
    fi

    if ! $DRY_RUN; then
        local pwquality_conf="/etc/security/pwquality.conf"
        if [ -f "$pwquality_conf" ]; then
            cp "$pwquality_conf" "${EVIDENCE_DIR}/before_pwquality.txt" 2>/dev/null || true
        fi

        # Set password quality parameters
        local -A pq_map=(
            ["minlen"]="$PASS_MIN_LENGTH"
            ["dcredit"]="-1"
            ["ucredit"]="-1"
            ["lcredit"]="-1"
            ["ocredit"]="-1"
        )

        for key in "${!pq_map[@]}"; do
            local val="${pq_map[$key]}"
            if [ -f "$pwquality_conf" ]; then
                if grep -qE "^\s*#?\s*${key}\s*=" "$pwquality_conf"; then
                    sed -i "s|^\s*#\?\s*${key}\s*=.*|${key} = ${val}|" "$pwquality_conf"
                else
                    echo "${key} = ${val}" >> "$pwquality_conf"
                fi
            fi
        done
        applied_msg "Configured pam_pwquality (minlen=${PASS_MIN_LENGTH}, complexity enabled)"
        cp "$pwquality_conf" "${EVIDENCE_DIR}/after_pwquality.txt" 2>/dev/null || true
    fi

    # ── Account lockout (pam_faillock) ────────────────────────────────
    if $DRY_RUN; then
        info_msg "[DRY-RUN] Would configure account lockout (${LOGIN_MAX_RETRIES} attempts, ${LOGIN_LOCKOUT_SECONDS}s lockout)"
    else
        local common_auth="/etc/pam.d/common-auth"
        if [ -f "$common_auth" ]; then
            cp "$common_auth" "${EVIDENCE_DIR}/before_common_auth.txt" 2>/dev/null || true

            if ! grep -q "pam_faillock.so" "$common_auth"; then
                # Insert pam_faillock before pam_unix
                sed -i '/pam_unix\.so/i auth    required    pam_faillock.so preauth silent deny='"${LOGIN_MAX_RETRIES}"' unlock_time='"${LOGIN_LOCKOUT_SECONDS}" "$common_auth"
                sed -i '/pam_unix\.so/a auth    [default=die]    pam_faillock.so authfail deny='"${LOGIN_MAX_RETRIES}"' unlock_time='"${LOGIN_LOCKOUT_SECONDS}" "$common_auth"
                applied_msg "Configured pam_faillock (deny=${LOGIN_MAX_RETRIES}, unlock_time=${LOGIN_LOCKOUT_SECONDS})"
                (( CHANGES_MADE++ ))
            else
                skipped_msg "pam_faillock already configured"
                (( ALREADY_OK++ ))
            fi

            cp "$common_auth" "${EVIDENCE_DIR}/after_common_auth.txt" 2>/dev/null || true
        else
            warn_msg "${common_auth} not found — skipping account lockout"
        fi
    fi

    if ! $DRY_RUN; then
        cp "$login_defs" "${EVIDENCE_DIR}/after_login_defs.txt" 2>/dev/null || true
    fi
}

# ══════════════════════════════════════════════════════════════════════
# CATEGORY 4: SERVICE HARDENING (CIS 2.x)
# ══════════════════════════════════════════════════════════════════════
harden_services() {
    header_msg "Service Hardening (CIS 2.x)"

    # shellcheck disable=SC2206
    local services=($DISABLE_SERVICES)

    for service in "${services[@]}"; do
        local state
        state="$(systemctl is-active "$service" 2>/dev/null)" || state="not-found"

        if [ "$state" = "active" ] || [ "$state" = "running" ]; then
            if $DRY_RUN; then
                info_msg "[DRY-RUN] Would stop and disable '${service}'"
            else
                systemctl stop "$service" 2>/dev/null || true
                systemctl disable "$service" 2>/dev/null || true
                applied_msg "Stopped and disabled '${service}'"
                (( CHANGES_MADE++ ))
            fi
        elif [ "$state" = "not-found" ] || [ "$state" = "inactive" ] || [ "$state" = "dead" ]; then
            skipped_msg "Service '${service}' is already stopped or not installed"
            (( ALREADY_OK++ ))
        else
            skipped_msg "Service '${service}' state: ${state}"
            (( ALREADY_OK++ ))
        fi
    done
}

# ══════════════════════════════════════════════════════════════════════
# CATEGORY 5: FILE PERMISSIONS (CIS 6.1.x)
# ══════════════════════════════════════════════════════════════════════
harden_file_permissions() {
    header_msg "File Permissions (CIS 6.1.x)"

    # ── fix_file_perms ────────────────────────────────────────────────
    # Check and fix permissions on a single file.
    fix_file_perms() {
        local file="$1" owner="$2" group="$3" perms="$4"

        if [ ! -f "$file" ]; then
            warn_msg "File not found: ${file}"
            return
        fi

        local cur_owner cur_group cur_perms
        cur_owner="$(stat -c '%U' "$file" 2>/dev/null)"
        cur_group="$(stat -c '%G' "$file" 2>/dev/null)"
        cur_perms="$(stat -c '%a' "$file" 2>/dev/null)"

        if [ "$cur_owner" = "$owner" ] && [ "$cur_group" = "$group" ] && [ "$cur_perms" = "$perms" ]; then
            skipped_msg "${file} already correct (${owner}:${group} ${perms})"
            (( ALREADY_OK++ ))
            return
        fi

        if $DRY_RUN; then
            info_msg "[DRY-RUN] Would set ${file} to ${owner}:${group} ${perms} (currently: ${cur_owner}:${cur_group} ${cur_perms})"
            return
        fi

        chown "${owner}:${group}" "$file"
        chmod "$perms" "$file"
        applied_msg "Set ${file} to ${owner}:${group} ${perms}"
        (( CHANGES_MADE++ ))
    }

    fix_file_perms /etc/passwd       root root   644
    fix_file_perms /etc/shadow       root shadow  640
    fix_file_perms /etc/group        root root   644
    fix_file_perms /etc/gshadow      root shadow  640
    fix_file_perms /etc/ssh/sshd_config root root 600

    # World-writable files in /etc
    if $DRY_RUN; then
        local ww_files
        ww_files="$(find /etc -xdev -type f -perm -0002 2>/dev/null)" || true
        if [ -n "$ww_files" ]; then
            local count
            count="$(echo "$ww_files" | wc -l)"
            info_msg "[DRY-RUN] Would fix ${count} world-writable file(s) in /etc/"
        else
            skipped_msg "No world-writable files in /etc/"
        fi
    else
        local fixed=0
        while IFS= read -r ww_file; do
            [ -z "$ww_file" ] && continue
            chmod o-w "$ww_file"
            applied_msg "Removed world-writable bit from ${ww_file}"
            (( fixed++ ))
        done < <(find /etc -xdev -type f -perm -0002 2>/dev/null)
        if [ "$fixed" -eq 0 ]; then
            skipped_msg "No world-writable files in /etc/"
        fi
    fi
}

# ══════════════════════════════════════════════════════════════════════
# CATEGORY 6: KERNEL PARAMETERS (CIS 3.x)
# ══════════════════════════════════════════════════════════════════════
harden_kernel() {
    header_msg "Kernel Parameters (CIS 3.x)"

    local sysctl_file="/etc/sysctl.d/99-hardening.conf"
    local -A params=()

    [ "$DISABLE_IP_FORWARD"     = "yes" ] && params["net.ipv4.ip_forward"]="0"
    [ "$IGNORE_ICMP_REDIRECTS"  = "yes" ] && params["net.ipv4.conf.all.accept_redirects"]="0"
    [ "$IGNORE_ICMP_REDIRECTS"  = "yes" ] && params["net.ipv4.conf.default.accept_redirects"]="0"
    [ "$ENABLE_SYN_COOKIES"     = "yes" ] && params["net.ipv4.tcp_syncookies"]="1"
    [ "$DISABLE_SOURCE_ROUTING" = "yes" ] && params["net.ipv4.conf.all.accept_source_route"]="0"
    [ "$DISABLE_SOURCE_ROUTING" = "yes" ] && params["net.ipv4.conf.default.accept_source_route"]="0"
    [ "$LOG_MARTIANS"           = "yes" ] && params["net.ipv4.conf.all.log_martians"]="1"
    params["net.ipv4.icmp_echo_ignore_broadcasts"]="1"

    if $DRY_RUN; then
        for key in "${!params[@]}"; do
            local current
            current="$(sysctl -n "$key" 2>/dev/null)" || current="unknown"
            info_msg "[DRY-RUN] Would set ${key} = ${params[$key]} (currently: ${current})"
        done
        return
    fi

    mkdir -p "$EVIDENCE_DIR"

    # Evidence — before
    sysctl -a 2>/dev/null | grep -E "^net\.ipv4\." > "${EVIDENCE_DIR}/before_sysctl.txt" || true

    # Write sysctl conf
    {
        echo "# LinuxBastion CIS Hardening — kernel parameters"
        echo "# Generated: $(date '+%Y-%m-%d %H:%M:%S')"
        echo ""
        for key in $(echo "${!params[@]}" | tr ' ' '\n' | sort); do
            echo "${key} = ${params[$key]}"
        done
    } > "$sysctl_file"

    applied_msg "Wrote ${sysctl_file}"

    # Apply
    sysctl -p "$sysctl_file" >/dev/null 2>&1
    applied_msg "Applied kernel parameters"
    (( CHANGES_MADE++ ))

    # Evidence — after
    sysctl -a 2>/dev/null | grep -E "^net\.ipv4\." > "${EVIDENCE_DIR}/after_sysctl.txt" || true
}

# ══════════════════════════════════════════════════════════════════════
# CATEGORY 7: AUDIT LOGGING (CIS 4.1.x)
# ══════════════════════════════════════════════════════════════════════
harden_audit() {
    header_msg "Audit Logging (CIS 4.1.x)"

    if [ "$ENABLE_AUDITD" != "yes" ]; then
        info_msg "Audit logging disabled in config.conf — skipping"
        return
    fi

    # Install auditd if missing
    if ! command -v auditd &>/dev/null && ! dpkg -s auditd &>/dev/null 2>&1; then
        if $DRY_RUN; then
            info_msg "[DRY-RUN] Would install auditd"
            return
        fi
        info_msg "Installing auditd..."
        apt-get update -qq && apt-get install -y -qq auditd audispd-plugins 2>/dev/null || \
        apt-get install -y -qq auditd 2>/dev/null
        applied_msg "auditd installed"
        (( CHANGES_MADE++ ))
    else
        skipped_msg "auditd is already installed"
    fi

    if $DRY_RUN; then
        info_msg "[DRY-RUN] Would enable and start auditd"
        info_msg "[DRY-RUN] Would write audit rules to /etc/audit/rules.d/hardening.rules"
        return
    fi

    # Enable and start
    systemctl enable auditd 2>/dev/null || true
    systemctl start auditd 2>/dev/null || true
    applied_msg "auditd service enabled and started"

    # Write audit rules
    local rules_file="/etc/audit/rules.d/hardening.rules"
    mkdir -p "$(dirname "$rules_file")"

    mkdir -p "$EVIDENCE_DIR"
    cp "$rules_file" "${EVIDENCE_DIR}/before_audit_rules.txt" 2>/dev/null || true

    cat > "$rules_file" <<'RULES'
# LinuxBastion CIS Hardening — audit rules

# Watch critical files for changes
-w /etc/passwd -p wa -k user_changes
-w /etc/shadow -p wa -k password_changes
-w /etc/group -p wa -k group_changes
-w /etc/sudoers -p wa -k sudoers_changes
-w /etc/sudoers.d/ -p wa -k sudoers_changes

# Monitor root command execution
-a always,exit -F arch=b64 -S execve -F euid=0 -k root_commands

# Monitor failed file access attempts
-a always,exit -F arch=b64 -S open -F exit=-EACCES -k access_denied
-a always,exit -F arch=b64 -S openat -F exit=-EACCES -k access_denied
RULES

    applied_msg "Wrote audit rules to ${rules_file}"
    (( CHANGES_MADE++ ))

    # Reload rules
    augenrules --load 2>/dev/null || auditctl -R "$rules_file" 2>/dev/null || true
    applied_msg "Audit rules reloaded"

    cp "$rules_file" "${EVIDENCE_DIR}/after_audit_rules.txt" 2>/dev/null || true
}

# ══════════════════════════════════════════════════════════════════════
# MAIN
# ══════════════════════════════════════════════════════════════════════
main() {
    printf "\n"
    printf "${BOLD}══════════════════════════════════════════════════════════════${NC}\n"
    printf "${BOLD}  LinuxBastion — CIS Hardening Script${NC}\n"
    printf "${BOLD}  Host: %s${NC}\n" "$(hostname)"
    printf "${BOLD}  Date: %s${NC}\n" "$(date '+%Y-%m-%d %H:%M:%S')"
    if $DRY_RUN; then
        printf "${YELLOW}  Mode: DRY-RUN (no changes will be made)${NC}\n"
    else
        printf "${GREEN}  Mode: APPLY${NC}\n"
    fi
    printf "${BOLD}══════════════════════════════════════════════════════════════${NC}\n"

    # Create backup (skip in dry-run)
    if ! $DRY_RUN; then
        info_msg "Creating backup of current configuration..."
        local backup_dir
        backup_dir="$(create_backup)"
        info_msg "Backup saved to: ${backup_dir}"
        echo ""
    fi

    harden_ssh
    harden_firewall
    harden_password_policy
    harden_services
    harden_file_permissions
    harden_kernel
    harden_audit

    # ── Summary ───────────────────────────────────────────────────────
    printf "\n"
    printf "${BOLD}══════════════════════════════════════════════════════════════${NC}\n"
    printf "${BOLD}  Hardening Complete${NC}\n"
    if $DRY_RUN; then
        printf "  ${YELLOW}DRY-RUN — no changes were applied${NC}\n"
    else
        printf "  ${GREEN}Changes applied: %d${NC}\n" "$CHANGES_MADE"
        printf "  ${YELLOW}Already compliant: %d${NC}\n" "$ALREADY_OK"
    fi
    printf "${BOLD}══════════════════════════════════════════════════════════════${NC}\n"

    if ! $DRY_RUN; then
        echo ""
        info_msg "Run  ./verify.sh  to confirm compliance."
        info_msg "Run  ./rollback.sh  to undo changes."
    fi
}

main "$@"
