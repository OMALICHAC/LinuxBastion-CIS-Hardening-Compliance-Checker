#!/usr/bin/env bash
# ──────────────────────────────────────────────────────────────────────
# backup.sh — Backup and restore helpers
# Creates timestamped backups of system configuration files before
# hardening and restores them during rollback.
# ──────────────────────────────────────────────────────────────────────

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BACKUP_BASE="${SCRIPT_DIR}/backups"

# Files that are backed up before hardening
BACKUP_FILES=(
    /etc/ssh/sshd_config
    /etc/login.defs
    /etc/issue.net
    /etc/sysctl.conf
)

# PAM files (may or may not exist depending on distro)
BACKUP_PAM_FILES=(
    /etc/pam.d/common-auth
    /etc/pam.d/common-password
)

# ── create_backup ─────────────────────────────────────────────────────
# Create a timestamped backup directory and copy all target config files.
# Returns the backup directory path via stdout.
create_backup() {
    local timestamp
    timestamp="$(date '+%Y%m%d_%H%M%S')"
    local backup_dir="${BACKUP_BASE}/${timestamp}"

    mkdir -p "${backup_dir}"

    for file in "${BACKUP_FILES[@]}"; do
        if [ -f "$file" ]; then
            local dest="${backup_dir}$(dirname "$file")"
            mkdir -p "$dest"
            cp -p "$file" "${backup_dir}${file}"
            info_msg "Backed up ${file}"
        fi
    done

    for file in "${BACKUP_PAM_FILES[@]}"; do
        if [ -f "$file" ]; then
            local dest="${backup_dir}$(dirname "$file")"
            mkdir -p "$dest"
            cp -p "$file" "${backup_dir}${file}"
            info_msg "Backed up ${file}"
        fi
    done

    # Back up sysctl hardening file if it exists
    if [ -f /etc/sysctl.d/99-hardening.conf ]; then
        mkdir -p "${backup_dir}/etc/sysctl.d"
        cp -p /etc/sysctl.d/99-hardening.conf "${backup_dir}/etc/sysctl.d/99-hardening.conf"
        info_msg "Backed up /etc/sysctl.d/99-hardening.conf"
    fi

    # Back up audit rules if they exist
    if [ -f /etc/audit/rules.d/hardening.rules ]; then
        mkdir -p "${backup_dir}/etc/audit/rules.d"
        cp -p /etc/audit/rules.d/hardening.rules "${backup_dir}/etc/audit/rules.d/hardening.rules"
        info_msg "Backed up /etc/audit/rules.d/hardening.rules"
    fi

    echo "${backup_dir}"
}

# ── list_backups ──────────────────────────────────────────────────────
# List available backup timestamps, newest first.
list_backups() {
    if [ ! -d "$BACKUP_BASE" ] || [ -z "$(ls -A "$BACKUP_BASE" 2>/dev/null)" ]; then
        echo "No backups found."
        return 1
    fi

    ls -1r "$BACKUP_BASE"
}

# ── restore_backup ────────────────────────────────────────────────────
# Restore files from a specific backup directory.
# Usage: restore_backup <timestamp>
restore_backup() {
    local timestamp="$1"
    local backup_dir="${BACKUP_BASE}/${timestamp}"

    if [ ! -d "$backup_dir" ]; then
        error_msg "Backup directory not found: ${backup_dir}"
        return 1
    fi

    info_msg "Restoring from backup: ${timestamp}"

    # Restore each backed-up file to its original location
    while IFS= read -r -d '' file; do
        local original="${file#"${backup_dir}"}"
        if [ -f "$file" ]; then
            cp -p "$file" "$original"
            info_msg "Restored ${original}"
        fi
    done < <(find "$backup_dir" -type f -print0)

    return 0
}
