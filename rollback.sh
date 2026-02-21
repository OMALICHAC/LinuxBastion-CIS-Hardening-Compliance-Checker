#!/usr/bin/env bash
# ══════════════════════════════════════════════════════════════════════
# rollback.sh — LinuxBastion Rollback Script
#
# Restores system configuration from a timestamped backup created by
# harden.sh.  After restoring, restarts affected services and runs a
# compliance check to show the new state.
#
# Usage:
#   sudo ./rollback.sh
# ══════════════════════════════════════════════════════════════════════
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# ── Source helpers ────────────────────────────────────────────────────
# shellcheck source=lib/colors.sh
source "${SCRIPT_DIR}/lib/colors.sh"
# shellcheck source=lib/backup.sh
source "${SCRIPT_DIR}/lib/backup.sh"

# ── Root check ────────────────────────────────────────────────────────
if [ "$(id -u)" -ne 0 ]; then
    error_msg "This script must be run as root.  Use: sudo $0"
    exit 1
fi

# ══════════════════════════════════════════════════════════════════════
# MAIN
# ══════════════════════════════════════════════════════════════════════
main() {
    printf "\n"
    printf "${BOLD}══════════════════════════════════════════════════════════════${NC}\n"
    printf "${BOLD}  LinuxBastion — Rollback${NC}\n"
    printf "${BOLD}══════════════════════════════════════════════════════════════${NC}\n\n"

    # ── List available backups ────────────────────────────────────────
    local backups
    backups="$(list_backups 2>&1)"

    if [ "$backups" = "No backups found." ]; then
        error_msg "No backups available to restore."
        exit 1
    fi

    echo "Available backups:"
    echo ""

    local -a backup_list=()
    local i=1
    while IFS= read -r ts; do
        [ -z "$ts" ] && continue
        backup_list+=("$ts")
        printf "  %d) %s\n" "$i" "$ts"
        (( i++ ))
    done <<< "$backups"

    echo ""
    read -rp "Select backup to restore (1-${#backup_list[@]}) or 'q' to quit: " choice

    if [ "$choice" = "q" ] || [ "$choice" = "Q" ]; then
        info_msg "Rollback cancelled."
        exit 0
    fi

    # Validate choice
    if ! [[ "$choice" =~ ^[0-9]+$ ]] || [ "$choice" -lt 1 ] || [ "$choice" -gt "${#backup_list[@]}" ]; then
        error_msg "Invalid selection: ${choice}"
        exit 1
    fi

    local selected="${backup_list[$((choice - 1))]}"
    echo ""
    info_msg "Restoring from backup: ${selected}"
    echo ""

    # ── Restore ───────────────────────────────────────────────────────
    restore_backup "$selected"

    # ── Restart affected services ─────────────────────────────────────
    echo ""
    header_msg "Restarting services"

    # SSH
    if systemctl restart sshd 2>/dev/null || systemctl restart ssh 2>/dev/null; then
        applied_msg "sshd restarted"
    else
        warn_msg "Could not restart sshd"
    fi

    # UFW — reload if active
    if command -v ufw &>/dev/null; then
        ufw reload 2>/dev/null && applied_msg "UFW reloaded" || true
    fi

    # Sysctl — reload
    if [ -f /etc/sysctl.d/99-hardening.conf ]; then
        sysctl -p /etc/sysctl.d/99-hardening.conf >/dev/null 2>&1 && applied_msg "Kernel parameters reloaded" || true
    fi

    # Auditd
    if systemctl is-active auditd &>/dev/null; then
        systemctl restart auditd 2>/dev/null && applied_msg "auditd restarted" || true
    fi

    # ── Run compliance check ──────────────────────────────────────────
    echo ""
    header_msg "Post-rollback compliance check"
    echo ""

    "${SCRIPT_DIR}/verify.sh" || true

    printf "\n${GREEN}Rollback complete.${NC}\n"
}

main "$@"
