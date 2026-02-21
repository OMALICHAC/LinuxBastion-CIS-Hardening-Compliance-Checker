#!/usr/bin/env bash
# ──────────────────────────────────────────────────────────────────────
# colors.sh — Colour-coded output helpers
# Provides pass_msg, fail_msg, warn_msg, and info_msg functions used
# throughout the LinuxBastion scripts for consistent terminal output.
# ──────────────────────────────────────────────────────────────────────

# ANSI colour codes
readonly GREEN='\033[0;32m'
readonly RED='\033[0;31m'
readonly YELLOW='\033[1;33m'
readonly BLUE='\033[0;34m'
readonly BOLD='\033[1m'
readonly NC='\033[0m'   # No Colour / reset

# ── pass_msg ──────────────────────────────────────────────────────────
# Print a green [PASS] message.
# Usage: pass_msg "PermitRootLogin is set to 'no'"
pass_msg() {
    printf "${GREEN}[PASS]${NC} %s\n" "$1"
}

# ── fail_msg ──────────────────────────────────────────────────────────
# Print a red [FAIL] message.
# Usage: fail_msg "SSH port is 22 (expected: 2222)"
fail_msg() {
    printf "${RED}[FAIL]${NC} %s\n" "$1"
}

# ── warn_msg ──────────────────────────────────────────────────────────
# Print a yellow [WARN] message.
# Usage: warn_msg "AllowUsers not configured (no restriction)"
warn_msg() {
    printf "${YELLOW}[WARN]${NC} %s\n" "$1"
}

# ── info_msg ──────────────────────────────────────────────────────────
# Print a blue [INFO] message.
# Usage: info_msg "Checking SSH configuration..."
info_msg() {
    printf "${BLUE}[INFO]${NC} %s\n" "$1"
}

# ── applied_msg ───────────────────────────────────────────────────────
# Print a green [APPLIED] message (used by harden.sh).
applied_msg() {
    printf "${GREEN}[APPLIED]${NC} %s\n" "$1"
}

# ── skipped_msg ───────────────────────────────────────────────────────
# Print a yellow [SKIP] message (already compliant).
skipped_msg() {
    printf "${YELLOW}[SKIP]${NC} %s\n" "$1"
}

# ── error_msg ─────────────────────────────────────────────────────────
# Print a red [ERROR] message and optionally exit.
error_msg() {
    printf "${RED}[ERROR]${NC} %s\n" "$1"
}

# ── header_msg ────────────────────────────────────────────────────────
# Print a bold section header.
header_msg() {
    printf "\n${BOLD}--- %s ---${NC}\n" "$1"
}

# ── banner ────────────────────────────────────────────────────────────
# Print the LinuxBastion banner.
print_banner() {
    printf "${BOLD}"
    printf "====================================\n"
    printf "  LinuxBastion Compliance Report\n"
    printf "  Host: %s\n" "$(hostname)"
    printf "  Date: %s\n" "$(date '+%Y-%m-%d %H:%M:%S')"
    printf "====================================\n"
    printf "${NC}"
}
