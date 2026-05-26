#!/bin/bash
#
# totp-manager (hardened) — TOTP account manager with encryption at rest,
# best-effort in-memory secret protection, and secret-safe debug logging.
#
# Hardening summary
#   Data at rest:  whole database encrypted with SQLCipher (AES-256, PBKDF2).
#   In memory:     master password and seeds are fed to subprocesses via stdin
#                  (never argv); seeds stream sqlcipher -> oathtool through a
#                  pipe and never touch a shell variable; SQLCipher wipes its
#                  buffers; core dumps off; key scrubbed on exit.
#   Logging:       leveled logging to a private file. Secrets (master password,
#                  seeds, OTP code values, the otpauth URI) are NEVER written to
#                  a log string by construction, and a redaction filter masks
#                  PRAGMA keys / secret literals / base32-looking tokens as a
#                  second line of defense.
#
# Logging is OFF by default. Enable it with environment variables:
#   TOTP_LOG_LEVEL  0=off 1=ERROR 2=WARN 3=INFO 4=DEBUG 5=TRACE   (default 0)
#   TOTP_LOG_FILE   path to the log file       (default ~/.totp/totp.log, 0600)
# Example:  TOTP_LOG_LEVEL=5 ./totp-manager.sh
#
# Why not `set -x`? It would print the master password and seeds verbatim, and
# on stock macOS bash 3.2 it cannot be redirected (no BASH_XTRACEFD) so it would
# also corrupt the dialog UI. The leveled tracing below is the safe alternative.
#
# LIMITS: a Bash script cannot mlock memory, force-zero freed heap, or stop the
# OS paging to swap. Enable full-disk encryption (FileVault / LUKS) so swap is
# encrypted too. The log file may contain account labels/issuers (not secrets);
# it is created 0600 — treat it as sensitive and delete it when done debugging.
#
# Dependencies: dialog, zbar (zbarimg), oath-toolkit (oathtool), sqlcipher
#   macOS:  brew install dialog zbar oath-toolkit sqlcipher
#   Debian: apt install dialog zbar-tools oathtool sqlcipher

ulimit -c 0 2>/dev/null
umask 077

DB="${TOTP_DB:-$HOME/.totp/profiles.db}"
BACKTITLE="TOTP Manager (encrypted)"
MPASS=""

LOG_FILE="${TOTP_LOG_FILE:-$HOME/.totp/totp.log}"
LOG_LEVEL="${TOTP_LOG_LEVEL:-0}"
case "$LOG_LEVEL" in *[!0-9]*|"") LOG_LEVEL=0 ;; esac

# --------------------------------------------------------------------------
# Logging — secret-safe by construction, with a redaction backstop.
# --------------------------------------------------------------------------

# Mask anything that smells like a secret: PRAGMA keys, secret='...' literals,
# and long base32-alphabet runs (seeds). Over-masking is acceptable in a log.
redact() {
	sed -E \
		-e "s/key='[^']*'/key='***'/g" \
		-e "s/(secret[[:space:]]*=?[[:space:]]*)'[^']*'/\1'***'/g" \
		-e "s/[A-Za-z2-7]{16,}/***REDACTED***/g"
}

# _log <numeric level> <label> <message...>
_log() {
	local lvl="$1" label="$2"; shift 2
	[ "$LOG_LEVEL" -ge "$lvl" ] 2>/dev/null || return 0
	local fn="${FUNCNAME[2]:-main}" ln="${BASH_LINENO[1]:-0}" ts
	ts=$(date -u +%Y-%m-%dT%H:%M:%SZ)
	printf '%s [%-5s] %s:%s %s\n' "$ts" "$label" "$fn" "$ln" "$*" \
		| redact >> "$LOG_FILE" 2>/dev/null
}
log_error() { _log 1 ERROR "$@"; }
log_warn()  { _log 2 WARN  "$@"; }
log_info()  { _log 3 INFO  "$@"; }
log_debug() { _log 4 DEBUG "$@"; }
log_trace() { _log 5 TRACE "$@"; }

init_logging() {
	[ "$LOG_LEVEL" -gt 0 ] 2>/dev/null || return 0
	mkdir -p "$(dirname "$LOG_FILE")" 2>/dev/null
	: >> "$LOG_FILE" && chmod 600 "$LOG_FILE" 2>/dev/null
	log_info "===== start (pid $$, level $LOG_LEVEL, db $DB) ====="
}

# --------------------------------------------------------------------------
# Cleanup
# --------------------------------------------------------------------------
cleanup() {
	log_info "===== exit (pid $$) ====="
	MPASS=""; unset MPASS; clear 2>/dev/null
}
trap 'cleanup; exit 130' INT TERM
trap cleanup EXIT

# --------------------------------------------------------------------------
# Dependency checks
# --------------------------------------------------------------------------
check_deps() {
	local cmd missing=""
	for cmd in dialog zbarimg oathtool sqlcipher; do
		if command -v "$cmd" >/dev/null 2>&1; then
			log_trace "dependency ok: $cmd"
		else
			missing="$missing $cmd"
		fi
	done
	if [ -n "$missing" ]; then
		log_error "missing dependencies:$missing"
		echo "ERROR: missing required command(s):$missing" >&2
		echo "  macOS:  brew install dialog zbar oath-toolkit sqlcipher" >&2
		echo "  Debian: apt install dialog zbar-tools oathtool sqlcipher" >&2
		exit 1
	fi
}

# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------
urldecode() { local s="${1//+/ }"; printf '%b' "${s//%/\\x}"; }
sql_escape() { printf "%s" "$1" | sed "s/'/''/g"; }
get_param()  { printf "%s" "$1" | grep -oE "(^|[?&])${2}=[^&]+" | head -1 | sed "s/.*${2}=//"; }

dlg()  { dialog --backtitle "$BACKTITLE" "$@" 3>&1 1>&2 2>&3; }
info() { dialog --backtitle "$BACKTITLE" "$@" >/dev/tty; }

# Run SQL ($1) against the encrypted DB. Optional $2 is a log-safe description
# used INSTEAD of the raw SQL when the SQL contains a secret. The key is
# injected via stdin (never argv); the PRAGMA "ok" line is discarded.
db() {
	local sql="$1" desc="${2:-}" rc
	if [ -n "$desc" ]; then
		log_debug "sql: $desc"
	else
		log_debug "sql: $(printf '%s' "$sql" | tr '\n' ' ' | redact)"
	fi
	printf ".output /dev/null\nPRAGMA key='%s';\nPRAGMA cipher_memory_security=ON;\n.output stdout\n%s\n" \
		"$(sql_escape "$MPASS")" "$sql" | sqlcipher -batch "$DB" 2>/dev/null
	rc=$?
	log_trace "sql rc=$rc"
	return $rc
}

verify_password() {
	log_trace "verifying master password"
	printf ".output /dev/null\nPRAGMA key='%s';\nSELECT count(*) FROM sqlite_master;\n" \
		"$(sql_escape "$MPASS")" | sqlcipher -batch "$DB" >/dev/null 2>&1
	local rc=$?
	if [ "$rc" -eq 0 ]; then log_debug "password OK"; else log_debug "password FAILED"; fi
	return $rc
}

SCHEMA="CREATE TABLE IF NOT EXISTS profiles (
	id         INTEGER PRIMARY KEY AUTOINCREMENT,
	label      TEXT NOT NULL,
	issuer     TEXT NOT NULL DEFAULT '',
	secret     TEXT NOT NULL,
	algorithm  TEXT NOT NULL DEFAULT 'SHA1',
	digits     INTEGER NOT NULL DEFAULT 6,
	period     INTEGER NOT NULL DEFAULT 30,
	created_at TEXT NOT NULL DEFAULT (datetime('now')),
	UNIQUE(label, issuer));"

# --------------------------------------------------------------------------
# Master password
# --------------------------------------------------------------------------
get_master_password() {
	log_trace "enter"
	local p1 p2 tries=0
	if [ -f "$DB" ]; then
		log_debug "unlocking existing database"
		while [ "$tries" -lt 3 ]; do
			p1=$(dlg --insecure --passwordbox "Master password:" 8 50) || { log_info "password entry cancelled"; exit 0; }
			MPASS="$p1"; p1=""
			verify_password && { unset p1; log_info "database unlocked"; return 0; }
			tries=$((tries + 1))
			log_warn "unlock attempt $tries failed"
			info --msgbox "Incorrect password." 6 30
		done
		log_error "too many failed unlock attempts"
		info --msgbox "Too many attempts. Exiting." 6 40
		exit 1
	else
		log_debug "initializing new database"
		while true; do
			p1=$(dlg --insecure --passwordbox "Create a master password:" 8 50) || exit 0
			p2=$(dlg --insecure --passwordbox "Confirm master password:" 8 50) || exit 0
			[ -z "$p1" ]       && { info --msgbox "Password cannot be empty." 6 40; continue; }
			[ "$p1" != "$p2" ] && { info --msgbox "Passwords do not match." 6 40; continue; }
			MPASS="$p1"; break
		done
		p1=""; p2=""; unset p1 p2
		db "$SCHEMA" "CREATE TABLE profiles (schema)"
		chmod 600 "$DB" 2>/dev/null
		log_info "new encrypted database created"
	fi
}

# --------------------------------------------------------------------------
# Import a QR-code image
# --------------------------------------------------------------------------
import_qr() {
	log_trace "enter"
	local file="$1"
	if [ ! -f "$file" ]; then
		log_warn "import: file not found: $file"
		info --msgbox "File not found:\n\n$file" 8 60; return 1
	fi
	log_debug "import file=$file"

	local raw uri secret issuer algo digits period path label name
	raw=$(zbarimg -q "$file" 2>/dev/null)
	uri=$(printf "%s" "$raw" | grep -oE 'otpauth://[^[:space:]]+' | head -1)
	raw=""
	if [ -z "$uri" ]; then
		log_warn "import: no otpauth QR found in $file"
		info --msgbox "No otpauth:// QR code found in:\n\n$file" 8 60; return 1
	fi
	log_trace "otpauth URI decoded from QR (contents not logged)"

	secret=$(get_param "$uri" secret)
	if [ -z "$secret" ]; then
		uri=""
		log_warn "import: QR has no secret field"
		info --msgbox "QR code contains no 'secret' field." 7 50; return 1
	fi
	issuer=$(urldecode "$(get_param "$uri" issuer)")
	algo=$(get_param "$uri" algorithm);  algo=${algo:-SHA1}
	digits=$(get_param "$uri" digits);   digits=${digits:-6}
	period=$(get_param "$uri" period);   period=${period:-30}
	case "$digits" in *[!0-9]*|"") digits=6 ;; esac
	case "$period" in *[!0-9]*|"") period=30 ;; esac
	path=${uri#otpauth://totp/}; path=${path%%\?*}; label=$(urldecode "$path")
	uri=""
	[ -z "$issuer" ] && case "$label" in *:*) issuer=${label%%:*} ;; esac
	[ -n "$issuer" ] && case "$label" in "$issuer:"*) label=${label#*:} ;; esac
	log_debug "parsed issuer='$issuer' label='$label' algo=$algo digits=$digits period=$period"

	name=$(dlg --inputbox "Confirm or edit the account label:" 8 60 "$label") \
		|| { secret=""; unset secret; log_info "import cancelled at confirm"; return 1; }
	[ -n "$name" ] && label="$name"

	# Real SQL carries the secret, so we hand db() a redacted description.
	db "INSERT OR REPLACE INTO profiles (label, issuer, secret, algorithm, digits, period)
	    VALUES ('$(sql_escape "$label")', '$(sql_escape "$issuer")', '$(sql_escape "$secret")',
	            '$(sql_escape "$algo")', $digits, $period);" \
	   "INSERT profile issuer='$issuer' label='$label' (secret redacted)"
	local rc=$?

	secret=""; unset secret uri raw
	if [ "$rc" -eq 0 ]; then
		log_info "stored profile issuer='$issuer' label='$label'"
	else
		log_error "failed to store profile (rc=$rc) issuer='$issuer' label='$label'"
	fi
	info --msgbox "Stored profile:\n\n  Issuer:  ${issuer:-(none)}\n  Label:   $label\n  Algo:    $algo\n  Digits:  $digits\n  Period:  ${period}s" 12 60
}

# --------------------------------------------------------------------------
# Choose a profile (echoes id). Non-secret columns only.
# --------------------------------------------------------------------------
select_profile() {
	log_trace "enter"
	local rows id label issuer
	local menu_args=()
	rows=$(db "SELECT id, label, issuer FROM profiles ORDER BY issuer, label;")
	if [ -z "$rows" ]; then
		log_debug "no profiles to select"
		info --msgbox "No profiles stored yet.\nImport a QR code first." 8 50; return 1
	fi
	while IFS='|' read -r id label issuer; do
		[ -z "$id" ] && continue
		menu_args+=("$id" "${issuer:+$issuer : }$label")
	done <<EOF
$rows
EOF
	id=$(dlg --menu "Select a profile:" 20 70 12 "${menu_args[@]}")
	log_debug "selected id=${id:-<none>}"
	printf '%s' "$id"
}

# --------------------------------------------------------------------------
# Live TOTP display. Seed streams sqlcipher -> oathtool; never in a variable
# or argv. The code value is shown on screen but NEVER written to the log.
# --------------------------------------------------------------------------
generate_code() {
	log_trace "enter id=$1"
	local id="$1" meta label issuer algo digits period algo_l code now remaining key
	meta=$(db "SELECT label||'|'||issuer||'|'||algorithm||'|'||digits||'|'||period
	           FROM profiles WHERE id=$id;")
	[ -z "$meta" ] && { log_warn "generate: no profile id=$id"; return 1; }
	IFS='|' read -r label issuer algo digits period <<EOF
$meta
EOF
	algo_l=$(printf "%s" "$algo" | tr 'A-Z' 'a-z')
	log_debug "generating id=$id issuer='$issuer' label='$label' algo=$algo_l digits=$digits period=$period"

	while true; do
		now=$(date +%s); remaining=$(( period - (now % period) ))
		code=$(printf ".output /dev/null\nPRAGMA key='%s';\nPRAGMA cipher_memory_security=ON;\n.output stdout\nSELECT secret FROM profiles WHERE id=%s;\n" \
				"$(sql_escape "$MPASS")" "$id" \
			| sqlcipher -batch "$DB" 2>/dev/null \
			| oathtool --totp="$algo_l" -b --digits="$digits" --time-step-size="${period}s" - 2>/dev/null)
		if [ -z "$code" ]; then
			log_error "code generation failed id=$id"
			info --msgbox "Failed to generate a code." 7 40; return 1
		fi
		log_trace "code generated id=$id len=${#code} remaining=${remaining}s"
		info --title " ${issuer:+$issuer — }$label " \
			--infobox "\n        Code:  $code\n\n  Expires in:  ${remaining}s\n\n  (press any key to return)" 9 46
		IFS= read -rsn1 -t 1 key && break
	done
	code=""; unset code
}

# --------------------------------------------------------------------------
# List / delete (no secrets touched)
# --------------------------------------------------------------------------
list_profiles() {
	log_trace "enter"
	local out
	out=$(db ".mode column
.headers on
SELECT id, issuer, label, algorithm AS algo, digits, period, created_at
FROM profiles ORDER BY issuer, label;")
	[ -z "$out" ] && out="(no profiles stored)"
	info --title " Stored Profiles " --msgbox "$out" 20 78
}

delete_profile() {
	log_trace "enter"
	local id desc
	id=$(select_profile) || return
	[ -z "$id" ] && return
	desc=$(db "SELECT COALESCE(NULLIF(issuer,'')||' — ','')||label FROM profiles WHERE id=$id;")
	info --yesno "Delete this profile?\n\n$desc" 9 50 || { log_debug "delete cancelled id=$id"; return; }
	db "DELETE FROM profiles WHERE id=$id;"
	log_info "deleted profile id=$id"
	info --msgbox "Deleted." 6 30
}

import_dialog() {
	log_trace "enter"
	local file
	file=$(dlg --title " Select QR-code image " --fselect "$PWD/" 14 70) || return
	[ -n "$file" ] && import_qr "$file"
}

# --------------------------------------------------------------------------
# Main menu
# --------------------------------------------------------------------------
main_menu() {
	local choice id
	while true; do
		choice=$(dlg --cancel-label "Quit" --menu "Choose an action:" 15 50 5 \
			gen    "Generate a TOTP code" \
			import "Import a QR-code image" \
			list   "List stored profiles" \
			delete "Delete a profile" \
			quit   "Quit") || break
		log_debug "menu choice='$choice'"
		case "$choice" in
			gen)    id=$(select_profile) && [ -n "$id" ] && generate_code "$id" ;;
			import) import_dialog ;;
			list)   list_profiles ;;
			delete) delete_profile ;;
			quit|"") break ;;
		esac
	done
	clear
}

# --------------------------------------------------------------------------
# Entry point (guarded so the file can be sourced for testing)
# --------------------------------------------------------------------------
main() {
	init_logging
	check_deps
	mkdir -p "$(dirname "$DB")"
	if [ -f "$DB" ] && head -c 16 "$DB" 2>/dev/null | grep -q 'SQLite format 3'; then
		log_error "refusing to run: $DB is an unencrypted database"
		cat >&2 <<EOF
ERROR: $DB is an unencrypted database (from a previous version).
Encrypt it once, then re-run this program:

  mv "$DB" "$DB.plain"
  sqlcipher "$DB.plain" <<'SQL'
  ATTACH DATABASE '$DB' AS enc KEY 'CHOOSE-A-MASTER-PASSWORD';
  SELECT sqlcipher_export('enc');
  DETACH DATABASE enc;
  SQL
  shred -u "$DB.plain" 2>/dev/null || rm -P "$DB.plain"

The password you choose in ATTACH becomes your master password.
EOF
		exit 1
	fi
	get_master_password
	[ "$#" -ge 1 ] && import_qr "$1"
	main_menu
}

if [ "${TOTP_NO_MAIN:-0}" != "1" ]; then
	main "$@"
fi
