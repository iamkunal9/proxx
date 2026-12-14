#!/bin/sh
# proxx device login. Progress goes to stderr and the final export lines to stdout, so
#   curl -fsSL {{BASE}}/proxx/login | sh               prints the exports to copy, and
#   eval "$(curl -fsSL {{BASE}}/proxx/login | sh)"     sets them in the current shell.
set -u
BASE='{{BASE}}'

say() { printf '%s\n' "$*" >&2; }
field() { printf '%s' "$2" | sed -n "s/.*\"$1\":\"\([^\"]*\)\".*/\1/p"; }
num() { printf '%s' "$2" | sed -n "s/.*\"$1\":\([0-9][0-9]*\).*/\1/p"; }

command -v curl >/dev/null 2>&1 || { say "proxx: curl is required"; exit 1; }

name=$(hostname 2>/dev/null | LC_ALL=C tr -cd 'A-Za-z0-9._-' | cut -c1-48)
user=$(id -un 2>/dev/null | LC_ALL=C tr -cd 'A-Za-z0-9._-' | cut -c1-16)
[ -n "$user" ] && name="$user@$name"

resp=$(curl -fsS -X POST "$BASE/proxx/device/code" -H 'Content-Type: application/json' \
	--data "{\"name\":\"${name:-device}\"}") || { say "proxx: could not request a device code from $BASE"; exit 1; }

device_code=$(field device_code "$resp")
user_code=$(field user_code "$resp")
uri=$(field verification_uri_complete "$resp")
interval=$(num interval "$resp")
expires=$(num expires_in "$resp")
interval=${interval:-5}
[ -n "$device_code" ] || { say "proxx: unexpected response: $resp"; exit 1; }

say ""
say "  Approve this machine on your phone:"
say ""
say "    $uri"
say ""
say "  Code: $user_code   (check it matches before approving)"
say ""
say "  Waiting for approval..."

deadline=$(( $(date +%s) + ${expires:-600} ))
while [ "$(date +%s)" -lt "$deadline" ]; do
	sleep "$interval"
	resp=$(curl -sS -X POST "$BASE/proxx/device/token" -H 'Content-Type: application/json' \
		--data "{\"device_code\":\"$device_code\"}") || continue
	key=$(field api_key "$resp")
	if [ -n "$key" ]; then
		say "  Approved. The key expires at $(field expires_at "$resp")."
		models=$(printf '%s' "$resp" | sed -n 's/.*"models":\[\([^]]*\)\].*/\1/p' | tr -d '"' | sed 's/,/, /g')
		[ -n "$models" ] && say "  Limited to: $models"
		say ""
		printf "export ANTHROPIC_BASE_URL='%s'\n" "$BASE"
		printf "export ANTHROPIC_AUTH_TOKEN='%s'\n" "$key"
		printf "export OPENAI_BASE_URL='%s/v1'\n" "$BASE"
		printf "export OPENAI_API_KEY='%s'\n" "$key"
		printf "export PROXX_API_KEY='%s'\n" "$key"
		exit 0
	fi
	case "$(field error "$resp")" in
	authorization_pending) ;;
	slow_down) interval=$((interval + 5)) ;;
	access_denied) say "proxx: request denied"; exit 1 ;;
	expired_token) say "proxx: code expired, run the command again"; exit 1 ;;
	*) say "proxx: unexpected response: $resp"; exit 1 ;;
	esac
done
say "proxx: code expired, run the command again"
exit 1
