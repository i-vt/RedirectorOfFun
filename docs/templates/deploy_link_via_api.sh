#!/usr/bin/env bash
# push_rof_config.sh - create (or update) a RedirectorOfFun delivery link
# from a JSON config, via the operator REST API.
#
# Usage:
#   ./push_rof_config.sh [./rof_config.json]
#   PAYLOAD_FILE=./stage2.bin ./push_rof_config.sh   # also attach the payload
#
# Requires: curl. python3 optional (nicer error/id parsing; falls back to grep).
set -euo pipefail

# ----------------------------- settings -----------------------------------
HOST="10.1.1.10"      # redirector host
SCHEME="http"             # http | https
PREFIX="567567567-42342-23424-24243-423423424"   # OPERATOR_PREFIX from the panel URL
API_KEY="${ROF_API_KEY:-rofk_a_m4123412341234123412341234124124}"
CONFIG="${1:-./gate_config_vm_autodeny.json}"
PAYLOAD_FILE="${PAYLOAD_FILE:-}"   # optional file to attach as the link payload
# ---------------------------------------------------------------------------

BASE="${SCHEME}://${HOST}"
[ -n "${PREFIX}" ] && BASE="${BASE}/${PREFIX}"
API="${BASE}/api/v1/links/"
AUTH="Authorization: ApiKey ${API_KEY}"

BODY="$(mktemp)"; CODE=""

say()  { printf '%s\n' "$*"; }
fail() { say "[-] $*"; exit 1; }

req() { # req <method> <url> [extra curl args...]
  local method="$1" url="$2"; shift 2
  CODE="$(curl -sS -o "$BODY" -w '%{http_code}' -X "$method" \
              -H "$AUTH" "$@" "$url")" || fail "curl error talking to ${url}"
}

pretty_body() {
  if command -v python3 >/dev/null 2>&1; then
    python3 - "$BODY" <<'PY'
import json, sys
try:
    d = json.load(open(sys.argv[1]))
    print(json.dumps(d, indent=2))
except Exception:
    print(open(sys.argv[1]).read())
PY
  else
    cat "$BODY"; echo
  fi
}

json_field() { # json_field <key>  (from $BODY)
  if command -v python3 >/dev/null 2>&1; then
    python3 - "$BODY" "$1" <<'PY'
import json, sys
try:
    d = json.load(open(sys.argv[1]))
    v = d.get(sys.argv[2])
    print(v if v is not None else "")
except Exception:
    pass
PY
  else
    grep -o "\"$2\"[[:space:]]*:[[:space:]]*[0-9]*" "$BODY" | grep -o "[0-9]*" | head -1
  fi
}

[ -f "$CONFIG" ] || fail "config not found: $CONFIG"

# sanity: warn if 'kind' is missing (serializer requires it, no server default)
if ! grep -q '"kind"' "$CONFIG"; then
  say "[!] NOTE: ${CONFIG} has no 'kind' field; the API requires it."
  say "    Add '\"kind\": \"file\"' to the JSON (or push will fail with 400)."
fi

say "[+] POST ${API}  ($(wc -c < "$CONFIG") bytes)"
req POST "$API" -H "Content-Type: application/json" --data @"$CONFIG"

case "$CODE" in
  201)
    LINK_ID="$(json_field id)"
    say "[+] created link id=${LINK_ID}"
    ;;
  400)
    say "[=] server rejected the create:"
    pretty_body
    # path already taken? -> fall back to updating the existing link
    if grep -qi 'unique\|already exists\|"path"' "$BODY" && grep -q '"path"' "$CONFIG"; then
      WANT_PATH="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("path",""))' "$CONFIG" 2>/dev/null \
                   || grep -o '"path"[[:space:]]*:[[:space:]]*"[^"]*"' "$CONFIG" | cut -d'"' -f4)"
      say "[+] path ${WANT_PATH} already exists - looking it up to PATCH instead"
      req GET "$API"
      [ "$CODE" = "200" ] || fail "GET ${API} -> ${CODE}"
      LINK_ID="$(python3 - "$BODY" "$WANT_PATH" <<'PY'
import json, sys
try:
    links = json.load(open(sys.argv[1]))
    if isinstance(links, dict): links = links.get("results", links.get("links", []))
    for l in links:
        if l.get("path") == sys.argv[2]:
            print(l.get("id", "")); break
except Exception:
    pass
PY
)"
      [ -n "$LINK_ID" ] || fail "could not find existing link with path ${WANT_PATH}"
      say "[+] PATCH ${API}${LINK_ID}/"
      req PATCH "${API}${LINK_ID}/" -H "Content-Type: application/json" --data @"$CONFIG"
      [ "$CODE" = "200" ] || { pretty_body; fail "PATCH -> ${CODE}"; }
      say "[+] updated link id=${LINK_ID}"
    else
      exit 1
    fi
    ;;
  401|403)
    fail "auth failed (${CODE}) - temp key expired/revoked, or wrong prefix/scheme"
    ;;
  404)
    fail "404 - wrong OPERATOR_PREFIX ('${PREFIX}') or scheme (${SCHEME})"
    ;;
  *)
    say "[-] unexpected status ${CODE}:"
    pretty_body
    exit 1
    ;;
esac

# optional: attach the payload file (multipart PATCH)
if [ -n "$PAYLOAD_FILE" ]; then
  [ -f "$PAYLOAD_FILE" ] || fail "PAYLOAD_FILE not found: $PAYLOAD_FILE"
  say "[+] attaching payload ${PAYLOAD_FILE} -> link ${LINK_ID}"
  req PATCH "${API}${LINK_ID}/" -F "payload=@${PAYLOAD_FILE}"
  [ "$CODE" = "200" ] || { pretty_body; fail "payload upload -> ${CODE}"; }
  say "[+] payload attached"
fi

say "[+] done. link id=${LINK_ID}"
say "    next: run the agent script against the link path in your config."
rm -f "$BODY"
