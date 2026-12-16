#!/bin/sh
# Reference POSIX /bin/sh implementation of the Latch `vault-exec-v1` live vault helper protocol.
#
# Reads one JSON request line from stdin and writes one JSON response object to stdout:
#   {"v":1,"op":"list"}
#   {"v":1,"op":"resolve","item":"<id or title>","field":"password|username|totp|field:<name>"}
#
# All values below are static placeholders for testing and reference only. Replace the resolve
# and list branches with lookups against your external secret store.

set -eu

IFS= read -r request || {
  printf '%s\n' '{"error":{"code":"protocol","message":"empty request"}}'
  exit 1
}

json_num() {
  printf '%s\n' "$1" | sed -n 's/.*"'"$2"'"[[:space:]]*:[[:space:]]*\([0-9][0-9]*\).*/\1/p'
}

json_str() {
  printf '%s\n' "$1" | sed -n 's/.*"'"$2"'"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p'
}

version="$(json_num "$request" "v")"
op="$(json_str "$request" "op")"

if [ "$version" != "1" ]; then
  printf '%s\n' '{"error":{"code":"unsupported","message":"unsupported protocol version"}}'
  exit 0
fi

case "$op" in
  list)
    printf '%s\n' '{"items":[{"id":"demo-service","name":"Demo Service","kind":"login","browser_fillable":true,"fields":["username","password","totp","field:api_key"],"uris":["https://api.example.com"]}]}'
    ;;
  resolve)
    item="$(json_str "$request" "item")"
    field="$(json_str "$request" "field")"
    case "$item" in
      demo-service|"Demo Service")
        case "$field" in
          password)
            printf '%s\n' '{"value":"demo-placeholder-password","item_id":"demo-service","name":"Demo Service","value_kind":"secret"}'
            ;;
          username)
            printf '%s\n' '{"value":"alice@example.com","item_id":"demo-service","name":"Demo Service","value_kind":"secret"}'
            ;;
          totp)
            # Standard RFC 6238 documentation test seed (not a real secret).
            printf '%s\n' '{"value":"JBSWY3DPEHPK3PXP","item_id":"demo-service","name":"Demo Service","value_kind":"totp_seed"}'
            ;;
          field:api_key)
            printf '%s\n' '{"value":"demo-placeholder-api-key","item_id":"demo-service","name":"Demo Service","value_kind":"secret"}'
            ;;
          *)
            printf '%s\n' '{"error":{"code":"not_found","message":"requested field not found on demo-service"}}'
            ;;
        esac
        ;;
      *)
        printf '%s\n' '{"error":{"code":"not_found","message":"requested item not found"}}'
        ;;
    esac
    ;;
  *)
    printf '%s\n' '{"error":{"code":"unsupported","message":"unsupported op"}}'
    ;;
esac
