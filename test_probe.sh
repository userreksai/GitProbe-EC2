#!/usr/bin/env bash
# Exercise only the response parser. No Docker, service, or AWS access.
set -Eeuo pipefail
cd "$(dirname "$0")"
key=$(mktemp)
trap 'rm -f "$key"' EXIT
printf '%064d\n' 0 > "$key"
die() { echo "FAIL $*" >&2; exit 1; }
runlookup() { [[ "$1" == diagnose ]] && echo 'diagnosis requested'; return 1; }
netcurl() {
  if [[ $2 == -o ]]; then printf '401'; return; fi
  read -r header
  [[ "$header" == "X-API-Key: "* ]] || return 1
  printf '%s\n%s' "$body" "$status"
}
# Load the one function, never the deployment logic or the root checks.
source <(sed -n '/^probe() {$/,/^}$/p' hk06.sh | sed 's|/usr/bin/python3 |python3 |g')
status=503
body='{"detail":"NOT_FOR_LOGS"}'
if message=$(probe local "$key" 05 2>&1); then die "503 was accepted"; fi
[[ $message == *'FAIL 05 HTTP 503'* && $message == *'diagnosis requested'* && $message != *Traceback* && $message != *NOT_FOR_LOGS* ]]
status=200
body=''
if message=$(probe local "$key" 05 2>&1); then die "empty body was accepted"; fi
[[ $message == *'HTTP 200'* && $message != *Traceback* ]]
body='[]'
if message=$(probe local "$key" 05 2>&1); then die "empty list was accepted"; fi
[[ $message == *VPC* && $message != *Traceback* ]]
body='[{"value":"vpc-example","name":"example-pilot-vpc","cidr":"192.0.2.0/24","account":"111122223333","region":"ap-east-1"}]'
message=$(probe local "$key" 05 2>&1)
[[ $message == *'05 VPC OK vpc-example'* ]]
body='{"target":{"id":"hk-test"},"options":{"images":[1],"networks":[{"id":"vpc-example"}],"types":[1],"keys":[1]}}'
message=$(probe local "$key" 06 2>&1)
[[ $message == *'06 OPTIONS OK'* ]]
echo "OK: 503, empty response, empty VPC list, 05 and 06 success"
