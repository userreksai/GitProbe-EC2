#!/usr/bin/env bash
# Existing lab host, Ubuntu. No Git writes, IAM changes or resource creation.
set -Eeuo pipefail
umask 077
die() { echo "STOP $*" >&2; exit 1; }
[[ $EUID == 0 ]] || die "sudo bash hk06.sh baseline|discover|prepare|install|test|stop"
base=$(cd "$(dirname "$0")" && pwd -P)
mode=${1:-baseline}
service=gitprobe-options-hk
dir=/opt/gitprobe-options-hk
unit=/etc/systemd/system/$service.service
key=/etc/gitprobe-options-hk/api.key
query=/etc/gitprobe-query
cd /
if [[ $mode == stop ]]; then
  grep -qx '# GitProbe HK 06' "$unit" || die 'Invalid unit'
  systemctl disable --now "$service"
  exit
fi
case "$mode" in baseline|discover|prepare|install|test) ;; *) die 'baseline|discover|prepare|install|test|stop';; esac
id gitquery >/dev/null
for c in docker nsenter runuser systemctl curl openssl ip ss; do command -v "$c" >/dev/null; done
pid=$(docker inspect -f '{{.State.Pid}}' gitprobe-appsmith)
[[ $pid =~ ^[1-9][0-9]*$ ]] || die 'Appsmith 未运行'
gw=$(nsenter -t "$pid" -n -- ip -4 route show default | awk '$1=="default" && $2=="via" {print $3;exit}')
docker inspect -f '{{range .NetworkSettings.Networks}}{{println .Gateway}}{{end}}' gitprobe-appsmith | grep -Fxq "$gw" || die "Docker 网关不匹配"
ip -j -4 addr show | python3 -I -c '
import sys,json,ipaddress
a=ipaddress.IPv4Address(sys.argv[1])
assert any(a in ipaddress.ip_network(x) for x in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"))
assert any(i.get("local")==str(a) for n in json.load(sys.stdin) for i in n.get("addr_info",[]))' "$gw"
netcurl() { nsenter -t "$pid" -n -- curl -q --noproxy '*' --connect-timeout 3 --max-time 65 "$@"; }
probe() {
  local url="$1" file="$2" phase="$3" code
  echo "$phase  $url"
  code=$(netcurl -sS -o /dev/null -w '%{http_code}' "$url") || die "浏览器以外的 Appsmith 网络路径不通"
  [[ $code == 401 ]] || die "预期无密钥时 HTTP 401，实际 $code"
  grep -Eq '^[a-f0-9]{64}$' "$file" || die "Invalid API key file"
  printf 'X-API-Key: %s\n' "$(cat "$file")" | netcurl -fsS -H @- "$url" | /usr/bin/python3 -I -c '
import sys,json
d=json.load(sys.stdin)
if sys.argv[1]=="05":
 assert len(d)==1 and d[0]["name"]=="example-pilot-vpc" and d[0]["cidr"]=="192.0.2.0/24" and d[0]["account"]=="111122223333" and d[0]["region"]=="ap-east-1"
 print("05 VPC OK",d[0]["label"])
else:
 assert d["target"]["id"]=="hk-test"
 o=d["options"]
 print("06 OPTIONS OK",*(k+"="+str(len(o[k])) for k in ("images","types","keys","networks")),o["networks"][0]["id"])
' "$phase"
}
echo "Appsmith Docker gateway = $gw"
for srv in gitea-lab gitprobe-webhook gitprobe-api; do printf '%s ' "$srv"; systemctl is-active "$srv" || true; done
for cert in "$query/query.crt" /etc/gitprobe/upload.crt; do
  if [[ -r $cert ]]; then
    openssl x509 -in "$cert" -noout -subject -enddate
    openssl x509 -in "$cert" -noout -checkend 86400 || echo '注意证书已过期或将在一天内到期'
  else echo "MISSING $cert"; fi
done
systemctl is-active --quiet gitprobe-api || die '05 未运行，请先完成 05'
probe "http://$gw:9181/api/v1/vpcs" /etc/gitprobe-api/api.key 05
if [[ $mode == baseline ]]; then
  curl -q --noproxy '*' --max-time 5 -fsS http://127.0.0.1:9180/health || echo '旧 Webhook 待核实，不影响只读测试'
  exit 0
fi
if [[ $mode == discover || $mode == prepare ]]; then
  temp=$(mktemp -d /opt/gp06-audit.XXXXXXXX)
  trap 'rm -f "$temp/hk06.py" "$temp/policy.py" "$temp/catalog.example.json"; rmdir "$temp"' EXIT
  install -m 0644 "$base/hk06.py" "$base/policy.py" "$base/catalog.example.json" "$temp/"
  chmod 0755 "$temp"
  runlookup() {
    runuser -u gitquery -- env AWS_CONFIG_FILE="$query/config" AWS_SHARED_CREDENTIALS_FILE=/dev/null AWS_EC2_METADATA_DISABLED=true AWS_STS_REGIONAL_ENDPOINTS=regional HOME=/nonexistent \
      /usr/bin/python3 -I -B -c 'import sys,runpy;sys.path.insert(0,sys.argv[1]);sys.argv=sys.argv[1:];runpy.run_module("hk06",run_name="__main__")' "$temp" "$mode"
  }
  if [[ $mode == discover ]]; then runlookup; exit 0; fi
  [[ ! -e "$base/hk-catalog.json" && ! -L "$base/hk-catalog.json" ]] || die "已存在 hk-catalog.json，请先备份或在新解压目录操作"
  config=$(runlookup)
  (set -C;printf '%s\n' "$config" >"$base/hk-catalog.json")
  echo "已生成 $base/hk-catalog.json，06 只读可用，正式提交仍关闭。"
  exit 0
fi
if [[ $mode == install ]]; then
  [[ -s "$base/hk-catalog.json" ]] || die '请先执行 prepare'
  for path in "$dir" /etc/gitprobe-options-hk "$unit"; do
    [[ ! -e $path && ! -L $path ]] || die "路径已存在 $path。已安装请用 test。"
  done
  [[ -z $(ss -H -lnt 'sport = :9184') ]] || die "9184 被占用"
  install -d -m 0755 "$dir"
  install -d -m 0700 /etc/gitprobe-options-hk
  install -m 0644 "$base/hk06.py" "$base/policy.py" "$dir/"
  install -o root -g gitquery -m 0640 "$base/hk-catalog.json" "$dir/catalog.json"
  openssl rand -hex 32 >"$key"
  cat >"$unit" <<EOF
# GitProbe HK 06
[Unit]
Description=GitProbe EC2 HK options read only
After=docker.service network-online.target
Wants=docker.service network-online.target

[Service]
User=gitquery
Group=gitquery
LoadCredential=api.key:$key
Environment=AWS_CONFIG_FILE=$query/config AWS_SHARED_CREDENTIALS_FILE=/dev/null AWS_EC2_METADATA_DISABLED=true AWS_STS_REGIONAL_ENDPOINTS=regional HOME=/nonexistent
WorkingDirectory=$dir
ExecStart=/usr/bin/python3 -I -B -m uvicorn hk06:app --app-dir $dir --host $gw --port 9184 --workers 1 --no-access-log --no-proxy-headers
Restart=on-failure
RestartSec=4
UMask=0077
NoNewPrivileges=yes
ProtectHome=yes
ProtectSystem=strict
PrivateTmp=yes
InaccessiblePaths=-/etc/gitprobe
LimitCORE=0
[Install]
WantedBy=multi-user.target
EOF
  chmod 0644 "$unit"
  systemctl daemon-reload
  systemctl enable --now "$service"
  for attempt in $(seq 1 20); do
    if netcurl -s -o /dev/null "http://$gw:9184/api/v1/ec2/options";then break;fi
    sleep 1
  done
fi
systemctl is-active --quiet "$service" || die '先安装或检查新服务'
probe "http://$gw:9184/api/v1/ec2/options" "$key" 06
