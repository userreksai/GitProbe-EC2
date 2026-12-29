#!/usr/bin/env bash
# Fresh local install only. Does not start services, contact AWS or change existing GitProbe stacks.
set -Eeuo pipefail
umask 022
cd "$(dirname "$0")"
[[ $EUID == 0 ]] || { echo "请以 sudo bash install.sh 执行"; exit 1; }
app=/opt/gitprobe-ec2
cfg=/etc/gitprobe-ec2
for s in gitprobe gitquery; do id "$s" >/dev/null; done
for f in "$app" "$cfg" /etc/systemd/system/gitprobe-ec2{,-upload}.service /var/lib/gitprobe-ec2{,-upload}; do
  [[ ! -e "$f" && ! -L "$f" ]] || { echo "已有 $f，停止以防覆盖"; exit 1; }
done
for cmd in ss openssl systemctl python3; do command -v "$cmd" >/dev/null; done
[[ -x /opt/gitprobe/helper && -z $(ss -H -lnt '( sport = :9182 or sport = :9183 )') ]] || { echo "检查 helper 或本机端口 9182、9183"; exit 1; }
python3 -c 'import sys,venv,ensurepip; assert sys.version_info >= (3,11)'
install -d -m 0755 "$app"
install -d -m 0755 "$app/products"
install -m 0644 products/*.py "$app/products/"
install -m 0644 ops.py resources.py common.py git_endpoint.py policy.py live_options.py api.py upload.py form.html admin.py preflight.py stack.py runner.py main.tf requirements.txt appsmith.py "$app/"
python3 -m venv "$app/venv"
"$app/venv/bin/python" -m pip install --disable-pip-version-check -r "$app/requirements.txt"
"$app/venv/bin/python" -m pip check
install -d -m 0755 "$cfg"
install -m 0644 catalog.example.json "$cfg/catalog.json"
printf '{}\n' > "$cfg/users.json"
umask 077
openssl rand -hex 32 > "$cfg/internal.key"
openssl rand -hex 32 > "$cfg/webhook.key"
for f in git-write.token git-read.token; do
  read -rsp "输入 $f 对应的 Gitea 令牌（不回显） " value
  echo
  [[ $(printf '%s' "$value" | wc -c) -ge 24 ]] || { echo "令牌长度异常"; exit 1; }
  printf '%s\n' "$value" > "$cfg/$f"
  unset value
done
umask 022
for mode in api upload; do
  if [[ $mode == api ]]; then
    user=gitquery; service=gitprobe-ec2; port=9182; profile=query; token=write
  else
    user=gitprobe; service=gitprobe-ec2-upload; port=9183; profile=upload; token=read
  fi
  unit=/etc/systemd/system/$service.service
  cat >"$unit" <<EOF
[Unit]
Description=GitProbe EC2 $mode
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=$user
WorkingDirectory=$app
StateDirectory=$service
StateDirectoryMode=0700
Environment=AWS_CONFIG_FILE=$cfg/$profile.config
Environment=AWS_SHARED_CREDENTIALS_FILE=/dev/null
Environment=AWS_EC2_METADATA_DISABLED=true
Environment=PYTHONDONTWRITEBYTECODE=1
Environment=NO_PROXY=127.0.0.1,localhost
LoadCredential=internal.key:$cfg/internal.key
LoadCredential=git.token:$cfg/git-$token.token
EOF
  if [[ $mode == api ]]; then echo "LoadCredential=webhook.key:$cfg/webhook.key" >>"$unit"; fi
  cat >>"$unit" <<EOF
ExecStart=$app/venv/bin/python -m uvicorn $mode:app --host 127.0.0.1 --port $port --workers 1 --no-access-log
Restart=on-failure
RestartSec=5
NoNewPrivileges=yes
ProtectSystem=strict
PrivateTmp=yes
ProtectHome=yes
UMask=0077
[Install]
WantedBy=multi-user.target
EOF
done
systemctl daemon-reload
python3 -B upgrade_backend.py --record
echo "已安装，服务尚未启动。按 README 配置 catalog、AWS 堆栈和申请入口。自动合并模式不依赖 Webhook。"
