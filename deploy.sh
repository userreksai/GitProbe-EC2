#!/usr/bin/env bash
# Install only the HK read-only options service on the existing 05 Docker host.
set -Eeuo pipefail
umask 077
fail() { echo "STOP $*" >&2; exit 1; }
[[ $EUID == 0 ]] || fail "请执行 sudo bash deploy.sh"
cd "$(dirname "$0")"
mode=install
if (( $# > 0 )); then mode=$1; fi
work=/var/lib/gitprobe-hk06
unit=/etc/systemd/system/gitprobe-options-hk.service
case "$mode" in install|check|test|stop) ;; *) fail "用法 sudo bash deploy.sh [check|install|test|stop]";; esac
[[ ! -L $work ]] || fail "工作目录不能为符号链接"
if [[ $mode == stop ]]; then
  grep -Fxq '# GitProbe HK 06' "$unit" || fail '未找到本项目的 06 服务'
  systemctl disable --now gitprobe-options-hk
  exit 0
fi
for tool in python3 docker runuser ss ip curl openssl nsenter systemctl flock; do
  command -v "$tool" >/dev/null || fail "缺少命令 $tool"
done
[[ -f /opt/gitprobe-api/api.py && -r /etc/gitprobe-query/config ]] || fail "此命令应在已完成 04、05 的原 Ubuntu ECS 上执行"
systemctl is-active --quiet gitprobe-api || fail "05 服务 gitprobe-api 未运行，请先检查 systemctl status gitprobe-api"
if [[ -e $work ]]; then
  [[ $(stat -c '%u:%a' "$work") == '0:700' ]] || fail "请检查 $work 的所有者和权限"
else
  install -d -o root -g root -m 0700 "$work"
fi
exec 9>"$work/setup.lock"
flock -n 9 || fail '已有安装任务正在运行'
/usr/bin/python3 -I -B render_pilot.py
run06() { bash "$work/hk06.sh" "$1"; }
if [[ $mode == test || ( $mode == install && -f $unit ) ]]; then
  grep -Fxq '# GitProbe HK 06' "$unit" || fail '未找到本项目的 06 服务'
  echo "06 已安装，仅复测现有服务，不覆盖配置。"
  run06 test
  exit 0
fi
if ! run06 discover; then
  echo "检查 05、证书和 AWS 错误代码。如果是权限不足，按失败项核对现有角色。"
  echo "增量只读策略可在本机查看 sudo cat $work/06-query-extra.json"
  echo "修复后在仓库目录再次执行 sudo bash deploy.sh"
  exit 1
fi
if [[ $mode == check ]]; then exit 0; fi
if [[ ! -s $work/hk-catalog.json ]]; then
  [[ -t 0 ]] || fail "请从交互式终端运行，依次选择镜像、密钥对、子网、安全组和申请人"
  run06 prepare
fi
run06 install
echo '完成。请在 Appsmith 创建 GetEc2Options 查询，使用上方 9184 地址。'
echo '读取 06 数据源密钥请在私密终端执行 sudo cat /etc/gitprobe-options-hk/api.key'
echo '没有创建 EC2，没有启动正式投递。'
