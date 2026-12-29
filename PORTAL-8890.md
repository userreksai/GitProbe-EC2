# 保持域名和 8890 的 Appsmith CE 会话部署

仅适用于本项目原先 Docker Compose 映射 8890 到 Appsmith 80 的 Linux 主机，且 FastAPI 和 Appsmith 在同一台服务器。入口域名的现有转发目标不动。整个流程在服务器和原 Appsmith 编辑器操作，无需访问申请专用域名、修改外层代理或使用客户端隧道。

## 实施范围

| 内容 | 切换前 | 切换后 |
|---|---|---|
| 原域名、外部代理和目标地址 | 服务器 8890 | 完全保留 |
| 服务器 8890 的接收者 | Appsmith 容器的端口映射 | 服务器内新增的独立 Nginx 容器 gitprobe-entry-8890 |
| 普通页面、Appsmith API、实时编辑 | Appsmith | 转发至 127.0.0.1:18890 的原 Appsmith |
| /gitprobe-ec2/ 及其子路径 | 无正式路由 | 转发至 127.0.0.1:9182 |
| 身份核实 | 原独立登录 | 9182 将当前 SESSION 交给本机 18890 的 Appsmith /api/v1/users/me 核实 |

不安装系统 Nginx，不占用主机的 80/443。仅通过本机环回地址使用 18890。旁路测试的临时端口由系统分配，只绑定 127.0.0.1。新增容器使用 Docker host 网络，保留 8890 的原监听地址，使用无特权用户、只读文件系统和只读配置。主机的 INPUT 防火墙规则可能与原 Docker 端口映射规则不同，必须通过原域名复验。不要对公网放通其它端口。始终保留独立于 Appsmith 的服务器管理终端。

脚本会重建一次原 Appsmith 容器，复用现有镜像和 /opt/gitprobe-appsmith/stacks，不执行 compose down 或删除数据卷。安排维护窗口，先保存工作和原控件的 URL、srcDoc、事件、查询运行设置，检查最近的应用数据备份。配置备份不包含数据库。切换本身不向 AWS 或 Gitea 提交申请；9182 的现有后台任务重启后仍会继续，建议空闲时操作。

## 1. 准备

先在 ECS 执行。若服务器离线，使用环境内已批准的相同 Nginx Alpine 镜像，两个 switch_portal 命令使用相同的 --image 参数。工具按本机镜像 ID 启动，不会隐式拉取镜像。

```bash
cd /opt/GitProbe-EC2 && sudo git pull --ff-only
sudo docker image inspect nginx:stable-alpine >/dev/null 2>&1 || sudo docker pull nginx:stable-alpine
sudo python3 -B setup_session.py --prepare --repo labadmin/EC2-requests
```

1. 输入现有 Appsmith 完整来源，保留 https:// 和实际域名，不要加 /app/ 路径。
2. 输入当前授权人的真实登录邮箱、等号和原标识，格式为 `本人邮箱=ops.hk`，再输入一个空行。使用实际邮箱，不输入密码。首次切换仅允许复用已有用户标识，避免同时更改 AWS 策略。
3. 确认显示“已复用现有策略”和“准备完成”。前面的 frame-ancestors 反映旧服务当前设置。准备失败就停止，不能使用先前生成的过期计划。

## 2. 旁路预检

```bash
cd /opt/GitProbe-EC2 && sudo python3 -B switch_portal.py --check
```

检查原映射、数据挂载、容器镜像、Compose 配置、真实运行服务、计划文件和可用端口。使用 Docker 测试配置语法，在本机临时端口验证本次测试容器的响应标识、Appsmith 首页、健康接口以及对旧 API 的转发。旧服务对新路径返回 JSON 404 为预期结果。结束后移除本次测试容器。预检不替换 8890，不执行正式安装。失败时检查 STOP 前的错误，不能强行忽略。

若旧版 8fce2c2 刚通过预检，随后在打印“使用本机镜像”前发生 Errno 98，切换尚未开始。更新脚本后可以复用原计划，直接运行下一节的 --switch，它会重新预检。新版不再依赖固定测试端口 18990。若提示 18890 无法绑定，可运行 `sudo ss -H -tanp 'sport = :18890'` 核对占用情况。不要强行结束进程。

## 3. 切换与核对

在维护窗口执行一次。推荐让服务器的 systemd 在后台执行，终端只用来查看日志。

```bash
cd /opt/GitProbe-EC2 && \
sudo systemd-run --unit=gitprobe-entry-switch --collect \
  --property=WorkingDirectory=/opt/GitProbe-EC2 \
  /usr/bin/python3 -u -B /opt/GitProbe-EC2/switch_portal.py --switch
```

出现 Running as unit 后查看本次操作时间对应的日志。按 Ctrl+C 只会退出下面的日志查看命令。若之前直接在前台运行了 Python 切换脚本，按 Ctrl+C 会触发回滚。

```bash
sudo journalctl -fu gitprobe-entry-switch.service -n 30 -o cat
```

不要额外执行 setup_session.py --install。工具重新预检，备份 compose.yaml、catalog.json、api.py 和 form.html 到 /var/backups/gitprobe-entry-8890/entry-*，随后只改 Compose 的端口映射，启动服务器内转发容器，等待 Appsmith 就绪，更新 FastAPI 的会话校验端口和正式表单，重启 9182。保留备份目录，运行中的容器通过它加载 front.conf。若切换过程中命令失败或本机健康检查失败，会尝试恢复原配置。如果服务器断电或进程被强制终止，先执行 --status，核对状态再按第 5 节处理。

容器显示 Started 后，内部服务可能仍在启动。切换和回滚各自最多等待 Appsmith 启动约 900 秒，等待中大约每 15 秒报告一次进度和最近的 HTTP 结果。此时可能短暂收到 HTTP 502。等待同一次操作打印“OK 已验证 8890”并结束后再运行以下命令。若提示操作正在运行，继续看日志，不要重复启动。

```bash
cd /opt/GitProbe-EC2 && sudo python3 -B switch_portal.py --status
```

通过原域名依次验证原登录、应用列表、编辑器和表单。系统不会主动访问你们的外部域名。原域名若限制路径、拦截 Cookie、设置 X-Frame-Options DENY 或修改浏览器 Origin，内网自检成功仍可能无法打开表单。此时先回滚，不要放宽鉴权。

## 4. 修改已有 Page1 中的 Ec2Request

先保留未发布的编辑版本。清空 srcDoc，onMessageReceived 设为 No action。URL 填终端打印的原 Appsmith 域名加 /gitprobe-ec2/，保留尾部斜杠。不要填写环回地址、容器端口或申请专用域名。旧控件专用的 GetPilotVpcs、GetEc2Options 可先改为手动；向多人发布前移除普通申请人不应执行的全量查询。

通过 Preview 确认自动识别自己的 Appsmith 登录邮箱，目标 hk-test，授权选项加载成功。点“核对申请”后点“返回修改”。通过后再 Deploy。确认提交会真实写入 Gitea、合并后投递 AWS，可能产生费用。切换不会打开 AWS EnableApply，不会替你审批。

## 5. 回滚

### 回滚已经还原文件但健康检查超时

如果旧版本提示 8890 健康检查超时，后来 Appsmith 已恢复直连 8890，9182 正常，且无前置容器，先执行下列命令。无需重启或手工删除 active。

```bash
cd /opt/GitProbe-EC2 && sudo git pull --ff-only && \
sudo python3 -B switch_portal.py --finish-rollback && \
sudo python3 -B switch_portal.py --status
```

核对四个文件和原备份完全一致、入口容器不存在、Appsmith 映射及健康接口正常、9182 健康接口与原表单正常后，仅清除切换记录，保留备份。若失败，保留原记录并检查 STOP 的具体原因。核验通过后，原计划未改动可在下一个维护窗口从第 3 节重试。

### 正式入口需要恢复原配置

在当前服务器终端执行，前提是尚未另行修改这四个文件。

```bash
cd /opt/GitProbe-EC2 && sudo python3 -B switch_portal.py --rollback
```

若 --switch 提示“已有切换记录”，或 --status 提示原配置已恢复，说明上次自动恢复未等到 Appsmith 就绪。运行上面的回滚命令收尾后，可直接重新 --switch。

脚本核对备份和前置容器归属，只移除本次创建的转发容器，恢复原端口、原来三个应用文件和原 9182 服务，重建原 Appsmith 容器并检查 8890。若文件已有其他变更，先核对备份目录差异，脚本会拒绝覆盖。Appsmith 编辑器中恢复原 URL、srcDoc、事件与查询设置，若发布过则重新 Deploy。不会撤回之前已提交的 Git、AWS 操作或恢复用户编辑的业务数据。

## 6. 后续多人授权

入口稳定后再按 [会话授权说明](APPSMITH-SESSION.md) 第 1–3 节增加独立用户。届时脚本读到的 18890 为正常内部端口，外部仍为 8890，不要再次运行入口切换。新增申请人标识需同步 AWS PolicyHash。每次输入完整授权名单，不允许多人共用同一标识。后续变更需分层回滚，先恢复相同策略和会话文件，最后再恢复本次入口。
