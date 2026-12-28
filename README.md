# GitProbe EC2

在已部署 Appsmith 和 FastAPI 05 的 Ubuntu 24.04 主机上，使用已有 Roles Anywhere 查询身份读取香港区域的 EC2 申请选项。此仓库传输程序和示例，实际申请单与审批记录应保存在专用私有 Gitea 仓库。

## 部署只读服务 06

在原 ECS 的交互式终端操作。已安装 Git、Docker、gitprobe-api、04 查询凭据、gitquery 用户、python3-boto3、python3-fastapi 和 uvicorn 时运行以下命令。首次安装前请审核脚本并核对提交版本。

```bash
git clone https://github.com/userreksai/GitProbe-EC2.git
cd GitProbe-EC2
sudo bash deploy.sh
```

脚本匹配 04、05 的查询角色，从 Appsmith 网络验证原 VPC API、STS 及 EC2 只读权限，然后直接安装。无需输入镜像、KeyName、子网 ID、安全组 ID 或申请人。成功标志为 `06 OPTIONS OK`。新服务 gitprobe-options-hk 只监听 Docker 网关的 9184，不授予 AWS 写权限，不创建 EC2。`deploy.sh check` 显示的是实验 VPC 的权限抽样，界面实际数据来自 9184。

若之前在输入子网时按了 Ctrl+C，在 /opt/GitProbe-EC2 执行 `sudo git pull --ff-only && sudo bash deploy.sh`。不需要重新克隆。已安装的旧 06 保留原设置，重复执行只复测，不自动扩大原服务的可见范围。

**只读范围**　新安装的 06 用专用 API Key 从当前账号香港区域动态查询账号自有的全部可用 VPC、关联子网与安全组、已有密钥对名称和指纹、按可用区过滤的 Linux 规格。镜像取受支持的 Ubuntu 22.04 / 24.04、Amazon Linux 2023 近期发行版和符合条件的自有私有镜像。界面优先显示 05 实验 VPC。只给有权查看账号资源的成员共享本应用。此阶段的候选不代表生产部署授权。

| 操作 | 命令 |
| --- | --- |
| 只核对实际 AWS 身份及 VPC 读取权限 | `sudo bash deploy.sh diagnose` |
| 只检查环境、权限和候选项 | `sudo bash deploy.sh check` |
| 安装，或在已经安装时复测 | `sudo bash deploy.sh` |
| 只复测已安装服务 | `sudo bash deploy.sh test` |
| 停用 06 并保留文件 | `sudo bash deploy.sh stop` |
| 查看 06 日志 | `sudo journalctl -u gitprobe-options-hk -n 40 --no-pager` |

- 若 05 未运行，先检查 `sudo systemctl status gitprobe-api`。05 配置需包含 account、role、region、name、cidr 五个字符串常量。原角色必须有 DescribeVpcs。
- 05 返回 503 时，脚本会以 gitquery 身份独立核对 STS 及 DescribeVpcs，并中止本次安装。也可手动运行 `sudo bash deploy.sh diagnose`。此操作不修改 AWS 授权。
- 若出现 `FAIL ec2:DescribeVpcs UnauthorizedOperation`，进入 IAM → 角色 → 查询角色 → 权限，核对原 DescribeHongKongVpcs 策略及区域、账号条件。在原 VPC 授权缺失且已批准整个取数范围时，可用 `sudo cat /var/lib/gitprobe-hk06/05-06-query-read.json` 查看完整七项只读策略，作为独立内联策略提交管理员审核。不要覆盖既有策略。只需要恢复 05 时，仅补 ec2:DescribeVpcs。
- 如果原策略已允许当前操作，检查权限边界、Roles Anywhere Profile 会话限制、组织 SCP 和显式拒绝。诊断仅在 AWS 返回可识别的提示时标注策略类型，不打印原始错误全文。
- 05 成功且只有 06 取数动作缺少授权时，使用 `sudo cat /var/lib/gitprobe-hk06/06-query-extra.json` 查看六项增量。这份增量不含 DescribeVpcs。两份策略按实际情况选用，均由首次运行生成。不要直接使用仓库中的示例账号。修改后先运行 `sudo bash deploy.sh check`，成功再运行 `sudo bash deploy.sh`。
- 若显示 0 个子网，仍可查看其他资源或切换 VPC。要在空 VPC 实际启动实例时，由网络管理员先在 VPC → 子网 → 创建子网中选择该 VPC、支持目标规格的可用区和未占用的网段，核对路由、地址分配设置和安全组。也可独立审核 optional-private-network.yaml 创建隔离测试网络，默认没有 SSH 入站。
- 读取选项不需要密钥对。SSH 登录时在申请页选择持有匹配私钥的 KeyName，保留名称中的 .pem 后缀。若没有合适的密钥对，在 EC2 → 网络与安全 → 密钥对 → 创建密钥对中选择名称、类型和格式，只在受控终端保存下载的私钥。勿上传到平台。只读角色不应拥有创建密钥对的权限。
- 服务器私有配置在 `/var/lib/gitprobe-hk06/`，只读服务目录为 `/opt/gitprobe-options-hk`。部署入口是 `deploy.sh`。不要直接运行仓库中带示例值的 hk06.sh。
- 重复执行不升级、不覆盖已部署的服务。若更换主机配置或调整目录，请先备份并独立复核。禁止将生成文件、凭证或真实工单提交到这个公开仓库。

## Appsmith 数据源

在私有 Appsmith 应用中导入 Appsmith-EC2.json。已有应用可以清空 Ec2Request 的 URL，将 Ec2Request-srcDoc.txt 的内容粘贴到 srcDoc。使用 Authenticated API 配置两个数据源，实际网关地址见部署输出。X-API-Key 保存在各自的数据源，不能写入 Iframe、JS 或 Git。

| 查询名称 | 方法和地址 | 获取密钥的主机文件 |
| --- | --- | --- |
| GetPilotVpcs | GET http://实际网关:9181/api/v1/vpcs | /etc/gitprobe-api/api.key |
| GetEc2Options | GET http://实际网关:9184/api/v1/ec2/options | /etc/gitprobe-options-hk/api.key |

单独 Run 两个查询。关闭自动运行，保持参数和请求体为空，建议超时 60 秒。组件名保持 Ec2Request。将 02-onMessageReceived.txt 粘贴到 onMessageReceived 的 JS 编辑框，在 Preview 下先验证 VPC，再读取 EC2 选项。只有 05 就绪时先使用 01-onMessageReceived.txt。旧页面只接受一个 VPC，请在原组件更新最新 Ec2Request-srcDoc.txt，URL 保持为空。此页仅核对参数。离线演示文件以 Demo 或 Preview 命名，不会请求 AWS。

## 正式申请链路

正式申请是单独的部署阶段。以下步骤会涉及私有凭据、受控基础设施和费用，默认命令不会执行这些操作。

1. 准备独立私有 Gitea 仓库，初始化默认分支 main。写机器人拥有写权限和 write:repository 令牌，读取机器人仅有读权限和 read:repository 令牌。管理员在机器人用户详情签发令牌。安装前可在私密终端执行 `python3 git-read-check.py --preinstall --repo OWNER/REPO`，输入 Gitea 的 HTTPS 根地址，核对仓库全名及大小写，先输入写令牌、再输入读令牌。这一步只验证读取和权限，不保存令牌，不合并 PR。
2. 远端 Gitea 使用可信 HTTPS。原实验同机 HTTP 9173 可用下方自检。首次运行 `sudo bash install.sh`，输入写和读令牌。只读安装不会生成正式部署白名单。正式上线前，管理员单独审核 /etc/gitprobe-ec2/catalog.json 的目标、人员、AMI、规格、网络、已获准的 SSH 密钥对及容量上限，填入实际 appsmith、gitea、repo 和 bot。用 `sudo python3 git-read-check.py` 检查仓库访问。不要覆盖已绑定的其他目标。
3. 在非公开目录用 stack.py 和实际目录生成本账号模板。核对区域、QueryAnchorId、UploadAnchorId 和两张客户端证书对应的 QueryCN、UploadCN。通过本账号 CloudFormation 管理员部署，保持 EnableApply=false。只给独立审批人授权 ReviewActionArn 对应的 PutApprovalResult。
4. 安全传输堆栈输出数组，使用 admin.py bind 配置目标，执行 preflight.py 后再启动 gitprobe-ec2-upload 和 gitprobe-ec2。上传服务只在回环地址运行。按下方模式决定是否配置 Webhook。
5. 用 admin.py issue 给获准申请人签发个人凭证。执行 `python3 appsmith.py https://实际申请服务域名/` 生成正式 Iframe 导入文件。正式页面按个人权限获取选项、提交申请、查看 PR 和执行状态。不要把管理员取数页的事件代码带到正式页面。
6. 第一单验证 Gitea 合并、S3 版本、计划与审批后选择拒绝。实际创建需要另行批准开启 EnableApply 并审核新申请。此产品没有自动删除功能。

### 用 GetEc2Options 初始化首个香港目标

适用于已经执行 `install.sh`、正式服务尚未启动且仍保留原始示例配置的 ECS。要求 06 已在本机提供账号级只读选项，同机 Gitea 使用 HTTP 9173。将 `OWNER/REPO`、写机器人和申请人标识替换为当前站点的值。在源代码目录运行，无需重新安装。

```bash
cd /opt/GitProbe-EC2
sudo python3 -B prepare_catalog.py --repo OWNER/REPO --bot git-ec2-bot --user ops.hk
```

1. 工具从本机 06 单元读取网关，用 06 的密钥访问与 Appsmith 相同的 `GET /api/v1/ec2/options`。核对显示的账号、区域和仓库。无需粘贴 Appsmith 的响应、令牌或私钥。04 查询身份会补查 AMI 所有者，并排除多条设备映射的镜像。
2. 依次按序号选 VPC、每个 VPC 的子网和安全组、AMI、实例规格、已有密钥对。输入 `1 2` 可多选，`/t3.` 筛选规格，`/` 恢复列表，`q` 取消。保留密钥对完整名称。请自行确认子网路由、运维通道、密钥使用权与费用。若无合规网络，先核对 06 返回的子网和安全组限制。
3. 工具默认设置 `auto_merge=true`、`enabled=false`，申请人默认为 `ops.hk`，系统盘上限为 100 GiB。默认 `appsmith=null`，适合独立访问。若已有受信来源可追加 `--appsmith https://实际域名`。加 `--preview` 可只预览和校验。正常模式核对摘要后输入 `SAVE`，工具用正式策略复核全部选择，备份初始文件到 `/etc/gitprobe-ec2/catalog.json.initial`，再原子替换 `/etc/gitprobe-ec2/catalog.json`。已有自定义配置或已有备份时不会覆盖。
4. 执行 `sudo python3 -B git-read-check.py`，按提示确认仓库全名。通过后按正式申请链路第 3 步生成模板。保留其余目标停用及角色、桶、流水线占位符，等堆栈输出后执行 `admin.py bind`。上述命令不会写入 Gitea 或 AWS，也不会启动服务。

9184 返回当前候选，部署策略只包含核准的选项。正式服务会实时校验这些选项。后续更新策略需要重新生成模板、审核栈变更并绑定相符的输出。切勿将生成的配置、模板和备份提交至公共仓库。

### 同机 Gitea 与单人联调

原主机上执行 `sudo python3 git-read-check.py --preinstall --local --repo OWNER/REPO`。只使用 /etc/gitea-lab/app.ini 的 HTTP_ADDR 和 HTTP_PORT，不使用对外 ROOT_URL。确认目标后输入仓库全名和两个令牌。预检只发 GET，不落盘。把显示的本机根地址填入 catalog.json 的 gitea。仅接受本机网卡绑定的内网 IPv4 或 127.0.0.1 和端口 9173，不走环境代理，不跟随跳转。异机 HTTP 不受支持。

联调可将 appsmith 设为 JSON null 来禁止嵌入，服务启动后，在受信工作站上通过 `ssh -N -L 127.0.0.1:19182:127.0.0.1:9182 USER@HOST` 打开本地隧道，浏览器访问 `http://127.0.0.1:19182/`，仅在此处输入个人申请凭证。多人正式使用时为申请站点配置内网 HTTPS（见 nginx.example.conf），并使用实际受信的 Appsmith HTTPS 来源。不要把 9182 或 9183 暴露到公网。

### 选择合并模式

按目标在私有 catalog.json 的 targets 数组中设置 `auto_merge`，与 enabled、policy 同级，必须使用 JSON 布尔值。该开关在应用侧生效，无需修改 AWS 策略或重建栈。检查旧版服务是否已更新，拉取仓库本身不会替换 /opt/gitprobe-ec2 中已安装的副本。

- `true` 表示自动合并。仓库须启用合并请求和创建合并提交，允许写机器人合并到 main。只处理新申请产生的同仓库 PR。校验机器人、分支、单次提交、唯一新增的申请文件及内容后，按固定 head_commit_id 普通合并，不强制合并。服务主动回读合并结果，自动模式不需要 Webhook。读取机器人再次核对合并提交与原始工单，只将 request.json 打包上传到专用 S3 桶的 ec2/source.zip。不会扫描或投递无关的 main 推送。没有分支保护时，有写权限的成员仍能在平台之外直接修改 main。
- `false` 或省略时保持人工模式。建议保护 main 并限制合并人员。仅向 Gitea 开放 /internal/gitea，使用独立的 Webhook Secret，事件为 Pull Request。旧工单仍按原模式执行，关闭自动模式会阻止未完成的自动合并或投递。

自动模式的顺序为 auto_pending → merging → delivering → queued → planning → approval。前端显示 queued 代表已记录 S3 对象版本，仍须核对 EventBridge 和 CodePipeline。此开关不会取消 AWS Review，也不会开启 EnableApply。只读的 9184 和旧 Appsmith 核对页不能提交 PR。

## 在已有 Page1 原地升级 Ec2Request

适用于已经绑定正式目标且 9182、9183 均 active 的主机。保留现有私有应用、页面和 Iframe。无需再次运行 install.sh、deploy.sh 或导入 Appsmith-EC2.json。正式表单直接在控件中展示，个人凭证只输入在该表单内。旧表单中的未提交数据不会迁移。

### ECS

检查已有 HTTPS 申请域名将根路径和 /api/v2/ 原样转发给本机 9182，保留 Authorization、Idempotency-Key 和 Expected-Merge。无需向外开放内部接口或 9183。保持 AWS EnableApply=false 做首单联调。

以下命令从本机安装读取并核对现有配置。--repo 填实际的 Gitea 申请仓库全名，注意大小写。--auto-merge 仅为指定已启用目标的新申请开启自动合并。命令默认只预检，末尾加 --install 才写入，选择空闲时段操作。

```bash
cd /opt/GitProbe-EC2
sudo git pull --ff-only
read -r -p 'Gitea 申请仓库全名 OWNER/REPO ' repo
sudo python3 -B upgrade_appsmith.py --ssh-port 18899 --auto-merge hk-test --repo "$repo"
sudo python3 -B upgrade_appsmith.py --ssh-port 18899 --auto-merge hk-test --repo "$repo" --install
sudo docker compose -f /opt/gitprobe-appsmith/compose.yaml port appsmith 80
```

仅单机联调使用 --ssh-port。它设置 catalog.json 的 appsmith_ssh_port 并将 appsmith 置为 null，只允许指定的 127.0.0.1 来源。浏览器来源校验不能证明 SSH 身份，请在可信电脑上保持隧道运行。多人使用时将两条命令的 --ssh-port 18899 都改成 --origin 加实际受信的 Appsmith HTTPS 来源，包含非默认端口，不带路径和结尾斜线。两种模式互斥。--origin 会清除 appsmith_ssh_port。

脚本识别 4522f92、214ac3a 的标准安装，核对安装文件后将 api.py、form.html、catalog.json 备份到 /var/backups/gitprobe-ec2-appsmith 下。仅重启 gitprobe-ec2.service，核对健康状态、表单和 CSP 头。失败会尝试恢复。记录终端输出的回滚命令。遇到自定义版本或回滚前文件已有其他变动，先检查差异。回滚不会撤回已经提交的申请、PR 或 AWS 操作。

### 浏览器与 Appsmith

1. 使用 SSH 模式时，按 docker compose 输出填写远端端口。在客户端执行 ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:18899:127.0.0.1:8899 USER@ECS，示例远端端口为 8899。浏览器用 http://127.0.0.1:18899 打开原 Appsmith，不能换成 localhost。另需从这台电脑直接访问内网 HTTPS 申请站点。若采用 Appsmith HTTPS 来源可省略 SSH。
2. 保存原 Ec2Request 的 URL、srcDoc、事件和旧查询的运行设置。进入原应用的 Page1 → UI → Ec2Request，清空 srcDoc 和旧 onMessageReceived 事件。URL 只填真实的 HTTPS 申请根地址，含末尾斜线。保留控件名和页面。原来专用的 GetPilotVpcs 和 GetEc2Options 可改为 Manual。
3. 点 Preview，预期同一 Iframe 显示登录资源申请服务。白屏时检查申请域名根页面的 Content-Security-Policy frame-ancestors、冲突的 X-Frame-Options 或父页面 frame-src。不要全局关闭安全策略。
4. 已有个人凭证可以复用。首次签发在 ECS 私密终端执行 sudo python3 -B /opt/gitprobe-ec2/admin.py issue ops.hk --days 1，用户名换为已授权的本人。重新签发会使原凭证失效。不可把凭证放在 URL、JS、数据源或 Git 中。
5. 在控件内登录，核对目标、授权资源和 Gitea 自动合并提示。首次点核对申请后返回修改，仅验证查询与预览。确认正常再 Deploy。
6. 确认提交会生成真实申请。我的申请在有处理中记录时每 15 秒刷新，显示 PR、合并提交、S3 版本与流水线执行 ID。首次验证到 AWS Review 即可，核对请求和计划后由审批人拒绝测试单。批准上线需单独核对 EnableApply 与成本。

## 本地测试

`python3 test_render.py` 可独立验证配置提取和错误角色拦截。安装测试依赖后使用 test_catalog.py、test_hk.py、test_flow.py、test_hk.cjs 和 test_ui.cjs 验证模拟服务与表单。Terraform 测试使用模拟 AWS Provider。
