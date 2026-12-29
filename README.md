# GitProbe EC2

**升级两个后端服务、接入多个 AWS 账号或增加产品，见 [通用后端与多账号部署](BACKEND.md)。**

**域名固定转发到 8890，不能修改外层代理时，按 [服务器内部切换和回滚](PORTAL-8890.md) 操作。** 已有代理可增加路径时才按 [原页面多人申请部署说明](APPSMITH-SESSION.md) 操作。两种方案任选其一。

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
5. 现有 Appsmith CE 通过 [登录会话模式](APPSMITH-SESSION.md) 授权，每个账号对应独立申请人。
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

### 正式页面显示账号内全部可用选项

先按 BACKEND.md 升级两个后端服务。已按 BACKEND.md 更新过堆栈的账号，直接使用 `onboard.py --scope account`，不需要下面的步骤。下面的工具只适用于尚未更新的香港账号。

一次性升级后，正式页面每次加载都直接读取当前账号香港区域的资源，以后新增的密钥对、子网、安全组等无需再改服务器配置。

1. 先让所有申请到达最终状态，期间不提交新申请。在 ECS 运行 `sudo python3 -B enable_account_options.py --prepare`。它用只读身份实测查询并生成模板，不修改页面或 AWS。
2. AWS 管理员用打印路径中的 stack.json 更新原堆栈（替换现有模板），参数保持原值。变更集不应出现删除或替换。香港堆栈尚未改为并行模式时，还会修改 Pipeline、上传角色等资源，此时请改按 BACKEND.md 第 2 节操作。
3. 达到 UPDATE_COMPLETE 后运行 `sudo python3 -B enable_account_options.py --install`，输入堆栈输出中的 PolicyHash。工具备份后更新配置，重启 9182 和 9183。

镜像范围为 Ubuntu 22.04 / 24.04、Amazon Linux 2023 每种架构最近 5 个版本及账号自有私有镜像。规格为区域内支持 x86_64 或 arm64 的全部类型。没有合规子网或安全组的 VPC 显示为不可选并注明原因。自动分配公网地址的子网和对全网开放入站的安全组仍被排除。

EnableApply=true 时，审批人可以批准任意规格，ApplyRole 对账号内全部子网、安全组和密钥对有启动权限，审批时务必核对规格费用。申请绑定所选资源，其他资源变化不影响等待审批的申请；所选安全组规则变化或镜像不再属于最近版本时，需要重新申请。

回滚时先用原模板恢复堆栈，再运行 `sudo python3 -B enable_account_options.py --rollback`。升级后 switch_portal.py --rollback 会因文件变化拒绝执行，须先回滚本次升级。

### 同机 Gitea

原主机上执行 `sudo python3 git-read-check.py --preinstall --local --repo OWNER/REPO`。只使用 /etc/gitea-lab/app.ini 的 HTTP_ADDR 和 HTTP_PORT，不使用对外 ROOT_URL。确认目标后输入仓库全名和两个令牌。预检只发 GET，不落盘。把显示的本机根地址填入 catalog.json 的 gitea。仅接受本机网卡绑定的内网 IPv4 或 127.0.0.1 和端口 9173，不走环境代理，不跟随跳转。异机 HTTP 不受支持。

原有域名反向代理按登录会话模式增加专用路径，9182、9183 继续监听主机回环。

### 选择合并模式

按目标在私有 catalog.json 的 targets 数组中设置 `auto_merge`，与 enabled、policy 同级，必须使用 JSON 布尔值。该开关在应用侧生效，无需修改 AWS 策略或重建栈。检查旧版服务是否已更新，拉取仓库本身不会替换 /opt/gitprobe-ec2 中已安装的副本。

- `true` 表示自动合并。仓库须启用合并请求和创建合并提交，允许写机器人合并到 main。只处理新申请产生的同仓库 PR。校验机器人、分支、单次提交、唯一新增的申请文件及内容后，按固定 head_commit_id 普通合并，不强制合并。服务主动回读合并结果，自动模式不需要 Webhook。读取机器人再次核对合并提交与原始工单，只将 request.json 打包上传到专用 S3 桶的 ec2/source.zip。不会扫描或投递无关的 main 推送。没有分支保护时，有写权限的成员仍能在平台之外直接修改 main。
- `false` 或省略时保持人工模式。建议保护 main 并限制合并人员。仅向 Gitea 开放 /internal/gitea，使用独立的 Webhook Secret，事件为 Pull Request。旧工单仍按原模式执行，关闭自动模式会阻止未完成的自动合并或投递。

自动模式的顺序为 auto_pending → merging → delivering → queued → planning → approval。前端显示 queued 代表已记录 S3 对象版本，仍须核对 EventBridge 和 CodePipeline。此开关不会取消 AWS Review，也不会开启 EnableApply。只读的 9184 和旧 Appsmith 核对页不能提交 PR。

## 在已有 Page1 原地升级 Ec2Request

参考 [Appsmith CE 登录会话与多人隔离](APPSMITH-SESSION.md)。

## 本地测试

`python3 test_render.py` 可独立验证配置提取和错误角色拦截。安装测试依赖后使用 test_catalog.py、test_hk.py、test_flow.py、test_hk.cjs 和 test_ui.cjs 验证模拟服务与表单。Terraform 测试使用模拟 AWS Provider。
