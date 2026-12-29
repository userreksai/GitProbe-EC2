# 在现有 Appsmith CE 中使用登录账号申请 EC2

如果入口固定为 8890 且不能改域名层，请改用 [服务器内部切换和回滚](PORTAL-8890.md)，首次部署不要单独执行本页的 --install 或编辑外层代理。

适用环境为 Appsmith CE v2.8.3 和 GitProbe 同机，已有域名反向代理，正式服务 9182、9183 已安装并通过 AWS 角色验证。所有终端操作都在服务器环境进行。保留原域名、Page1 和 Ec2Request。无需个人申请凭证、新数据源、Windows 连接或额外开放端口。

## 1. 服务器预检与授权计划

先在原服务器运行下面一组命令。可从已有 214ac3a、5a8007f 的标准安装升级。预检只在服务器生成待部署文件，不重启服务或写入 AWS、Gitea。

```bash
cd /opt/GitProbe-EC2 && \
sudo git pull --ff-only && \
sudo python3 -B setup_session.py --prepare --repo labadmin/EC2-requests
```

按提示输入浏览器里 **Appsmith 自身** 的来源，例如 `https://portal.example.org`，请换为真实值。保留非默认端口，不带 /app/ 路径。已有 HTTP 入口可核对实际来源，多人正式使用应在现有反向代理启用 HTTPS。明文 HTTP 无法保护登录会话。

脚本自动读取 /opt/gitprobe-appsmith/compose.yaml 的 Appsmith 映射端口，服务每次请求只向该机 Appsmith 的 /api/v1/users/me 验证当前会话。SESSION 只用于向该实例确认登录身份，不写入 Git、申请数据库、JS 或审批参数。确认这些账号在 Appsmith 中由可信管理员管理。使用应用查看权限，避免给普通申请人编辑权限。

然后输入完整授权名单，格式为每行一个实际 Appsmith 登录邮箱和对应的唯一策略标识。例如：

```text
first@example.org=ops.hk
second@example.org=ops.hk02

```

用真实邮箱替换示例。最后空行结束。只有原授权人可以沿用 ops.hk。第二个账号需独立标识。脚本拒绝多人共用标识。既有策略标识不会因为移除会话授权而自动删除。每次重配都应输入完整名单，未列出的账号无法访问。旧凭证模式的历史记录不会自动归给任何 Appsmith 账号。

只验证现有已批准账号时可先仅输入该账号。后续添加成员再运行准备步骤。不要在有待处理单据时切换或修改策略，策略摘要变化会阻止旧申请继续执行。

## 2. 仅在脚本提示新增策略标识时更新 AWS

如果预检提示已复用现有策略，直接到第 3 步。新增策略标识会改变 AWS CodeBuild 校验的 PolicyHash。脚本仅生成新模板，未授予任何新 AWS 权限。保持现有 IAM 和证书参数，沿用原 gitprobe-ec2-hk 堆栈。

新模板位于服务器 /var/backups/gitprobe-ec2-appsmith/session-plan/hk-test/stack.json。通过你们既有的受控发布通道交给有权限的 AWS 管理员。不要为查询或投递角色添加 CloudFormation 管理权限。

如果服务器环境已有获准的 AWS 管理会话且有权读取该模板，管理员也可以在该环境用 AWS CLI 创建变更集。以下示例先核对账号、区域、堆栈名及 EnableApply 仍为 false。若当前没有管理会话或无法访问模板，就沿用现有 AWS 堆栈更新流程，不要向服务器写入长期密钥。

```bash
(
set -eu
export AWS_DEFAULT_REGION=ap-east-1 AWS_PAGER=""
stack=gitprobe-ec2-hk
template=/var/backups/gitprobe-ec2-appsmith/session-plan/hk-test/stack.json
test -r "$template"
aws sts get-caller-identity --query Account --output text
aws cloudformation describe-stacks --stack-name "$stack" --query 'Stacks[0].Parameters'
change="ec2-users-$(date +%Y%m%d%H%M%S)"
echo "ChangeSet $change"
aws cloudformation create-change-set --stack-name "$stack" --change-set-name "$change" \
  --change-set-type UPDATE --template-body "file://$template" --capabilities CAPABILITY_IAM \
  --parameters ParameterKey=QueryCN,UsePreviousValue=true ParameterKey=QueryAnchorId,UsePreviousValue=true \
  ParameterKey=UploadCN,UsePreviousValue=true ParameterKey=UploadAnchorId,UsePreviousValue=true \
  ParameterKey=EnableApply,UsePreviousValue=true
aws cloudformation wait change-set-create-complete --stack-name "$stack" --change-set-name "$change"
aws cloudformation describe-change-set --stack-name "$stack" --change-set-name "$change" \
  --query 'Changes[].ResourceChange.[Action,LogicalResourceId,Replacement]' --output table
)
```

在 AWS 控制台核对变更集。预期只更新 Plan、Apply 的构建配置和相关输出，遇到资源删除、替换或不明变更先停下核对。确认后执行变更集，等原堆栈 UPDATE_COMPLETE，读取「输出 → PolicyHash」。不要把变更集 CREATE_COMPLETE 当成堆栈更新完成。最终输入堆栈真实输出，脚本只比对所输入的值，无法自行验证远端状态。

## 3. 服务器安装

```bash
cd /opt/GitProbe-EC2 && \
sudo python3 -B setup_session.py --install --repo labadmin/EC2-requests
```

只有策略变化才会要求输入 PolicyHash。自动备份 api.py、form.html、catalog.json，重启并检查 9182。9183 和 Appsmith 本身无需重启。记录回滚命令和打印的控件 URL。独立页面的个人凭证入口关闭，原用户凭证文件保持原状。启用 hk-test 的自动合并，Git 权限、AWS Review 和 EnableApply 保持原状。

## 4. 现有 Appsmith 域名只新增一条代理规则

先确认代理位置。只有运行在同一台 ECS 主机网络内的 Nginx 才能使用这里的 127.0.0.1。不要覆盖原配置，先备份原站点文件。在已有 Appsmith 域名对应的 server 块中加入专用 location。可以复制配置片段到受保护的路径，再引用该副本。不要在 nginx.conf 的 http 层直接 include location。

```bash
sudo nginx -T 2>&1 | grep -E '^# configuration file|^[[:space:]]*server_name'
sudo install -d -m 0755 /etc/nginx/snippets
sudo install -m 0644 /opt/GitProbe-EC2/appsmith-session.nginx.conf /etc/nginx/snippets/gitprobe-appsmith-session.conf
```

找到实际域名的 server 块，用 sudoedit 编辑该站点，在 server 内增加下面一行，保留原有 Appsmith 的 location / 以及 /api/ 等路由。

```nginx
include /etc/nginx/snippets/gitprobe-appsmith-session.conf;
```

```bash
sudo nginx -t && sudo systemctl reload nginx
```

若代理是独立机器、容器或负载均衡器，在现有 Appsmith 域名增加 /gitprobe-ec2/ 前缀，沿用既有受信内网 HTTPS 通路转到同机代理再到 9182。保留完整 URI、浏览器原始 Host（含非默认端口）、原始 Origin、SESSION Cookie、请求正文和自定义头。不要把 Origin 强制写为目标域名。禁用缓存，禁止记录 Cookie。不得将 Cookie 转给不受信的上游。若已有的 EC2 代理仅允许 / 与 /api/v2/，它还需要单独允许此新路径，仅限受信入口。不能把远端代理的 127.0.0.1 当成 ECS，也不要暴露 9182、9183 或 /internal/gitea。应用代理的 X-Frame-Options 不得为 DENY，frame-ancestors 应允许同源。

## 5. 原控件改三项

1. 在原应用编辑器备份 Page1 → UI → Ec2Request 的 URL、srcDoc 和事件，保留原控件。
2. 将 onMessageReceived 设为 No action，完全清空 srcDoc。
3. URL 填安装时打印的 Appsmith 原域名加 /gitprobe-ec2/，结尾斜杠保留。无需配置按钮、密钥或额外的登录动作。
4. 清除仅用于旧模板的自动运行设置。旧 GetPilotVpcs 和 GetEc2Options 可先改 Manual。正式向多人发布前移除普通用户不应执行的全账号查询权限，仅隐藏控件不足以隔离数据。
5. Preview，右上角应显示当前登录邮箱，页面自动加载 hk-test 授权选项。点击「核对申请 → 返回修改」不会提交。确认后 Deploy。

## 6. 两人验收

已授权甲、乙分别使用各自 Appsmith 登录会话。甲确认提交会真实写入私有 Gitea，PR 描述包含已核实的邮箱和策略标识，申请 JSON 的 user 为唯一标识，服务自动合并并投递 AWS。我的申请基于账号隔离，联调时检查乙看不到甲的申请。此隔离仅作用于申请页，Gitea 和 AWS 仍受各自访问控制约束。列表每 15 秒更新处理中的记录。首单保持 EnableApply=false，核对计划后在 AWS Review 拒绝测试单。切换账号后，旧页面在下一次请求时清空记录并要求刷新。

401 检查是否已登录及原域名是否透传 SESSION。403 检查域名、Host、Origin、账号名单和是否更换了登录会话。404 检查 URL 尾部斜杠和代理是否错误移除了路径前缀。503 检查 Appsmith 端口和 /api/v1/users/me 服务可达性。不要在聊天中发送 Cookie、凭据或完整请求头。

回滚时在原仓库运行安装程序打印的回滚命令，恢复原控件和代理配置。若同步更改过 AWS 策略，需由管理员协调回退至相同版本。回滚服务不会撤回已提交的申请或 AWS 操作。
