# GitProbe EC2

在已部署 Appsmith 和 FastAPI 05 的 Ubuntu 24.04 主机上，使用已有 Roles Anywhere 查询身份读取香港区域的 EC2 申请选项。此仓库传输程序和示例，实际申请单与审批记录应保存在专用私有 Gitea 仓库。

## 部署只读服务 06

在原 ECS 的交互式终端操作。已安装 Git、Docker、gitprobe-api、04 查询凭据、gitquery 用户、python3-boto3、python3-fastapi 和 uvicorn 时运行以下命令。首次安装前请审核脚本并核对提交版本。

```bash
git clone https://github.com/userreksai/GitProbe-EC2.git
cd GitProbe-EC2
sudo bash deploy.sh
```

脚本先在本机解析 05 的固定目标配置，与 04 的 query profile 角色核对。然后从 Appsmith 网络检查原 VPC API、STS 及 EC2 只读权限。全部通过后，按提示选择已批准的 Ubuntu 24.04 x86_64 镜像、现有 KeyName、私有子网 ID、安全组 ID 和申请人标识。只输入名称或 ID，切勿输入私钥。成功标志为 `06 OPTIONS OK`。新服务 gitprobe-options-hk 只监听 Docker 网关的 9184。没有新增 AWS 写权限，未部署 AWS 资源。

| 操作 | 命令 |
| --- | --- |
| 只检查环境、权限和候选项 | `sudo bash deploy.sh check` |
| 安装，或在已经安装时复测 | `sudo bash deploy.sh` |
| 只复测已安装服务 | `sudo bash deploy.sh test` |
| 停用 06 并保留文件 | `sudo bash deploy.sh stop` |
| 查看 06 日志 | `sudo journalctl -u gitprobe-options-hk -n 40 --no-pager` |

- 若 05 未运行，先检查 `sudo systemctl status gitprobe-api`。05 配置需包含 account、role、region、name、cidr 五个字符串常量。原角色必须有 DescribeVpcs。
- 若出现 UnauthorizedOperation，在本机查看 `sudo cat /var/lib/gitprobe-hk06/06-query-extra.json`。由该账号 IAM 管理员审核，按缺少的动作给现有查询角色附加相应只读权限，再运行 `sudo bash deploy.sh`。仓库中的 example 文件只含示例值。
- 若提示 0 条，检查账号、区域、可用区和 VPC 实际资源。空 VPC 需要先由网络管理员配置已批准的私有子网及安全组。可选的 optional-private-network.yaml 仅供独立审核，默认没有 SSH 入站。
- 服务器私有配置在 `/var/lib/gitprobe-hk06/`，只读服务目录为 `/opt/gitprobe-options-hk`。部署入口是 `deploy.sh`。不要直接运行仓库中带示例值的 hk06.sh。
- 重复执行不升级、不覆盖已部署的服务。若更换主机配置或调整目录，请先备份并独立复核。禁止将生成文件、凭证或真实工单提交到这个公开仓库。

## Appsmith 数据源

在私有 Appsmith 应用中导入 Appsmith-EC2.json。已有应用可以清空 Ec2Request 的 URL，将 Ec2Request-srcDoc.txt 的内容粘贴到 srcDoc。使用 Authenticated API 配置两个数据源，实际网关地址见部署输出。X-API-Key 保存在各自的数据源，不能写入 Iframe、JS 或 Git。

| 查询名称 | 方法和地址 | 获取密钥的主机文件 |
| --- | --- | --- |
| GetPilotVpcs | GET http://实际网关:9181/api/v1/vpcs | /etc/gitprobe-api/api.key |
| GetEc2Options | GET http://实际网关:9184/api/v1/ec2/options | /etc/gitprobe-options-hk/api.key |

单独 Run 两个查询。关闭自动运行，保持参数和请求体为空。组件名保持 Ec2Request。将 02-onMessageReceived.txt 粘贴到 onMessageReceived 的 JS 编辑框，在 Preview 下先验证 VPC，再读取 EC2 选项。只有 05 就绪时先使用 01-onMessageReceived.txt。此页仅核对参数。离线演示文件以 Demo 或 Preview 命名，不会请求 AWS。

## 正式申请链路

正式申请是单独的部署阶段。以下步骤会涉及私有凭据、受控基础设施和费用，默认命令不会执行这些操作。

1. 准备独立私有 Gitea 仓库，初始化 main 并配置保护分支与独立审批人。写机器人可建分支及 PR，只读机器人用于重新核对已合并内容。禁止机器人直接推送或合并到 main。
2. 准备 Appsmith、Gitea 和申请服务三个受信任的 HTTPS 地址。参考 nginx.example.conf。首次运行 `sudo bash install.sh`，输入写和读令牌。将已核对的 hk-catalog.json 用于首次初始化 /etc/gitprobe-ec2/catalog.json，填入实际 appsmith、gitea、repo 和 bot。用 `sudo python3 git-read-check.py` 检查仓库访问。不要覆盖已绑定的其他目标。
3. 在非公开目录用 stack.py 和实际目录生成本账号模板。核对区域、QueryAnchorId、UploadAnchorId 和两张客户端证书对应的 QueryCN、UploadCN。通过本账号 CloudFormation 管理员部署，保持 EnableApply=false。只给独立审批人授权 ReviewActionArn 对应的 PutApprovalResult。
4. 安全传输堆栈输出数组，使用 admin.py bind 配置目标，执行 preflight.py 后再启动 gitprobe-ec2-upload 和 gitprobe-ec2。仅向 Gitea 开放 /internal/gitea，使用独立的 Webhook Secret，事件为 Pull Request。上传服务只在回环地址运行。
5. 用 admin.py issue 给获准申请人签发个人凭证。执行 `python3 appsmith.py https://实际申请服务域名/` 生成正式 Iframe 导入文件。正式页面按个人权限获取选项、提交申请、查看 PR 和执行状态。不要把管理员取数页的事件代码带到正式页面。
6. 第一单验证 Gitea 合并、S3 版本、计划与审批后选择拒绝。实际创建需要另行批准开启 EnableApply 并审核新申请。此产品没有自动删除功能。

## 本地测试

`python3 test_render.py` 可独立验证配置提取和错误角色拦截。安装测试依赖后使用 test_hk.py、test_flow.py、test_hk.cjs 和 test_ui.cjs 验证模拟服务与表单。Terraform 测试使用模拟 AWS Provider。
