# 通用后端与多账号部署

两个服务的名称、端口和访问地址不变：`gitprobe-ec2.service`（9182，申请）和 `gitprobe-ec2-upload.service`（9183，投递）。所有资源变更由目标账号内的 Terraform 执行，不使用 Access Key。

## 1. 升级 ECS 上的两个服务

首次升级支持 b99a629 和 de1cb1e 安装的文件，包括执行过 `enable_account_options.py` 的服务器。以后升级核对上一次安装的版本。发现服务器上另有修改就停止。

```bash
cd /opt/GitProbe-EC2
sudo python3 -B upgrade_backend.py --check
sudo python3 -B upgrade_backend.py --install
```

- 两个服务会各重启一次，页面会短暂无法访问。请选择没有人提交申请的时间。Appsmith 不重启，页面地址不变。
- 安装前会备份程序、catalog.json、两个 AWS 配置文件和申请数据库，启动检查失败或终端断开会自动恢复。
- 成功后会显示回滚命令 `sudo python3 -B upgrade_backend.py --rollback 备份编号`。服务器断电等原因导致升级中断时，用同一条命令恢复。
- 回滚前会核对备份是否完整。升级后新增的账号还有未完成的申请时，回滚会停止并列出这些申请。
- 升级后 `switch_portal.py --rollback` 会因程序文件已变化而拒绝执行。如需撤销 8890 入口，先回滚本次升级。

升级、登记、授权和入口切换共用一把维护锁，不能同时执行。

## 2. 更新香港账号

AWS 在流水线从排队改为并行时，会取消正在执行和等待的申请。请按顺序操作：

1. 处理完所有进行中的申请，页面上没有“等待流水线”“生成计划中”“待 AWS 审批”“执行中”。
2. 在 ECS 暂停投递。这期间提交的申请会保留，恢复后自动继续。

   ```bash
   sudo systemctl stop gitprobe-ec2-upload
   ```

3. 管理员在香港账号的 CloudShell 获取本仓库后执行：

   ```bash
   python3 onboard.py
   ```

   脚本沿用现有策略和参数，显示变更内容，输入 `DEPLOY` 才执行。执行前会再次确认流水线空闲。只要出现删除、重建或无法确定是否重建的资源，就会自动取消并显示原因。

4. 在 ECS 恢复投递，再执行脚本输出的登记命令。

   ```bash
   sudo systemctl start gitprobe-ec2-upload
   ```

检查全部通过后，脚本会输出两行命令：

- **统一命令**：`python3 onboard.py --site '...'`，供其他账号使用。只含 CA 公钥证书和证书名称。
- **登记命令**：`sudo python3 -B admin.py add '...'`，在 ECS 的 `/opt/GitProbe-EC2` 目录执行。登记沿用现有证书路径和 Appsmith 授权，并为旧实例补充状态桶。

### 并行模式必须先验证

AWS 说明，并行模式下 S3 来源可能取到更新的文件。模板已指定触发事件的版本，但 AWS 文档没有保证这能完全避免。请在实际创建关闭时验证：

1. 执行 `python3 onboard.py --apply off`。
2. 快速连续提交两单不同的申请。
3. 在 AWS 审批页面核对两次执行显示的申请编号，应当各不相同，并与页面上的执行 ID 一一对应。
4. 两单都拒绝。核对一致后，再执行 `python3 onboard.py --apply on`。

如果两次执行显示同一个申请编号，不要开启实际创建。

## 3. 接入其他账号

1. 在新账号的 CloudShell 执行统一命令，按提示填写目标标识、环境、申请人，选择允许使用的网络、镜像、规格和密钥对。区域不同时加 `--region`。如果要显示账号内全部合规资源，加 `--scope account`，不再逐项选择。此时审批人可以批准任意规格，审批时请核对费用。
2. 检查全部通过后，在 ECS 执行输出的登记命令。
3. 按登记命令的提示核对只读身份，再授权 Appsmith 账号。准备和安装两步都要执行：

   ```bash
   sudo python3 -B setup_session.py --prepare --target 目标标识 --repo 仓库全名
   sudo python3 -B setup_session.py --install --target 目标标识 --repo 仓库全名
   ```

   准备时如果新增了策略中没有的申请人标识，脚本会生成新模板。先用它更新该账号的堆栈，再执行安装并输入堆栈输出的 PolicyHash。
4. 部署后至少等待 15 分钟再提交第一单，新存储桶的版本控制和事件通知需要时间生效。
5. 新账号默认 `EnableApply=false`，只能走到审批，不会创建实例。先提交一单，走到审批后拒绝，再用 `python3 onboard.py --apply on` 开启。

首次部署失败时，按脚本提示查看原因，删除失败的堆栈后重新执行同一条命令。

| 操作 | 命令 |
| --- | --- |
| 只检查，不修改 | `python3 onboard.py --check` |
| 重新选择可选资源 | `python3 onboard.py --reselect`，完成后在 ECS 重新登记 |
| 改为显示账号内全部合规资源 | `python3 onboard.py --scope account`，完成后在 ECS 重新登记 |
| 改回逐项选择 | `python3 onboard.py --scope list`，完成后在 ECS 重新登记 |
| 停止实际创建 | `python3 onboard.py --apply off` |

已登记的目标标识不能改绑到其他账号，停用后也不能。同一个 Appsmith 账号可以授权多个目标，每次只更新一个目标的名单。

## 4. 申请状态、资源表和变更锁

- **审批时限**：Terraform 计划 24 小时失效，审批在 23 小时后自动超时，需重新提交申请。
- **重复执行**：同一申请触发多次流水线时，会跟踪全部执行，以实际结果为准。拒绝后仍会继续核对 24 小时。
- **没有找到流水线执行**：投递 30 分钟后页面显示提示，约 25 小时后停止跟踪。管理员处理 AWS 触发规则后，用下面的命令恢复跟踪。它只重新查询，不会重新投递。

  ```bash
  sudo python3 -B admin.py recheck 申请编号
  ```

- **策略变更**：尚未投递的申请会停止，需要重新提交。已投递的申请继续显示 AWS 的实际结果。

EC2 交付成功后写入 `resources` 表，记录账号、区域、实例 ID、申请人、Terraform 状态位置和当前配置。升级前已交付的实例会自动补录。

变更类操作提交时锁定资源，同一资源只能有一个变更。预览后资源被其他变更更新时，提交会被拒绝。完成、审批拒绝或 PR 关闭时自动解锁。流水线失败或申请被阻止时保留锁，管理员核对资源和 Terraform 状态后手动解锁：

```bash
sudo python3 -B admin.py locks
sudo python3 -B admin.py unlock 资源编号
```

目前 EC2 只有创建操作，锁供后续变更类操作使用。

## 5. 增加 RDS、IAM 等产品

1. 参照 `products/ec2.py` 新建 `products/rds.py`，提供相同的名称，在 `ACTIONS` 中声明每个操作是 `create` 还是 `change`。`check_policy` 必须校验 `id`、`account`、`region`、`users`，`build` 返回该产品的 CloudFormation 模板。
2. 在 `products/__init__.py` 的 `NAMES` 加入 `rds`。`products` 目录中的文件会自动安装，新的页面文件需加入 `install.sh` 和 `upgrade_backend.py` 的 `ADDED`。
3. 新建申请页面文件并写入 `FORM`，访问地址为 `/gitprobe-ec2/?product=rds`。
4. 编写该产品在 AWS 侧的 Terraform、runner 和堆栈模板。`stack.py`、`runner.py`、`onboard.py` 目前只服务 EC2。
5. 在 catalog.json 增加目标，设置 `"product": "rds"`，使用独立的目标标识、收件桶和流水线。

登录、授权、申请记录、Gitea 合并、投递、状态查询和变更锁无需修改。
