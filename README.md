# WorkBuddy + Trae 每日自动签到（含派猫猫旅行）

Python 标准库单文件脚本 + GitHub Actions 定时任务：**一条命令**同时完成 WorkBuddy 签到领积分、派猫猫旅行，以及 Trae 签到领积分。零第三方依赖，无需提前打开任何客户端，Token 只存本地文件和 GitHub Secrets。

## 功能

**WorkBuddy（原有功能，完整保留）**

- **签到**：查状态 → 未签才领，已签不重复领取
- **猫猫旅行**：先领已到家的旅行礼物积分，再派出新一趟；旅行中/名额用完则不派
- **幂等**：一天可安全运行多次，不会重复领或重复派
- **失败隔离**：猫猫模块任何异常都不影响签到结论（整体成败只看签到）
- **Token 自动解密**：本地登录态是加密信封也能自动解出明文，**无需提前打开 WorkBuddy**
- **日志脱敏**：长字符串 token 只保留首尾；写操作带有限重试

**Trae**

- **离线读登录态**：直接解密 `storage.json` 里的凭据、设备号与设备密钥，**无需提前打开 Trae**
- **自动签到**：状态查询 → 未签才领取 → 同设备号回查确认到账
- **自动续期（本地）**：`accessToken` 过期时用 `refreshToken` 换新，带 ECDSA P-256 设备证明；轮换后的 token 写入 `config.json` 的 `trae` 字段（与 WorkBuddy 共用一个文件）
- **不编造设备号**：服务端按 `x-device-id` 认设备，自造的 16 位数字必被拒成 9074；读不到真实设备号时直接报错，不发注定失败的请求
- **抗 9074**：命中后按账号冷却，交给下一轮 cron 补签，本轮记为「待补签」而不是运行失败
- **启动即校验凭证**：`accessToken` 与 `refreshToken` 填反、或填成同一个值，开局就报错，不白跑一轮
- **幂等**：当天成功结果写入状态文件，重复运行零请求

两个模块彼此隔离：任一模块异常都不影响另一模块的结果。

## 文件结构

```
workbuddy-checkin/
├── checkin.py                     # 唯一脚本：两套解密 + 签到 + 猫猫旅行
├── config.json                    # WorkBuddy 配置 + Trae 续期 token 缓存（含 Token，禁止提交）
├── config.example.json            # 配置模板
├── .trae_checkin_state.json       # Trae 当日签到结果 / 冷却（自动生成）
├── .gitignore
├── README.md
└── .github/workflows/checkin.yml   # GitHub Actions 工作流（3 个错峰时段）
```

`config.json` 的 `trae` 字段保存 Trae 续期后的 token，结构如下（uid 为键，单账号通常只有一条）：

```json
{
  "access_token": "WorkBuddy token",
  "account_name": "本地账号",
  "uid": "WorkBuddy uid",
  "domain": "www.workbuddy.cn",
  "trae": {
    "Trae uid": {
      "accessToken": "续期后的 Trae token",
      "refreshToken": "续期后的 refreshToken",
      "expiresAt": 0,
      "updatedAt": 0
    }
  }
}
```

首次运行会把旧 `.trae_token_cache.json` 的内容合并进来，之后只读写 `config.json`。

## 本地使用

**只需一条命令**，不需要提前打开 WorkBuddy 或 Trae：

```bash
python checkin.py
```

脚本会自动完成：

1. **WorkBuddy**：读取 `config.json` → 若没有或失效则从本机登录态后台解密出明文 Token（以无窗口子进程调用客户端自带运行时，不打开应用窗口，首次约 10~80 秒）→ 签到 → 猫猫旅行。看到 `结论：签到成功 ｜ 猫猫：DEPARTED` 或 `IN_TRIP` 即为正常。
2. **Trae**：定位 `storage.json` → 离线解出 token / 设备号 → 状态查询 → 未签则领取并回查 → 记录当天状态。看到 `[已签到]` 或 `[签到成功]` 即为正常。

最后一行 `总结论：WorkBuddy 成功 ｜ Trae 成功` 表示两条线都完成。

可选参数：

| 用法 | 说明 |
| --- | --- |
| `python checkin.py --refresh` | 只刷新 **WorkBuddy** Token 写回 `config.json`，不执行签到 |
| `python checkin.py --no-depart` | WorkBuddy 本次只签到，不派猫猫 |
| 设 `WORKBUDDY_NO_DEPART=1` | 同上，用环境变量控制 |
| `python checkin.py --status` | **全链路只读**：WorkBuddy 查状态 + 猫猫查状态 + Trae 查状态，不领取、不派出、不签到 |
| `python checkin.py --force` | Trae 忽略当天状态文件，强制重新查状态 |
| `python checkin.py -h` | 显示帮助，不触发任何签到 |

**关于 WorkBuddy Token**：新版 WorkBuddy 的 `workbuddy-desktop.info` 里 `auth.accessToken` 是加密信封（`{"$wbEncrypted":1,"envelope":"..."}`），直接复制会得到 401。脚本调用客户端自身运行时在后台解密，密钥不落盘。Token 过期（约 28 天）后会自动重新解密；也可手动 `--refresh`。

WorkBuddy 凭证读取优先级：

- **本地**：`config.json` → 环境变量 → 本机登录态自动解密
- **云端（CI）**：仅环境变量 Secrets（不读本地文件、不启动客户端）

**关于 Trae 凭证**：默认从本机 `storage.json`（`%APPDATA%\Trae CN\User\globalStorage\storage.json`，也支持 `TRAE SOLO CN` / `TRAE SOLO` / `Trae` 等目录，可用 `TRAE_STORAGE_PATH` 指定）离线解密 `iCubeAuthInfo://icube.cloudide` 信封，纯 Python 实现 AES-128-CBC，不调用客户端运行时。签到接口按设备号判定当日是否已签，脚本从 `iCubeAuthInfo://icube-dc:<数字>` 读取客户端真实设备号；续期所需的 ECDSA 设备私钥/公钥同样从该文件解出。

Trae 凭证读取优先级：

1. 环境变量 `TRAE_ACCESS_TOKEN` / `TRAE_REFRESH_TOKEN`（云端只用这个）
2. 本机 `storage.json` 自动解密（日常唯一需要的方式，也是**唯一带设备密钥**的来源）
3. `config.json` 里 `trae` 字段的续期缓存（仅当本机没有 `storage.json` 时兜底）

第 2 条必须排在第 3 条前面：续期要用 `storage.json` 里的 ECDSA 设备私钥签名，而 `config.json` 只缓存 token。缓存排在前面会变成「有 token、没密钥」，续期被服务端以 `20405 Device proof required` 拒绝。

也就是说，`config.json` 里的 `trae` 只是 token 补位：本机 token 过期时，`apply_cache()` 会用缓存里更新的那对 token 覆盖过去，设备密钥仍然来自 `storage.json`。

本地可用 `refreshToken` 自动续期；云端只填 `accessToken`，过期后需手动更新 Secret。设备号在本地会自动从 `storage.json` 读取，云端没有本地文件、必须显式设置 `TRAE_DEVICE_ID`，两种情况下都**不会**再哈希生成假号。

## 部署到 GitHub Actions

1. 新建 **Private** 仓库 `workbuddy-checkin`，不要勾选 Add a README file。
2. Settings → Secrets and variables → Actions → **New repository secret** 添加：

**WorkBuddy Secrets**

| Secret 名称 | 必填 | 说明 |
| --- | --- | --- |
| `WORKBUDDY_ACCESS_TOKEN` | 是 | 本地运行 `python checkin.py --refresh` 后，从 `config.json` 取出的明文 JWT |
| `WORKBUDDY_UID` | 建议 | auth 文件里的 `account.uid`，作为 `X-User-Id` 请求头 |
| `WORKBUDDY_DOMAIN` | 建议 | 填 `www.workbuddy.cn`（与本地 config 一致；不填会用默认值 `www.codebuddy.cn`） |
| `WORKBUDDY_ACCOUNT_NAME` | 否 | 昵称，仅用于日志 |
| `WORKBUDDY_ENTERPRISE_ID` | 否 | 企业账号才需要 |

**Trae Secrets（必选，未配置则 Trae 签到无法执行，运行失败）**

| Secret 名称 | 必填 | 说明 |
| --- | --- | --- |
| `TRAE_ACCESS_TOKEN` | **是** | 签到用；过期后手动更新这个 Secret |
| `TRAE_DEVICE_ID` | **是** | 客户端真实设备号（16 位数字）。服务端按它判定「这台设备今天签过没」，缺失则直接失败，一个请求都不发 |
| `TRAE_UID` | 否 | 用户 ID；不填会从 `TRAE_ACCESS_TOKEN` 的 JWT 里解析 |

`TRAE_DEVICE_ID` 必须是客户端注册过的真号：自造 16 位数字会被服务端拒成 `9074 当前参与用户太多`，那个报错看起来像限流，实际是设备号不对——所以脚本宁可不发请求，也不再哈希编造一个。

取设备号的两个办法：

1. 本机跑一次 `python checkin.py`，日志里 `· 账号 xxx  设备号 2830618473282580` 那行就是；
2. 直接看 `%APPDATA%\Trae CN\User\globalStorage\storage.json` 里 `iCubeAuthInfo://icube-dc:<数字>` 这个键名中的数字。

设备号与机器绑定，换电脑登录 Trae 后会变，届时 Secret 也要跟着更新。

未填 `TRAE_ACCESS_TOKEN` 或 `TRAE_DEVICE_ID` 时，Actions 会直接运行失败，不再跳过 Trae。

3. 推送代码（**不要** push `config.json`）：

```bash
git init
git add .gitignore README.md checkin.py config.example.json .github/workflows/checkin.yml
git commit -m "init: WorkBuddy + Trae 每日签到"
git branch -M main
git remote add origin https://github.com/你的用户名/workbuddy-checkin.git
git push -u origin main
```

推送时密码用 Classic PAT（需勾选 `repo` + `workflow`），不是 GitHub 登录密码。

4. Actions 页面选中 **WorkBuddy + Trae Daily Checkin**，点 **Run workflow** 手动验收一次。

**定时策略**：设了北京时间 09:17 / 12:43 / 20:29 三个错峰时段。GitHub 定时是 best-effort，整点与高峰期可能延迟或跳过，多点备份 + 脚本幂等可以兜底。改时间按「北京时间 − 8 = UTC」换算，用零碎分钟。

工作流还做了两件事：

- `concurrency` 串行化：三个 cron 或手动触发撞在一起时排队执行，不会并发重复签到 / 重复派猫猫；
- `actions/cache` 保存 `.trae_checkin_state.json`：当日结果在三轮 cron 之间传递，命中后直接零请求返回（文件不入库，日期变了自动重置）。

云端 Trae 只用 `TRAE_ACCESS_TOKEN`，**刻意不做自动续期**：`refreshToken` 是轮换链，云端续期后新链只存在于 runner 上，缓存没写成就会把链接断掉，反而更难恢复。过期后手动更新这个 Secret 即可。

## 安全提醒

- `config.json`、`.trae_checkin_state.json` 已在 `.gitignore` 中，**永远不要提交**；Token 只放本地和 GitHub Secrets。旧的 `.trae_token_cache.json` 会在首次运行时自动合并进 `config.json`，合并后可自行删除。
- `access_token` / `refreshToken` 等同于完整登录态，不要发到群聊、论坛或博客。
- 本地 Trae 的 `refreshToken` 是轮换链：不要同时在多个地方用同一账号签到，否则会互相把对方的 token 顶掉。
- 仓库连续 60 天无提交活动，GitHub 会自动禁用定时任务，每隔一两个月手动 Run workflow 一次。
- 请控制频率为每天一次，不要用于批量刷取。
- 两个签到模块均为非官方工具，仅用于个人自有账号；接口和加密格式可能随客户端版本变化。

## 参考

- FXmonkey/workbuddy_auto_checkin —— 猫猫旅行接口与状态机、客户端自解密方案
- L0NE-6/WorkBuddy-Daily —— 多功能签到与定时任务经验
- L0NE-6/Trae-AutoCheckin —— Trae 签到接口、storage.json 解密与设备证明方案；续期错误码 `20405 / 20101 / 10101 / 20403` 的归纳（本脚本的中文提示来自这里）
- wallechfox/Trae-Checkin —— 9074 的对照实验：同账号同时刻只改 `x-device-id`，自造号返回 9074、客户端真实号通过。结论是「9074 多数不是限流，而是设备号未被服务端认下」
- NextAgentX/qoder-trae-workbuddy-switch —— Trae 设备头与签到预检实践
