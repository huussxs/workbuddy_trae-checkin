# WorkBuddy + Trae 每日自动签到

单文件 Python 脚本 + GitHub Actions 定时任务：**一条命令**同时完成 WorkBuddy 签到领积分、派猫猫旅行，以及 Trae 签到领积分。

零第三方依赖，不需要提前打开任何客户端，Token 只存在本机文件和 GitHub Secrets 里。

## 它做什么

| 产品 | 动作 | 说明 |
| --- | --- | --- |
| WorkBuddy | 签到领积分 | 先查状态，未签才领，已签不重复领 |
| WorkBuddy | 猫猫旅行 | 先领已到家的旅行礼物，再视名额派出新一趟；旅行中或名额用完则不派 |
| Trae | 签到领积分 | 查状态 → 未签才领 → 同设备号回查确认到账 |

两条产品线**完全隔离**：任一模块抛异常都不影响另一模块的结论，最后分别汇报。

## 快速开始

要求：Python 3.9+，Windows 或 macOS，且**至少登录过一次** WorkBuddy / Trae 客户端（脚本读的是登录态文件）。Linux 也能跑，但本机没有客户端登录态可读，只能靠环境变量（GitHub Actions 的 runner 就是这种情况）。

```bash
python checkin.py
```

不需要提前打开任何窗口。脚本会自己找到登录态，本地解密后签到。

正常情况最后会打印：

```
总结论：WorkBuddy 成功 ｜ Trae 成功
```

WorkBuddy 首次运行可能等 10~80 秒，因为要用客户端自带的运行时在后台解一次加密信封（见「工作原理」）。

## 命令行参数

| 用法 | 说明 |
| --- | --- |
| `python checkin.py` | 完整跑一遍：WorkBuddy 签到 + 猫猫旅行，然后 Trae 签到 |
| `python checkin.py --status` | **全链路只读**：三个模块都只查状态，不领取、不派出、不签到 |
| `python checkin.py --refresh` | 只刷新 WorkBuddy Token 并写回 `config.json`，不签到 |
| `python checkin.py --print-token` | 刷新后把 WorkBuddy Token 原样打印在分隔线之间，方便直接粘进 GitHub Secret（仅本机，云端会拒绝） |
| `python checkin.py --print-token trae` | 打印本机 Trae 的 `accessToken`（纯只读，不续期、不写文件） |
| `python checkin.py --no-depart` | WorkBuddy 只签到，本次不派猫猫（等同 `WORKBUDDY_NO_DEPART=1`） |
| `python checkin.py --force` | Trae 忽略当日状态文件，强制重新查一次 |
| `python checkin.py -h` | 打印帮助，不触发任何请求 |

`--status` 是真正的只读：实测请求序列从正常模式的 9 个降到 3 个，不发起任何领取、派出、签到请求，也不写当日状态文件。唯一的例外是 **WorkBuddy** Token 已过期——这时会先在本地续期（写回 `config.json`），否则查状态必然 401，没法回答「今天签了没」。Trae 侧不续期，所以它的 token 过期时只读查询会直接报鉴权失败。

## 部署到 GitHub Actions

### 1. 建仓库

新建 **Private** 仓库，不要勾选 Add a README file（会和本地冲突）。

### 2. 配置 Secrets

Settings → Secrets and variables → Actions → **New repository secret**。

**WorkBuddy**

| Secret 名称 | 必填 | 说明 |
| --- | --- | --- |
| `WORKBUDDY_ACCESS_TOKEN` | **是** | 明文 JWT。本地跑 `python checkin.py --print-token`，复制分隔线之间那串 |
| `WORKBUDDY_UID` | 建议 | 本地 auth 文件里的 `account.uid`，作为 `X-User-Id` 请求头 |
| `WORKBUDDY_DOMAIN` | 建议 | 填 `www.workbuddy.cn`。不填则用默认值 `www.codebuddy.cn` |
| `WORKBUDDY_ACCOUNT_NAME` | 否 | 昵称，只出现在日志里 |
| `WORKBUDDY_ENTERPRISE_ID` | 否 | 企业账号才需要 |

**Trae**

| Secret 名称 | 必填 | 说明 |
| --- | --- | --- |
| `TRAE_ACCESS_TOKEN` | **是** | 签到用。过期后手动更新（脚本在任何环境都不续期，原因见下） |
| `TRAE_DEVICE_ID` | **是** | 客户端真实设备号，16 位数字。服务端靠它判定「这台设备今天签过没」，缺失会直接失败、一个请求都不发 |
| `TRAE_UID` | 否 | 用户 ID。不填会从 `TRAE_ACCESS_TOKEN` 的 JWT 里解析 |

**怎么取 `TRAE_DEVICE_ID`**（二选一）：

1. 本机跑一次 `python checkin.py`，日志里 `· 账号 xxx  设备号 2830618473282580` 那行就是；
2. 打开 `%APPDATA%\Trae CN\User\globalStorage\storage.json`，找形如 `iCubeAuthInfo://icube-dc:<数字>` 的键名，冒号后面那串数字就是。

它必须是客户端注册过的真号。服务端按设备维度记录「这台设备今天签过没」，拿一个陌生号码去请求没有意义，所以脚本读不到时会直接停下并说明怎么补，不会编一个数字凑数。

设备号与机器绑定，换电脑登录 Trae 后会变，届时 Secret 要跟着更新。

### 3. 可选：设备头变量

Settings → Secrets and variables → Actions → **Variables**（注意是 Variables，不是 Secrets）：

| 变量名 | 默认值 | 说明 |
| --- | --- | --- |
| `TRAE_DEVICE_TYPE` | `Windows` | `x-device-type` 请求头 |
| `TRAE_OS_VERSION` | `10.0.19045` | `x-os-version` 请求头 |

云端 runner 是 Linux，但设备号是在 Windows 客户端注册的，两边不一致时服务端可能不认这台设备，所以 CI 下默认按 Windows 客户端填写。如果想完全贴合本机，把这两个变量设成本机的真实值即可（取值可用 `python -c "import platform;print(platform.system(), platform.version())"`）。

### 4. 推送

```bash
git init
git add .gitignore README.md checkin.py config.example.json .github/workflows/checkin.yml
git commit -m "init: WorkBuddy + Trae 每日签到"
git branch -M main
git remote add origin https://github.com/你的用户名/你的仓库名.git
git push -u origin main
```

推送凭据优先用 **Fine-grained PAT**：只授权这一个仓库、只给 `Contents: write` 与 `Workflows: write` 两项，泄露了也只影响这一个仓库。Classic PAT 会给到整个账号的 `repo` 范围，能改你名下所有仓库，能不用就不用。**不要**把 GitHub 登录密码当推送密码。另外，**不要**提交 `config.json`。

### 5. 验收

Actions 页面选中 **WorkBuddy + Trae Daily Checkin** → **Run workflow**。看到 `总结论：WorkBuddy 成功 ｜ Trae 成功` 即为通过。

### 定时与并发

设了北京时间 09:17 / 12:43 / 20:29 三个错峰时段。GitHub 的定时是 best-effort，整点和高峰期可能延迟甚至跳过，所以需要多点备份；脚本本身幂等，多跑几次没有副作用。改时间按「北京时间 − 8 = UTC」换算，用零碎分钟，别用整点。

工作流额外做了三件事：

- **`concurrency` 串行化**：三个 cron 或手动触发撞在一起时排队执行，不会并发重复领取、重复派猫猫；
- **`actions/cache` 传递当日状态**：key 用北京时间的日期，同一天只落一条缓存，后两轮命中后直接零请求返回（状态文件不入库，日期变了脚本自动重置）；
- **`timeout-minutes: 10`**：留足重试余量，避免网络抖动时被过短超时砍掉。

### Token 寿命与临期提醒

云端两个产品的 token 都是 Secrets 里的**静态快照**，没有任何自动续期路径，区别只是失效后的表现：

| 产品 | 为什么不能自动续 | 过期后的日志 |
| --- | --- | --- |
| WorkBuddy | `config.json` 里只有 `access_token`，没有 `refresh_token`；刷新链在客户端加密存储里，runner 上没有客户端也没有解密密钥 | `认证被拒（HTTP 401）` |
| Trae | 有 `refreshToken`，但它是轮换链：脚本一旦用它续期，客户端手里那条立即作废。因此脚本从设计上就不续期 | `凭证失效` + `本脚本不续期…` |

所以脚本每次运行都会解析 token 的 `exp`，日志里先打一行 `token 剩余 N 天`。剩余不足 **7 天**时在 Actions 里亮黄条（`::warning::`，不影响运行结果），已过期亮红条（`::error::`）。阈值可用 `TOKEN_WARN_DAYS` 调整：

```yaml
env:
  TOKEN_WARN_DAYS: 14
```

更新方式：

| Secret | 取值 |
| --- | --- |
| `WORKBUDDY_ACCESS_TOKEN` | 本地 `python checkin.py --print-token`，复制分隔线之间的那串（写 `config.json` 也行） |
| `TRAE_ACCESS_TOKEN` | 本地 `python checkin.py --print-token trae`，复制分隔线之间的那串 |

不透明 token（解析不出 `exp`）会跳过检查，只提示一句「无 exp 字段」，不会误报过期。

### Trae Token 的续期归属：只有客户端，没有脚本

Trae 的 `accessToken` 只有 **14 天**寿命，比 WorkBuddy 的 28 天短一半。它的 `refreshToken` 是**轮换链**——用一次就作废旧的，新链只发给调用方。所以续期这件事只能有**一个**执行者：

| 谁续期 | 结果 |
| --- | --- |
| **Trae 客户端**（唯一支持的方式） | 正常用 Trae，客户端会在临期时自己换新并写回 `storage.json`；之后跑 `--print-token trae` 取值 |
| 脚本（**已移除**） | 新链只写进 `config.json`，客户端手里那条立刻作废；下次客户端想续期会被服务端拒绝，要求你重新登录 |

早期版本提供过 `--print-token trae --refresh` 做无窗口续期（带 ECDSA 设备证明）。这个能力现在**整体删除**了，原因就是上表第二行：它换来的只是「省一次打开客户端」，代价是把客户端登录态顶掉，而且延迟一两周才发作，很难归因。

现在的规则很简单：

- `--print-token trae` 纯只读，随便跑多少次都不影响登录态；
- token 快到期时脚本只提醒，不接管。等 Trae 客户端自己换过之后，再跑一次取值、更新 Secret；
- 如果误带了 `--refresh`，脚本会提示该能力已失效，然后照常只读打印。


## 工作原理

### WorkBuddy：加密信封与后台解密

新版客户端的 `workbuddy-desktop.info` 里，`auth.accessToken` 是一个加密信封：

```json
{"$wbEncrypted": 1, "envelope": "..."}
```

直接复制这段去请求会得到 401。真正的密钥只存在于客户端进程的内置存储里，所以脚本用 `ELECTRON_RUN_AS_NODE=1` 启动客户端自带的运行时，在无窗口的子进程里完成 AES-256-GCM 解密，明文通过 stdin/stdout 走管道，**不落盘、不出现在命令行参数里**。这也是首次运行要等几十秒的原因——拉起运行时本身就要时间。

### Trae：storage.json 与设备号

本机的 `storage.json` 里有两个关键条目：

- `iCubeAuthInfo://icube.cloudide`——登录凭据信封，`74 63 05 10 00 00` 开头，AES-128-CBC 加密，密钥由 SHA-512 摘要派生，纯 Python 实现，不调用客户端；脚本只从中取 `token` 和 `userId`；
- `iCubeAuthInfo://icube-dc:<数字>`——设备号。签到请求要带 `x-device-id`，服务端按它记录「这台设备今天签过没」。

脚本**只读**这两样，不读设备私钥，也不调用 `v3/oauth/ExchangeToken`。续期所需的 ECDSA 签名实现（P-256 曲线、DER 编码、canonical 拼串）在早期版本里存在过，随着续期能力一起删掉了——留着它只会诱使别人再去抢客户端的 `refreshToken`。

### 幂等与状态文件

WorkBuddy 侧靠服务端状态判定（已签就不再领）。Trae 侧额外把当天结果写进 `.trae_checkin_state.json`：

```json
{"date": "2026-12-01", "done": {"<uid>": {"status": "已签到"}}, "cooldown": {"<uid>": "2026-12-01 22:02"}}
```

当天已成功就零请求返回；命中限流则记冷却，交给下一轮 cron 补签。跨天自动重置。

## 凭证优先级

**WorkBuddy**

- 本地：`config.json` → 环境变量 → 本机登录态自动解密
- 云端：只用环境变量 Secrets，不读本地文件、不启动客户端

**Trae**

1. 环境变量 `TRAE_ACCESS_TOKEN`（云端只用这个）
2. 本机 `storage.json` 自动解密
3. `config.json` 里 `trae` 字段的兜底 token（仅当本机没有 `storage.json` 或那里没有 token 时）

第 2 条排在第 3 条前面，因为 `storage.json` 是客户端自己维护的、永远最新的一份；`config.json` 里的只是手工填写或历史残留。`apply_cache()` 只在这份兜底 token 的 `exp` 比当前更新时才覆盖，脚本**不会**往 `config.json` 写 token。

`TRAE_REFRESH_TOKEN` 已废弃：脚本仍会读它，但只用于在日志里提示「你配了它但没用」，不会发到任何接口。可以直接删掉这个 Secret。

## 环境变量总表

除了上面两张 Secrets 表，脚本还认这些（本地运行或自行注入时可用）：

| 变量 | 作用 |
| --- | --- |
| `WORKBUDDY_ENDPOINT` | 覆盖 API 域名，默认 `https://www.codebuddy.cn` |
| `WORKBUDDY_AUTH_FILE` | 指定登录态文件路径 |
| `WORKBUDDY_EXE` | 指定客户端可执行文件（自动找不到时用） |
| `WORKBUDDY_NO_DEPART` | 设为 `1` 则不派猫猫 |
| `TRAE_STORAGE_PATH` | 指定 `storage.json` 路径 |
| `TRAE_COOLDOWN_MIN` | 限流冷却分钟数，默认 `30` |
| `TRAE_DEVICE_TYPE` / `TRAE_OS_VERSION` | 覆盖设备头 |
| `TRAE_USE_PROXY` | 设为 `1` 时 Trae 请求跟随系统代理；默认直连 |
| `TOKEN_WARN_DAYS` | token 临期提醒阈值（天），默认 `7` |

### 关于代理

两个产品走的是不同的网络出口，这是历史行为，不是疏漏：

| | WorkBuddy | Trae |
| --- | --- | --- |
| 底层 | `urllib.request.urlopen()` | 自建 opener + `ProxyHandler({})` |
| 代理 | 跟随系统代理（环境变量 / Windows 注册表） | **默认直连**，忽略一切代理 |

默认让 Trae 直连，是因为多数网络下它的接口可直连，多一层代理只是多一个可能出错的环节。如果你的网络**必须**经由代理才能访问 Trae（表现为 Trae 那步超时或 `Connection refused`），设 `TRAE_USE_PROXY=1` 即可切到系统代理，日志会打印一行「网络：跟随系统代理」。

GitHub Actions 的 runner 上没有代理变量，两者都是直连，所以这个差异只在本地运行时体现。

## 排错

| 日志里的现象 | 含义 | 怎么处理 |
| --- | --- | --- |
| `[缺少设备号]` | 没读到真实设备号，脚本主动不发请求 | 按上文取 `TRAE_DEVICE_ID` 填进 Secret |
| `[待补签] code=9074` | 服务端繁忙/限流。文案有两种：「操作太过频繁啦，请稍后尝试」和「当前参与用户太多，请稍后再试」，窗口过了就能领 | 不用改配置，脚本已记冷却，下一轮 cron 自动补签。早期社区实验曾把 9074 归因于设备号不被认可，但上游调研与多个实现都实测为限流，我们只有一次观察，不足以证明因果关系，因此按限流处理 |
| `[鉴权失败] HTTP 401` 或 `凭证失效` | `accessToken` 过期/无效。脚本不会续期，所以本轮直接失败 | 打开 Trae 客户端用一下，再跑 `--print-token trae` 更新 `TRAE_ACCESS_TOKEN` |
| `[凭证无效] TRAE_ACCESS_TOKEN 填成了 refreshToken` | 取值时复制错了那个 `xxx=.123456` 形状的值 | 改填 `eyJ` 开头的 JWT |
| WorkBuddy `认证被拒（HTTP 401）` | WorkBuddy Token 过期（约 28 天） | 本地跑 `--refresh`，再更新 Secret |
| `::warning:: … 将于 … 过期（还剩 N 天）` | 临期提醒，本轮仍然正常跑 | 到期前更新对应 Secret，见「Token 寿命与临期提醒」 |
| `::error:: … 已过期` | 已经过期，本轮必然鉴权失败 | 同上，换完 token 手动重跑一次 |
| `token 无 exp 字段` | 不透明 token，无法预判寿命 | 无需处理，服务端会兜底校验 |
| `未找到 WorkBuddy 客户端安装位置` | 客户端装在非常规路径 | 设 `WORKBUDDY_EXE` |
| Trae 那步超时 / `Connection refused`，WorkBuddy 正常 | Trae 默认直连，而你的网络必须走代理 | 设 `TRAE_USE_PROXY=1`，见「关于代理」 |
| 定时任务突然不跑了 | 仓库连续 60 天无提交，GitHub 会自动禁用 schedule | 手动点一次 Run workflow 恢复 |

关于退出码：`0` 表示完成，包含「待补签」「待确认」这类**设计内的降级**——它们由下一轮 cron 自动补上，不算失败。`1` 才代表真的没跑成（凭证错、缺设备号、网络全断）。

## 安全提醒

- `config.json`、`.trae_checkin_state.json` 已在 `.gitignore` 里，**永远不要提交**。Token 只放本机和 GitHub Secrets。
- `access_token` 等同于完整登录态，不要发到群聊、论坛或博客。`--print-token` 会把明文打在终端里，用完记得清屏，也别把整段终端输出粘进 issue。
- 不要在多处同时签到：Trae 按「设备 + 账号」判定当日状态，多个地方跑容易互相顶掉状态文件，也会让设备号与 token 的来源变乱。
- 两个模块都是非官方工具，仅用于个人自有账号。接口和加密格式可能随客户端版本变化，升级客户端后如报解密失败，先更新脚本。
- **这属于绕过客户端正常交互的自动化调用，可能违反服务条款，账号存在被限制或封禁的风险。** 请自行评估；不要用于多个账号或商业用途，也不要提高执行频率来刷量。
- 请控制在每天一次，不要用于批量刷取。

## 文件结构

```
.
├── checkin.py                      # 唯一脚本：两套解密 + 签到 + 猫猫旅行
├── config.example.json             # 配置模板
├── config.json                     # 实际配置（含 Token，自动生成，禁止提交）
├── .trae_checkin_state.json        # Trae 当日结果 / 冷却（自动生成，禁止提交）
├── .gitignore
├── README.md
└── .github/workflows/checkin.yml   # GitHub Actions（3 个错峰时段）
```

`config.json` 里除了 WorkBuddy 的配置，还可以手工放一份 Trae 的兜底 token（脚本只读不写），以 uid 为键：

```json
{
  "access_token": "WorkBuddy token",
  "account_name": "本地账号",
  "uid": "WorkBuddy uid",
  "domain": "www.workbuddy.cn",
  "trae": {
    "<Trae uid>": {
      "accessToken": "手工填的 Trae token（可选）",
      "expiresAt": 0
    }
  }
}
```

一般不需要手填——本机运行会直接读 `storage.json`。首次运行会把旧的 `.trae_token_cache.json` 合并进来，之后这个旧文件可以删掉。

Trae 不再产生新的 `refreshToken` 写盘，所以 `config.json` 里也不会再出现该字段。

## 参考

- FXmonkey/workbuddy_auto_checkin —— 猫猫旅行接口与状态机、客户端自解密方案；「token 有效期约 28 天（`expiresIn` 2419200）、云端无法现取、必须本机导出」的结论也来自这里
- L0NE-6/WorkBuddy-Daily —— 多功能签到与定时任务经验
- L0NE-6/Trae-AutoCheckin —— Trae 签到接口、storage.json 解密与设备证明；`20405 / 20101 / 10101 / 20403` 错误码的归纳（本脚本早期版本的续期提示来自这里，续期能力现已移除）。它把 9074 归类为**服务端时间窗口限流**，并靠冷却与下一轮补签绕开
- baokun-l/trae-work-checkin —— 9074 的根因调研：两种文案（「操作太过频繁」「当前参与用户太多」）本质都是服务端繁忙，窗口过后即可领取。本脚本的「记冷却 → 下一轮补签」策略与它一致
- wallechfox/Trae-Checkin —— 早期对照组实验：同账号同时刻只改 `x-device-id`，自造号返回 9074、真实号通过。这是「9074 与设备号有关」说法的来源，但与上游调研结论不一致，本 README 采用后者
- NextAgentX/qoder-trae-workbuddy-switch —— Trae 设备头与签到预检实践
