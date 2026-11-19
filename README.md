# WorkBuddy 每日自动签到 + 派猫猫旅行

Python 标准库单文件脚本 + GitHub Actions 定时任务：每天自动**签到领积分**，并**派猫猫旅行、到家后领回礼物**，无需本地电脑开机。零第三方依赖，Token 只存本地 `config.json` 和 GitHub Secrets。

## 功能

- **签到**：查状态 → 未签才领，已签不重复领取
- **猫猫旅行**：先领已到家的旅行礼物积分，再派出新一趟；旅行中/名额用完则不派
- **幂等**：一天可安全运行多次，不会重复领或重复派
- **失败隔离**：猫猫模块任何异常都不影响签到结论（整体成败只看签到）
- **Token 自动解密**：本地登录态是加密信封也能自动解出明文，**无需提前打开 WorkBuddy**
- **日志脱敏**：长字符串 token 只保留首尾；写操作带有限重试

## 文件结构

```
workbuddy-checkin/
├── checkin.py                     # 唯一脚本：Token 解密 + 签到 + 猫猫旅行
├── config.json                    # 本地配置（含 Token，禁止提交；脚本会自动生成）
├── config.example.json            # 配置模板
├── .gitignore
├── README.md
└── .github/workflows/checkin.yml   # GitHub Actions 工作流（3 个错峰时段）
```

## 本地使用

**只需一条命令**，不需要提前打开 WorkBuddy：

```bash
python checkin.py
```

脚本会自动完成：读取 `config.json` → 若没有或失效则从本机登录态后台解密出明文 Token（以无窗口子进程调用客户端自带运行时，不打开应用窗口，首次约 10~80 秒）→ 签到 → 猫猫旅行。看到 `结论：签到成功 ｜ 猫猫：DEPARTED` 或 `IN_TRIP` 即为正常。

可选参数：

| 用法 | 说明 |
| --- | --- |
| `python checkin.py --refresh` | 只刷新 Token 写回 `config.json`，不执行签到 |
| `python checkin.py --no-depart` | 本次只签到，不派猫猫 |
| 设 `WORKBUDDY_NO_DEPART=1` | 同上，用环境变量控制 |

**关于 Token**：新版 WorkBuddy 的 `workbuddy-desktop.info` 里 `auth.accessToken` 是加密信封（`{"$wbEncrypted":1,"envelope":"..."}`），直接复制会得到 401。脚本调用客户端自身运行时在后台解密，密钥不落盘。Token 过期（约 28 天）后会自动重新解密；也可手动 `--refresh`。

凭证读取优先级：

- **本地**：`config.json` → 环境变量 → 本机登录态自动解密
- **云端（CI）**：仅环境变量 Secrets（不读本地文件、不启动客户端）

## 部署到 GitHub Actions

1. 新建 **Private** 仓库 `workbuddy-checkin`，不要勾选 Add a README file。
2. Settings → Secrets and variables → Actions → **New repository secret** 添加：

| Secret 名称 | 必填 | 说明 |
| --- | --- | --- |
| `WORKBUDDY_ACCESS_TOKEN` | 是 | 本地运行 `python checkin.py --refresh` 后，从 `config.json` 取出的明文 JWT |
| `WORKBUDDY_UID` | 建议 | auth 文件里的 `account.uid`，作为 `X-User-Id` 请求头 |
| `WORKBUDDY_DOMAIN` | 建议 | 填 `www.workbuddy.cn`（与本地 config 一致；不填会用默认值 `www.codebuddy.cn`） |
| `WORKBUDDY_ACCOUNT_NAME` | 否 | 昵称，仅用于日志 |
| `WORKBUDDY_ENTERPRISE_ID` | 否 | 企业账号才需要 |

3. 推送代码（**不要** push `config.json`）：

```bash
git init
git add .gitignore README.md checkin.py config.example.json .github/workflows/checkin.yml
git commit -m "init: WorkBuddy 签到 + 猫猫旅行"
git branch -M main
git remote add origin https://github.com/你的用户名/workbuddy-checkin.git
git push -u origin main
```

推送时密码用 Classic PAT（需勾选 `repo` + `workflow`），不是 GitHub 登录密码。

4. Actions 页面选中 **WorkBuddy Daily Checkin**，点 **Run workflow** 手动验收一次。

**定时策略**：设了北京时间 09:17 / 12:43 / 20:29 三个错峰时段。GitHub 定时是 best-effort，整点与高峰期可能延迟或跳过，多点备份 + 脚本幂等可以兜底。改时间按「北京时间 − 8 = UTC」换算，用零碎分钟。

## 安全提醒

- `config.json` 已在 `.gitignore` 中，**永远不要提交**；Token 只放本地和 GitHub Secrets。
- `access_token` 等同于完整登录态，不要发到群聊、论坛或博客。
- 仓库连续 60 天无提交活动，GitHub 会自动禁用定时任务，每隔一两个月手动 Run workflow 一次。
- 请控制频率为每天一次，不要用于多账号批量刷取。

## 参考

- FXmonkey/workbuddy_auto_checkin —— 猫猫旅行接口与状态机、客户端自解密方案
- L0NE-6/WorkBuddy-Daily —— 多功能签到与定时任务经验
