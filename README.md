# WorkBuddy 每日自动签到 + 派猫猫旅行

Python 标准库脚本 + GitHub Actions 定时任务：每天自动**签到领积分**，并**派猫猫旅行、到家后领回礼物**，无需本地电脑开机。零第三方依赖，Token 只存本地 `config.json` 和 GitHub Secrets。

## 功能

- **签到**：查状态 → 未签才领，已签不重复领取
- **猫猫旅行**：先领已到家的旅行礼物积分，再派出新一趟；旅行中/名额用完则不派
- **幂等**：一天可安全运行多次，不会重复领或重复派
- **失败隔离**：猫猫模块任何异常都不影响签到结论（整体成败只看签到）
- **日志脱敏**：长字符串token只保留首尾；写操作带有限重试

## 文件结构

```
workbuddy-checkin/
├── checkin.py                     # 主脚本：签到 + 猫猫旅行
├── refresh_token.py               # 从加密登录态解密出明文 Token，写入 config.json
├── config.json                    # 本地配置（含 Token，禁止提交）
├── config.example.json            # 配置模板
├── .gitignore
├── README.md
└── .github/workflows/checkin.yml   # GitHub Actions 工作流（3 个错峰时段）
```

## 本地使用

1. 确保 WorkBuddy 客户端已登录，然后执行：

```bash
python refresh_token.py   # 解密登录态，写入 config.json（首次约 10~80 秒）
python checkin.py         # 签到 + 领礼物 + 派猫猫
```

看到 `结论：签到成功 ｜ 猫猫：DEPARTED` 或 `IN_TRIP` 即为正常。

**关于 Token**：新版 WorkBuddy 的 `workbuddy-desktop.info` 里 `auth.accessToken` 是加密信封（`{"$wbEncrypted":1,"envelope":"..."}`），直接复制会得到 401——必须用 `refresh_token.py` 解密成明文 JWT。它调用客户端自身运行时解密，密钥不落盘。Token 过期（约 28 天）后重跑一次该脚本即可。

凭证读取优先级：CI 环境变量 → `config.json` → 环境变量 → 系统本地 auth 文件。

> 只想签到、不派猫猫时，设环境变量 `WORKBUDDY_NO_DEPART=1`。

## 部署到 GitHub Actions

1. 新建 **Private** 仓库 `workbuddy-checkin`，不要勾选 Add a README file。
2. Settings → Secrets and variables → Actions → **New repository secret** 添加：

| Secret 名称 | 必填 | 说明 |
| --- | --- | --- |
| `WORKBUDDY_ACCESS_TOKEN` | 是 | 由 `refresh_token.py` 解密出的明文 JWT |
| `WORKBUDDY_UID` | 建议 | auth 文件里的 `account.uid` |
| `WORKBUDDY_ACCOUNT_NAME` | 否 | 昵称，仅用于日志 |
| `WORKBUDDY_DOMAIN` | 否 | 默认 `www.codebuddy.cn` |
| `WORKBUDDY_ENTERPRISE_ID` | 否 | 企业账号才需要 |

3. 推送代码（**不要** push `config.json`）：

```bash
git init
git add .gitignore README.md checkin.py refresh_token.py config.example.json .github/workflows/checkin.yml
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

- FXmonkey/workbuddy_auto_checkin —— 猫猫旅行接口与状态机
- L0NE-6/WorkBuddy-Daily —— 多功能签到与定时任务经验
