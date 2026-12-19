# Muse 2FA 批量导入（v0.9.6）

## 导入格式

每行一个账号：

```text
邮箱----密码----2FA Secret
```

- 2FA Secret 支持 Base32 或 `otpauth://`。
- 单次最多 100 条，按邮箱去重。
- Android 与桌面端共用纯协议登录，不依赖账号 WebView。

## 纯协议登录流程

`muse_login::login_muse_2fa` 顺序执行：

1. 请求 `https://muse.ai/` 并跟随 AYMH 跳转，写入 `wd`、`dpr`、`_fbp` 等浏览器 cookie。
2. 用首页最终 URL（含 `aymh_complete=1`）作为 Referer 调用 `/api/auth/native/restart`，取得 `password_encryption` 和 native-auth cookies。
3. `start`（仅在需要时）→ `send-otp` → `confirm-password`。
4. 使用 `#PWD_BROWSER:5:<timestamp>:<base64>` 信封提交密码；使用 TOTP 提交 2FA。
5. 必要时自动选择账号，提交 `frl_access_token` 到 `auth.meta.com/hatch/session/bootstrap/`。
6. 调用 `/api/auth/check`。如果返回 checkpoint：
   - 通过 `muse.ai/api/oidc/start?checkpoint=1` 打开真实 checkpoint 页面；
   - 自动处理 intro、YesCaptcha reCAPTCHA、文字/图片验证码；
   - 需要自拍上传时使用界面中选择的自拍图自动上传；
   - 轮询审核并按 `next` 恢复 OIDC。
7. 如果 checkpoint 返回 `force_reauth`，自动重新执行一次完整登录后重试。

## 自动验证参数

2FA 批量导入界面中的以下参数会传给纯协议实现：

- YesCaptcha clientKey
- YesCaptcha 服务地址
- 自拍图（可选，遇到 `image_upload_challenge_ui_state` 时使用）

这些参数在 Android 端不再被 WebView 路径忽略。

## 结果说明

- `成功`：已取得 `hatch_sess` 并通过 `auth/check`，账号状态标记为 `authenticated`。
- `Meta 要求银行卡/年龄验证`：2FA 已通过，但账号进入 `frl_credit_card` / 年龄验证门禁，需要绑卡或 Facebook/Instagram 登录；这不属于人机验证或自拍验证。
- 人机验证失败、自拍上传失败、checkpoint 超时等会按具体阶段显示错误。

## v0.9.6 界面与默认配置修复

- 2FA 批量导入的文本区、YesCaptcha、自拍字段移动到弹窗顶部，进入页签即可看到。
- 代理、代理池和时区收进“高级设置（代理 / 时区，可选）”折叠区，减少移动端纵向滚动。
- 原生文件选择控件增加 `hidden`，只保留“选择文本文件 / 选择自拍图”按钮，避免重复的文件选择框。
- 官方账号服务器默认回退到 `https://ldjx7.dpdns.org`，官方加密中转默认回退到 `https://sync.ldjx7.qzz.io`；构建环境变量或 GitHub Secrets 仍可覆盖。
- 登录弹窗显示实际使用的默认官方服务器，并保留“高级：连接自建服务器”入口。
- 2FA 批量导入成功后，后台为每个成功账号刷新额度；移动端“刷新全部额度”也覆盖 Muse / Hark 网页模式账号。

## 验证记录

- 0.9.5 Android 纯协议版本在 MuMu（x86_64）上完成以下验证：
  - 单账号全新会话登录成功；
  - 同账号重复导入成功；
  - 纯协议批量导入 10 个样本账号：5 个通过，5 个进入银行卡/年龄验证门禁；
  - 被门禁拦截的 5 个账号在 YesCaptcha/自拍参数存在时均能走到银行卡/年龄验证阶段，不再出现 `restart`/`checkpoint` 解析或 `force_reauth` 失败。
- 0.9.6 Android 在 MuMu（x86_64）上完成以下验证：
  - 2FA 批量导入页签的字段顺序、折叠高级区和文件选择按钮布局正常；
  - 登录弹窗显示 `默认官方服务器：https://ldjx7.dpdns.org`；
  - 官方中转地址自动填充为 `https://sync.ldjx7.qzz.io`；
  - 通过官网加密中转通道生成分享后，官方中转健康检查返回 200，使用生成的同步码拉取到约 79 KB 的端到端加密密文，取件请求返回 HTTP 200；测试后已立即销毁共享；
  - 在额度看板点击“刷新全部额度”后，Muse 账号额度由占位状态更新为实际已用比例。
