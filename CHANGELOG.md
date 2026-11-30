# CHANGELOG

## 0.8.1 — 2026-12-01

- 浏览器登录收尾在 Windows 上用 `taskkill /T /F` 结束整棵浏览器进程树，渲染进程不再占住临时 profile。
- 续期不再每次探测本机桌面端：只在 token 临近到期或续期确实需要新 token 时探测，结果短时复用，Windows 不再每次起 PowerShell/DPAPI。
- 「从本机 TeleAgent 客户端导入」改为点开后才读取，打开即放弃不再起 PowerShell。
- 用量「积分」窗口的 `used` 限定在 0-100。
- 非流式空响应重试复用同一条消息/会话 id 与签名 nonce。
