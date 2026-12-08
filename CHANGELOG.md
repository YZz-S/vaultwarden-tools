# 更新日志

格式参考 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，版本号遵循
[语义化版本](https://semver.org/lang/zh-CN/)。

## [0.1.0] - 2026-12-08

首个公开版本。

### 新增

- `inspect`、`dedupe`、`diff`、`sync`、`decrypt` 五个子命令
- 读取未加密 JSON、密码保护 JSON、CSV；CSV 写出前检查会丢失的字段
- 离线解密密码保护的导出（PBKDF2-SHA256 与 Argon2id），KDF 参数带上下限
- 可解释的匹配规则：id → 内容指纹 → 名称/用户名 + URI 兼容性，无法确定时不强行配对
- 字段级冲突全部写入报告，不会静默丢弃取值
- Markdown 报告默认脱敏密码、TOTP、备注

### 安全

- 拒绝 `--report` 指向输入文件或 `-o` 输出文件；此前该用法会把密码库文件静默覆盖成报告
- 合并结果、`decrypt` 输出与报告一律以 `0600` 权限创建（此前会随 umask 变成 0644）
- CI 使用只读 `GITHUB_TOKEN` 权限
