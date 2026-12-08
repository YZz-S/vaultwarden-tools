# vaultwarden-tools

[![CI](https://github.com/YZz-S/vaultwarden-tools/actions/workflows/ci.yml/badge.svg)](https://github.com/YZz-S/vaultwarden-tools/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

对 **Vaultwarden / Bitwarden 客户端导出文件**做去重、对比和双向合并的命令行工具。

很多人在迁移、备份或整理密码库时，会得到多个重叠的导出文件：同一个账号出现两三次、两边密码不一致、A 里有而 B 里没有。这个工具用一套可解释的匹配规则把它们对齐，生成**可直接导入 Vaultwarden/Bitwarden 的 JSON**，并给出 Markdown 报告。

> 非官方工具，与 Vaultwarden / Bitwarden 项目无关联。请先备份，再对真实密码库操作。

## English

`vwt` deduplicates, diffs and merges **Vaultwarden / Bitwarden export files** entirely offline, writing a new JSON/CSV you can import back into the web vault, plus a Markdown report. Matching is explainable (id → content fingerprint → name/username + URI compatibility), conflicts are always recorded instead of silently dropped, secrets are masked in reports by default, and password-protected JSON exports (PBKDF2-SHA256 or Argon2id) can be decrypted locally. Unofficial and not affiliated with the Vaultwarden or Bitwarden projects — back up first.

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
vwt inspect vault.json
```

Requires Python 3.10+. The full documentation below is in Chinese.


## 功能

- `inspect`：查看导出文件概况，统计完全重复、疑似重复、回收站条目。
- `dedupe`：删除完全重复；可选合并「同名同账号但内容不同」的版本，并记录每个字段冲突。
- `diff`：逐字段对比两个密码库（名称、用户名、密码、TOTP、URI、备注、文件夹、自定义字段、银行卡/身份字段、回收站状态）。
- `sync`：把两个密码库合并成一个可导入文件，保留双方独有条目，冲突按策略取值且全部写进报告。
- `decrypt`：离线解密「密码保护的 JSON」导出（PBKDF2-SHA256 或 Argon2id），便于后续处理。
- 支持 **JSON**（未加密 / 密码保护加密）与 **CSV**；CSV 输出会拒绝会丢数据的场景。
- 报告默认脱敏密码、TOTP、备注，`--show-secrets` 才显示明文。

## 支持的格式

| 格式 | 读取 | 写出 | 说明 |
| --- | --- | --- | --- |
| 未加密 JSON（Bitwarden/Vaultwarden 客户端导出） | ✅ | ✅ | 推荐格式，字段完整保留 |
| 密码保护的加密 JSON | ✅ | — | 需 `--password` / `--password-file`；Argon2id 需额外安装 |
| CSV | ✅ | ✅（有损检查） | 银行卡/身份详情、多 URI、隐藏字段类型无法完整表达 |
| 账户密钥加密（`passwordProtected: false`） | ❌ | — | 无法离线解密，请在客户端重新导出 |
| Vaultwarden SQLite 数据库/管理端备份 | ❌ | — | 不是客户端导出格式 |

加密导出的解密与 Bitwarden 客户端保持一致：KDF salt 使用 JSON 中 salt 字符串的 UTF-8 字节（**不是** Base64 解码后的字节），Argon2id 会先对 salt 做 SHA-256，密钥拉伸使用 HKDF-Expand（不做 HKDF-Extract）。实现已用独立生成的 PBKDF2 与 Argon2id 样本交叉验证。为避免恶意文件造成资源耗尽，KDF 参数设有上限。

## 安装

需要 Python 3.10+。

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"

# 处理 Argon2id 加密导出时还需要：
pip install ".[argon2]"
```

安装后命令为 `vwt`，也可以 `python -m vwt`。

## 快速开始

```bash
# 1. 先看概况（不改任何文件）
vwt inspect examples/demo-a.json

# 2. 去重：默认只删完全重复；--merge-variants 合并同账号的不同版本
vwt dedupe examples/demo-dupes.json -o out/deduped.json --merge-variants \
  --report out/dedupe-report.md

# 3. 对比两个导出
vwt diff examples/demo-a.json examples/demo-b.json \
  --report out/diff-report.md

# 4. 合并为可导入文件（默认冲突取 revisionDate 较新的一侧）
vwt sync examples/demo-a.json examples/demo-b.json \
  -o out/merged.json --report out/sync-report.md
```

合并结果导入方式：Vaultwarden/Bitwarden 网页端 →「工具 / 导入数据」→ 选择 `.json`（格式选 Bitwarden JSON）。导入会**新建**条目，不会原地更新已有条目；建议先导入到测试账户检查，再处理生产库。

### 加密导出

```bash
# 交互输入密码
vwt inspect vault-encrypted.json

# 或从文件读取（避免密码进入 shell 历史）
vwt sync a-encrypted.json b.json -o merged.json --password-file ~/.vwt-pass

# 解密成明文 JSON（注意：生成的文件含明文密码）
vwt decrypt vault-encrypted.json -o vault-plain.json
```

也可以使用环境变量 `VWT_PASSWORD`，但仅建议在受控的自动化环境中使用。

## 命令说明

### `vwt inspect FILE`

统计条目类型、文件夹、回收站、完全重复、疑似重复，并显示解析警告。`--json` 输出机器可读摘要。

### `vwt dedupe FILE -o OUT`

| 参数 | 说明 |
| --- | --- |
| `--keep newest\|first\|last` | 重复项保留哪一条，默认 `newest`（`revisionDate` 最新；正常条目优先于回收站条目） |
| `--merge-variants` | 合并同账号不同内容的版本（默认只报告，不合并） |
| `--report PATH` | 输出 Markdown 报告；`-` 表示打印到标准输出 |
| `--dry-run` | 只计算，不写文件 |
| `--format json\|csv` | 默认按输出后缀判断 |
| `--allow-lossy-csv` | 允许 CSV 导出丢失银行卡/身份/多 URI 等数据 |

去重规则：

1. 按「类型 + 名称 + 用户名 + URI 站点集合」分桶；登录项还要求 URI 有交集（任一方无 URI 时视为兼容）。
2. 同一桶内内容签名完全一致 → 删除多余副本（保留策略见上）。
3. 同一桶内内容不同 → 默认原样保留并在报告中列为「疑似重复」；加 `--merge-variants` 才合并。合并会：
   - 取所选副本的标量字段（密码、用户名、TOTP、备注等）；
   - 补齐空字段，合并 URI 列表和自定义字段；
   - 每个取值冲突写入报告，绝不静默丢弃。

### `vwt diff A B`

按以下顺序匹配条目：**相同 id → 完全相同的內容 → 同名/同用户名且 URI 兼容**。无法唯一确定的条目标记为「无法确定对应」，不会被强行配对。

差异按字段列出：名称、类型、收藏、重新验证、文件夹、备注、回收站、`login.username/password/totp/uris`、自定义字段、`card.*`、`identity.*`。密码/TOTP/备注默认脱敏显示。

`--fail-on-diff`：存在任何差异时退出码为 `2`，适合脚本或 CI。

### `vwt sync A B -o OUT`

| 参数 | 说明 |
| --- | --- |
| `--prefer newest\|a\|b` | 冲突时保留哪一侧，默认 `newest` |
| `--merge-variants` | 输出前合并重复版本（默认只合并完全重复） |
| `--no-dedupe` | 输出前不执行去重 |
| `--trash-policy keep-live\|honor` | 一端在回收站时：保留正常条目（默认）或尊重回收站状态 |
| `--keep-trash` | 保留回收站条目（导入后可能变成正常条目，慎用） |
| `--report PATH` | Markdown 报告 |

同步是「并集 + 有记录的冲突解决」：双方独有条目都会进入输出；匹配上的条目做字段级合并；冲突保留一个值、另一个值写进报告。回收站条目默认**不写入输出**，因为 Vaultwarden 导入时会把它重新创建成正常条目。

输出 JSON 结构为 `{"encrypted": false, "folders": [...], "items": [...]}`，文件夹按名称统一并重新映射 `folderId`，条目 id 冲突时自动重新生成。

## 匹配规则与边界

- **URI 归一化**用于匹配：忽略协议、`www.`、路径、默认端口，只比较主机；用于「是否同一站点」的判断。
- **内容相等**比匹配更严格：保留协议、`www.` 和路径（仅统一大小写/默认端口/尾部斜杠），避免把 `example.com/a` 与 `example.com/b` 当成同一条而误删。
- 修改了用户名或名称的登录项，在 JSON 中仍可通过 id 匹配；CSV 没有 id，会表现为「删除 + 新增」，这是格式限制。
- 同名同用户名、但 URI 完全不相交的两个登录项会被视为不同条目（更安全）。
- 银行卡按「名称 + 卡号后四位」、身份按「名称 + 邮箱/姓名」分组。
- 无法唯一确定对应关系时宁可报告「无法确定」，也不猜测。

## 安全须知

- 导出的 JSON/CSV 及 `decrypt` 的输出都是**明文密码库**。使用后及时删除，不要提交到 Git、网盘或聊天工具。
- 报告默认脱敏密码、TOTP、备注；但条目名称、用户名、URI 仍会出现在报告中，请同样妥善保管。
- `--show-secrets` 会在报告/JSON 中输出明文敏感值，只在必要时使用。
- 本工具不会上传任何数据，全部在本地处理；但请自行确认运行环境可信。
- 合并/去重结果会生成新文件，不修改输入文件；写文件前会拒绝覆盖已存在文件（除非 `--force`）和覆盖输入文件。
- 合并结果、`decrypt` 输出和报告一律以 `0600` 权限创建；`--report` 指向输入文件或输出文件时会被拒绝（避免把密码库覆盖成报告）。
- 漏洞报告流程见 [SECURITY.md](SECURITY.md)。

## 退出码

| 退出码 | 含义 |
| --- | --- |
| `0` | 成功（`diff` 默认即使有差异也返回 0） |
| `1` | 参数、格式、解密或读写错误 |
| `2` | `diff --fail-on-diff` 检测到差异；或命令行用法错误 |

## 开发

```bash
pip install -e ".[dev]"
pytest
```

代码结构：

```
src/vwt/
  model.py     条目归一化、身份/内容指纹、聚类
  crypto.py    Bitwarden EncString / KDF / HKDF 解密
  csvio.py     CSV 读写与有损检查
  vault.py     加载、校验、导出结构
  dedupe.py    库内去重
  diff.py      跨库匹配与字段对比
  merging.py   两个条目的字段级合并
  sync.py      两库合并
  report.py    Markdown 报告与脱敏
  cli.py       命令行
```

测试覆盖去重、匹配、合并、CSV、加密格式（PBKDF2/Argon2id）和 CLI 行为；加密测试使用自行构造的 Bitwarden 兼容测试向量，不包含任何真实凭据。

## 示例数据

`examples/demo-*.json` 全部为虚构数据（`demo-` 前缀密码、`example.com` 域名），用于演示：

```bash
bash examples/run-demo.sh
```

## License

MIT
