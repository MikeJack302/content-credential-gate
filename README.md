# Content Credential Gate：科研媒体来源凭证门禁

[English](README_EN.md) | 简体中文

[![CI](https://github.com/MikeJack302/content-credential-gate/actions/workflows/ci.yml/badge.svg)](https://github.com/MikeJack302/content-credential-gate/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB.svg)](https://www.python.org/)

给论文插图、实验照片、合成图和 AI 生成媒体加一道可审计的发布门禁。它读取官方 `c2patool` 产生的 JSON 验证报告，检查实验室自己的签名、AI 来源声明、素材链和发布策略，并能发现前后版本间的高风险凭证漂移。

> 本工具**不执行密码学验证**，也不替代 C2PA SDK。请先用官方 `c2patool` 验证文件；本工具只对其报告执行组织策略检查。crJSON 是派生报告，本身也不能独立验证。

## 为什么科研团队会需要它

- 论文图片经过多轮编辑后，确认来源链和签名验证仍然完整。
- AI 生成或 AI 合成图片发布前，强制检查 `digitalSourceType` 声明。
- 对期刊投稿图、实验室官网素材和数据集预览图使用同一份机器可读策略。
- 保存语义快照，发现签发者、动作历史、ingredients、assertions 或硬绑定发生变化。
- 在 CI 中以稳定退出码阻止不合规媒体进入 release。

## 工作方式

```text
科研媒体文件 -> 官方 c2patool 验证 -> JSON 报告 -> 本工具策略审计 -> PASS / FAIL
                                                   |
                                                   +-> 语义快照 -> 后续版本漂移检查
```

## 快速开始

要求 Python 3.10+，运行时仅使用标准库。

```powershell
git clone https://github.com/MikeJack302/content-credential-gate.git
cd content-credential-gate
python -m pip install .

# 1. 先由官方工具验证媒体并输出报告
c2patool figure-3.png | Out-File -Encoding utf8 report.json

# 2. 用实验室策略执行发布审计
credential-gate audit report.json --policy examples/policy.json

# 3. 保存已批准版本的语义快照
credential-gate snapshot report.json -o snapshot.json

# 4. 新版本发布前检查凭证漂移
credential-gate diff snapshot.json report-next.json
```

仓库内置可直接运行的示例：

```powershell
credential-gate audit examples/report_good.json --policy examples/policy.json
credential-gate audit examples/report_bad.json --policy examples/policy.json
```

不安装也可以运行：

```powershell
$env:PYTHONPATH = "src"
python -m content_credential_gate audit examples/report_good.json --policy examples/policy.json
```

WSL2 / Linux：

```bash
PYTHONPATH=src python3 -m content_credential_gate audit \
  examples/report_good.json --policy examples/policy.json
```

## 可检查的策略

示例策略位于 [`examples/policy.json`](examples/policy.json)，支持：

| 规则 | 用途 |
|---|---|
| `require_valid_state` | 要求官方工具返回 `Valid` |
| `require_no_validation_failures` | 拒绝活动 manifest 和 ingredient 的任何 failure |
| `require_signature_validation` | 要求 `claimSignature.validated` |
| `require_timestamp_validation` | 要求已验证时间戳 |
| `require_trusted_signer` | 要求官方信任配置确认签发者 |
| `require_hard_binding` | 要求 data/BMFF/boxes 等硬绑定验证成功 |
| `require_initial_action` | 首个动作必须为允许的 `c2pa.created` / `c2pa.opened` |
| `require_ai_disclosure` | 强制声明 AI 生成或 AI 合成来源类型 |
| `allowed_*` | 限制格式、算法、签发者、生成器和 AI 来源类型 |
| `required_assertions` | 要求实验编号等自定义 assertion |
| `forbid_redactions` | 禁止发布前隐藏凭证条目 |
| `max_ingredients` | 限制素材数量 |
| `require_known_ingredient_provenance` | 要求每项素材带可追溯 manifest |

空的 allowlist 表示“不限制”。`allowed_claim_generators`、签发者等允许精确匹配或前缀匹配。

## 漂移检测

`snapshot` 不保存整个凭证，只保留与发布审批有关的语义字段。`diff` 会将以下变化视为错误并返回退出码 2：

- 已验证硬绑定消失；
- AI 来源声明被移除；
- 新增 C2PA validation failure；
- 新增 redaction。

签发者、生成器、动作历史、ingredients、assertions 或媒体格式变化会报告为 warning，方便人工复核，但不会单独阻止发布。

## 退出码

| 代码 | 含义 |
|---:|---|
| `0` | 审计通过，或没有 breaking drift |
| `2` | 策略失败，或检测到 breaking drift |
| `3` | JSON 文件缺失、损坏或结构不受支持 |

使用 `--format json` 可把审计结果交给 CI、实验室信息系统或归档脚本。

## 安全边界

- 报告必须来自你信任的、刚刚执行过的官方 C2PA 验证流程。
- “字段存在”不等于内容真实；本工具依赖 `validation_results` 中的成功/失败状态。
- 签发者信任取决于你给 `c2patool` 配置的 trust anchors。
- Content Credentials 说明内容来源和编辑历史，不保证科研结论正确，也不能替代原始数据、实验记录和研究诚信审查。

## 测试

```powershell
$env:PYTHONPATH = "src"
python -m unittest discover -s tests -v
```

CI 在 Windows 与 Ubuntu、Python 3.10 与 3.13 上运行。

## 规范依据

- [C2PA Technical Specification 2.4](https://spec.c2pa.org/specifications/specifications/2.4/specs/C2PA_Specification.html)
- [C2PA Implementation Guidance 2.4](https://spec.c2pa.org/specifications/specifications/2.4/guidance/Guidance.html)
- [官方 c2pa-rs / c2patool](https://github.com/contentauth/c2pa-rs)
- [c2patool 使用文档](https://github.com/contentauth/c2pa-rs/blob/main/cli/docs/usage.md)

## License

MIT
