# rotary


[![ci](https://github.com/xuange-hu/rotary/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/xuange-hu/rotary/actions/workflows/ci.yml) [![v1](https://img.shields.io/badge/tag-v1-blue)](https://github.com/xuange-hu/rotary/releases/tag/v1)

Credential rotation proof engine。零依赖 Python 3.10+，text/json 双出口共用同一份 Report，任何结论都带证据行。

## 为什么存在

Rotation plan is ordered by an explicit risk score; the order is reproducible. / A SHA-256 hash chain over the plan makes the output auditable as a single artifact.

## 三步跑通

```bash
cd rotary
python -m pip install "rotary @ git+https://github.com/xuange-hu/rotary@v1"
python -m rotary --inventory config/example.json
python -m rotary --inventory config/example.json --format json
python -m rotary --inventory config/example.json --fail-on high
```

第一条命令输出：

```text
rotary report
  credentials : 2
  findings    : 5
  plan        : db-prod, ci-token
  proof       : 0f65307566415b0b88f3f2698a8483c9e90e20c577d9481961cf1bd324a6f47b
  [critical] RT006 example.json:4 active but expired
             evidence: id=db-prod active=true age=723d
  [critical] RT005 example.json:5 never rotated
             evidence: id=ci-token no rotation record
  [high    ] RT001 example.json:4 overdue rotation
             evidence: id=db-prod age=723d max=90d
  [high    ] RT002 example.json:4 shared credential
             evidence: id=db-prod shared=true principals=None
  [medium  ] RT003 example.json:5 owner missing
             evidence: id=ci-token owner missing
  note: proof chain covers plan order only, not the live secret store
```

## 输出

- text：人读报告，含每条 finding 的证据行与 note。
- json：机器消费，字段与 text 来自同一对象；`--fail-on` 控制 findings 退出码；解析或 I/O 错误固定退出 2。
- 零命中时强制输出 note："未命中不等于安全"。

## 设计要点

- Rotation plan is ordered by an explicit risk score; the order is reproducible.
- A SHA-256 hash chain over the plan makes the output auditable as a single artifact.
- 'Active but expired' is separated from merely overdue because its blast radius differs.

## 许可

MIT
