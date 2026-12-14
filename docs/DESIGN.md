# rotary — 设计说明

## 判定边界

- Rotation plan is ordered by an explicit risk score; the order is reproducible.
- A SHA-256 hash chain over the plan makes the output auditable as a single artifact.
- 'Active but expired' is separated from merely overdue because its blast radius differs.

## 证据模型

每条 Finding 固定字段：source、line、rule、title、severity、why、evidence。
evidence 是原始输入行的截断副本（≤200 字符），保证结论可回到输入复核。

## 一致性契约

`render_text` 与 `render_json` 只消费同一个 `Report` 对象；规则选择、排序、严重度过滤
全部在 `audit()` 内完成。禁止在格式化函数里二次筛选。

## 静默可见

零 finding 时必须写一条 note，明确"未命中不等于安全"。输入解析失败写 errors，不静默跳过。
