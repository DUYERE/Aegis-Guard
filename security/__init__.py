"""安全模块：Prompt 扫描流水线、规则引擎、风险评定、认证与授权。

子包结构：
- detectors/    : 8 种 Prompt 安全检测器（继承 BaseDetector）
- matchers/     : 规则匹配器（Aho-Corasick 多模式 + 正则单条 + 统一分发器）
- rules/        : YAML 规则文件（按检测器归类）
- ops/          : 运营辅助（导出/趋势/Webhook/限流），与检测核心解耦

根目录核心文件：
- pipeline.py           : 扫描流水线编排
- prompt_scanner.py     : 多检测器聚合扫描
- rule_engine.py        : 规则引擎
- rule_repository.py    : YAML 规则仓库（加载/保存/校验）
- llm_judge.py          : LLM 二次裁判
- rule_risk_scorer.py   : 规则风险评分（聚合检测器结果）
- risk_engine.py        : 风险引擎（合并规则与 LLM，最终风险权威）
- policy_engine.py      : 策略引擎（ALLOW/REVIEW/BLOCK）
- thresholds.py         : 阈值统一来源
- output_guardrail.py   : 输出护栏
- pii.py                : PII 脱敏共享模块（rag/输出链路统一）
- homoglyph/normalizer/sanitizer : 文本归一化
- api_key.py            : API Key 认证
- user_auth.py          : 用户认证（JWT + bcrypt）
- password_policy.py    : 密码策略
"""
