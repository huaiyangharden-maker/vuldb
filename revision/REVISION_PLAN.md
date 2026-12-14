# VulDS 审稿意见响应与修稿执行方案（v1.0）

> 目标：把当前 Weak Reject / Major Revision 的稿件修到 CCF-B 以上可接受、并对 FSE/ICSE/USENIX Sec 级别审稿可自洽的水平。
> 原则：**不新增无法复现的数字，不把"模型核验"写成"人工真值"，不把 9,307/9,431 冒充 canonical。** 所有新数字必须由 `revision/` 下脚本从冻结产物重算得到。

---

## 0. 一页结论

审稿人的 11 条 + 3 条校准，本质是三类问题，处置方式完全不同：

| 类别 | 条目 | 性质 | 处置 | 风险 |
|---|---|---|---|---|
| A. 计数/口径不一致 | R1 图注 45,492、R2 三个版本混用、R4 切分矛盾、R5 同源剔除、R9 去重方向 | 稿件内部可闭合 | 改口径 + 重算 + 加表 | 低 |
| B. 统计与披露不足 | R3 表 10 缺列、R6 平凡基线、R7 管线黑盒、R11 引用/仓库/威胁 | 需补写与重算 | 补披露附录、补基线、补引用、加 Threats | 低–中 |
| C. 证据缺口 | R8 人工金标准、传播噪声、指标未定义 | 需新证据 | 定义指标 + 报总体率 + 发布人工标注包（结果需你方标注后填入） | 中–高 |

**一句话策略**：A 类全部在稿内修死；B 类用已有冻结产物重算并公开发布脚本；C 类不造假，改成"边界声明 + 可执行标注包 + 明确列为下一版交付"，并在回复信中主动认领。

---

## 1. 核查基线：哪些已经修了，哪些没修

逐条对照当前 [VulDS_en.tex](file:///d:/my_datavul/VulDS-Overleaf-Final/VulDS_en.tex)（不是上传的 PDF，PDF 早于 tex）：

**已经修好、不需要再动**
- R1 图 1 数字：`figures/vulds_overview_refined.png` 面板 C 已是 **44,275 detection rows**，与图注一致；正文也不再出现 45,492。→ 只需在回复信中说明"已重建图件"。
- R2 的一半：`sec:language`（L293）已明确区分 audit snapshot 9,431 / Full 9,307 / Extended 9,031；Table `tab:propsens`、`tab:propmetric`、`tab:layercurve` 的 caption 都已写"earlier Full build, auxiliary protocol"。→ 剩下的问题是**措辞仍把 9,307 当默认实验床**，且没有"为什么必须用 9,307"的一句话交代。
- R3 的一半：`tab:propsens` 已无两条完全相同行，但仍有 **Bidirectional 与 Two-hop(default) 语义重复**，且**只有 Added candidates 一列，没有任何性能列**。
- R11 的一半：Table `tab:related` 已有 `\cmark/\xmark` 定义，但缺"以公开发布为准 + 我方 2026-04 复核"的脚注。

**仍未修（本次执行对象）**
- R3：表 10 缺 AUC/ΔAUC；重复行未删。
- R4：L258 "They are stratified by language and CWE into 14,319/2,084/4,135" 与 4.6 节 commit-atomic 时间切分**直接冲突**。
- R5：L393 声称 "Excluding every shared-origin pair"，但 VulDS 仍报 0.587（= 未剔除任何对），且未剔除 (VulDS, VulDS-CCPP)。
- R6：全篇没有任何平凡基线；附录 F1 矩阵里 VulDS 自测 .629 与全正预测 .628 无法区分，审稿人一定会打。
- R7：模型只写"LLM"；无模型名/版本/温度/自一致票数/提示词；Joern、tree-sitter 无引用、无版本。
- R8：strict/loose 在 L521 首次出现、L549 又说"见 7.3 节"，但 7.3 节从未定义；只报 sensitivity 0.895，不报 specificity；LM 复核只报一致率不报 κ；零人工。
- R9：Table `tab:dedup` 只审计"外部训练 → 任何评测"，没有反向"VulDS 训练 → 外部 test"。
- R10：2026 单年占 17,822 行、TitanVul 迁移 AUC 0.333–0.463 均无解释；滚动折 2024 的 train+test=15,851 > 2025 的 train=14,978 无解释。
- R11：CodeBERTa/PLBART/CodeT5/Joern/tree-sitter 无引用；数据可用性只有一句"anonymous review repository"，无地址、无结构、无校验和；无 Threats to Validity 章节。
- 校准项：三处 seed 叙述（0.007 vs 表 12 的 −0.0106）需要一句话把"五模型均值带"和"单模型带"分开。

---

## 2. 逐条响应设计（审稿人视角的可反驳性检查）

### R1 图注 45,492 vs 面板 44,275
- 立场：图件已重建，属排版期遗留。
- 改动：无需改文；在回复信给出"图件 SHA256 + 重建脚本 + 三个口径对照"。
- 验收：图、图注、正文、表 3 四处的 44,275/20,538/21,533 完全一致（脚本校验）。

### R2 三套数字混用
- 立场：**承认三代产物并存，但把每一代的角色写死**，并解释为什么消融必须用 9,307（Full 才能让 unresolved 参与累计消融，否则"加入 unresolved 层"这一步无定义）。
- 改动：
  1. §5.1 增加一张 3 行"build registry"小表：`Extended (canonical)` / `Full (ablation-only)` / `Audit snapshot (descriptive-only)`，列：positives、rows、test rows、允许用途、禁止用途。
  2. 所有出现 9,307 的段落统一前缀 "Full ablation build (9,307 test rows)"，不再出现裸 "test set"。
  3. 摘要/引言只出现 canonical 三个数（21,533 / 20,538 / 44,275）。
- 验收：全文 grep `9,307|9,431|9,031`，每处都带 build 名。

### R3 表 10 缺性能列 + 重复行
- 立场：补齐；用冻结的 `prop_sensitivity.json` 重算，不新增训练。
- 数据（已重算）：AUC 与 ΔAUC（相对默认两跳）
  | 配置 | CodeBERTa AUC | Δ | GC-BERT AUC | Δ |
  |---|---|---|---|---|
  | No propagation | .6336 | −.0004 | .6288 | −.0112 |
  | Caller-only | .6213 | −.0119 | .6317 | −.0083 |
  | Callee-only | .6288 | −.0044 | .6331 | −.0069 |
  | One-hop | .6221 | −.0111 | .6300 | −.0100 |
  | Two-hop (default) | .6332 | 0 | .6400 | 0 |
- 改动：删掉 "Bidirectional" 行；加 AUC、ΔAUC 两列；表注补 canonical 9,031 的默认配置 AUC（CodeBERTa .6360/.6357，GC-BERT .6308/.6430，来自 `prop_multimetric.json` 的 `ext_test`）。
- 验收：表中每个数都能在 `revision/out/prop_table.json` 找到出处。

### R4 切分矛盾
- 立场：切分是 **commit-atomic 时间切分**，没有按语言/CWE 分层；"stratified by language and CWE" 是笔误。
- 改动：L258 改为 "They are partitioned by fix-commit time into …"；并在 §4.6 增加一句 "No language- or CWE-stratified sampling is applied; language/CWE composition is reported post hoc in §5.2."
- 验收：全文不再出现 "stratified into 14,319…"；`stratified` 仅出现在"证据分层（tier）"语境。

### R5 同源剔除
- 立场：审稿人算得对。VulDS 的 0.587 确实没剔除 (VulDS, VulDS-CCPP)。
- 已重算（documented 口径，6 个有向对）：VulDS **.579**、VulDS-CCPP **.557**、Big-Vul **.547**、Reveal **.538**、Devign **.535**、PrimeVul **.525**、ICVul **.519**、TitanVul **.455**。**排序不变，VulDS 仍第一，且领先扩大**。
- 敏感性：自动化规则"精确重复占较小训练集 ≥5%"剔除 20 个有向对后，VulDS **.579**、Devign .540、BigVul .531、PrimeVul .530、Reveal .520、CCPP .544、ICVul .518、Titan .467——VulDS 仍第一；把阈值降到 1% 会出现 TitanVul 无干净目标、矩阵退化，故 5% 是可用上限（这一点本身写进附录，说明我们不是挑规则）。
- 改动：改写 L393；新增附录表 `tab:cleanmeans`（8 行 × {self, all-pair mean, clean mean, #targets}）；表 4 caption 加灰格说明。
- 验收：正文 4 个均值与附录表一致，且明示"剔除后各源保留目标数不同"。

### R6 平凡基线
- 立场：在 46% 正例率下 F1 本来就不可用；我们用**阈值无关指标 + macro-F1 + 低 FPR 工作点**回应，而不是辩解。
- 已重算（VulDS 自测，5 模型均值）：AUC .627、PR-AUC **.585**（正例率 .458）、TPR@5%FPR **.134**、TPR@10%FPR **.221**、F1@0.5 .492、**macro-F1 .581**、MCC **.184**；全正预测：F1 .628、macro-F1 **.314**、MCC **0**。
- 改动：① 附录 F1 矩阵加末行 "All-positive baseline"（8 个目标各自的 2p/(1+p)，已算好：BigV .071、Dev .628、Rev .173、Prim .056、VulDS .628、V-CPP .621、Titan .619、ICVul .502）；② 新增 `tab:operating`（VulDS/CCPP 两个目标的工作点指标）；③ 正文加一段"F1 is prevalence-dominated; we therefore do not use F1 to claim discrimination"。
- 验收：读者能在同一页看到 .629 与 .628 的对照及解释；不再出现"F1 与 Devign 相当"这类会被抓的表述（或明确标注"仅说明负例构造相似"）。

### R7 管线黑盒
- 立场：全部披露到可复现。
- 改动：新增附录 `sec:llmconfig`：模型 `deepseek-v4-flash`（标注/上下文）与 `deepseek-v4-pro`（盲化复核），自一致 N=3、至少 2 票、最多 8 轮根因追问、置信阈值 0.66、温度与 top-p（若配置未记录则写"provider 默认，调用日志在 artifact"）；给出去标签化后的**完整提示词模板**（分类、根因、传播核验三段）；Joern 与 tree-sitter 的版本/调用方式；显式声明"两个复核模型同属一个家族，独立性只体现在不同实例 + 盲化对抗提示"。
- 验收：附录能给第三方复现一次 100 条标注。

### R8 人工金标准 / 传播噪声 / 指标未定义
- 立场：**不声称人工真值**；把"模型一致性"与"人工真值"彻底分开；补定义与总体率。
- 改动：
  1. §7.3 首次出现处给出三态定义（related / plausible / unrelated，逐字对应 `verify_propagation.py` 的 rubric），并明确 strict=related/n、loose=(related+plausible)/n。
  2. 补总体率：strict **.313 [.268,.361]**、loose **.565 [.515,.614]**（n=384），并给 hop/方向分层（已有）。
  3. 补 Joern 参考的**特异度 .429**（n=42 负例，Wilson CI）与 **PABAK .73 / κ .2225**；补 LM 复核 **κ .216 [.138,.292]**（一致率 73.4%），说明 κ 低是患病率效应 + 对抗式判定，不掩盖。
  4. Threats 里写死："No human gold standard is included; all agreement figures are model-based."
  5. 交付 `artifact/human_audit/`：分层 400 例盲化标注包（strong 200 / anchor 100 / propagated 60 / unresolved 40）、双人标注表、Codebook、`analyze_human_audit.py`（κ、PABAK、分层 precision + Wilson CI、分歧 adjudication）。**标注完成后一条命令生成可插入论文的表**。
- 验收：审稿人能明确看到"哪些结论有真值支撑、哪些没有"；不会再有"把模型复核当人工"的指控。

### R9 去重方向不对称
- 立场：不对称是**设计约束**，不是疏漏；并给出双向实测。
- 已重算（精确重复，双向）：VulDS-CCPP 训练 100% 落在 VulDS 训练内；Big-Vul↔PrimeVul 训练共享 **69,928** 条（占 Big-Vul 47.0%、PrimeVul 39.6%）；PrimeVul↔Reveal **1,237**；TitanVul↔ICVul **1,873**（占 ICVul 30.7%）；VulDS 训练→外部测试：PrimeVul test 仅 **2** 条、其余 0–13 条。
- 改动：Table 7 改为三列（训练→评测 / 评测→训练 / 说明），加一段"外部发布的 test 我们不修改，只报告重叠并做敏感性分析"；把 69,928 这组数写进 §7.1 支撑同源判断。
- 验收：每个"0"都有方向和口径。

### R10 2026 偏斜与低 AUC
- 改动（全部有据）：
  1. 漏斗：42,142 个 NVD CVE → 因无可提取函数丢弃 16,045、时间窗 2,350、无补丁元数据 587、纯测试改动 96、过大 1,146、去噪 280、时间旅行 370、LLM 判非安全 1,989/不可判 21/低置信 18 → 21,766 原始候选 → 去重 13 → 21,753 → 上下文复核删 220 → 21,533 库。**明确"各检查可重叠，故不是划分"**。
  2. 2026 占比：解释为"快照 + 补丁可得性"造成的存活偏差（16,045 条无函数主要来自早期 CVE），并用滚动折 2024/2025/2026 的 0.627/0.622/0.624 证明结论不依赖 2026。
  3. 滚动折不嵌套：实测 2025 折训练含 4,240 条不在 2024 折 train∪test 的行，且 2024 折有 5,113 条不在 2025 折训练中（仅 22 条因进入 2025 test）。→ 写成"每折独立重建负样本配对与 guard，折间不嵌套"，**不要**用"重新 guard 导致"这种未经验证的解释。
  4. TitanVul/ICVul 低 AUC：给诊断表（正例率 .448/.335、负例来源、语言构成），说明低迁移来自标签制度与负例构造差异，而非 VulDS 的度量问题。
- 验收：三个"异常"各自有可复现证据链。

### R11 引用 / 仓库 / 威胁
- 改动：`main.bbl` 补 CodeBERTa、PLBART、CodeT5、Joern、tree-sitter 五条；新增 `\section{Threats to Validity}`（构念/内部/外部/结论四段，逐段绑定本文证据）；Data availability 改成"匿名仓库 + 目录结构 + SHA256 清单 + 一键复现命令"，URL 用显式占位宏 `\artifacturl{}`，编译后是红色可见占位，**不允许静默提交**。
- 验收：编译无 undefined citation；占位宏在 PDF 中显眼。

### 校准项（seed 叙述）
- 已重算：VulDS 五模型均值 seed42 **.6268**、s43 **.6199**、s44 **.6223**（极差 .0069）；单模型最大漂移 **.0135**（CodeBERT .6383→.6251）。
- 改动：把"within 0.007"限定为**五模型均值带**，另写"single-model band ±0.014"，并把表 12 的 −.0106 归入后者。
- 验收：两处数字不再互相矛盾。

---

## 3. 执行阶段与产出物

| 阶段 | 动作 | 产出 |
|---|---|---|
| P0 审计（已完成） | 复现矩阵、同源、工作点、重复、折叠 | `revision/out/*.json`、4 个脚本 |
| P1 重算（已完成） | 表 10 AUC、clean means、平凡基线、TPR@5%、漏斗、折叠 | 同上 |
| P2 正文改造 | 上表 R2–R11 的逐段落点 | `VulDS_en.tex` 修改 |
| P3 图表 | 表 10 重建；新增 cleanmeans / operating / funnel / build-registry 表；Fig1 不动 | tex 表环境 |
| P4 新增章节 | Threats、LLM 披露附录、Data availability | tex + `artifact/` |
| P5 校验 | 编译 + 数字-表格-正文三方比对脚本 | `revision/check_consistency.py` 报告 |
| P6 回复信 | 逐条 point-by-point，含"我们不同意的地方" | `revision/REBUTTAL.md` |

---

## 4. 自检：本方案的漏洞与补丁

1. **只剔 (VulDS, VulDS-CCPP) 仍不满足 "every shared-origin pair"** → 补 (PrimeVul, BigVul)、(PrimeVul, Reveal)，并用 69,928/1,237 条精确重复作为证据；再给 5% 自动规则做敏感性。
2. **剔除后各源保留目标数不同，均值不可直接横比** → 表中显式给 #targets，并只主张"排序不变"，不主张"差距精确值"。
3. **表 10 只补 9,307 的 AUC 仍会被追问** → 同表注给 canonical 9,031 的默认配置 AUC（.6360/.6357、.6308/.6430）。
4. **平凡基线与 F1 并列会自曝其短** → 必须同时给 macro-F1（.581 vs .314）、MCC（.184 vs 0）、PR-AUC（.585 vs .458）与 TPR@5%FPR（.134 vs .05），把"F1 不可用"变成方法论点而不是缺陷。
5. **人工金标准无法在本轮凭空产生** → 不写"human-verified"；改为边界声明 + 标注包 + 回复信主动列为下一版交付；否则一旦被查是学术诚信问题。
6. **匿名仓库不能编造 URL** → 用占位宏 + artifact 包 + 上传指引；宁可显眼占位，不可假链接。
7. **滚动折不嵌套** → 原以为可用"重新 guard"解释，实测不成立（仅 22/5,113 进入下一折 test）；改述为"独立重建负样本配对"。
8. **摘要仍写 0.587/0.627 而正文改口径** → 摘要保留 all-pair 值但加 "(all-pair mean; .579 after same-origin exclusion)"，避免摘要与正文打架。
9. **新增内容会超页** → FSE 双栏 12 页上限；对策：把 clean-means/operating/funnel 三张表放附录，正文只留结论句；Threats 控制在 0.35 页。
10. **"45,492" 若在 PDF 里仍存在** → 提交前用 `pdftotext` 全文搜索旧数字（45,492、9,431 误用、1,934），本方案把它列为 P5 硬门禁。

---

## 5. 不做的事（边界）

- 不重训 40×8 全矩阵（成本不可控，且现有冻结概率足以支撑所有新增指标）。
- 不伪造人工标注、不把跨家族模型复核包装成人工。
- 不把 TitanVul 的低迁移解释成"对手数据集有问题"——只陈述标签制度与负例构造差异。
- 不改动已发表数据集的 test 划分（只在本文口径内清洗并报告）。

---

## 6. 验收清单（提交前逐项打勾）

1. 全文只出现一套 canonical 数字（21,533 / 20,538 / 44,275 / 9,031）。
2. 每处 9,307 / 9,431 都带 build 名与用途。
3. 表 10 无重复行、有 AUC 与 ΔAUC、有 canonical 表注。
4. 同源剔除后 8 个 clean mean 与附录表逐位一致。
5. F1 矩阵有全正基线行；正文有 macro-F1/MCC/PR-AUC/TPR@5% 对照。
6. strict/loose 有定义、有总体率与 CI。
7. Joern 参考报特异度与 κ；LM 复核报 κ。
8. 漏斗表各项之和与 21,766/21,753/21,533 自洽（并注明检查可重叠）。
9. 滚动折不嵌套有 4,240/5,113/22 三个数支撑。
10. 五个缺失引用全部补齐，编译无 undefined。
11. Threats to Validity 四段齐全，且每段指向本文证据。
12. `pdftotext` 搜索 45,492 / 1,934 / "stratified by language" 均为 0 命中；匿名仓库占位已替换为真实链接。

---

## 7. 执行记录（本轮已完成）

**稿件**：修改 [VulDS_en.tex](file:///d:/my_datavul/VulDS-Overleaf-Final/VulDS_en.tex) 20 余处，新增 3 张表（`tab:cleanmeans`、`tab:operating`、`tab:overlap`），新增 `Threats to Validity` 章节与附录 C.1 披露小节，补 5 条参考文献，重写 Data availability。编译通过：16 页（正文含参考 14 页，附录 2 页），无 overfull box、无 undefined citation。

**门禁**：`revision/check_consistency.py` 通过（56 labels / 27 refs / 37 bib keys），当前仍允许的唯一占位是 `ARTIFACT-URL-TO-FILL`。

**执行中新发现并修正的问题（原方案未覆盖）**：
1. **Δ 符号约定冲突**：表 10 的 Δ 定义为"相对默认臂"，而 propmetric 的 Δ 是"On−Off"。初稿把 no-prop 的 Δ 写成 −0.0004，实为 +0.0004；已统一并在表注写明。
2. **"重新 guard"解释被实证否证**：原假设 2024 折少掉的 873 行是被 2025 test 重新 guard 掉，实测只有 22 行进入 2025 test。已改为"每折独立重建负样本配对"，并给出 10,738/4,240/5,113/22 四个数。
3. **人工标注包改抽样框**：canonical benchmark 行不含 tier 字段，按 tier 分层需回读 660 MB 构建、反而引入版本混用。改为 250 正 / 150 负的盲化抽样（seed 2026），并用传播层 384 例的全量模型复核补足 tier 视角。
4. **又一处旧数**：配置表里 VulDS-CCPP test 仍写 1,934（实际 1,863），已改；门禁已把 1,934 列为禁用串。
5. **5% 规则的边界**：1% 阈值下 TitanVul 无干净目标、矩阵退化；已在正文写明"以 5% 为上限"，避免被质疑挑规则。
6. **表 8 与旧文"VulDS 训练重叠 PrimeVul test 975 条"看似矛盾**：那是 guard 之前的数，已在新句加 "After the guard"，两者并存不冲突。

**仍未闭环（需你方动作）**：
- 匿名仓库：`artifact/` 已就绪（README、REPRODUCE、SHA256SUMS、human_audit 包），需上传 anon.4open.science 后替换 `ARTIFACT-URL-TO-FILL`。
- 人工标注：400 例标注需两位标注者各约 3–4 小时；填完后 `python artifact/human_audit/analyze_human_audit.py` 直接产出可插入 7.3 节的表。
- 可选加强：用非 DeepSeek 家族模型做一次复核（脚本可复用 `ai_review.py`，需 API 预算），可把"同家族"威胁再降一档。

**交付物**：`revision/REVISION_PLAN.md`、`revision/REBUTTAL.md`、`revision/check_consistency.py`、`revision/audit_*.py`、`revision/out/*.json`、`artifact/`（含 `human_audit/` 与 `audit/`）。
