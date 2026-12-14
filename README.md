# VulDS

VulDS 是一个七语言、证据可追溯的漏洞数据集，配一套带审计的评测边界。本仓库只包含稿件、审计脚本与构建代码；大数据文件不在此仓库内。

## 目录

```
VulDS-Overleaf-Final/   英文稿（pdflatex）：VulDS_en.tex、figures/、main.bbl、VulDS_en.pdf
VulDS_中文版.tex        中文稿（xelatex），与根目录 figures/ 和 main.bbl 配合编译
figures/                中文稿使用的图件
artifact/               审计脚本、复现说明、校验和
vulds/                  构建管线：采集、去噪、弱标注、传播、守卫
dataset_code/           数据集构建相关代码
experiment_code/        训练与评测代码
baseline/               五个代码模型的冻结评测结果
experiment_results/     传播敏感性、多指标、跨集审计的冻结结果
output/                 标注复核、传播核验、近重复审计的冻结报告
```

## 编译

英文稿

```
cd VulDS-Overleaf-Final
pdflatex VulDS_en.tex
pdflatex VulDS_en.tex
```

中文稿

```
xelatex VulDS_中文版.tex
xelatex VulDS_中文版.tex
```

## 复算

```
python artifact/audit/check_consistency.py   # 全文数字与口径一致性校验
python artifact/audit/audit_matrix.py        # 5 模型 8 数据集 AUC 矩阵与迁移差距
python artifact/audit/audit_same_origin.py   # 同源剔除后的跨目标均值
python artifact/audit/audit_overlap.py       # 训练集精确重复审计
python artifact/audit/audit_ops.py           # 低假阳率操作点
python artifact/audit/audit_prop.py          # 传播开关与敏感性
python artifact/audit/audit_build.py         # 构建漏斗计数
```

## 未包含的内容

- 冻结数据集 `vulds_dataset_repaired.json` 约 633 MB，超出普通仓库上限，需要单独托管或使用 Git LFS。
- 人工标注包不在本仓库内，相关验证暂缓。
