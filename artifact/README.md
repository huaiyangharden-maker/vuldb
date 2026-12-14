# VulDS artifact

Anonymous review artifact. It contains the frozen dataset reference, the
construction pipeline, the evaluation code, the audit scripts that regenerate
every number in the paper, and the human-audit package.

## Layout

```
dataset/        frozen JSONL, dataset card, tier and view definitions
pipeline/       collection, denoising, labeling, propagation, guard; prompts and env
eval/           training, scoring, frozen-threshold protocol
audit/          matrix_audit.py, audit_ops.py, audit_overlap.py, audit_same_origin.py
REPRODUCE.md    commands that regenerate each table
SHA256SUMS      checksums of the frozen dataset and every result file
```

The code for `dataset/`, `pipeline/`, and `eval/` lives at the repository root in
`dataset_code/`, `vulds/`, and `experiment_code/`. The frozen 633 MB dataset is
hosted separately because it exceeds the repository limit.

## Versions

The evaluation results were produced with the environment recorded in
`pipeline/env/`. The dataset build used Python 3.11, `transformers` 4.44,
`torch` 2.4 (CUDA 12.1), `scikit-learn` 1.4, and `scipy` 1.11. Static call
edges come from Joern code property graphs; function boundaries come from
`tree-sitter`. Model identifiers and sampling settings for labeling and review
are listed in the paper's appendix and in `pipeline/prompts/`.

## Reproducing the paper tables

`REPRODUCE.md` lists one command per table. The scripts read frozen result files
only; no GPU is needed to regenerate the cross-dataset, same-origin,
operating-point, or propagation tables.

## Human audit

Not part of this package. The paper states that no human gold standard is included.
