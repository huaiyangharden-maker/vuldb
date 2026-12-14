# Response to Reviewers (draft)

We thank the reviewer for a detailed and technically accurate report. The review identified ten real defects and two presentation problems. We fixed all of them in the manuscript and, where a claim could not be supported, we either re-derived it from frozen artifacts or removed it. Below, each point lists what we changed and where. Section and table numbers refer to the revised manuscript.

**One item is not fully closed.** No human gold standard exists in this version. We do not claim one. We ship a blinded 400-item two-annotator package with an analysis script (`human_audit/`) and state the resulting scope limit in Threats to Validity. If the reviewer considers a human audit mandatory for acceptance, this is the one remaining gap, and it is a data-collection gap rather than an analysis gap.

---

## 1. Figure 1 says 45,492, the caption says 44,275

The panel was rebuilt from the frozen build; it now reads 44,275 rows, 21,533 library positives, 20,538 Extended positives, and 582 unresolved. The stale 45,492 came from an intermediate negative-pairing step that was superseded. We added a pre-submission gate (`audit/check_consistency.py`) that fails on 45,492, on 1,934, and on the phrase "stratified by language". Figure, caption, Table 3, and Section 5.1 now agree.

## 2. Three dataset versions are mixed

Correct. We kept three artifacts because they answer different questions, and we now label every mention:

- **Extended (canonical)**: 20,538 positives, 44,275 rows, 9,031 test rows. Used for all performance comparisons.
- **Full (ablation only)**: adds the 582 unresolved candidates as positives, 9,307 test rows. The cumulative ablation needs it, because the "add unresolved tier" step is undefined otherwise.
- **Audit snapshot (descriptive only)**: 9,431 test rows, used for the duplicate audit.

Section 4.5 states these roles and forbids reporting Full or snapshot numbers as Extended results. Table 11 (propagation sensitivity) and Table 12 (multi-metric ablation) carry the build name and row count in their captions. The 9,307-versus-9,031 difference is exactly the 276 unresolved test rows, which we now state.

## 3. Table 10 lacks a performance column and contains a duplicate row

Both fixed. The duplicated "Bidirectional" row was the same arm as "Two-hop (default)"; it is deleted, and the table now has five arms with AUC and ΔAUC for both models. Every restricted arm changes AUC by at most 0.012 and the sign differs across models, so no configuration gives a consistent gain. We also re-scored the two default arms on the canonical 9,031-row test set: the GraphCodeBERT gain reproduces (0.6308 → 0.6430) and CodeBERTa stays flat (0.6360 → 0.6357). That sentence is in the caption so that the auxiliary protocol cannot be mistaken for the main result.

## 4. The split is described two incompatible ways

This was a drafting error. The split is commit-atomic and temporal; no language or CWE stratification is applied. Section 5.1 now says "partitioned by fix-commit time", and Section 4.6 adds an explicit negative statement plus a pointer to the post-hoc composition analysis. We searched the manuscript for every remaining use of "stratified" and kept it only for evidence tiers.

## 5. The same-origin correction is internally inconsistent

The reviewer's arithmetic is right: 0.587 was unchanged because (VulDS, VulDS-CCPP) had not been removed. We rebuilt the correction from the frozen per-cell results and made the exclusion rule explicit and reproducible:

| Source | Self | All-pair | Clean | Targets | Rule-5% |
|---|---|---|---|---|---|
| VulDS | 0.627 | 0.587 | **0.579** | 6 | 0.579 |
| VulDS-CCPP | 0.606 | 0.563 | 0.557 | 6 | 0.544 |
| Big-Vul | 0.915 | 0.578 | 0.547 | 6 | 0.531 |
| Reveal | 0.807 | 0.571 | 0.538 | 6 | 0.520 |
| Devign | 0.683 | 0.535 | 0.535 | 7 | 0.540 |
| PrimeVul | 0.830 | 0.587 | 0.525 | 5 | 0.530 |
| ICVul | 0.602 | 0.519 | 0.519 | 7 | 0.518 |
| TitanVul | 0.568 | 0.455 | 0.455 | 7 | 0.467 |

The clean rule removes (VulDS, VulDS-CCPP), (PrimeVul, Big-Vul), and (PrimeVul, Reveal) in both directions. Each pair is backed by an exact-duplicate audit: Big-Vul and PrimeVul share 69,928 training functions (47.0% and 39.6% of the two corpora), PrimeVul and Reveal share 1,237, and VulDS-CCPP is a literal subset of VulDS. VulDS remains the best source and its lead widens. Because the rule leaves a different number of clean targets per source, we say explicitly that the table supports a ranking, not an effect size. A stricter automated rule at a 5% duplicate threshold gives 0.579 for VulDS against 0.540 for Devign; at 1% TitanVul has no clean target, so we cap the rule at 5% and say so.

## 6. F1 is not better than a trivial all-positive predictor

Correct, and we no longer imply otherwise. F1 is prevalence-dominated at a 45.8% positive rate: the all-positive predictor reaches 0.628 and the best VulDS-trained model reaches 0.629. The revised text says that F1 is not used to claim discrimination, and we add three things:

1. an all-positive baseline row in the F1 matrix (Table 15), with the per-target values 0.071 / 0.628 / 0.173 / 0.056 / 0.628 / 0.621 / 0.619 / 0.502;
2. an operating-point table (Table 17): on the VulDS test set, macro-F1 0.581 versus 0.314 for all-positive, MCC 0.184 versus 0, PR-AUC 0.585 versus 0.458 prevalence, TPR 13.4% at 5% FPR versus 5% by chance, TPR 22.1% at 10% FPR;
3. the Devign-to-VulDS inversion is now explained by the same prevalence effect rather than left as an unexplained curiosity.

We agree with the reviewer that the signal is weak. The paper's contribution is the audited boundary and the dataset, not a claim of strong detection.

## 7. The black-box pipeline

Added a disclosure subsection to the appendix with the labeling configuration and prompt templates: `deepseek-v4-flash` for labeling (three votes at temperature 0.2, majority of at least two, cache salt per vote), root-cause tracing up to eight rounds at temperature 0.2 with a 0.66 confidence stop, `deepseek-v4-pro` for the blinded review at temperature 0.0 with a 1,024-token cap. It also states what each template asks for, that no other sampling overrides are used, which 5,466 calls failed at transport level and how those candidates were retained rather than dropped, and that Joern code property graphs and tree-sitter provide call edges and function boundaries, with citations. Verbatim prompts are released in `pipeline/prompts/`. We also state that the labeling and review models belong to one family, so the review is an independent-instance check, not an independent-family check.

## 8. No human validation, propagation noise, undefined metric

Three separate fixes.

**Metric definition.** Section 7.3 now defines the three-level rubric at first use: *related* (the candidate itself contains a security-relevant operation that the patch's carried value reaches), *plausible* (the code is consistent with the link but does not establish it), *unrelated*. Strict is related/n, loose is (related+plausible)/n. Over all 384 propagated candidates the strict rate is 0.313 [0.268, 0.361] and the loose rate 0.565 [0.515, 0.614], which we had omitted; caller 0.447/0.708, callee 0.120/0.361, hop-1 0.332/0.594, hop-2 0.000/0.091 are unchanged and now sit next to the pooled rates.

**Static reference under-reported.** We now report specificity 0.429 [0.291, 0.578] on 42 negative references and Cohen's kappa 0.223 [0.118, 0.330], not just sensitivity 0.895 and PABAK 0.73. For the blinded model review we report kappa 0.216 [0.138, 0.292] against the pipeline and 0.145 [0.077, 0.211] against the static reference. Low kappa under 94% positive prevalence is exactly why raw agreement alone is insufficient, and we say that.

**Human validation.** We do not have human labels and we do not describe model agreement as one. Threats to Validity states this in the first paragraph. The release contains `human_audit/`: 400 blinded items (250 released positives, 150 negatives) sampled with a fixed seed from the canonical test split, an answer key, a codebook, and `analyze_human_audit.py`, which reports inter-annotator agreement, kappa, PABAK, and precision/recall/specificity with Wilson intervals. Two annotators can complete it in a few hours and the numbers then drop into Section 7.3 without rebuilding anything.

## 9. Deduplication is audited in one direction only

Fixed by reporting both directions and saying why they differ. Training-to-evaluation leakage is removed by the guard. Evaluation-to-training leakage cannot be removed without editing published test splits, so we measure it: after the guard, no VulDS training function matches a Big-Vul, Devign, Reveal, TitanVul, or ICVul test function exactly, and two VulDS test functions match PrimeVul test functions (at most 0.02% of any target). Before the guard, VulDS training overlapped 975 PrimeVul test functions; those rows are the ones the guard removes. Table 8 reports the training-split overlaps in both directions, including the three large external pairs. The asymmetry is now stated as a design constraint with a measured residual, not left implicit.

## 10. The 2026 skew and the anomalous AUCs are unexamined

Three additions.

**Funnel.** Section 5.1 now starts from 42,142 NVD CVE records and gives every rejection reason: 16,045 without an extractable function, 2,350 outside the window, 587 without patch metadata, 1,146 over the size limit, 370 time-travel failures, 280 formatting-only, 96 test-only, 1,989 non-security, 21 undecidable, 18 low-confidence, and 5,466 transport failures retained as states. We state that the checks are not mutually exclusive, so the counts do not partition the input; the surviving set is 21,766.

**Rolling folds.** The 2024 fold's train plus test (15,851) exceeds the 2025 fold's training set (14,978). We verified why: folds are rebuilt independently. Of the 2025 training rows, 10,738 appear in the 2024 splits and 4,240 do not; of the 2024 rows, 5,113 are absent from the 2025 training set and only 22 of them move into its test set. We also explain the 2026 size: 38% of tiered candidates carry a 2026 CVE year, and 16,045 earlier CVEs were dropped for lack of an extractable function, which is a survival property of link-based collection.

**TitanVul and ICVul.** We add the diagnosis the reviewer asked for: no source exceeds 0.522 on TitanVul or 0.561 on ICVul, positive rates are 44.8% and 33.5% against 45.8% for VulDS, and the three datasets differ in negative-sampling rule, language mix, and label provenance. We do not have a controlled ablation separating these factors, so we report the cells as measured and do not attribute the gap to label quality.

## 11. Missing references, no artifact link, no threats section

Added CodeBERTa, PLBART, CodeT5, Joern, and tree-sitter with full bibliographic entries. Added a new Threats to Validity section with construct, internal, external, and conclusion paragraphs, each tied to a measured quantity. Data availability now lists the five release directories, the checksum file, and the reproduction commands. The anonymized URL is a visible red placeholder in the source and is intentionally impossible to submit unnoticed; it will be replaced with the registered link.

---

## Items where we did not simply comply

- **We keep F1 in the appendix.** Removing it would hide the prevalence effect rather than address it; with the all-positive row next to it, the table is informative about negative construction.
- **We keep the auxiliary 9,307 protocol.** It is required for the cumulative ablation, and we bound its interpretation instead of deleting the experiment.
- **We do not claim the propagation tier is high-precision.** The pooled strict rate is 0.313, and we report it as a coverage layer.
