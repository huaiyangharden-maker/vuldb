"""2022 年补判脚本: 从旧 JSON 加载, 成功样本直接抄, 失败样本用 DeepSeek 官方 API 重判。

用法:
  python -m vulds.rejudge_2022

输出: output/stage2_cache_2022_2022/vulds_dataset_rejudged.json
"""
import os, sys, json, time, datetime
from concurrent.futures import ThreadPoolExecutor, as_completed

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from vulds.config import load_config
from vulds.llm_filter import MonoLLMFilter
from vulds.pipeline import _wait_if_peak, setup_logging


def main():
    cfg = load_config('d:/my_datavul/config.json')
    log = setup_logging(cfg)

    # 1) 切到 DeepSeek 官方 API
    cfg['opencode_api_key'] = ''  # 清空 opencode, 强制走 deepseek 通道
    cfg['deepseek_api_key'] = 'sk-475a577670a3452481270de003474fd6'
    cfg['deepseek_base_url'] = 'https://api.deepseek.com/v1'
    cfg['deepseek_model'] = 'deepseek-chat'

    # 2) 加载旧 2022 JSON
    old_path = 'd:/my_datavul/output/stage2_cache_2022_2022/vulds_dataset.json'
    with open(old_path, 'r', encoding='utf-8') as f:
        dataset = json.load(f)

    splits = dataset.get('splits', {})
    all_samples = (splits.get('train', []) + splits.get('val', [])
                   + splits.get('test', []))
    log.info("Loaded %d samples from old 2022 JSON", len(all_samples))

    # 3) 分离成功/失败
    ok_samples = [s for s in all_samples if not (s.get('llm') or {}).get('llm_error')]
    err_samples = [s for s in all_samples if (s.get('llm') or {}).get('llm_error')]
    log.info("Success (keep llm field): %d, Error (re-judge): %d",
             len(ok_samples), len(err_samples))

    if not err_samples:
        log.info("No error samples to re-judge, exiting.")
        return

    # 4) 初始化 LLM (DeepSeek 官方通道)
    llm = MonoLLMFilter(cfg)
    ok, err = llm.ping()
    if not ok:
        log.error("DeepSeek API unreachable: %s", err)
        sys.exit(1)
    log.info("DeepSeek API OK: %s @ %s", llm.analysis_model, llm.base_url)

    # 5) 并行补判失败样本
    n_workers = max(1, int(cfg.get('parallel_llm_workers', 8)))
    n_votes = llm.n_votes
    BATCH = 50
    decisions = [None] * len(err_samples)
    n_done = 0

    def _filter_one(s):
        try:
            return llm.filter(s)
        except Exception as e:
            log.warning("re-judge crashed: %s/%s: %r",
                        s.get('cve_id'), s.get('func_name'), e)
            return {"keep": True, "llm_error": True, "llm_unfiltered": True,
                    "label_corrected": False, "undecidable": None,
                    "classification": None, "root_cause": None,
                    "llm_mock": False, "consistency": None}

    log.info("Re-judging %d error samples (workers=%d, votes=%d)...",
             len(err_samples), n_workers, n_votes)

    if n_workers > 1 and len(err_samples) > 1:
        with ThreadPoolExecutor(max_workers=n_workers) as ex:
            for bs in range(0, len(err_samples), BATCH):
                be = min(bs + BATCH, len(err_samples))
                batch_futures = {ex.submit(_filter_one, s): bs + i
                                 for i, s in enumerate(err_samples[bs:be])}
                for f in as_completed(batch_futures):
                    decisions[batch_futures[f]] = f.result()
                    n_done += 1
                ur = llm.usage_report()
                log.info("re-judge: %d/%d | api=%d cache=%d hit=%.0f%% "
                         "tokens=%dk", n_done, len(err_samples),
                         ur['llm_calls'], ur['cache_hits'],
                         ur['cache_hit_rate'] * 100,
                         ur['total_tokens'] // 1000)
                _wait_if_peak(log, f"re-judge @{n_done}/{len(err_samples)}")
    else:
        for i, s in enumerate(err_samples):
            decisions[i] = _filter_one(s)
            n_done += 1
            if n_done % 50 == 0 or n_done == len(err_samples):
                ur = llm.usage_report()
                log.info("re-judge: %d/%d | api=%d cache=%d hit=%.0f%% "
                         "tokens=%dk", n_done, len(err_samples),
                         ur['llm_calls'], ur['cache_hits'],
                         ur['cache_hit_rate'] * 100,
                         ur['total_tokens'] // 1000)
                _wait_if_peak(log, f"re-judge @{n_done}/{len(err_samples)}")

    # 6) 合并: 成功样本保留旧 llm + 重判样本更新 llm
    for s, d in zip(err_samples, decisions):
        s['llm'] = d

    all_final = ok_samples + err_samples
    log.info("Merged: %d success + %d re-judged = %d total",
             len(ok_samples), len(err_samples), len(all_final))

    # 7) 统计
    n_rej_label = sum(1 for s in all_final if (s.get('llm') or {}).get('label_corrected'))
    n_rej_undec = sum(1 for s in all_final if (s.get('llm') or {}).get('undecidable'))
    n_err_still = sum(1 for s in all_final if (s.get('llm') or {}).get('llm_error'))
    n_kept = sum(1 for s in all_final if (s.get('llm') or {}).get('keep', True)
                 and not (s.get('llm') or {}).get('label_corrected'))
    ur = llm.usage_report()
    log.info("re-judge stats: kept=%d, rejected(label)=%d, rejected(undecidable)=%d, "
             "still_error=%d", n_kept, n_rej_label, n_rej_undec, n_err_still)
    log.info("re-judge usage: calls=%d, cache_hits=%d, tokens=%d (prompt=%d, completion=%d)",
             ur['llm_calls'], ur['cache_hits'], ur['total_tokens'],
             ur['prompt_tokens'], ur['completion_tokens'])

    # 8) 写入新 JSON (保留 split 结构: 按原 split 分配回填)
    from vulds import split as sp
    final_samples = [s for s in all_final
                     if (s.get('llm') or {}).get('keep', True)
                     and not (s.get('llm') or {}).get('label_corrected')
                     and not (s.get('llm') or {}).get('undecidable')]
    # 排除仍然 llm_error 的 (可选: 保留放行)
    # 这里选择保留 still_error 的样本(和原 pipeline 约定一致: llm_error 放行)
    final_samples = [s for s in all_final
                     if not (s.get('llm') or {}).get('label_corrected')
                     and not (s.get('llm') or {}).get('undecidable')]

    new_splits = sp.split_dataset(final_samples, cfg, pre_deduped=True)
    new_dataset = {
        'meta': dataset.get('meta', {}),
        'pipeline_stats': dataset.get('pipeline_stats', {}),
        'split_stats': new_splits.get('stats', {}),
        'splits': {'train': new_splits.get('train', []),
                   'val': new_splits.get('val', []),
                   'test': new_splits.get('test', [])},
    }
    # 更新 pipeline_stats 里的 llm_usage
    new_dataset['pipeline_stats']['llm_usage'] = ur
    new_dataset['meta']['rejudged_at'] = datetime.datetime.now().isoformat()
    new_dataset['meta']['rejudged_from'] = old_path

    out_path = 'd:/my_datavul/output/stage2_cache_2022_2022/vulds_dataset_rejudged.json'
    with open(out_path, 'w', encoding='utf-8') as f:
        json.dump(new_dataset, f, ensure_ascii=False, indent=2)
    log.info("Re-judged dataset written: %s", out_path)
    log.info("Final: train=%d, val=%d, test=%d",
             len(new_splits.get('train', [])),
             len(new_splits.get('val', [])),
             len(new_splits.get('test', [])))


if __name__ == '__main__':
    main()