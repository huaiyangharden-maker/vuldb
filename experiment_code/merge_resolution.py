# -*- coding: utf-8 -*-
"""Merge the single-pass resolution step back into the dataset.

Produces:
  output/resolved_index.jsonl      sid -> new tier (one line per resolved function)
  output/resolution_summary.json   per commit-year before/after layer counts

Four-tier mapping (deliberately conservative):
  assigned as "Security Vulnerability Fix" -> tier `anchor`
      (a single evidence-based assignment, NOT diff-level static evidence; never `strong`)
  anything else                            -> `reassigned_negative`
      (removed from the positive set; kept for audit)
  timeout / parse error / empty verdict     -> `unresolved`
      (no decisive assignment in the single pass; retained with no reliability claim)
"""
import io, json, hashlib
from collections import Counter, defaultdict

DS = r'd:\my_datavul\output\vulds_dataset.json'
REC = r'd:\my_datavul\output\resolution_v2.jsonl'
IDX = r'd:\my_datavul\output\resolved_index.jsonl'
SUM = r'd:\my_datavul\output\resolution_summary.json'


def sid_of(s):
    body = s.get('func_before') or s.get('function') or s.get('before_raw') or ''
    if isinstance(body, list):
        body = '\n'.join(map(str, body))
    h = hashlib.sha1(body.encode('utf-8', 'ignore')).hexdigest()[:12]
    return f"{s.get('cve_id')}|{s.get('file')}|{h}"


def year_of(s):
    d = s.get('commit_date') or s.get('cve_published') or ''
    return d[:4] if len(d) >= 4 else '(unknown)'


def main():
    data = json.load(io.open(DS, encoding='utf-8'))
    recs = {}
    for ln in io.open(REC, encoding='utf-8'):
        ln = ln.strip()
        if not ln:
            continue
        r = json.loads(ln)
        recs[r['sample_id']] = r
    print(f'resolution records: {len(recs)} (distinct)')

    rows_out = []
    before = defaultdict(Counter)   # year -> tier counts (whole dataset)
    after = defaultdict(Counter)
    new_tier = Counter()
    unmatched = 0

    for split, items in data['splits'].items():
        for s in items:
            y = year_of(s)
            t = s.get('label_provenance') or 'none'
            before[y][t] += 1
            after[y][t] += 1
            if t != 'none':
                continue
            k = sid_of(s)
            r = recs.get(k)
            if r is None:
                unmatched += 1
                continue
            if r.get('undecidable') in (True, 'True'):
                tier = 'unresolved'
            elif r.get('keep') is True:
                tier = 'anchor'
            elif r.get('keep') is False:
                tier = 'reassigned_negative'
            else:
                # timeout / parse error / empty verdict: no decisive assignment
                tier = 'unresolved'
            after[y][t] -= 1
            after[y][tier] += 1
            new_tier[tier] += 1
            rows_out.append({
                'sid': k, 'split': split, 'year': y,
                'old_tier': 'none', 'new_tier': tier,
                'label': r.get('label'), 'undecidable': r.get('undecidable'),
            })

    with io.open(IDX, 'w', encoding='utf-8') as f:
        for r in rows_out:
            f.write(json.dumps(r, ensure_ascii=False) + '\n')

    summary = {
        'resolution_records': len(recs),
        'merged_into_dataset': len(rows_out),
        'unmatched_records': unmatched,
        'new_tier_counts': dict(new_tier),
        'before_by_year': {y: dict(c) for y, c in sorted(before.items())},
        'after_by_year': {y: dict(c) for y, c in sorted(after.items())},
    }
    json.dump(summary, io.open(SUM, 'w', encoding='utf-8'),
              ensure_ascii=False, indent=2)

    print(f'merged: {len(rows_out)}  unmatched: {unmatched}  {dict(new_tier)}')
    years = ['2022', '2023', '2024', '2025']
    print('\nyear  unresolved_before  resolved  ->resolved  ->reassigned_neg')
    for y in years:
        ub = before[y]['none']
        nr = sum(1 for r in rows_out if r['year'] == y)
        ra = sum(1 for r in rows_out if r['year'] == y and r['new_tier'] == 'resolved')
        rn = sum(1 for r in rows_out if r['year'] == y and r['new_tier'] == 'reassigned_negative')
        rate = ra / nr if nr else 0
        print(f'{y}  {ub:5d}  {nr:5d}  {ra:5d}  {rn:5d}   confirmed_rate={rate:.3f}')


if __name__ == '__main__':
    main()
