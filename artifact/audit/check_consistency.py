# -*- coding: utf-8 -*-
"""Pre-submission consistency gate for VulDS_en.tex.

Fails (exit code 1) when a stale count, a contradictory phrase, or an unresolved
cross-reference survives in the manuscript.
"""
import re
import sys

TEX = r"d:\my_datavul\VulDS-Overleaf-Final\VulDS_en.tex"

BANNED = [
    (r"45,492", "old figure-1 row count"),
    (r"1,934", "old VulDS-CCPP test count"),
    (r"(?<!not )stratified by language", "contradicts the commit-atomic temporal split"),
    (r"canonical test set(?! of)", "ambiguous: name the build"),
    (r"Bidirectional &", "duplicate propagation arm"),
    (r"Excluding every shared-origin pair", "unverifiable claim replaced by the pair list"),
    (r"ARTIFACT-URL-TO-FILL", "artifact placeholder must be replaced by the real link"),
]

REQUIRED = [
    "44,275", "21,533", "20,538", "9,031", "9,307",
    "0.579", "0.313", "0.565", "0.429", "0.216",
    "all-positive", "No human gold standard",
    "https://anonymous.4open.science/r/vuldb-752E/",
    "all-pair cross-target mean",
]


def main():
    src = open(TEX, encoding="utf-8").read()
    body = re.sub(r"(?<!\\)%.*", "", src)
    problems = []

    for pattern, why in BANNED:
        for m in re.finditer(pattern, body):
            line = body[:m.start()].count("\n") + 1
            problems.append("BANNED  L%d  %r  (%s)" % (line, m.group(0), why))

    for token in REQUIRED:
        if token not in body:
            problems.append("MISSING %r" % token)

    labels = set(re.findall(r"\\label\{([^}]+)\}", body))
    refs = set(re.findall(r"\\(?:ref|autoref|cref)\{([^}]+)\}", body))
    for r in sorted(refs - labels):
        problems.append("UNDEFINED REF %r" % r)

    cites = set(re.findall(r"\\cite[a-z]*\{([^}]+)\}", body))
    flat = set()
    for c in cites:
        flat.update(x.strip() for x in c.split(","))
    bbl = open(r"d:\my_datavul\VulDS-Overleaf-Final\main.bbl", encoding="utf-8").read()
    keys = set(re.findall(r"\\bibitem\[[^\]]*\]%\s*\n\s*\{([^}]+)\}", bbl))
    for k in sorted(flat - keys):
        problems.append("MISSING BIBITEM %r" % k)

    # the same-origin numbers must appear in both prose and the appendix table
    for n in ("0.579", "0.547", "0.538", "0.525"):
        if body.count(n) < 2:
            problems.append("CONSISTENCY %r appears %d time(s); check prose vs table"
                            % (n, body.count(n)))

    if problems:
        print("FAIL (%d)" % len(problems))
        print("\n".join(problems))
        sys.exit(1)
    print("PASS: %d labels, %d refs, %d citation keys" % (len(labels), len(refs), len(keys)))


if __name__ == "__main__":
    main()
