import subprocess, sys, os
BASE = r"d:\my_datavul\baseline"
SCRIPT = os.path.join(BASE, "eval_line_level.py")
PY = r"D:\anaconda\python.exe"

ckpt = sys.argv[1] if len(sys.argv) > 1 else "rep_codeberta_vulds"
label_srcs = ["strong", "weak", "both"]

for src in label_srcs:
    out = os.path.join(BASE, f"line_{src}.log")
    cmd = [PY, "-X", "utf8", SCRIPT, "--ckpt", ckpt, "--label-src", src]
    print(f"[run] {ckpt} label_src={src} ...", flush=True)
    with open(out, "w", encoding="utf-8") as f:
        p = subprocess.run(cmd, cwd=BASE, stdout=f, stderr=subprocess.STDOUT)
    print(f"[done] {src} rc={p.returncode}", flush=True)
print("[all line-level done]", flush=True)
