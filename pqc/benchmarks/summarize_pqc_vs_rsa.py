"""Turns benchmarks/results/raw.csv into benchmarks/results/summary.md (numbers only, no prose)."""
import csv, statistics as st
from collections import defaultdict
from pathlib import Path

R = Path(__file__).resolve().parent / "results"
ops, meta = defaultdict(list), defaultdict(dict)
for row in csv.reader(open(R / "raw.csv")):
    run, alg, kind = row[0], row[1], row[2]
    if kind == "meta":
        for kv in row[3:]:
            k, v = kv.split("=", 1)
            meta[alg].setdefault(k, []).append(v)
    else:
        n, mn, med, mean, p95, mx, sd = row[3:]
        ops[(alg, kind)].append(dict(n=int(n), min=float(mn), med=float(med), p95=float(p95), sd=float(sd)))

ORDER = ["mlkem512", "mlkem768", "mlkem1024", "rsa2048", "rsa3072", "rsa7680", "rsa15360", "aes256gcm"]
CAT = {"mlkem512": "1 (~AES-128)", "mlkem768": "3 (~AES-192)", "mlkem1024": "5 (~AES-256)",
       "rsa2048": "112-bit", "rsa3072": "128-bit", "rsa7680": "192-bit", "rsa15360": "256-bit", "aes256gcm": "256-bit key"}
algs = [a for a in ORDER if a in meta]

def f(us):
    return f"{us/1e6:.2f} s" if us >= 1e6 else f"{us/1e3:.2f} ms" if us >= 1e3 else f"{us:.1f} µs"

def med(alg, op, key="med"):
    return st.median(r[key] for r in ops[(alg, op)])

L = ["## Latency per operation (median of per-run medians; pinned single core)", "",
     "| Algorithm | Classical strength | KeyGen | Encaps / Encrypt | Decaps / Decrypt | Runs × samples (op / keygen) |",
     "|---|---|---|---|---|---|"]
for a in algs:
    runs = len(ops[(a, "encaps")])
    L.append(f"| {a} | {CAT[a]} | {f(med(a,'keygen'))} | {f(med(a,'encaps'))} | {f(med(a,'decaps'))} | "
             f"{runs} × {ops[(a,'encaps')][0]['n']} / {ops[(a,'keygen')][0]['n']} |")
L += ["", "## Spread (p95 / min, µs)", "", "| Algorithm | KeyGen p95 | KeyGen min | Encaps p95 | Decaps p95 |", "|---|---|---|---|---|"]
for a in algs:
    L.append(f"| {a} | {med(a,'keygen','p95'):.1f} | {med(a,'keygen','min'):.1f} | {med(a,'encaps','p95'):.1f} | {med(a,'decaps','p95'):.1f} |")
L += ["", "## Throughput and full exchange", "",
      "| Algorithm | Encaps/s | Decaps/s | One key exchange (KeyGen+Encaps+Decaps) |", "|---|---|---|---|"]
for a in algs:
    e, d, k = med(a, "encaps"), med(a, "decaps"), med(a, "keygen")
    L.append(f"| {a} | {1e6/e:,.0f} | {1e6/d:,.0f} | {f(k+e+d)} |")
L += ["", "## Sizes and process resources", "",
      "| Algorithm | Public key (B) | Private key (B) | Ciphertext (B) | Peak RSS (KiB, max over runs) | CPU/wall (s, per run) | Shared-secret mismatches |",
      "|---|---|---|---|---|---|---|"]
for a in algs:
    m = meta[a]
    cpu = "/".join(f"{float(c):.1f}" for c in m["cpu_s"]); wall = "/".join(f"{float(w):.1f}" for w in m["wall_s"])
    L.append(f"| {a} | {m['pk_bytes'][0]} | {m['sk_bytes'][0]} | {m['ct_bytes'][0]} | "
             f"{max(int(x) for x in m['peak_rss_kb'])} | {cpu} / {wall} | {', '.join(m['mismatches'])} |")
L += ["", "## Ratios at matched classical strength (RSA ÷ ML-KEM, medians)", "",
      "| Pair | KeyGen | Encaps | Decaps | Public key | Ciphertext |", "|---|---|---|---|---|---|"]
for k, r in [("mlkem512", "rsa3072"), ("mlkem768", "rsa7680"), ("mlkem1024", "rsa15360")]:
    if k in meta and r in meta:
        sz = lambda a, x: int(meta[a][x][0])
        L.append(f"| {r} / {k} | {med(r,'keygen')/med(k,'keygen'):,.1f}× | {med(r,'encaps')/med(k,'encaps'):.2f}× | "
                 f"{med(r,'decaps')/med(k,'decaps'):.1f}× | {sz(r,'pk_bytes')/sz(k,'pk_bytes'):.2f}× | {sz(r,'ct_bytes')/sz(k,'ct_bytes'):.2f}× |")
L += ["", "## Environment", "", "```", (R / "env.txt").read_text().strip(), "```"]
(R / "summary.md").write_text("\n".join(L) + "\n")
print("\n".join(L))
