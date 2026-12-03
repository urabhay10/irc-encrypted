"""results_long/* -> results_long/summary.json + results_long/REPORT_LONG.md (numbers only; prose added by hand)."""
import csv, json, math, random, statistics as st
from collections import defaultdict
from pathlib import Path

R = Path(__file__).resolve().parent / "results_long"
random.seed(72)
S = {}


def rows(p):
    p = R / p
    return [r for r in csv.reader(open(p)) if r] if p.exists() else []


def boot_ci(xs, k=2000):
    if len(xs) < 3: return (min(xs), max(xs)) if xs else (None, None)
    ms = sorted(st.median(random.choices(xs, k=len(xs))) for _ in range(k))
    return ms[int(0.025 * k)], ms[int(0.975 * k)]


def fmt(us):
    if us is None: return "–"
    return f"{us/1e6:.2f} s" if us >= 1e6 else f"{us/1e3:.2f} ms" if us >= 1e3 else f"{us:.2f} µs" if us < 10 else f"{us:.1f} µs"


# ---------------------------------------------------------------- monitor
mon = rows("monitor.csv")[1:]
if mon:
    busy = [[int(x) for x in r[6].split(";")] for r in mon]
    S["monitor"] = {"samples": len(mon), "minutes": round((int(mon[-1][0]) - int(mon[0][0])) / 60, 1),
                    "load1_median": st.median(float(r[1]) for r in mon), "load1_max": max(float(r[1]) for r in mon),
                    "ac_online_frac": sum(r[2] == "1" for r in mon) / len(mon),
                    "cpu4_freq_MHz_median": st.median(int(r[4]) for r in mon) / 1e3,
                    "cpu4_freq_MHz_p10_p90": [sorted(int(r[4]) for r in mon)[int(q * (len(mon) - 1))] / 1e3 for q in (.1, .9)],
                    "all_cpus_busy_pct_median": st.median(sum(b) / len(b) for b in busy if b)}


# ---------------------------------------------------------------- ops rounds
def parse_ops(rs, prefix_cols):
    """returns stats[(key..., alg, op)] -> list of per-round dict, meta, ghz"""
    d, meta, ghz = defaultdict(list), defaultdict(lambda: defaultdict(list)), defaultdict(list)
    for r in rs:
        pre, rest = r[:prefix_cols], r[prefix_cols:]
        if rest[0] == "ops":
            alg, op = rest[1], rest[2]
            n, mn, p5, p25, med, p75, p95, mx, mean, sd = rest[3:13]
            d[tuple(pre[1:]) + (alg, op)].append(dict(n=int(n), min=float(mn), p25=float(p25), med=float(med), p75=float(p75), p95=float(p95), mean=float(mean)))
        elif rest[0] == "meta":
            for kv in rest[2:]:
                k, v = kv.split("=", 1); meta[tuple(pre[1:]) + (rest[1],)][k].append(v)
        elif rest[0] == "proc":
            for kv in rest[3:]:
                k, v = kv.split("=", 1); meta[tuple(pre[1:]) + (rest[2],)][k].append(v)
        elif rest[0] == "ghz":
            ghz[tuple(pre[1:]) + (rest[1], rest[2])].append(float(rest[5]))
    return d, meta, ghz


EXCL = set((R / "exclude_rounds.txt").read_text().split()) if (R / "exclude_rounds.txt").exists() else set()   # rounds that overlapped other load
ops, ometa, oghz = parse_ops([r for r in rows("ops/raw.csv") if r[0] not in EXCL], 1)
ops2, _, oghz2 = parse_ops(rows("phase2/ops_raw.csv"), 1)
ORDER = ["mlkem512", "mlkem768", "mlkem1024", "x25519", "p256", "p384", "hybrid768", "rsa2048", "rsa3072", "rsa7680", "rsa15360",
         "aesgcm-repo", "aesgcm-evp", "chacha-evp"]
STRENGTH = {"mlkem512": "NIST cat 1 (≈AES-128)", "mlkem768": "NIST cat 3 (≈AES-192)", "mlkem1024": "NIST cat 5 (≈AES-256)",
            "x25519": "≈128-bit classical", "p256": "≈128-bit classical", "p384": "≈192-bit classical",
            "hybrid768": "cat 3 + 128-bit classical", "rsa2048": "≈112-bit classical", "rsa3072": "≈128-bit classical",
            "rsa7680": "≈192-bit classical", "rsa15360": "≈256-bit classical",
            "aesgcm-repo": "256-bit key", "aesgcm-evp": "256-bit key", "chacha-evp": "256-bit key"}
QUANTUM = {a: ("broken by Shor" if a.startswith(("rsa", "x25519", "p2", "p3")) else "no known quantum break") for a in ORDER}
QUANTUM.update({"aesgcm-repo": "Grover: ≈128-bit", "aesgcm-evp": "Grover: ≈128-bit", "chacha-evp": "Grover: ≈128-bit", "hybrid768": "secure if either part holds"})

def ghz_summary(G):
    v = [x for k, xs in G.items() for x in xs]
    if not v: return None
    v.sort(); q = lambda p: v[int(p * (len(v) - 1))]
    return {"n_processes_ops": len(v), "p10": q(.1), "median": q(.5), "p90": q(.9), "min": v[0], "max": v[-1]}
S["clock_ghz_phase1"] = ghz_summary(oghz)
rr = rows("rounds.csv")
S["rounds_load1"] = {"n": len(rr), "median": st.median(float(r[2]) for r in rr), "max": max(float(r[2]) for r in rr)} if rr else None
lat = {}
for a in ORDER:
    for op in ("keygen", "encaps", "decaps"):
        for unit in ("", "@kcyc"):
            v = ops.get((a, op + unit))
            if not v: continue
            meds = [x["med"] for x in v]
            lat[(a, op + unit)] = {"rounds": len(v), "n_per_round": v[0]["n"], "median": st.median(meds), "ci95": boot_ci(meds),
                                   "min": min(x["min"] for x in v), "p95": st.median(x["p95"] for x in v),
                                   "round_spread_pct": 100 * (max(meds) - min(meds)) / st.median(meds)}
S["ops"] = {f"{a}|{op}": v for (a, op), v in lat.items()}

# RSA keygen from lane B (bigger samples)
kg = defaultdict(list)
for r in rows("rsakg/rsakg.csv"):
    if r[0] == "rsakg": kg[r[1]].append(float(r[3]))
S["rsakg"] = {k: {"n": len(v), "median": st.median(v), "min": min(v), "max": max(v),
                  "p25": sorted(v)[len(v) // 4], "p75": sorted(v)[(3 * len(v)) // 4], "mean": st.mean(v),
                  "cv_pct": 100 * st.pstdev(v) / st.mean(v)} for k, v in kg.items()}


def keygen_med(a):
    if a in S["rsakg"]: return S["rsakg"][a]["median"]
    x = lat.get((a, "keygen")); return x["median"] if x else None


def m(a, op): x = lat.get((a, op)); return x["median"] if x else None


L = ["# Long benchmark run: raw numbers", ""]
if "monitor" in S:
    M = S["monitor"]
    L += [f"Monitor: {M['minutes']} min, load1 median {M['load1_median']:.1f} (max {M['load1_max']:.1f}); CPU 4 clock median "
          f"{M['cpu4_freq_MHz_median']:.0f} MHz (p10–p90 {M['cpu4_freq_MHz_p10_p90'][0]:.0f}–{M['cpu4_freq_MHz_p10_p90'][1]:.0f}); "
          f"all CPUs busy median {M['all_cpus_busy_pct_median']:.0f}%; "
          f"AC online {100*M['ac_online_frac']:.0f}% of samples.", ""]
L += ["## Latency per operation (median of per-round medians, 95% bootstrap CI across rounds)", "",
      "| Algorithm | Strength | Quantum | KeyGen | Encaps | Decaps | Encaps kcyc | Decaps kcyc | Rounds × n |", "|---|---|---|---|---|---|---|---|---|"]
for a in ORDER:
    if (a, "encaps") not in lat: continue
    e, d = lat[(a, "encaps")], lat[(a, "decaps")]
    ci = lambda x: f"{fmt(x['median'])} [{fmt(x['ci95'][0])}–{fmt(x['ci95'][1])}]"
    kgs = fmt(keygen_med(a)) + (" (lane B)" if a in S["rsakg"] else "")
    L.append(f"| {a} | {STRENGTH[a]} | {QUANTUM[a]} | {kgs} | {ci(e)} | {ci(d)} | {m(a,'encaps@kcyc') or 0:,.0f} | {m(a,'decaps@kcyc') or 0:,.0f} | {e['rounds']} × {e['n_per_round']} |")

L += ["", "## Full key exchange (KeyGen + Encaps + Decaps) and wire bytes", "", "| Algorithm | Full exchange | Static-key exchange (Encaps+Decaps) | pk B | ct B | Peak RSS KiB | Mismatches |", "|---|---|---|---|---|---|---|"]
S["sizes_bytes"] = {}
for a in ORDER:
    if (a, "encaps") not in lat: continue
    mt = ometa.get((a,), {})
    pk = mt.get("pk_bytes", ["?"])[0]; ct = mt.get("ct_bytes", ["?"])[0]
    S["sizes_bytes"][a] = {"pk": pk, "ct": ct}
    mism = mt.get("mismatches", [])
    bad = sum(int(x.split("/")[0]) for x in mism); tot = sum(int(x.split("/")[1]) for x in mism)
    rss = max(int(x) for x in mt.get("peak_rss_kb", ["0"]))
    k = keygen_med(a)
    L.append(f"| {a} | {fmt(k + m(a,'encaps') + m(a,'decaps')) if k is not None else 'keygen pending'} | {fmt(m(a,'encaps') + m(a,'decaps'))} | {pk} | {ct} | {rss} | {bad}/{tot} |")

PAIRS = [("mlkem512", "x25519"), ("mlkem512", "p256"), ("mlkem512", "rsa3072"), ("mlkem768", "p384"), ("mlkem768", "rsa7680"),
         ("mlkem1024", "rsa15360"), ("mlkem768", "x25519"), ("hybrid768", "x25519"), ("hybrid768", "mlkem768")]
L += ["", "## Ratios (other ÷ ML-KEM; >1 means ML-KEM faster). Raw-time and cycle-normalised", "",
      "| Pair | KeyGen | Encaps | Decaps | Encaps (kcyc) | Decaps (kcyc) | pk bytes | ct bytes |", "|---|---|---|---|---|---|---|---|"]
S["ratios"] = {}
for k_, o in PAIRS:
    if not (m(k_, "encaps") and m(o, "encaps")): continue
    r = {"keygen": (keygen_med(o) / keygen_med(k_)) if keygen_med(o) and keygen_med(k_) else float("nan"), "encaps": m(o, "encaps") / m(k_, "encaps"), "decaps": m(o, "decaps") / m(k_, "decaps"),
         "encaps_kcyc": m(o, "encaps@kcyc") / m(k_, "encaps@kcyc"), "decaps_kcyc": m(o, "decaps@kcyc") / m(k_, "decaps@kcyc")}
    try: r["pk"] = int(S["sizes_bytes"][o]["pk"]) / int(S["sizes_bytes"][k_]["pk"]); r["ct"] = int(S["sizes_bytes"][o]["ct"]) / int(S["sizes_bytes"][k_]["ct"])
    except Exception: r["pk"] = r["ct"] = float("nan")
    S["ratios"][f"{o}/{k_}"] = r
    L.append(f"| {o} ÷ {k_} | {r['keygen']:,.2f}× | {r['encaps']:.2f}× | {r['decaps']:.2f}× | {r['encaps_kcyc']:.2f}× | {r['decaps_kcyc']:.2f}× | {r['pk']:.2f}× | {r['ct']:.2f}× |")

if ops2:
    S["clock_ghz_phase2"] = ghz_summary(oghz2)
    S["phase2_rounds"] = len(ops2.get(("mlkem768", "encaps"), []))
    S["phase2"] = {}
    L += ["", "## Co-run (phase 1, lane B busy on CPU 6) vs solo (phase 2), median of round medians", "",
          "| Algorithm | Encaps µs co-run → solo | Decaps µs co-run → solo | Encaps kcyc co-run → solo | Decaps kcyc co-run → solo | solo rounds |", "|---|---|---|---|---|---|"]
    for a in ORDER:
        g = lambda D, op: st.median(x["med"] for x in D[(a, op)]) if D.get((a, op)) else None
        if g(ops2, "encaps") is None: continue
        S["phase2"][a] = {k: g(ops2, k) for k in ("encaps", "decaps", "encaps@kcyc", "decaps@kcyc")}
        L.append(f"| {a} | {fmt(g(ops,'encaps'))} → {fmt(g(ops2,'encaps'))} | {fmt(g(ops,'decaps'))} → {fmt(g(ops2,'decaps'))} | "
                 f"{g(ops,'encaps@kcyc'):,.0f} → {g(ops2,'encaps@kcyc'):,.0f} | {g(ops,'decaps@kcyc'):,.0f} → {g(ops2,'decaps@kcyc'):,.0f} | {len(ops2[(a,'encaps')])} |")

if S["rsakg"]:
    L += ["", "## RSA key generation distribution (lane B, CPU 6)", "", "| Key | n | median | p25 | p75 | min | max | CV |", "|---|---|---|---|---|---|---|---|"]
    for k in sorted(S["rsakg"], key=lambda x: int(x[3:])):
        v = S["rsakg"][k]
        L.append(f"| {k} | {v['n']} | {fmt(v['median'])} | {fmt(v['p25'])} | {fmt(v['p75'])} | {fmt(v['min'])} | {fmt(v['max'])} | {v['cv_pct']:.0f}% |")

# ---------------------------------------------------------------- compiler variants
var, vmeta, _ = parse_ops(rows("variants/ops.csv"), 2)
if var:
    S["variants"] = {}
    L += ["", "## Compiler/NTT variants (ML-KEM only; median of rounds; kcyc = frequency-normalised)", "",
          "| Variant | Level | KeyGen kcyc | Encaps kcyc | Decaps kcyc | Encaps µs | speed-up vs O2 (enc/dec, kcyc) | rounds |", "|---|---|---|---|---|---|---|---|"]
    for lv in ("mlkem512", "mlkem768", "mlkem1024"):
        base = {}
        for v in ("O2", "O3", "O3native", "O2avx2ntt"):
            g = lambda op: st.median(x["med"] for x in var.get((v, lv, op), [{"med": float("nan")}]))
            kk, ee, dd, eu = g("keygen@kcyc"), g("encaps@kcyc"), g("decaps@kcyc"), g("encaps")
            n = len(var.get((v, lv, "encaps"), []))
            if v == "O2": base = {"e": ee, "d": dd}
            S["variants"][f"{v}|{lv}"] = {"keygen_kcyc": kk, "encaps_kcyc": ee, "decaps_kcyc": dd, "encaps_us": eu, "rounds": n}
            L.append(f"| {v} | {lv} | {kk:,.0f} | {ee:,.0f} | {dd:,.0f} | {fmt(eu)} | {base['e']/ee:.2f}× / {base['d']/dd:.2f}× | {n} |")
    dig = {}
    for v in ("O2", "O3", "O3native", "O2avx2ntt"):
        for r in rows(f"variants/selftest_{v}.csv"):
            if r[0] == "selftest" and r[2].startswith("digest"): dig.setdefault(r[1], {})[v] = r[2].split("=")[1][:16]
    S["selftest_digests"] = dig
    L += ["", "Deterministic-output digests (100 keygen/encaps/decaps per level, same seed):", ""]
    for lv, d in dig.items():
        same = {v: d[v] == d["O2"] for v in d}
        L.append(f"- {lv}: " + ", ".join(f"{v} {'= O2' if same[v] else '≠ O2'} ({d[v]})" for v in d))

# ---------------------------------------------------------------- micro
mic = defaultdict(list); checks = {}
for r in rows("micro/micro.csv"):
    if r[1] == "micro": mic[(r[2], r[3])].append(float(r[8]))
    elif r[1] == "micro_check": checks[f"{r[2]}|{r[3]}"] = ",".join(r[4:])
if mic:
    S["micro"] = {f"{k[0]}|{k[1]}": st.median(v) for k, v in mic.items()}; S["micro_checks"] = checks
    L += ["", "## ML-KEM components (median; kcyc where available)", "", "| Component | µs | kcyc |", "|---|---|---|"]
    for (grp, op), v in sorted(mic.items()):
        if op.endswith("@kcyc"): continue
        kc = mic.get((grp, op + "@kcyc"))
        L.append(f"| {grp} {op} | {st.median(v):.2f} | {st.median(kc):.2f} |" if kc else f"| {grp} {op} | {st.median(v):.2f} | |")
    L += ["", "Checks: " + "; ".join(f"{k} = {v}" for k, v in checks.items())]

# ---------------------------------------------------------------- sizes
sz = defaultdict(list)
for r in rows("sizes/raw.csv") + rows("sizes/raw_ext.csv"):
    if r[1] != "sizes": continue
    sz[(int(r[2]), r[3])].append(dict(n=int(r[4]), med=float(r[5]), ok=r[8] == "1", kcyc=float(r[9]) if len(r) > 9 else -1))
if sz:
    sizes = sorted({k[0] for k in sz}); schemes = []
    for k in sz:
        if k[1] not in schemes: schemes.append(k[1])
    S["sizes"] = {f"{L_}|{s}": {"median_us": st.median(x["med"] for x in v), "median_kcyc": st.median(x["kcyc"] for x in v),
                                "rounds": len(v), "all_ok": all(x["ok"] for x in v)} for (L_, s), v in sz.items()}
    L += ["", "## One message end-to-end, sender+receiver (median of rounds, µs)", "",
          "| Size | " + " | ".join(schemes) + " |", "|---" * (len(schemes) + 1) + "|"]
    for L_ in sizes:
        L.append(f"| {L_} | " + " | ".join(fmt(S['sizes'][f'{L_}|{s}']['median_us']) if f"{L_}|{s}" in S["sizes"] else "–" for s in schemes) + " |")
    kf = lambda x: "–" if x is None or x < 0 else (f"{x/1e3:,.1f} M" if x >= 1e3 else f"{x:,.1f} k")
    L += ["", "## Same, frequency-normalised (estimated cycles; k = thousand, M = million)", "",
          "| Size | " + " | ".join(schemes) + " |", "|---" * (len(schemes) + 1) + "|"]
    for L_ in sizes:
        L.append(f"| {L_} | " + " | ".join(kf(S['sizes'][f'{L_}|{s}']['median_kcyc']) if f"{L_}|{s}" in S["sizes"] else "–" for s in schemes) + " |")
    bad = [k for k, v in S["sizes"].items() if not v["all_ok"]]
    L += ["", f"Correctness (decrypted == sent) across all size runs: {'all OK' if not bad else 'FAILED: ' + ', '.join(bad)}"]

# ---------------------------------------------------------------- amortisation
am = defaultdict(list)
for r in rows("amort/raw.csv"):
    if r[1] == "amort": am[(r[2], r[3], int(r[4]))].append(dict(per_msg=float(r[7]), ok=r[8] == "1", per_msg_kcyc=float(r[10]) if len(r) > 10 else -1))
if am:
    S["amort"] = {f"{a}|{e}|{M_}": {"per_msg_us": st.median(x["per_msg"] for x in v), "per_msg_kcyc": st.median(x["per_msg_kcyc"] for x in v)} for (a, e, M_), v in am.items()}
    Ms = sorted({k[2] for k in am})
    L += ["", "## Cost per 256-byte message vs messages per session (µs; key exchange amortised)", "",
          "| Scheme | Keys | " + " | ".join(f"M={x}" for x in Ms) + " |", "|---|---" + "|---" * len(Ms) + "|"]
    for a in dict.fromkeys(k[0] for k in am):
        for e in ("static", "ephemeral"):
            if (a, e, Ms[0]) not in am: continue
            L.append(f"| {a} | {e} | " + " | ".join(fmt(S['amort'][f'{a}|{e}|{x}']['per_msg_us']) for x in Ms) + " |")

if am:
    L += ["", "## Same, frequency-normalised (thousand cycles per message)", "",
          "| Scheme | Keys | " + " | ".join(f"M={x}" for x in Ms) + " |", "|---|---" + "|---" * len(Ms) + "|"]
    for a in dict.fromkeys(k[0] for k in am):
        for e in ("static", "ephemeral"):
            if (a, e, Ms[0]) not in am: continue
            L.append(f"| {a} | {e} | " + " | ".join(f"{S['amort'][f'{a}|{e}|{x}']['per_msg_kcyc']:,.1f}" for x in Ms) + " |")

# ---------------------------------------------------------------- constant-time
ct = defaultdict(list)
for r in rows("ct/ct.csv"):
    if r[0] == "ct": ct[r[1]].append({kv.split("=")[0]: kv.split("=")[1] for kv in r[2:]})
if ct:
    S["ct"] = {}
    L += ["", "## Timing-leak tests (Welch t, random interleaved classes; |t| > 4.5 = distinguishable)", "",
          "| Test | n | mean class 0 | mean class 1 | max abs t (over crops) | t at no crop |", "|---|---|---|---|---|---|"]
    for t, v in ct.items():
        mx = max(v, key=lambda x: abs(float(x["t"]))); full = v[0]
        S["ct"][t] = {"n": int(float(full["n0"]) + float(full["n1"])), "max_abs_t": abs(float(mx["t"])), "t_full": float(full["t"]),
                      "mean0": float(full["mean0_us"]), "mean1": float(full["mean1_us"])}
        L.append(f"| {t} | {S['ct'][t]['n']:,} | {fmt(float(full['mean0_us']))} | {fmt(float(full['mean1_us']))} | {abs(float(mx['t'])):.1f} ({mx['crop']}) | {float(full['t']):.1f} |")

# ---------------------------------------------------------------- e2e
e2 = rows("e2e/e2e.csv")
if e2:
    S["e2e"] = defaultdict(dict)
    L += ["", "## IRC end-to-end over loopback, real server (default = same socket options as client.cpp/server.cpp)", ""]
    for r in e2:
        cfg, kind = r[0], r[2]
        if kind in ("e2e_auth", "e2e_handshake", "e2e_rtt", "e2e_conc"):
            tag, n, mn, p50, p95, p99, mean = r[3], int(r[4]), *map(float, r[5:10])
            S["e2e"][cfg][f"{kind}|{tag}"] = {"n": n, "min": mn, "p50": p50, "p95": p95, "p99": p99, "extra": r[10:]}
        elif kind == "e2e_tput":
            S["e2e"][cfg][f"tput|{r[3]}"] = {"count": int(r[4]), "secs": float(r[5]), "msg_per_s": float(r[6]), "MBps": float(r[7]), "ok": r[8] == "1"}
    for cfg, d in S["e2e"].items():
        L += [f"### {cfg}", "", "| Test | n | p50 | p95 | p99 | extra |", "|---|---|---|---|---|---|"]
        for k, v in d.items():
            if k.startswith("tput"): L.append(f"| {k} | {v['count']} | {v['msg_per_s']:,.0f} msg/s | {v['MBps']:.2f} MB/s | | ok={v['ok']} |")
            else: L.append(f"| {k} | {v['n']} | {fmt(v['p50'])} | {fmt(v['p95'])} | {fmt(v['p99'])} | {' '.join(v['extra'])} |")
        L.append("")

# ---------------------------------------------------------------- stress
stt = {}
for lv in (512, 768, 1024):
    for r in rows(f"stress/stress{lv}.csv"):
        if r[0] == "stress": stt[r[1]] = {kv.split("=")[0]: float(kv.split("=")[1]) for kv in r[2:]}
if stt:
    S["stress"] = stt
    L += ["", "## Correctness stress", "", "| Level | seconds | keypairs | exchanges | mismatches | tampered ct | tampered → real secret | tampered non-deterministic |", "|---|---|---|---|---|---|---|---|"]
    for k, v in stt.items():
        L.append(f"| {k} | {v['seconds']:.0f} | {v['keypairs']:,.0f} | {v['exchanges']:,.0f} | {v['mismatches']:.0f} | {v['tampered']:,.0f} | {v['tampered_gave_real_secret']:.0f} | {v['tampered_nondeterministic']:.0f} |")

# ---------------------------------------------------------------- quantum
qd = R / "quantum"
if qd.exists():
    S["quantum"] = {}
    for f in sorted(qd.glob("*.json")):
        S["quantum"][f.stem] = json.loads(f.read_text())
    L += ["", "## Quantum simulations (Qiskit statevector)", ""]
    for name, q in S["quantum"].items():
        if name.startswith("lwe"):
            L += [f"### LWE HSP attack, q = {q['q']}, m = {q['m']} samples, {list(q['noise_models'].values())[0]['qubits']} qubits", "",
                  "| Noise | trials | recovered | recovered (e≠0) | chance | MI bits (all) | MI null | max MI |", "|---|---|---|---|---|---|---|---|"]
            for nm, v in q["noise_models"].items():
                rn = f"{v['recovered_e_nonzero']}/{v['trials_e_nonzero']}" if v["trials_e_nonzero"] else "–"
                L.append(f"| {nm} | {v['trials']} | {v['recovered']}/{v['trials']} ({100*v['rate']:.1f}%) | {rn} | {100*v['chance']:.1f}% | "
                         f"{v['MI_bits_all']:.3f} | {v['MI_null_shuffled_mean']:.3f} | {v['max_MI_bits']:.0f} |")
            L.append("")
        elif name == "shor":
            L += [f"### Shor N = 15, {q['repetitions']} repetitions per base", "", "| a | runs | factored | mean fraction of shots giving a factor |", "|---|---|---|---|"]
            for a, v in q["by_base"].items(): L.append(f"| {a} | {v['runs']} | {v['factored']} | {v['mean_frac_shots_giving_factor']:.3f} |")
            L.append("")
        elif name == "grover":
            L += ["### Grover key search", "", "| key bits | N | best iterations | P(success) | classical expected tries |", "|---|---|---|---|---|"]
            for v in q["rows"]: L.append(f"| {v['key_bits']} | {v['N']} | {v['best_iterations']} | {v['P_success']:.4f} | {v['classical_expected_tries']} |")
            L += ["", f"Fitted exponent iterations ∝ N^k: k = {q['fitted_exponent_iterations_vs_N']:.3f} (theory 0.5)", ""]

L += ["", "## Environment", "", "```", (R / "env.txt").read_text().strip() if (R / "env.txt").exists() else "", "```"]
(R / "summary.json").write_text(json.dumps(S, indent=1, default=str))
(R / "REPORT_LONG.md").write_text("\n".join(L) + "\n")
print("\n".join(L))
