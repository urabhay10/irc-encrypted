"""results_long/summary.json -> results_long/REPORT_LONG.html (self-contained page, inline SVG charts)."""
import html, json, math, statistics as st
from pathlib import Path

R = Path(__file__).resolve().parent / "results_long"
S = json.loads((R / "summary.json").read_text())
ENV = dict(l.split("=", 1) for l in (R / "env.txt").read_text().splitlines() if "=" in l) if (R / "env.txt").exists() else {}
NOTES = (R / "notes.html").read_text() if (R / "notes.html").exists() else ""   # optional run-specific remarks
CPU = ENV.get("cpu", "unknown CPU"); DATE = ENV.get("date", "")[:10]; START = ENV.get("date", "")[11:16]; END = ENV.get("end", "")[11:16]
E = lambda x: html.escape(str(x))


def op(a, o, k="median"):
    v = S["ops"].get(f"{a}|{o}"); return v[k] if v else None


def kg(a):
    return S["rsakg"][a]["median"] if a in S["rsakg"] else op(a, "keygen")


def kgk(a):  # keygen kcyc: RSA lane-B samples are raw us only -> convert with phase-1 median clock
    if a in S["rsakg"]: return S["rsakg"][a]["median"] * S["clock_ghz_phase1"]["median"]   # us * GHz = kcyc
    return op(a, "keygen@kcyc")


def t(us):
    if us is None: return "–"
    if us >= 1e6: return f"{us/1e6:,.2f} s"
    if us >= 1e3: return f"{us/1e3:,.2f} ms"
    return f"{us:,.2f} µs" if us < 10 else f"{us:,.1f} µs"


def kc(k):
    if k is None: return "–"
    if k >= 1e6: return f"{k/1e6:,.2f} G"
    if k >= 1e3: return f"{k/1e3:,.2f} M"
    return f"{k:,.1f} k" if k < 100 else f"{k:,.0f} k"


def cyc(v):
    for d, u in ((1e12, "T"), (1e9, "G"), (1e6, "M"), (1e3, "k")):
        if v >= d: return f"{v/d:,.0f} {u}" if (v / d) >= 10 or v / d == int(v / d) else f"{v/d:,.1f} {u}"
    return f"{v:,.0f}"
def x(r): return f"{r:,.0f}×" if r >= 100 else f"{r:,.1f}×" if r >= 10 else f"{r:,.2f}×"


NAME = {"mlkem512": "ML-KEM-512", "mlkem768": "ML-KEM-768", "mlkem1024": "ML-KEM-1024", "x25519": "X25519", "p256": "ECDH P-256",
        "p384": "ECDH P-384", "hybrid768": "X25519 + ML-KEM-768", "rsa2048": "RSA-2048", "rsa3072": "RSA-3072", "rsa7680": "RSA-7680",
        "rsa15360": "RSA-15360", "aesgcm-repo": "AES-256-GCM (repo)", "aesgcm-evp": "AES-256-GCM (EVP)", "chacha-evp": "ChaCha20-Poly1305"}
FAM = {a: ("pq" if a.startswith("mlkem") else "hy" if a == "hybrid768" else "sym" if a in ("aesgcm-repo", "aesgcm-evp", "chacha-evp") else "cl") for a in NAME}
LEVEL = {"mlkem512": "Cat 1", "mlkem768": "Cat 3", "mlkem1024": "Cat 5", "x25519": "128-bit", "p256": "128-bit", "p384": "192-bit",
         "hybrid768": "Cat 3 + 128", "rsa2048": "112-bit", "rsa3072": "128-bit", "rsa7680": "192-bit", "rsa15360": "256-bit"}
KEMS = ["mlkem512", "mlkem768", "mlkem1024", "hybrid768", "x25519", "p256", "p384", "rsa2048", "rsa3072", "rsa7680", "rsa15360"]
SB = S["sizes_bytes"]


# ------------------------------------------------------------------ SVG helpers (log scales, theme tokens)
def logticks(lo, hi):
    a, b = math.floor(math.log10(lo)), math.ceil(math.log10(hi)); return [10 ** i for i in range(a, b + 1)]


def hbar_log(rows, unit_fmt, title, w=760, rowh=26):
    """rows: [(label, value, fam, tooltip)] horizontal log-scale bars"""
    lab_w, pad_r, top = 170, 70, 26
    vals = [r[1] for r in rows]; ticks = logticks(min(vals) * 0.8, max(vals) * 1.2)
    lo, hi = math.log10(ticks[0]), math.log10(ticks[-1]); pw = w - lab_w - pad_r
    X = lambda v: lab_w + (math.log10(v) - lo) / (hi - lo) * pw
    h = top + rowh * len(rows) + 30
    out = [f'<svg viewBox="0 0 {w} {h}" role="img" aria-label="{E(title)}" class="chart">']
    for tk in ticks:
        out.append(f'<line x1="{X(tk):.1f}" x2="{X(tk):.1f}" y1="{top-6}" y2="{h-26}" class="grid"/>'
                   f'<text x="{X(tk):.1f}" y="{h-10}" class="tick" text-anchor="middle">{E(unit_fmt(tk))}</text>')
    for i, (lab, v, fam, tip) in enumerate(rows):
        y = top + i * rowh
        out.append(f'<g class="bar"><title>{E(tip)}</title><rect x="{lab_w}" y="{y}" width="{max(2, X(v)-lab_w):.1f}" height="{rowh-8}" rx="4" class="f-{fam}"/>'
                   f'<rect x="0" y="{y-3}" width="{w}" height="{rowh}" fill="transparent"/>'
                   f'<text x="{lab_w-8}" y="{y+rowh/2+0}" class="lab" text-anchor="end">{E(lab)}</text>'
                   f'<text x="{X(v)+6:.1f}" y="{y+rowh/2}" class="val">{E(unit_fmt(v))}</text></g>')
    out.append("</svg>"); return "\n".join(out)


def lines_loglog(series, xlab, ylab, xfmt, yfmt, title, w=760, h=380, ref=None, xticks=None):
    """series: [(name, slot, [(x,y)...])]; direct labels at line ends"""
    L, Rr, T, B = 64, 150, 16, 44
    xs = [p[0] for _, _, pts in series for p in pts]; ys = [p[1] for _, _, pts in series for p in pts]
    xt, yt = xticks or logticks(min(xs), max(xs)), logticks(min(ys) * 0.9, max(ys) * 1.1)
    xl, xh, yl, yh = math.log10(xt[0]), math.log10(xt[-1]), math.log10(yt[0]), math.log10(yt[-1])
    X = lambda v: L + (math.log10(v) - xl) / (xh - xl) * (w - L - Rr)
    Y = lambda v: h - B - (math.log10(v) - yl) / (yh - yl) * (h - T - B)
    o = [f'<svg viewBox="0 0 {w} {h}" role="img" aria-label="{E(title)}" class="chart">']
    for v in yt: o.append(f'<line x1="{L}" x2="{w-Rr}" y1="{Y(v):.1f}" y2="{Y(v):.1f}" class="grid"/><text x="{L-8}" y="{Y(v)+4:.1f}" class="tick" text-anchor="end">{E(yfmt(v))}</text>')
    for v in xt: o.append(f'<text x="{X(v):.1f}" y="{h-B+18}" class="tick" text-anchor="middle">{E(xfmt(v))}</text>')
    o.append(f'<line x1="{L}" x2="{w-Rr}" y1="{h-B}" y2="{h-B}" class="axis"/>')
    o.append(f'<text x="{(L+w-Rr)/2}" y="{h-6}" class="axlab" text-anchor="middle">{E(xlab)}</text>'
             f'<text x="14" y="{(T+h-B)/2}" class="axlab" text-anchor="middle" transform="rotate(-90 14 {(T+h-B)/2})">{E(ylab)}</text>')
    if ref:
        pts = " ".join(f"{X(a):.1f},{Y(b):.1f}" for a, b in ref[1])
        o.append(f'<polyline points="{pts}" class="refline"/><text x="{X(ref[1][-1][0])+6:.1f}" y="{Y(ref[1][-1][1])+4:.1f}" class="lab2">{E(ref[0])}</text>')
    ends = []
    for name, slot, pts in series:
        P = " ".join(f"{X(a):.1f},{Y(b):.1f}" for a, b in pts)
        o.append(f'<polyline points="{P}" class="ln s{slot}"/>')
        for a, b in pts: o.append(f'<circle cx="{X(a):.1f}" cy="{Y(b):.1f}" r="4" class="dot s{slot}"><title>{E(name)}: {E(xfmt(a))} → {E(yfmt(b))}</title></circle>')
        ends.append([Y(pts[-1][1]), name, slot, X(pts[-1][0])])
    ends.sort()
    for i in range(1, len(ends)):                                # de-collide end labels
        if ends[i][0] - ends[i - 1][0] < 15: ends[i][0] = ends[i - 1][0] + 15
    for yy, name, slot, xx in ends:
        o.append(f'<rect x="{w-Rr+8}" y="{yy-5:.1f}" width="10" height="10" rx="2" class="f-s{slot}"/><text x="{w-Rr+22}" y="{yy+4:.1f}" class="lab">{E(name)}</text>')
    o.append("</svg>"); return "\n".join(o)


def table(head, rows, cls=""):
    h = "".join(f"<th>{E(c)}</th>" for c in head)
    b = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows)
    return f'<div class="tw"><table class="{cls}"><thead><tr>{h}</tr></thead><tbody>{b}</tbody></table></div>'


# ------------------------------------------------------------------ derived numbers
r768 = S["ratios"]["rsa7680/mlkem768"]; r1024 = S["ratios"].get("rsa15360/mlkem1024", {}); r512 = S["ratios"]["rsa3072/mlkem512"]
xr = S["ratios"]["x25519/mlkem768"]; hy = S["ratios"]["mlkem768/hybrid768"]
full = {a: kgk(a) + op(a, "encaps@kcyc") + op(a, "decaps@kcyc") for a in KEMS}
static = {a: op(a, "encaps@kcyc") + op(a, "decaps@kcyc") for a in KEMS}
V = S["variants"]
o3 = {lv: (V[f"O2|{lv}"]["encaps_kcyc"] / V[f"O3|{lv}"]["encaps_kcyc"], V[f"O2|{lv}"]["decaps_kcyc"] / V[f"O3|{lv}"]["decaps_kcyc"]) for lv in ("mlkem512", "mlkem768", "mlkem1024")}
av = {lv: (V[f"O2|{lv}"]["encaps_kcyc"] / V[f"O2avx2ntt|{lv}"]["encaps_kcyc"], V[f"O2|{lv}"]["decaps_kcyc"] / V[f"O2avx2ntt|{lv}"]["decaps_kcyc"]) for lv in ("mlkem512", "mlkem768", "mlkem1024")}
e2d, e2n = S["e2e"]["default"], S["e2e"]["nodelay"]
hs_d, hs_n = e2d["e2e_handshake|mlkem768"]["p50"], e2n["e2e_handshake|mlkem768"]["p50"]
szk = lambda L, s: S["sizes"].get(f"{L}|{s}", {}).get("median_kcyc")
irc16 = szk(16777216, "irc-client-path") / szk(16777216, "mlkem768+aes")
ALLOK = all(v["all_ok"] for v in S["sizes"].values()) and all(v["mismatches"] == 0 for v in S.get("stress", {}).values())
stt = S["stress"]; tot_ex = sum(v["exchanges"] for v in stt.values()); tot_t = sum(v["tampered"] for v in stt.values())
ct = S["ct"]; QS = S.get("quantum", {}); g = QS.get("grover"); sh = QS.get("shor")
c1, c2 = S["clock_ghz_phase1"], S.get("clock_ghz_phase2")
n_rounds = S["ops"]["mlkem768|encaps"]["rounds"]
micro = S["micro"]; mck = S["micro_checks"]
avx_range = mck["prim|ntt_output_range"].split("avx2=")[1].split("_")[0]

# ------------------------------------------------------------------ sections
kem_rows = []
for a in KEMS:
    kem_rows.append([f"<b>{E(NAME[a])}</b>", E(LEVEL[a]), f'<span class="pill p-{FAM[a]}">{"PQ" if FAM[a]=="pq" else "hybrid" if FAM[a]=="hy" else "Shor-breakable"}</span>',
                     kc(kgk(a)), kc(op(a, "encaps@kcyc")), kc(op(a, "decaps@kcyc")), t(kg(a)), t(op(a, "encaps")), t(op(a, "decaps")),
                     E(SB[a]["pk"]), E(SB[a]["ct"])])
sym_rows = [[f"<b>{E(NAME[a])}</b>", kc(op(a, "keygen@kcyc")), kc(op(a, "encaps@kcyc")), kc(op(a, "decaps@kcyc")), t(op(a, "encaps")), t(op(a, "decaps"))]
            for a in ("aesgcm-repo", "aesgcm-evp", "chacha-evp")]

bars = hbar_log([(NAME[a], full[a], FAM[a], f"{NAME[a]}: full exchange {kc(full[a])} cycles; static-key {kc(static[a])}") for a in sorted(KEMS, key=lambda a: full[a])],
                lambda v: cyc(v * 1e3), "Full key exchange cost, estimated cycles, log scale")

ratio_rows = []
for key, lab in [("rsa3072/mlkem512", "RSA-3072 vs ML-KEM-512 (128-bit)"), ("p256/mlkem512", "P-256 vs ML-KEM-512"), ("x25519/mlkem512", "X25519 vs ML-KEM-512"),
                 ("rsa7680/mlkem768", "RSA-7680 vs ML-KEM-768 (192-bit)"), ("p384/mlkem768", "P-384 vs ML-KEM-768"), ("rsa15360/mlkem1024", "RSA-15360 vs ML-KEM-1024 (256-bit)")]:
    r = S["ratios"].get(key)
    if not r: continue
    a, b = key.split("/")
    rk = kgk(a) / kgk(b)
    ratio_rows.append([E(lab), x(rk), x(r["encaps_kcyc"]), x(r["decaps_kcyc"]), f"{r['pk']:.2f}×", f"{r['ct']:.2f}×"])

kg_rows = [[E(NAME.get(k, k.upper().replace("RSA", "RSA-"))), E(v["n"]), t(v["median"]), f"{t(v['p25'])} – {t(v['p75'])}", t(v["min"]), t(v["max"]), f"{v['cv_pct']:.0f}%"]
           for k, v in sorted(S["rsakg"].items(), key=lambda kv: int(kv[0][3:]))]

SIZES = sorted({int(k.split("|")[0]) for k in S["sizes"]})
def szlab(b): return f"{b//1048576} MiB" if b >= 1048576 and b % 1048576 == 0 else f"{b//1024} KiB" if b >= 1024 and b % 1024 == 0 else f"{b:,.0f} B"
size_series = [("AES-256-GCM only", 1, "aesgcm-repo"), ("X25519 + AES", 2, "x25519+aes"), ("ML-KEM-768 + AES", 3, "mlkem768+aes"),
               ("IRC client path", 4, "irc-client-path"), ("RSA-7680 + AES", 5, "rsa7680+aes")]
size_chart = lines_loglog([(n, s, [(L, szk(L, k) * 1e3) for L in SIZES if szk(L, k)]) for n, s, k in size_series],
                          "message size", "estimated cycles (sender + receiver)", szlab, cyc, "Cost of one message vs size",
                          xticks=[16 ** i for i in range(8)], h=420)
SZCOLS = ["aesgcm-repo", "chacha-evp", "mlkem512+aes", "mlkem768+aes", "mlkem1024+aes", "x25519+aes", "hybrid768+aes", "rsa2048+aes", "rsa7680+aes", "rsa15360+aes", "irc-client-path", "rsa2048-direct"]
size_rows = [[szlab(L)] + [kc(szk(L, c)) for c in SZCOLS] for L in SIZES]

AM = S["amort"]; Ms = [1, 10, 100, 1000, 10000]
am_chart = lines_loglog([(n, s, [(M, AM[f"{k}|static|{M}"]["per_msg_kcyc"] * 1e3) for M in Ms]) for n, s, k in
                         [("ML-KEM-768", 1, "mlkem768"), ("X25519", 2, "x25519"), ("Hybrid", 3, "hybrid768"), ("RSA-2048", 4, "rsa2048"), ("RSA-7680", 5, "rsa7680")]],
                        "messages per session (256 B each)", "cycles per message", lambda v: f"{v:,.0f}", cyc, "Per-message cost vs session length")
am_rows = []
for k in ["mlkem512", "mlkem768", "mlkem1024", "hybrid768", "x25519", "p256", "rsa2048", "rsa3072", "rsa7680"]:
    for e in ("static", "ephemeral"):
        if f"{k}|{e}|1" in AM: am_rows.append([f"<b>{E(NAME[k])}</b>", e] + [kc(AM[f'{k}|{e}|{M}']['per_msg_kcyc']) for M in Ms])

var_rows = []
for lv in ("mlkem512", "mlkem768", "mlkem1024"):
    for v in ("O2", "O3", "O3native", "O2avx2ntt"):
        d = V[f"{v}|{lv}"]; base = V[f"O2|{lv}"]
        dig = S["selftest_digests"][lv][v] == S["selftest_digests"][lv]["O2"]
        var_rows.append([E(NAME[lv]), {"O2": "-O2 (shipped)", "O3": "-O3", "O3native": "-O3 -march=native", "O2avx2ntt": "-O2 + repo AVX2 NTT"}[v],
                         kc(d["keygen_kcyc"]), kc(d["encaps_kcyc"]), kc(d["decaps_kcyc"]),
                         f'{base["encaps_kcyc"]/d["encaps_kcyc"]:.2f}× / {base["decaps_kcyc"]/d["decaps_kcyc"]:.2f}×',
                         '<span class="pill p-ok">identical</span>' if dig else '<span class="pill p-bad">different bytes</span>'])

comp = [("SHA3-256 of 1184-B ek (H)", "prim|H_SHA3-256_1184B"), ("SHAKE256 of 1120-B (J, rejection key)", "prim|J_SHAKE256_1120B"),
        ("Matrix entry sample_ntt (SHAKE128)", "prim|sample_ntt(SHAKE128 rejection)"), ("Inverse NTT", "prim|ntt_inv"), ("Forward NTT, scalar", "prim|ntt_scalar"),
        ("Forward NTT, repo AVX2", "prim|ntt_avx2"), ("HKDF-SHA256", "prim|HKDF-SHA256"), ("PRF (SHAKE256, 128 B)", "prim|PRF_SHAKE256_128B"),
        ("SHA3-512 (G)", "prim|G_SHA3-512_64B"), ("Pointwise multiply", "prim|poly_pointwise_mul"), ("CBD η=2 sample", "prim|cbd_eta2"),
        ("getrandom 32 B", "prim|getrandom_32B")]
comp_rows = [[E(n), kc(micro.get(k + "@kcyc")), t(micro.get(k))] for n, k in comp]
kpke_rows = [[E(NAME["mlkem" + lv[1:]]), kc(micro[f"{lv}|kpke_keygen@kcyc"]), kc(micro[f"{lv}|kpke_encrypt@kcyc"]), kc(micro[f"{lv}|kpke_decrypt@kcyc"])]
             for lv in ("L512", "L768", "L1024")]


def e2row(lab, k, fmtp=t):
    a, b = e2d.get(k), e2n.get(k)
    return [E(lab), fmtp(a["p50"]), fmtp(a["p99"]), fmtp(b["p50"]), fmtp(b["p99"])]


e2_rows = [e2row("REGISTER (server PBKDF2, 100k iterations)", "e2e_auth|register"), e2row("AUTH", "e2e_auth|auth"),
           e2row("Chat handshake (CHAT → KEM → KEM_ACK)", "e2e_handshake|mlkem768")]
for L in (1, 256, 4096, 65536, 1048576):
    if f'e2e_rtt|{L}' in e2d and f'e2e_rtt|{L}' in e2n: e2_rows.append(e2row(f"Encrypted echo round trip, {szlab(L)}", f"e2e_rtt|{L}"))
tp_rows = [[szlab(int(L)), f"{e2d[f'tput|{L}']['msg_per_s']:,.0f}", f"{e2d[f'tput|{L}']['MBps']:.1f}", f"{e2n[f'tput|{L}']['msg_per_s']:,.0f}", f"{e2n[f'tput|{L}']['MBps']:.1f}"]
           for L in (16, 256, 4096, 65536, 1048576) if f'tput|{L}' in e2d and f'tput|{L}' in e2n]
conc_rows = [[E(P), f"{float(e2d[f'e2e_conc|{P}']['extra'][0].split('=')[1]):,.0f}", t(e2d[f'e2e_conc|{P}']['p50']), t(e2d[f'e2e_conc|{P}']['p99'])] for P in sorted({int(k.split('|')[1]) for k in e2d if k.startswith('e2e_conc|')})]

CTN = {"mlkem768-decaps-valid-vs-tampered": "ML-KEM-768 decaps: valid vs tampered ciphertext",
       "mlkem768-decaps-fixed-vs-random": "ML-KEM-768 decaps: one fixed vs random valid ciphertexts",
       "mlkem768-decaps-fixed-vs-random-repeat": "… same test, repeated",
       "mlkem768-decaps-fixed-vs-fixedcopies": "… control: fixed vs 512 byte-identical copies",
       "rsa2048-oaep-decrypt-valid-vs-invalid": "RSA-2048 OAEP decrypt: valid vs invalid",
       "aesgcm-repo-decrypt-valid-vs-badtag": "Repo AES-GCM decrypt: valid vs bad tag"}
ct_rows = []
for k, lab in CTN.items():
    if k not in ct: continue
    v = ct[k]; bad = v["max_abs_t"] > 4.5
    ct_rows.append([E(lab), f"{v['n']:,}", t(v["mean0"]), t(v["mean1"]), f"{v['max_abs_t']:.1f}",
                    '<span class="pill p-bad">differs</span>' if bad else '<span class="pill p-ok">no difference</span>'])

st_rows = [[E(NAME[k]), f"{v['seconds']/60:.0f} min", f"{v['keypairs']:,.0f}", f"{v['exchanges']:,.0f}", f"{v['mismatches']:.0f}", f"{v['tampered']:,.0f}",
            f"{v['tampered_gave_real_secret']:.0f}", f"{v['tampered_nondeterministic']:.0f}"] for k, v in sorted(stt.items(), key=lambda kv: int(kv[0][5:]))]

p2 = S.get("phase2", {})
p2dev = max(abs(v[k] / op(a, k) - 1) for a, v in p2.items() for k in ("encaps@kcyc", "decaps@kcyc")) if p2 else 0
p2us = max(op(a, k) / v[k] for a, v in p2.items() for k in ("encaps", "decaps")) if p2 else 0
p2_rows = [[E(NAME[a]), kc(op(a, "encaps@kcyc")), kc(v["encaps@kcyc"]), kc(op(a, "decaps@kcyc")), kc(v["decaps@kcyc"]), t(op(a, "encaps")), t(v["encaps"])]
           for a, v in p2.items() if a in NAME]

def quantum_html():
    lwe_rows = []
    for name in ("lwe_3_2", "lwe_3_3", "lwe_4_2", "lwe_5_2", "lwe_4_3"):
        q = S["quantum"].get(name)
        if not q: continue
        for nm, v in q["noise_models"].items():
            lab = {"none": "no error", "single_pm1": "one ±1 error", "uniform_pm1": "±1 on every sample", "cbd_eta2(ML-KEM-768/1024)": "CBD η=2 (ML-KEM-768/1024)",
                   "cbd_eta3(ML-KEM-512)": "CBD η=3 (ML-KEM-512)"}[nm]
            rn = f"{100*v['rate_e_nonzero']:.1f}%" if v["rate_e_nonzero"] is not None else "–"
            lwe_rows.append([f"q={q['q']}, m={q['m']} ({v['qubits']} qubits)", E(lab), f"{v['trials']:,}", f"{100*v['rate']:.1f}%", rn, f"{100*v['chance']:.1f}%",
                             f"{v['MI_bits_all']:.3f} / {v['MI_null_shuffled_mean']:.3f}"])
    gr_chart = lines_loglog([("Grover, measured", 1, [(r["N"], r["best_iterations"]) for r in g["rows"] if r["key_bits"] >= 3]),
                             ("Classical expected", 2, [(r["N"], r["classical_expected_tries"]) for r in g["rows"] if r["key_bits"] >= 3])],
                            "key space N", "iterations / tries", lambda v: f"{v:,.0f}", lambda v: f"{v:,.0f}", "Grover iterations vs classical tries",
                            h=320, ref=("π/4·√N", [(n, math.pi / 4 * math.sqrt(n)) for n in (8, 16384)]))
    return f"""<h2>Quantum attack simulations</h2>
<p>These are Qiskit statevector simulations at toy sizes. They show the mechanism; they do not prove the real scheme secure. Real ML-KEM-768 has n = 768 and q = 3329.</p>
<h3>Shor on RSA (N = 15)</h3>
<p>Shor's order finding factored 15 = 3 × 5 in {sum(v['factored'] for v in sh['by_base'].values())} of {sum(v['runs'] for v in sh['by_base'].values())} runs, over all six valid bases
(a = 2, 4, 7, 8, 11, 13), with about half of all measurement shots yielding a factor directly.</p>
<h3>The same attack on LWE, the problem under ML-KEM</h3>
<p>The circuit evaluates b = A·s + e (mod q) in superposition and Fourier-samples it. With e = 0 there is a hidden period that reveals s, the same structure Shor exploits.
"MI" is the mutual information in bits between the true secret and the attack's guess, next to the value obtained after shuffling the secrets. When the two match, the guesses
carry no information about the secret.</p>
{table(["Instance", "Error", "Trials", "Recovered", "Recovered (e ≠ 0)", "Chance", "MI / shuffled"], lwe_rows)}
<ul>
<li>With no error, the secret is found 100% of the time at every size. With ML-KEM's own error distributions, recovery with e ≠ 0 falls to chance or below, and the mutual information falls to the shuffled baseline
(for example {S['quantum']['lwe_3_2']['noise_models']['cbd_eta2(ML-KEM-768/1024)']['MI_bits_all']:.3f} vs {S['quantum']['lwe_3_2']['noise_models']['cbd_eta2(ML-KEM-768/1024)']['MI_null_shuffled_mean']:.3f} bits at q = 8).</li>
<li>"Recovered" above chance in the CBD rows comes from trials where the drawn error happened to be all zero (common at toy sizes). For ML-KEM-768, all 768 error coefficients are zero with probability about 10<sup>−327</sup>.</li>
<li>±1 on every sample leaks exactly one bit (the parity of s; every guess is off by an odd amount). This is an artefact of the toy modulus being a power of two. The real q = 3329 is prime.</li>
<li>The 20-qubit instances ran only 50–90 trials each. Their mutual-information estimates are dominated by small-sample bias (the shuffled baseline is just as high), so use their recovery rates.</li>
</ul>
<h3>Grover on a symmetric key</h3>
<figure class="fig">{gr_chart}<figcaption>Iterations to the highest success probability (≥0.95 at every size) against the expected classical tries N/2, for 3- to 14-bit keys.</figcaption></figure>
<p>The fitted growth is N<sup>{g['fitted_exponent_iterations_vs_N']:.3f}</sup> (theory: N<sup>0.5</sup>), a quadratic speed-up. Grover cuts AES-256 to about 128-bit strength, still out of reach.
This is why the system's message layer can stay AES-256-GCM.</p>

"""


try:
    QUANTUM_HTML = quantum_html()
except Exception as ex:
    QUANTUM_HTML = f"<h2>Quantum attack simulations</h2><p>Not available in this run ({E(type(ex).__name__)}: {E(ex)}).</p>"

# ------------------------------------------------------------------ page
CSS = """
:root{--bg:#f6f7f9;--panel:#ffffff;--ink:#14171c;--ink2:#4a5260;--ink3:#7a8392;--rule:#dfe3e9;--accent:#2a5bd7;
--pq:#2a78d6;--cl:#eb6834;--hy:#1baf7a;--sym:#8a8f99;--s1:#2a78d6;--s2:#eb6834;--s3:#1baf7a;--s4:#eda100;--s5:#e87ba4;
--ok:#1d7a3a;--okbg:#e3f3e8;--bad:#b3261e;--badbg:#fbe6e4;--warnbg:#fff4d6;
--fd:'Space Grotesk',system-ui,sans-serif;--fb:'IBM Plex Sans',system-ui,sans-serif;--fm:'IBM Plex Mono',ui-monospace,monospace}
@media (prefers-color-scheme:dark){:root:not([data-theme="light"]){--bg:#111317;--panel:#181b21;--ink:#eceef2;--ink2:#b6bdc9;--ink3:#8a93a3;--rule:#2b3039;--accent:#7ea2ff;
--pq:#3987e5;--cl:#d95926;--hy:#199e70;--sym:#8a8f99;--s1:#3987e5;--s2:#d95926;--s3:#199e70;--s4:#c98500;--s5:#d55181;--ok:#6fd08c;--okbg:#17301f;--bad:#ff8a80;--badbg:#3a1a18;--warnbg:#332a10;color-scheme:dark}}
:root[data-theme="dark"]{--bg:#111317;--panel:#181b21;--ink:#eceef2;--ink2:#b6bdc9;--ink3:#8a93a3;--rule:#2b3039;--accent:#7ea2ff;
--pq:#3987e5;--cl:#d95926;--hy:#199e70;--sym:#8a8f99;--s1:#3987e5;--s2:#d95926;--s3:#199e70;--s4:#c98500;--s5:#d55181;--ok:#6fd08c;--okbg:#17301f;--bad:#ff8a80;--badbg:#3a1a18;--warnbg:#332a10;color-scheme:dark}
body{background:var(--bg);color:var(--ink);font:15px/1.6 var(--fb)}
.wrap{max-width:1080px;margin:0 auto;padding-left:max(16px,env(safe-area-inset-left,0px));padding-right:max(16px,env(safe-area-inset-right,0px));padding-block:28px 64px}
h1,h2,h3{font-family:var(--fd);text-wrap:balance;line-height:1.2;margin:0}
h1{font-size:2.1rem;letter-spacing:-.01em}h2{font-size:1.35rem;margin-top:44px;padding-top:18px;border-top:1px solid var(--rule)}h3{font-size:1.02rem;margin-top:22px}
p,li{max-width:72ch}p{margin:10px 0}.lede{color:var(--ink2);font-size:1.05rem}
.meta{font:12.5px/1.5 var(--fm);color:var(--ink3);margin-top:8px}
.eyebrow{font:600 11.5px var(--fm);letter-spacing:.08em;text-transform:uppercase;color:var(--accent)}
.find{display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:12px;margin-top:18px}
.find div{background:var(--panel);border:1px solid var(--rule);border-radius:8px;padding:14px 16px;min-width:0}
.find b.n{display:block;font:600 1.45rem var(--fd);margin-bottom:2px}.find span{color:var(--ink2);font-size:.93rem}
.tw{overflow-x:auto;margin:12px 0;border:1px solid var(--rule);border-radius:8px;background:var(--panel)}
table{border-collapse:collapse;width:100%;font-size:13.5px;font-variant-numeric:tabular-nums}
th{font:600 11.5px var(--fm);letter-spacing:.04em;text-transform:uppercase;color:var(--ink3);text-align:left;padding:9px 10px;border-bottom:1px solid var(--rule);white-space:nowrap}
td{padding:7px 10px;border-bottom:1px solid var(--rule);white-space:nowrap}tr:last-child td{border-bottom:0}
td:not(:first-child){font-family:var(--fm);font-size:12.5px}
.pill{display:inline-block;font:600 11px var(--fm);padding:2px 7px;border-radius:99px;white-space:nowrap}
.p-pq{background:color-mix(in srgb,var(--pq) 16%,transparent);color:var(--ink)}.p-cl{background:color-mix(in srgb,var(--cl) 18%,transparent);color:var(--ink)}
.p-hy{background:color-mix(in srgb,var(--hy) 18%,transparent);color:var(--ink)}.p-ok{background:var(--okbg);color:var(--ok)}.p-bad{background:var(--badbg);color:var(--bad)}
.fig{background:var(--panel);border:1px solid var(--rule);border-radius:8px;padding:12px 10px 4px;margin:14px 0;overflow-x:auto}
.fig figcaption{font-size:12.5px;color:var(--ink3);padding:4px 6px 8px}
.chart{width:100%;min-width:620px;height:auto;display:block}
.chart .grid{stroke:var(--rule);stroke-width:1}.chart .axis{stroke:var(--ink3);stroke-width:1}
.chart .tick{fill:var(--ink3);font:11px var(--fm)}.chart .lab{fill:var(--ink);font:12px var(--fb);dominant-baseline:middle}
.chart .lab2{fill:var(--ink3);font:11px var(--fm)}.chart .val{fill:var(--ink2);font:11px var(--fm);dominant-baseline:middle}
.chart .axlab{fill:var(--ink2);font:12px var(--fb)}
.f-pq{fill:var(--pq)}.f-cl{fill:var(--cl)}.f-hy{fill:var(--hy)}.f-sym{fill:var(--sym)}
.chart .bar:hover rect:first-of-type{opacity:.8}
.ln{fill:none;stroke-width:2}.dot{stroke:var(--panel);stroke-width:2}.refline{fill:none;stroke:var(--ink3);stroke-width:1.5;stroke-dasharray:5 4}
.s1{stroke:var(--s1)}.dot.s1,.f-s1{fill:var(--s1)}.s2{stroke:var(--s2)}.dot.s2,.f-s2{fill:var(--s2)}.s3{stroke:var(--s3)}.dot.s3,.f-s3{fill:var(--s3)}
.s4{stroke:var(--s4)}.dot.s4,.f-s4{fill:var(--s4)}.s5{stroke:var(--s5)}.dot.s5,.f-s5{fill:var(--s5)}
.dot:hover{r:6}
.legend{display:flex;flex-wrap:wrap;gap:14px;font-size:12.5px;color:var(--ink2);padding:0 6px 6px}.legend i{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:6px;vertical-align:-1px}
.note{background:var(--warnbg);border-radius:8px;padding:10px 14px;font-size:.93rem;margin:12px 0;max-width:none}
code{font:12.5px var(--fm);background:color-mix(in srgb,var(--ink) 7%,transparent);padding:1px 5px;border-radius:4px}
ul{padding-left:20px}li{margin:4px 0}
a{color:var(--accent)}
"""

meth = f"""
<p>Every measurement was taken on one machine ({E(CPU)}, kernel {E(ENV.get('kernel','?'))}, {E(ENV.get('compiler','?'))}, {E(ENV.get('openssl','?').split('(')[0].strip())};
mains power at start: {'yes' if ENV.get('ac_online','').startswith('1') else 'no / unknown'}), with whatever else the owner was doing still running. All algorithms ran from the same binary built with the repo's own flags (<code>-O2</code>), each in its own process pinned to one
performance core. Every individual operation was timed separately.</p>
<ul>
<li><b>Interleaved rounds.</b> The {n_rounds} rounds each run all 14 algorithms in a fresh random order, so slow periods affect every algorithm equally. Tables report the median of the
per-round medians, with a bootstrap 95% confidence interval across rounds.</li>
<li><b>Clock normalisation.</b> This laptop's clock moved between {c1['min']:.2f} and {c1['max']:.2f} GHz during the run (median {c1['median']:.2f} GHz), because of power limits and
the other work on the machine. A fixed, latency-bound reference loop was timed on the same core next to every ~200 µs block of samples, and each sample was converted to
<b>estimated cycles</b>. Cycles remove the clock swings, so the cycle tables are the primary numbers. Raw µs are shown too but depend on the clock at the time.
The cycle estimate assumes 4 cycles per reference-loop iteration. That may shift all cycle values by the same factor, but it cannot change any ratio.</li>
<li><b>Parallel lanes.</b> RSA key generation (very slow, high variance) ran on a second core alongside the main measurements. Correctness stress and quantum simulations
ran afterwards, because running eight busy cores at once drove the performance cores down to ~0.4 GHz. A final solo phase repeated 15 rounds with nothing else of ours running.</li>
<li><b>What is not equal.</b> RSA, ECDH and the EVP ciphers are OpenSSL's hand-optimised assembly. ML-KEM is this repo's portable C++. The comparison is
<i>our implementation</i> against production classical code, not ML-KEM at its best.</li>
</ul>"""

page = f"""<title>Quantum IRC Benchmarks</title>
<meta name="claude:viewport-fit-sides" content="cover">
<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@400;600&family=IBM+Plex+Sans:wght@400;600&family=Space+Grotesk:wght@500;600&display=swap">
<style>{CSS}</style>
<div class="wrap">
<div class="eyebrow">Final-year project · long benchmark run · {E(DATE)}</div>
<h1>ML-KEM-768 Quantum IRC: performance, correctness and quantum resistance</h1>
<p class="lede">This page covers the repo's own ML-KEM (FIPS 203) implementation and the IRC chat built on it, measured against RSA-OAEP, ECDH (X25519, P-256, P-384), a hybrid X25519 + ML-KEM-768,
and AES-256-GCM / ChaCha20-Poly1305. It also includes a run against the real IRC server and Qiskit simulations of Shor and Grover. All numbers come from one
session ({E(START)}–{E(END)}); nothing is estimated except where marked.</p>
<div class="meta">{E(CPU)} · {n_rounds} interleaved rounds + {S.get('phase2_rounds', 0)} solo rounds · {tot_ex/1e6:.2f} M correctness exchanges · {'all decrypt checks passed' if ALLOK else 'SOME CHECKS FAILED – see tables'}</div>

<h2>Main findings</h2>
<div class="find">
<div><b class="n">{x(r768['decaps_kcyc'])} faster decaps</b><span>ML-KEM-768 vs RSA-7680 at the same ~192-bit classical strength. Key generation is {x(kgk('rsa7680')/kgk('mlkem768'))} faster.
Encapsulation is about equal ({x(r768['encaps_kcyc'])}).</span></div>
<div><b class="n">{x(r1024['decaps_kcyc'])} faster decaps</b><span>ML-KEM-1024 vs RSA-15360 (256-bit). One RSA-15360 key took a median of {t(S['rsakg']['rsa15360']['median'])} to generate ({S['rsakg']['rsa15360']['n']} samples).</span></div>
<div><b class="n">X25519 is {x(1/xr['encaps_kcyc'])} / {x(1/xr['decaps_kcyc'])} cheaper</b><span>than our ML-KEM-768 (encaps / decaps), with 37× smaller keys, but Shor breaks it.
The hybrid costs {100*(1/hy['encaps_kcyc']-1):.0f}% more than ML-KEM alone to encapsulate and {100*(1/hy['decaps_kcyc']-1):.0f}% more to decapsulate.</span></div>
<div><b class="n">{hs_d/1e3:.1f} ms → {hs_n/1e3:.2f} ms</b><span>IRC chat handshake on the real server. About 1 ms is crypto; the rest is Nagle plus TCP delayed-ACK.
Setting <code>TCP_NODELAY</code> makes it {hs_d/hs_n:.0f}× faster.</span></div>
<div><b class="n">-O3: {100*(o3['mlkem768'][1]-1):.0f}% faster decaps</b><span>Changing one compiler flag beats the repo's AVX2 NTT ({100*(av['mlkem768'][1]-1):.0f}%).
The AVX2 NTT also outputs unreduced coefficients ({E(avx_range)}), which changes the key and ciphertext bytes.</span></div>
<div><b class="n">{irc16:.1f}× hex overhead</b><span>For a 16 MiB message, the IRC client's hex wire format and line handling cost {irc16:.1f}× the crypto itself. The server's line buffering caps 1 MiB messages at ~{e2d['tput|1048576']['MBps']:.0f} MB/s.</span></div>
<div><b class="n">{tot_ex/1e6:.2f} M exchanges, 0 failures</b><span>Across ML-KEM-512/768/1024, plus {tot_t/1e3:,.0f} k tampered ciphertexts. None returned the real secret, and every rejection was deterministic.</span></div>
{f"<div><b class='n'>Shor {100*sum(v['factored'] for v in sh['by_base'].values())/sum(v['runs'] for v in sh['by_base'].values()):.0f}%, LWE ≈ chance</b><span>Shor factored 15 in {sum(v['factored'] for v in sh['by_base'].values())} of {sum(v['runs'] for v in sh['by_base'].values())} runs. The same period-finding attack recovers an LWE secret without error, and drops to chance once ML-KEM-style errors are added (details below).</span></div>" if sh else ""}
</div>

<h2>How the measurements were made</h2>
{meth}

<h2>Key exchange: per-operation cost</h2>
<p>A KEM view is used throughout. <b>KeyGen</b> makes the receiver's long-term keypair. <b>Encaps</b> is the sender producing a fresh 32-byte secret plus the bytes to send
(ML-KEM encapsulation, RSA-OAEP encryption of a random secret, or an ephemeral ECDH keypair plus derive). <b>Decaps</b> is the receiver recovering that secret.
RSA key generation comes from a dedicated sampler ({S['rsakg']['rsa7680']['n']} RSA-7680 keys, {S['rsakg']['rsa15360']['n']} RSA-15360 keys).</p>
<figure class="fig">{bars}
<div class="legend"><span><i style="background:var(--pq)"></i>post-quantum (ML-KEM)</span><span><i style="background:var(--hy)"></i>hybrid</span><span><i style="background:var(--cl)"></i>classical, broken by Shor</span></div>
<figcaption>Full key exchange (KeyGen + Encaps + Decaps), estimated cycles, log scale. Hover a bar for the static-key cost (Encaps + Decaps only, as in the IRC app,
which keeps long-term keys). RSA key generation is converted at the median clock.</figcaption></figure>
{table(["Algorithm", "Strength", "Quantum", "KeyGen cyc", "Encaps cyc", "Decaps cyc", "KeyGen µs", "Encaps µs", "Decaps µs", "pk B", "ct B"], kem_rows)}
<p>Message encryption (256-byte message; "KeyGen" here is HKDF session-key derivation):</p>
{table(["AEAD", "HKDF cyc", "Encrypt cyc", "Decrypt cyc", "Encrypt µs", "Decrypt µs"], sym_rows)}
<h3>At matched security (other ÷ ML-KEM, from cycles)</h3>
{table(["Pair", "KeyGen", "Encaps", "Decaps", "Public key size", "Ciphertext size"], ratio_rows)}
<p>Above 1× means ML-KEM is faster or smaller. RSA wins only on encapsulation at low security levels, and on key size below 192 bits. ECDH is faster and much smaller at
every level, but it is the classical scheme Shor breaks, which is why the hybrid exists.</p>
<h3>RSA key generation is slow and unpredictable</h3>
{table(["Key", "Samples", "Median", "Middle 50%", "Fastest", "Slowest", "Spread (CV)"], kg_rows)}
<p>RSA key generation searches for random primes, so its time varies widely (CV {min(v['cv_pct'] for v in S['rsakg'].values()):.0f}–{max(v['cv_pct'] for v in S['rsakg'].values()):.0f}%). ML-KEM key generation has no search, and its round-to-round confidence interval is under 1%.</p>

<h2>Message size</h2>
<p>This is the cost of one message, sender and receiver together, with a fresh key exchange for each message and keys already generated. Below ~64 KiB the key exchange dominates and every curve is flat.
Above that, AES dominates and the schemes converge. The IRC client path is the app's real code path (hex-encoded ciphertext, hex-encoded payload). It diverges at large sizes
because of hex conversion.</p>
<figure class="fig">{size_chart}<figcaption>Estimated cycles per message, log–log. 1 B to 256 MiB. Median of 6 rounds per point (3 rounds for the in-between and 32–256 MiB points, added afterwards on the same core); every decrypted message was checked against the original.</figcaption></figure>
{table(["Size"] + ["AES only", "ChaCha only", "ML-KEM-512+AES", "ML-KEM-768+AES", "ML-KEM-1024+AES", "X25519+AES", "Hybrid+AES", "RSA-2048+AES", "RSA-7680+AES", "RSA-15360+AES", "IRC client", "RSA-2048 direct"], size_rows)}
<p>The "RSA-2048 direct" column encrypts the message itself with RSA in 190-byte OAEP blocks. It reaches {kc(szk(262144,'rsa2048-direct'))} cycles at 256 KiB, against {kc(szk(262144,'aesgcm-repo'))} for AES,
which is why every real system uses a KEM plus AEAD.</p>

<h2>Session length</h2>
<p>This is the per-message cost when one key exchange is followed by M messages of 256 B. "Static" reuses the receiver's long-term key, as the IRC app does. "Ephemeral" also generates a new keypair per session,
which gives forward secrecy. ML-KEM-768 ephemeral costs {AM['mlkem768|ephemeral|1']['per_msg_kcyc']/AM['mlkem768|static|1']['per_msg_kcyc']:.1f}× static for a one-message session. RSA ephemeral is impractical: {kc(AM['rsa2048|ephemeral|1']['per_msg_kcyc'])} cycles for a one-message session.</p>
<figure class="fig">{am_chart}<figcaption>Cycles per message, static keys, log–log. From about 1,000 messages per session every scheme approaches the AES cost (~{kc(AM['mlkem768|static|10000']['per_msg_kcyc'])}).</figcaption></figure>
{table(["Scheme", "Keys", "M=1", "M=10", "M=100", "M=1000", "M=10000"], am_rows)}

<h2>Inside our ML-KEM</h2>
<h3>Compiler flags and the repo's AVX2 NTT</h3>
<p>Each variant was built from the same sources and timed over interleaved rounds. "Outputs" compares a hash of 100 deterministic keygen/encaps/decaps results against the shipped build.</p>
{table(["Level", "Build", "KeyGen cyc", "Encaps cyc", "Decaps cyc", "Speed-up enc/dec", "Outputs"], var_rows)}
<p class="note">The repo's AVX2 NTT is not used by the shipped library (<code>ntt_dispatch</code> is never called). When wired in, it agrees with the scalar NTT modulo q in all 2,000 tests,
but {E(mck['prim|ntt_output_range'].split('outside=')[-1])} of its output coefficients lie outside 0…q−1 (range {E(avx_range)}). The library does not reduce them before encoding,
so keys and ciphertexts change. They still round-trip inside this library, but another FIPS 203 implementation would reject such a public key in its input check.
It also saves only {100*(min(min(v) for v in av.values())-1):.0f}–{100*(max(max(v) for v in av.values())-1):.0f}%, because the forward NTT is a small part of the total. Reducing its output, or simply building with <code>-O3</code>, is the cheaper fix.</p>
<h3>Where the time goes</h3>
{table(["Component (ML-KEM-768 sizes)", "cycles", "µs"], comp_rows)}
{table(["Level", "K-PKE KeyGen cyc", "K-PKE Encrypt cyc", "K-PKE Decrypt cyc"], kpke_rows)}
<p>Hashing dominates the fixed costs. SHA3-256 over the 1184-byte public key and SHAKE256 over the ciphertext each cost about as much as {micro['prim|H_SHA3-256_1184B@kcyc']/micro['prim|ntt_scalar@kcyc']:.0f} forward NTTs.
Generating the 3×3 matrix (9 × sample_ntt) costs {kc(9*micro['prim|sample_ntt(SHAKE128 rejection)@kcyc'])} cycles, against {kc(op('x25519','decaps@kcyc'))} for one X25519 operation.</p>

<h2>The real IRC system, end to end</h2>
<p>The unmodified <code>irc/server.cpp</code> ran on loopback. A headless client used the app's own <code>crypto.hpp</code> path (ML-KEM-768, hex wire format, HKDF, AES-256-GCM).
"Default" uses the same socket options as the shipped client and server. "TCP_NODELAY" sets that option on both ends: for the server through an LD_PRELOAD shim, without editing its code.</p>
{table(["Operation", "default p50", "default p99", "TCP_NODELAY p50", "TCP_NODELAY p99"], e2_rows)}
<p>{"The " + f"{hs_d/1e3:.0f}" + " ms handshake is Linux's 40 ms delayed-ACK timer." if hs_d > 20e3 else "On this machine the default handshake did not hit the delayed-ACK stall (it usually costs ~40 ms on Linux)."} The server sends <code>CHAT_KEY</code> and <code>CHAT_REQUEST</code> as two small writes, and Nagle holds the second
until the first is acknowledged. Adding one <code>setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, …)</code> after <code>accept()</code>/<code>connect()</code> fixes it.
Registration and login are dominated by PBKDF2 (100,000 iterations, deliberately slow).</p>
<h3>Throughput, one sender pipelining to one receiver</h3>
{table(["Message", "default msg/s", "default MB/s", "NODELAY msg/s", "NODELAY MB/s"], tp_rows)}
<p>1 MiB messages run at the same ~{e2d['tput|1048576']['MBps']:.0f} MB/s with either setting, so the limit is the server. It appends every 8 KiB <code>recv()</code> to a string and rescans it from the start for
<code>\\n</code>, which is quadratic in line length, and each 1 MiB message is a 2 MiB hex line.</p>
<h3>Concurrent chat pairs (echo, 256 B)</h3>
{table(["Pairs", "echoes/s", "p50 round trip", "p99 round trip"], conc_rows)}
<p class="note">The server was pinned to one CPU and all clients to two. Throughput peaks at 4 pairs and then falls as threads contend for those 3 CPUs. This shows behaviour on a fixed small CPU budget, not the server's scaling limit.</p>

<h2>Timing-leak tests</h2>
<p>These are dudect-style tests: two input classes chosen at random per call, then a Welch t-test (|t| &gt; 4.5 means the classes are distinguishable), repeated at several
outlier cut-offs.</p>
{table(["Test", "Samples", "Mean class A", "Mean class B", "max |t|", "Result"], ct_rows)}
<ul>
<li><b>ML-KEM rejection is constant-time here.</b> Valid and tampered ciphertexts take the same time, so an attacker cannot tell from timing whether a forged ciphertext was rejected.</li>
<li><b>Decapsulation time does depend on the ciphertext contents</b> (reproduced, |t| ≈ 12–19). The control (same bytes at 512 addresses) shows no effect, so this is not cache placement.
GCC emits no division instructions (it is not the KyberSlash pattern), but <code>kpke.cpp</code> has data-dependent branches. Whether any of this timing depends on <i>secret</i> values is
<b>not established</b> by this test. A constant-time audit (e.g. valgrind/ctgrind with the secret key marked undefined) is the right next step.</li>
<li>The repo's AES-GCM takes about 3× longer to reject a bad tag, because it throws a C++ exception. That only reveals that the tag was invalid, which the receiver reports anyway.</li>
</ul>

<h2>Correctness at scale</h2>
{table(["Level", "Duration", "Keypairs", "Exchanges", "Mismatches", "Tampered ciphertexts", "Gave the real secret", "Non-deterministic rejections"], st_rows)}
<p>The theoretical decryption-failure rate for ML-KEM is 2<sup>−138</sup> or lower, so 0 failures is expected. The point of this run is that the implementation has no bugs that show up at this scale.
Every tampered ciphertext gave a pseudorandom secret that repeated when decapsulated twice, as FIPS 203's implicit rejection requires.</p>

{QUANTUM_HTML}

<h2>Effect of the parallel lanes (solo re-run)</h2>
<p>After everything else finished, {S.get('phase2_rounds', 0)} rounds ran again with no other benchmark lanes on the machine (median clock {c2['median'] if c2 else 0:.2f} GHz vs {c1['median']:.2f} GHz before).
If the cycle normalisation works, cycles should match and only µs should move. They do: cycles agree within {100*p2dev:.1f}% for every algorithm, while raw µs differ by up to {p2us:.1f}×.</p>
{table(["Algorithm", "Encaps cyc (main)", "Encaps cyc (solo)", "Decaps cyc (main)", "Decaps cyc (solo)", "Encaps µs (main)", "Encaps µs (solo)"], p2_rows)}

<h2>Limits and what was not measured</h2>
<ul>
<li><b>No comparison with an optimised ML-KEM</b> (liboqs / PQClean, reference and AVX2). This is the most useful missing comparison,
because it would show how far this implementation is from production ML-KEM.</li>
<li><b>No hardware counters or energy.</b> <code>perf</code> and RAPL energy counters normally need root. Cycles are estimated with the reference loop instead.</li>
<li><b>Background load and hyperthreads.</b> Normal desktop use continued throughout (median load average {S['rounds_load1']['median']:.1f}, max {S['rounds_load1']['max']:.1f}). The sibling hyperthread of the measuring core
was not reserved, which adds some spread that clock normalisation cannot remove. Interleaving makes it hit all algorithms equally.</li>
<li><b>No official NIST test vectors.</b> The repo's KAT tests are self-consistent only. Interoperability with other FIPS 203 implementations is not verified here.</li>
<li><b>Loopback only.</b> The IRC tests use TCP on one machine. They say nothing about Wi-Fi, Bluetooth mesh (Bitchat) or packet loss.</li>
{NOTES}
</ul>

<h2>Files</h2>
<p>All in <code>~/repos/irc-encrypted</code> (uncommitted): <code>pqc/benchmarks/bench_long.cpp</code>, <code>build_variants.sh</code>, <code>run_long.sh</code>, <code>run_gapfill.sh</code>, <code>run_extend.sh</code>,
<code>monitor.sh</code>, <code>nodelay_shim.c</code>, <code>summarize_long.py</code>, <code>make_report_html.py</code>; <code>irc/bench_irc.cpp</code>; <code>quantum_sim/extended.py</code>.
Raw data is in <code>pqc/benchmarks/results_long/</code>, with the number tables in <code>REPORT_LONG.md</code> and <code>summary.json</code>.</p>
</div>"""
(R / "REPORT_LONG.html").write_text(page)
print("wrote", R / "REPORT_LONG.html", len(page), "bytes")

# print version (for PDF via headless Chrome/Chromium): light theme, A4 landscape, nothing split across pages
PRINT_CSS = """<style>
@page{size:A4 landscape;margin:12mm 11mm}
body{font-size:11.5px;background:#fff!important}.wrap{max-width:none;padding:0!important}
h1{font-size:1.7rem}h2{font-size:1.15rem;margin-top:22px;break-after:avoid}h3{break-after:avoid}p,li{max-width:none}
.tw{overflow:visible}table{font-size:9.5px}td,th{padding:3px 5px}td:not(:first-child){font-size:9px}
.tw,.fig,.find div,tr{break-inside:avoid}.fig{overflow:visible}.chart{min-width:0;max-height:150mm}.find{grid-template-columns:repeat(4,1fr)}
</style>"""
doc = '<!doctype html><html lang="en"><head><meta charset="utf-8">' + page.replace("</style>", "</style>" + PRINT_CSS, 1)
i = doc.index('<div class="wrap">'); doc = doc[:i] + "</head><body>" + doc[i:] + "</body></html>"
(R / "REPORT_LONG_print.html").write_text(doc)
print("wrote", R / "REPORT_LONG_print.html")
