#!/usr/bin/env python3
"""Tables for the "bench under load" runs, from results/loaded/ (stdlib only).

    tools/loaded_table.py               full tables (this is results/loaded-summary.md)
    tools/loaded_table.py --headline    the compact table quoted in the README
    tools/loaded_table.py --check       fail unless results/loaded-summary.md and the README block
                                        between the loaded-headline markers equal the generated text

Inputs, per device (u64e-nios, c64u-rv) and job (rest-ftp-disk, uci-1mhz, uci-turbo), written by
tools/loaded_extract.py:
    PHASE-repK.txt   the bench result text of one bench cycle (phases L0 and L0e have no load)
    PHASE.json       the load metric alone and while the bench ran
Rules:
  * bench value of a phase = median over its bench cycles of the per-cycle median of the operation;
    ratio = that / the same value of the job's own idle phase L0 (each job has its own L0).
  * every job's L0 and L0e (idle again at the end) are shown, so a drift of the idle figure is visible.
  * SHA-256 (1 KB) and Keccak-f[1600] run for 1-4 ms: their ratios move by +-10 % between identical
    phases and are marked noisy; read them as "roughly", not as a measurement.
  * load ratio = during / alone (throughput, requests/s); for the C64 disk LOAD the metric is seconds per
    LOAD, so the ratio is the time ratio (1.00 = unaffected).
"""
import argparse, json, os, re, statistics, sys

HERE = os.path.dirname(os.path.abspath(__file__))
RES = os.path.join(os.path.dirname(HERE), "results")
README = os.path.join(os.path.dirname(HERE), "README.md")
BEGIN, END = "<!-- loaded-headline:begin -->", "<!-- loaded-headline:end -->"

DEVICES = [("u64e-nios", "Ultimate 64 Elite (Nios II)"), ("c64u-rv", "C64 Ultimate (RISC-V rvlite)")]
OPS = [("ecdsa_verify_p256", "P-256 verify"), ("ecdsa_verify_p384", "P-384 verify"),
       ("mlkem768_decaps", "ML-KEM-768 decaps"), ("mldsa65_verify", "ML-DSA-65 verify"),
       ("sha256_1k", "SHA-256 1 KB (noisy)"), ("keccak_f1600", "Keccak-f[1600] (noisy)")]
# (job, phase, label); the C64 clock is the C64 CPU, not the Ultimate's own core
PHASES = [
    ("rest-ftp-disk", "L1", "REST"),
    ("rest-ftp-disk", "L2", "FTP download"),
    ("rest-ftp-disk", "L3", "FTP upload"),
    ("rest-ftp-disk", "L4", "C64 disk LOAD"),
    ("uci-1mhz", "L5a", "UCI download, C64 1 MHz"),
    ("uci-1mhz", "L5b", "UCI echo, C64 1 MHz"),
    ("uci-turbo", "L5a48", "UCI download, C64 48 MHz"),
    ("uci-turbo", "L5b48", "UCI echo, C64 48 MHz"),
    ("uci-turbo", "L5a64", "UCI download, C64 64 MHz"),
    ("uci-turbo", "L5b64", "UCI echo, C64 64 MHz"),
]
OPRE = re.compile(r"^op=(\S+) n=(\d+) unit=(\S+) min=(\d+) median=(\d+) max=(\d+) check=(\S+)")


def parse(path):
    ops = {}
    for line in open(path):
        m = OPRE.match(line)
        if m:
            if m.group(7) != "ok":
                sys.exit("%s: %s check=%s" % (path, m.group(1), m.group(7)))
            ops[m.group(1)] = int(m.group(5))
    return ops


def bench(dev, job, phase):
    """-> ({op: median of per-cycle medians}, number of cycles) or None"""
    d = os.path.join(RES, "loaded", dev, job)
    files = sorted(f for f in os.listdir(d) if re.fullmatch(re.escape(phase) + r"-rep\d+\.txt", f)) if os.path.isdir(d) else []
    if not files:
        return None
    runs = [parse(os.path.join(d, f)) for f in files]
    out = {}
    for op, _ in OPS:
        v = [r[op] for r in runs if op in r]
        if v:
            out[op] = statistics.median(v)
    return out, len(runs)


def loadrec(dev, job, phase):
    p = os.path.join(RES, "loaded", dev, job, phase + ".json")
    return json.load(open(p)) if os.path.exists(p) else None


def fmt_ns(ns):
    if ns >= 1e9:
        return "%.2f s" % (ns / 1e9)
    if ns >= 1e6:
        return "%.2f ms" % (ns / 1e6)
    return "%.0f us" % (ns / 1e3)


def jobs_present(dev):
    return [j for j in ("rest-ftp-disk", "uci-1mhz", "uci-turbo") if os.path.isdir(os.path.join(RES, "loaded", dev, j))]


def ratio_rows(dev):
    rows = []
    for job in jobs_present(dev):
        base = bench(dev, job, "L0")
        if not base:
            continue
        for ph, label in [("L0", "idle (%s)" % job)] + [(p, l) for j, p, l in PHASES if j == job] + [("L0e", "idle again at the end")]:
            b = bench(dev, job, ph)
            if not b:
                continue
            cells = []
            for op, _ in OPS:
                if op not in b[0]:
                    cells.append("-")
                elif ph == "L0":
                    cells.append(fmt_ns(b[0][op]))
                else:
                    cells.append("%.2f" % (b[0][op] / base[0][op]))
            rows.append((label if ph not in ("L0", "L0e") else label, ph, job, b[1], cells))
    return rows


def fmt_val(r, unit):
    if r is None:
        return None
    if unit.startswith("requests"):
        return "%.1f/s, p95 %.0f ms" % (r["value"], r["p95_ms"])
    if unit == "KiB/s":
        return "%.1f KiB/s" % r["value"]
    return "%.1f s" % r["value"]


def load_rows(dev):
    rows = []
    for job, ph, label in PHASES:
        r = loadrec(dev, job, ph)
        if not r:
            continue
        a, d = r["alone"], r["during"]
        if d is None:
            continue
        rows.append(dict(label=label, unit=r["unit"], alone=a, during=d, reps=r["bench_reps"],
                         ratio=d["value"] / a["value"], job=job, phase=ph))
    return rows


def ratio_text(x):
    return "%.2f" % x


def tables():
    out = []
    out.append("# Bench under load: summary")
    out.append("")
    out.append("Generated by `tools/loaded_table.py` from the files under `results/loaded/`. See the README section \"Under load\" for what each load is and for the limits of these numbers.")
    out.append("")
    for dev, title in DEVICES:
        out.append("## %s" % title)
        out.append("")
        out.append("### Bench median per operation under each load, as a ratio to the idle baseline of the same job")
        out.append("")
        out.append("The idle row of each job gives the absolute median. Every other row is the ratio to it (1.00 = unaffected). \"cycles\" is the number of bench cycles behind the row (the median of their per-cycle medians). SHA-256 and Keccak are short operations and noisy (about +-10 % between identical phases).")
        out.append("")
        out.append("| row | cycles | " + " | ".join(l for _, l in OPS) + " |")
        out.append("|---|---|" + "---|" * len(OPS))
        for label, ph, job, n, cells in ratio_rows(dev):
            out.append("| %s | %d | %s |" % (label, n, " | ".join(cells)))
        out.append("")
        out.append("### Each load alone, and while the bench runs")
        out.append("")
        out.append("Metric: REST in requests/s with the 95th percentile of the request time; FTP and UCI in KiB/s; the disk LOAD in seconds per LOAD (median), so its ratio is a time ratio. For the UCI rows the figure is the KiB/s moved in both directions as seen by the host peer. Worst gap: REST, longest request; FTP, longest wait between two data chunks; UCI, longest silence between two chunks at the host; disk, longest single LOAD. n: requests, transfers, connections or LOADs behind the figure.")
        out.append("")
        out.append("| load | bench cycles | alone | during bench | during / alone | worst gap alone | worst gap during | n alone / during |")
        out.append("|---|---|---|---|---|---|---|---|")
        for r in load_rows(dev):
            a, d = r["alone"], r["during"]
            out.append("| %s | %d | %s | %s | %s | %.2f s | %.2f s | %d / %d |" % (
                r["label"], r["reps"], fmt_val(a, r["unit"]), fmt_val(d, r["unit"]), ratio_text(r["ratio"]),
                a["worst_gap_s"], d["worst_gap_s"], a["n"], d["n"]))
        out.append("")
    out.append("## Derived figures quoted in the README")
    out.append("")
    out.append("### C64 at 48 MHz against 64 MHz (C64 Ultimate)")
    out.append("")
    out.append("Ratio at 64 MHz divided by ratio at 48 MHz, per operation, for the same load (above 1.00: slower at 64 MHz).")
    out.append("")
    out.append("| load | " + " | ".join(l for _, l in OPS[:4]) + " | UCI KiB/s alone, 64 / 48 MHz | UCI KiB/s during, 64 / 48 MHz |")
    out.append("|---|" + "---|" * 6)
    dev = "c64u-rv"
    base = bench(dev, "uci-turbo", "L0")
    for a48, a64, label in (("L5a48", "L5a64", "UCI download"), ("L5b48", "L5b64", "UCI echo")):
        b48, b64 = bench(dev, "uci-turbo", a48), bench(dev, "uci-turbo", a64)
        r48, r64 = loadrec(dev, "uci-turbo", a48), loadrec(dev, "uci-turbo", a64)
        if not (b48 and b64 and base and r48 and r64):
            continue
        cells = ["%.2f" % ((b64[0][op] / base[0][op]) / (b48[0][op] / base[0][op])) for op, _ in OPS[:4]]
        out.append("| %s | %s | %.2f | %.2f |" % (label, " | ".join(cells),
                   r64["alone"]["value"] / r48["alone"]["value"], r64["during"]["value"] / r48["during"]["value"]))
    out.append("")
    out.append("### Errors recorded during the load phases")
    out.append("")
    any_err = False
    for dev, title in DEVICES:
        for job, ph, label in PHASES:
            r = loadrec(dev, job, ph)
            if r and (r["errors_recorded"] or (r["alone"] or {}).get("bad_connections") or (r["during"] or {}).get("bad_connections")):
                any_err = True
                out.append("- %s, %s: %d error records; connections that ended badly: %d alone, %d during" % (
                    title, label, r["errors_recorded"], (r["alone"] or {}).get("bad_connections", 0), (r["during"] or {}).get("bad_connections", 0)))
    if not any_err:
        out.append("None.")
    out.append("")
    out.append("### UCI throughput with the C64 at 1 MHz (KiB/s alone)")
    out.append("")
    for dev, title in DEVICES:
        v = []
        for ph in ("L5a", "L5b"):
            r = loadrec(dev, "uci-1mhz", ph)
            if r:
                v.append("%s %.1f" % ("download" if ph == "L5a" else "echo", r["alone"]["value"]))
        out.append("- %s: %s" % (title, ", ".join(v)))
    out.append("")
    return "\n".join(out)


def headline():
    out = []
    out.append("| load | U64 Elite: bench P-384 | U64 Elite: load during/alone | C64 Ultimate: bench P-384 | C64 Ultimate: load during/alone |")
    out.append("|---|---|---|---|---|")
    per = {}
    for dev, _ in DEVICES:
        base = {}
        for job in jobs_present(dev):
            base[job] = bench(dev, job, "L0")
        lr = {r["phase"]: r for r in load_rows(dev)}
        for job, ph, label in PHASES:
            b = bench(dev, job, ph)
            if not b or not base.get(job) or ph not in lr:
                continue
            per.setdefault(label, {})[dev] = ("%.2f" % (b[0]["ecdsa_verify_p384"] / base[job][0]["ecdsa_verify_p384"]), "%.2f" % lr[ph]["ratio"])
    for job, ph, label in PHASES:
        if label not in per:
            continue
        cells = []
        for dev, _ in DEVICES:
            cells += list(per[label].get(dev, ("n/a", "n/a")))
        out.append("| %s | %s |" % (label, " | ".join(cells)))
    return "\n".join(out)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--headline", action="store_true")
    ap.add_argument("--check", action="store_true")
    A = ap.parse_args()
    if A.check:
        bad = 0
        want = tables().rstrip("\n") + "\n"
        have = open(os.path.join(RES, "loaded-summary.md"), newline="").read().replace("\r\n", "\n")
        if have != want:
            print("results/loaded-summary.md differs from the generated tables")
            bad = 1
        rd = open(README, newline="").read().replace("\r\n", "\n")
        if BEGIN not in rd or END not in rd:
            print("README: loaded-headline markers missing")
            bad = 1
        else:
            block = rd.split(BEGIN, 1)[1].split(END, 1)[0].strip("\n")
            if block != headline():
                print("README headline table differs from the generated one")
                bad = 1
        print("loaded_table --check:", "FAIL" if bad else "ok")
        sys.exit(bad)
    print((headline() if A.headline else tables()).rstrip("\n"))


if __name__ == "__main__":
    main()
