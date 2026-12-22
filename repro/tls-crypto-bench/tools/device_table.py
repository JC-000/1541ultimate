#!/usr/bin/env python3
"""Summarise the on-device result files (results/u64e-nios-*.txt, results/c64u-rv-*.txt).

    tools/device_table.py                  per-device tables + cross-CPU ratios
    tools/device_table.py --cpi COUNTS.txt [COUNTS2.txt] --clock HZ [--device c64u-rv|u64e-nios]
                                           cycles per instruction of one device
    tools/device_table.py --validation     timer cross-checks, polling effect, fixed cost per pass
    tools/device_table.py --all            everything, as in results/device-summary.md

Rules (all stated in the README):
  * default columns: min of the mins, median of the medians over the three default passes and,
    for the six operations they contain, the three keccak-compact runs (k1..k3).
  * "quoted" value: MIN when the median of the default passes is under 10 ms
    (a short operation overlaps the 5 ms system tick with a probability that
    makes the median flip between two modes), MEDIAN otherwise.  The same rule
    (decided on the default passes) is applied to the small and o2 columns.
  * every sample contains the per-sample timer overhead (printed in each header
    as timer_overhead); nothing is subtracted from the tables.  Only --cpi
    subtracts it, and subtracts the count file's own timer_overhead from the
    instruction count.
  * cycles/instruction = (min - timer_overhead) * clock / instructions, with the
    clock in Hz given by --clock (--all uses cpu_clock_hz_nominal of the header).
    For the Nios the instruction count is the RV32IM count, a proxy: the unit is
    then cycles per RV32IM instruction, not per Nios instruction.
Stdlib only.
"""
import argparse, glob, os, re, statistics, sys

DEVICES = {
    "u64e-nios": "Ultimate 64 Elite (Nios II)",
    "c64u-rv": "C64 Ultimate (RISC-V rvlite)",
}
SHORT_NS = 10e6  # 10 ms
ORDER = ["ecdsa_verify_p256", "ecdsa_verify_p384", "ecdh_p256", "ecdh_p256_keygen",
         "x25519", "x25519_keygen", "rsa3072_verify", "sha256_1k", "sha384_1k",
         "aes128gcm_16k", "chacha20poly1305_16k", "keccak_f1600", "keccak_f1600_compact",
         "shake256_1k", "mlkem768_keygen", "mlkem768_encaps", "mlkem768_decaps",
         "mldsa65_verify", "mldsa87_verify"]
OPRE = re.compile(r"^op=(\S+) n=(\d+) unit=(\S+) min=(\d+) median=(\d+) max=(\d+) check=(\S+)")


def parse(path):
    """-> dict(ops={op: (n, min, median, max)}, overhead=float, clock=float|None, unit=str)"""
    ops, overhead, clock, unit = {}, None, None, None
    for line in open(path):
        m = OPRE.match(line)
        if m:
            if m.group(7) != "ok":
                sys.exit("%s: %s check=%s" % (path, m.group(1), m.group(7)))
            ops[m.group(1)] = (int(m.group(2)), int(m.group(4)), int(m.group(5)), int(m.group(6)))
            unit = m.group(3)
        elif line.startswith("# timer_overhead:") and overhead is None:
            overhead = float(line.split(":")[1])
        elif line.startswith("# cpu_clock_hz_nominal:"):
            clock = float(line.split(":")[1])
    return dict(ops=ops, overhead=overhead, clock=clock, unit=unit)


def load(res, dev, pattern):
    return [parse(p) for p in sorted(glob.glob(os.path.join(res, "%s-%s.txt" % (dev, pattern))))]


def fmt(ns):
    if ns is None:
        return "-"
    if ns >= 1e9:
        return "%.2f s" % (ns / 1e9)
    if ns >= 1e6:
        return "%.2f ms" % (ns / 1e6)
    return "%.1f us" % (ns / 1e3)


def agg(files, op):
    """min of mins, median of medians over the files that have the op"""
    mins = [f["ops"][op][1] for f in files if op in f["ops"]]
    meds = [f["ops"][op][2] for f in files if op in f["ops"]]
    if not mins:
        return None
    return min(mins), statistics.median(meds), len(mins)


def device_rows(res, dev):
    d = load(res, dev, "default-pass?")
    sm = load(res, dev, "small")
    o2 = load(res, dev, "o2-?")
    kc = load(res, dev, "keccak-compact-k?")
    rows = {}
    for op in ORDER:
        # the keccak-compact runs (six operations, more samples each) are pooled with the default passes
        a = agg(d + kc, op)
        if a is None:
            continue
        mn, md, npass = a
        use_min = md < SHORT_NS
        s, o = agg(sm, op), agg(o2, op)  # one small file, two o2 files
        pick = (lambda x: None if x is None else (x[0] if use_min else x[1]))
        rows[op] = dict(mn=mn, md=md, passes=npass, kind="min" if use_min else "median",
                        q=mn if use_min else md, small=pick(s), o2=pick(o))
    # keccak_f1600_compact only exists in the k runs: pool them with the default passes for keccak_f1600
    return rows, dict(default=d, small=sm, o2=o2, kc=kc)


def tables(res):
    out, all_rows = [], {}
    for dev, title in DEVICES.items():
        rows, files = device_rows(res, dev)
        all_rows[dev] = rows
        ov = [f["overhead"] for k in files.values() for f in k if f["overhead"] is not None]
        clk = next((f["clock"] for f in files["default"] if f["clock"]), None)
        out.append("### %s" % title)
        out.append("")
        out.append("Files: %d default passes, %d small, %d o2, %d keccak-compact runs. "
                   "Nominal clock %.1f MHz. Timer overhead per sample (included in every "
                   "value below): %.1f to %.1f us." % (
                       len(files["default"]), len(files["small"]), len(files["o2"]),
                       len(files["kc"]), clk / 1e6, min(ov) / 1e3, max(ov) / 1e3))
        out.append("")
        out.append("| operation | quoted | basis | min | median | median/min | small (quoted) | o2 (quoted) | o2 / default |")
        out.append("|---|---|---|---|---|---|---|---|---|")
        for op, r in rows.items():
            ratio = "%.2f" % (r["o2"] / r["q"]) if r["o2"] else "-"
            out.append("| `%s` | %s | %s | %s | %s | %.3f | %s | %s | %s |" % (
                op, fmt(r["q"]), r["kind"], fmt(r["mn"]), fmt(r["md"]), r["md"] / r["mn"],
                fmt(r["small"]), fmt(r["o2"]), ratio))
        out.append("")
    # cross-CPU ratios
    n, r = all_rows["u64e-nios"], all_rows["c64u-rv"]
    out.append("### Nios time / RISC-V time (default configuration, -Os)")
    out.append("")
    out.append("Both sides use the MIN when either side's operation is short (default median under 10 ms), "
               "otherwise both use the MEDIAN.")
    out.append("")
    out.append("| operation | basis | Nios | RISC-V | Nios / RISC-V |")
    out.append("|---|---|---|---|---|")
    for op in ORDER:
        if op in n and op in r:
            k = "min" if "min" in (n[op]["kind"], r[op]["kind"]) else "median"
            key = "mn" if k == "min" else "md"
            out.append("| `%s` | %s | %s | %s | %.2f |" % (
                op, k, fmt(n[op][key]), fmt(r[op][key]), n[op][key] / r[op][key]))
    out.append("")
    return "\n".join(out), all_rows


def counts_file(paths):
    """merge instruction-count files (later files add ops; same op must agree)"""
    counts, over = {}, 0
    for path in paths:
        f = parse(path)
        over = int(f["overhead"] or over)
        for op, v in f["ops"].items():
            if op in counts and counts[op] != v[1]:
                sys.exit("%s: count of %s differs from an earlier file" % (path, op))
            counts[op] = v[1]
    return counts, over


def cpi(res, dev, counts_paths, clock):
    counts, c_over = counts_file(counts_paths)
    files = load(res, dev, "default-pass?") + load(res, dev, "keccak-compact-k?")
    ov = statistics.mean(f["overhead"] for f in files)
    out = ["| operation | device min | RV32IM instructions | cycles / instruction |", "|---|---|---|---|"]
    res_cpi = {}
    for op in ORDER:
        mins = [f["ops"][op][1] for f in files if op in f["ops"]]
        if not mins or op not in counts:
            continue
        t = min(mins) - ov
        instr = counts[op] - c_over
        c = t * 1e-9 * clock / instr
        res_cpi[op] = c
        out.append("| `%s` | %s | %d | %.2f |" % (op, fmt(min(mins)), instr, c))
    return "\n".join(out), res_cpi


def keccak_share(res, perms_path, dev="c64u-rv"):
    perms = {}
    for line in open(perms_path):
        m = re.match(r"# keccak_perms op=(\S+) per_iter=(\d+)", line)
        if m and int(m.group(2)) > 0:
            perms[m.group(1)] = int(m.group(2))
    rows, files = device_rows(res, dev)
    pool = files["default"] + files["kc"]
    kmin = min(f["ops"]["keccak_f1600"][1] for f in pool)
    out = ["Permutation time used: min of keccak_f1600 over %d files = %s." % (len(pool), fmt(kmin)), "",
           "| operation | permutations | permutations x time | operation time (quoted) | Keccak share |",
           "|---|---|---|---|---|"]
    for op, k in perms.items():
        if op not in rows or op == "keccak_f1600":
            continue
        t = rows[op]["q"]
        out.append("| `%s` | %d | %s | %s (%s) | %.1f %% |" % (
            op, k, fmt(k * kmin), fmt(t), rows[op]["kind"], 100.0 * k * kmin / t))
    return "\n".join(out)


VERIFY_PREFIX = ("ecdsa_verify", "rsa3072_verify", "mldsa")  # these ops also get one untimed must-fail run


def validation(res):
    """timer cross-checks and polling effect, from timer-validation.txt and the result files"""
    meta = {}
    for line in open(os.path.join(res, "timer-validation.txt")):
        if line.startswith("file="):
            kv = dict(x.split("=") for x in line.split())
            meta[kv["file"]] = kv
    out = []
    for dev, title in DEVICES.items():
        out.append("### %s" % title)
        out.append("")
        out.append("Single-operation run (`ecdsa_verify_p384`, polled every 1 s):")
        out.append("")
        fn = "%s-p384-poll1s.txt" % dev
        f = parse(os.path.join(res, fn))
        n, _, med, _ = f["ops"]["ecdsa_verify_p384"]
        el = float(meta[fn]["elapsed_ms"]) / 1e3
        wall = float(meta[fn]["wall_first_complete_s"])
        pred = (n + 1) * med / 1e9
        out.append("- n = %d timed runs plus one untimed must-fail run; (n+1) x median = %.3f s; device elapsed = %.3f s (%+.2f %%)."
                   % (n, pred, el, 100 * (pred - el) / el))
        out.append("- first poll that saw `complete`: %.1f s after the PUT; device elapsed %.3f s (%+.2f %%; polling interval 1 s)."
                   % (wall, el, 100 * (wall - el) / el))
        d = load(res, dev, "default-pass?")
        dmed = statistics.median(x["ops"]["ecdsa_verify_p384"][2] for x in d)
        dmin = min(x["ops"]["ecdsa_verify_p384"][1] for x in d)
        out.append("- polling every 1 s against every 15 s (default passes): median %+.2f %%, min %+.2f %% (P-384)."
                   % (100 * (med - dmed) / dmed, 100 * (f["ops"]["ecdsa_verify_p384"][1] - dmin) / dmin))
        out.append("")
        out.append("Full passes (polled every 15 s): sum of (n x median) over the 18 operations, plus one more median for each "
                   "verify operation (the untimed must-fail run), against device elapsed:")
        out.append("")
        out.append("| pass | sum of n x median | + must-fail runs | device elapsed | remainder |")
        out.append("|---|---|---|---|---|")
        for i in (1, 2, 3):
            fn = "%s-default-pass%d.txt" % (dev, i)
            tot = tot2 = 0.0
            for line in open(os.path.join(res, fn)):
                m = OPRE.match(line)
                if m:
                    k, md = int(m.group(2)), int(m.group(5)) / 1e9
                    tot += k * md
                    tot2 += (k + (1 if m.group(1).startswith(VERIFY_PREFIX) else 0)) * md
            el = float(meta[fn]["elapsed_ms"]) / 1e3
            out.append("| %d | %.2f s | %.2f s | %.2f s | %.2f s |" % (i, tot, tot2, el, el - tot2))
        out.append("")
    return "\n".join(out)


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--results", default=os.path.join(here, "..", "results"))
    ap.add_argument("--cpi", metavar="COUNTS", nargs="+", help="one or more rv32im count files")
    ap.add_argument("--clock", type=float, help="Hz, for --cpi")
    ap.add_argument("--device", default="c64u-rv", choices=list(DEVICES))
    ap.add_argument("--all", action="store_true")
    ap.add_argument("--validation", action="store_true", help="timer cross-checks and polling effect")
    a = ap.parse_args()
    res = a.results
    if a.cpi:
        if not a.clock:
            ap.error("--cpi needs --clock")
        print(cpi(res, a.device, a.cpi, a.clock)[0])
        return
    if a.validation:
        print(validation(res))
        return
    text, _ = tables(res)
    if not a.all:
        print(text)
        return
    counts = [os.path.join(res, "rv32im-default-wordmem.txt"),
              os.path.join(res, "rv32im-default-keccak-compact-wordmem.txt")]
    print("# On-device results summary\n")
    print("Generated by `tools/device_table.py --all` from the files in this directory. "
          "Quoted value: MIN for operations whose default median is under 10 ms, MEDIAN otherwise. "
          "The per-sample timer overhead is included in every value.\n")
    print("## Tables\n")
    print(text)
    print("## Cycles per instruction\n")
    print("Instruction counts: `rv32im-default-wordmem.txt` and `rv32im-default-keccak-compact-wordmem.txt` (MEM=word, GCC 13.2 with "
          "-msave-restore, so a different compiler from the device images: approximate). "
          "Formula: (min - timer_overhead) x clock / (instructions - count timer overhead). "
          "Clocks are the nominal clocks printed in the headers.\n")
    for dev in ("c64u-rv", "u64e-nios"):
        clk = parse(sorted(glob.glob(os.path.join(res, dev + "-default-pass1.txt")))[0])["clock"]
        extra = ("" if dev == "c64u-rv" else
                 " The unit here is cycles per RV32IM instruction of the same operation (a proxy: "
                 "Nios II instructions were not counted).")
        print("### %s, %.1f MHz\n" % (DEVICES[dev], clk / 1e6))
        if extra:
            print(extra.strip() + "\n")
        print(cpi(res, dev, counts, clk)[0])
        print()
    print("## Timer cross-checks, polling, fixed cost\n")
    print(validation(res))
    print("## Keccak share of the post-quantum operations (RISC-V)\n")
    print(keccak_share(res, os.path.join(res, "host-default-count-keccak.txt")))
    print()


if __name__ == "__main__":
    main()
