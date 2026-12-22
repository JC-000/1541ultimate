#!/usr/bin/env python3
"""Turn the raw output of a loaded-CPU bench campaign into the sanitized files under results/loaded/.

    tools/loaded_extract.py --raw RAWDIR --out results/loaded

This is the provenance of the committed inputs; you only need it if you ran your own campaign.
loaded_table.py reads the files this writes, never the raw directories.

RAWDIR holds, per device, one directory per job.  A job directory has phases.json (one record per phase)
and phase-NAME/{events.json,rep1/result.txt,rep1/state.json,...}.  The raw files carry LAN addresses, host
names and local paths, so nothing is copied except

  * each bench result text, byte for byte (the device header holds no address; the script refuses a text
    that contains an IPv4 address, a MAC address or a path), and
  * one small JSON per load phase: the load metric alone and while the bench runs.

Layout of RAWDIR (names are the arguments --job-map gives; the default map is the one used for the kit):
    <device>/<jobdir>/phases.json        device in {u64e-nios, c64u-rv}
Metric definitions (all stated in the README, "Under load"):
  REST         requests per second over the window; p95 of the request latency.
  FTP down/up  KiB/s = bytes / sum of transfer times (gaps between transfers excluded).
  C64 disk     median seconds per LOAD; "worst" is the longest single LOAD.
  UCI          KiB/s moved in both directions, seen by the host peer, connections weighted by the part of
               their duration inside the window.
  worst gap    longest silence inside a transfer (REST: longest request; disk: longest LOAD;
               FTP: longest wait between two data chunks; UCI: longest gap between two chunks at the host).
  alone        the load running with no bench; during = the window of the bench cycles: from the PUT to the
               last 15 s poll that still saw the bench running (REST/FTP/disk), or to the estimated end of
               the bench (UCI: sum of n x median of its operations + 2 s).
Stdlib only.
"""
import argparse, json, os, re, statistics, sys

DEVICES = ("u64e-nios", "c64u-rv")
JOBS = {  # job name in results/loaded -> subdirectory of RAWDIR/<device>
    "rest-ftp-disk": "full/job-full1",
    "uci-1mhz": "uci/job-uci1",
    "uci-turbo": "uci/job-uci-turbo",
}
BAD = [re.compile(p) for p in (r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", r"(?i)\b[0-9a-f]{2}(:[0-9a-f]{2}){5}\b", r"/Users/", r"/home/", r"/private/")]


def clean(text, what):
    for rx in BAD:
        m = rx.search(text)
        # version strings like "1.51" are fine; only four-part dotted numbers and the other patterns are refused
        if m:
            sys.exit("%s: refusing to copy, matches %s: %r" % (what, rx.pattern, m.group(0)))
    return text


def pct(xs, p):
    xs = sorted(xs)
    k = (len(xs) - 1) * p / 100.0
    lo = int(k)
    hi = min(lo + 1, len(xs) - 1)
    return xs[lo] + (xs[hi] - xs[lo]) * (k - lo)


def jload(p):
    with open(p) as f:
        return json.load(f)


def windows_simple(job, ph):
    """(reps' bench windows) for REST/FTP/disk: PUT to the last poll that still saw 'running'."""
    out = []
    for i, r in enumerate(ph["reps"]):
        if not (r.get("t_put") and r.get("est_end")):
            continue
        st = jload(os.path.join(job, "phase-%s/rep%d/state.json" % (ph["name"], i + 1)))
        last_run = max([h[0] for h in st["history"] if h[1] == "running"] or [0])
        end = min(r["t_done"], r["t_put"] + max(last_run, r["est_busy_s"]))
        out.append((r["t_put"], end))
    return out


def simple_metric(kind, evs):
    if not evs:
        return None
    lat = sorted(e["t1"] - e["t0"] for e in evs)
    return lat, evs


def rest_ftp_disk(job, ph, evs):
    kind = ph["kind"]
    idle = ph["idle"]
    wins = windows_simple(job, ph)
    if kind.startswith("L4-"):
        c0, c1 = wins[0][0], wins[-1][1]
        sel = [e for e in evs if e["t0"] >= c0 and e["t1"] <= c1]
        win = c1 - c0
    else:
        sel = [e for e in evs if any(a <= e["t0"] < b for a, b in wins)]
        win = sum(b - a for a, b in wins)
    lat = sorted(e["t1"] - e["t0"] for e in sel)
    if kind.startswith("L1"):
        name, unit = "REST GET /v1/version, back to back", "requests/s"
        alone = dict(n=idle["n"], value=idle["per_s"], p95_ms=round(1000 * idle["lat_p95_s"], 1), worst_gap_s=idle["stall_s"])
        during = dict(n=len(sel), value=round(len(sel) / win, 2), p95_ms=round(1000 * pct(lat, 95), 1),
                      worst_gap_s=round(max(max(lat), max(e["maxgap"] for e in sel)), 3))
    elif kind.startswith("L2") or kind.startswith("L3"):
        name = "FTP download of a 1.5 MiB file, back to back" if kind.startswith("L2") else "FTP upload of a 1.5 MiB file, back to back"
        unit = "KiB/s"
        alone = dict(n=idle["n"], value=round(idle["KiB_s"], 1), worst_gap_s=idle["maxgap_s"])
        during = dict(n=len(sel), value=round(sum(e["bytes"] for e in sel) / 1024 / sum(lat), 1), worst_gap_s=round(max(e["maxgap"] for e in sel), 3))
    else:
        name, unit = "C64 types LOAD from a mounted D64 (100 blocks), back to back", "s per LOAD (median)"
        alone = dict(n=idle["n"], value=round(idle["lat_median_s"], 2), worst_gap_s=round(idle["lat_max_s"], 2))
        during = dict(n=len(sel), value=round(statistics.median(lat), 2), worst_gap_s=round(max(lat), 2))
    return dict(load=name, unit=unit, alone=alone, during=during, bench_reps=len(wins))


def uci_metrics(evs, hz, wins):
    hb = ht = cb = ct = 0.0
    gp = []
    n = bad = 0
    for e in evs:
        d = e["t1"] - e["t0"]
        ov = sum(max(0.0, min(e["t1"], w1) - max(e["t0"], w0)) for w0, w1 in wins)
        if ov <= 0:
            continue
        if not e["ok"]:
            bad += 1
            continue
        f = min(1.0, ov / d)
        p, c = e["info"]["peer"], e["info"]["c64"]
        n += 1
        hb += (p["bytes_sent"] + p["bytes_recv"]) / 1024 * f
        ht += (p["t_end"] - p["t_first"]) * f
        cb += (c["rx"] + c["tx"]) / 1024 * f
        ct += (c["t1"] - c["t0"]) / hz * f
        gp.append(p["maxgap"])
    if not n:
        return None
    return dict(n=n, value=round(hb / ht, 2), value_c64_view=round(cb / ct, 2), worst_gap_s=round(max(gp), 2), bad_connections=bad)


def uci(job, ph, evs):
    reps = [r for r in ph["reps"] if r.get("t_put") and r.get("est_end")]
    q = [(e["info"]["c64"]["t1"] - e["info"]["c64"]["t0"]) / (e["t1"] - e["t0"]) for e in evs if e["ok"]]
    hz = statistics.median(q) if q else 60.0
    if reps:
        a0, a1 = ph["t_start"], reps[0]["t_put"]
        ea = [e for e in evs if e["t0"] >= a0 and e["t1"] <= a1]
        alone = uci_metrics(ea, hz, [(a0, a1)])
        during = uci_metrics(evs, hz, [(r["t_put"], r["est_end"]) for r in reps])
    else:
        alone, during = uci_metrics(evs, hz, [(0.0, 1e12)]), None
    name = ph["kind"]
    variant = "download" if "L5a" in name else "echo (512-byte blocks)"
    return dict(load="C64 TCP through the UCI network target, %s" % variant, unit="KiB/s", alone=alone, during=during, bench_reps=len(reps))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--raw", required=True)
    ap.add_argument("--out", required=True)
    A = ap.parse_args()
    for dev in DEVICES:
        for jname, sub in JOBS.items():
            job = os.path.join(A.raw, dev, sub)
            if not os.path.isdir(job):
                print("skip %s/%s (no %s)" % (dev, jname, job))
                continue
            od = os.path.join(A.out, dev, jname)
            os.makedirs(od, exist_ok=True)
            for ph in jload(os.path.join(job, "phases.json")):
                pn = ph["name"]
                for i, r in enumerate(ph["reps"]):
                    src = os.path.join(job, "phase-%s/rep%d/result.txt" % (pn, i + 1))
                    if not os.path.exists(src):
                        continue
                    with open(src) as f:
                        txt = clean(f.read(), src)
                    with open(os.path.join(od, "%s-rep%d.txt" % (pn, i + 1)), "w") as f:
                        f.write(txt)
                evf = os.path.join(job, "phase-%s/events.json" % pn)
                if not os.path.exists(evf) or ph["kind"] == "L0":
                    continue
                evs = jload(evf)
                if ph["kind"].startswith("L5"):
                    rec = uci(job, ph, evs)
                else:
                    rec = rest_ftp_disk(job, ph, evs)
                rec["phase"] = pn
                rec["phase_kind"] = ph["kind"]
                rec["errors_recorded"] = len(ph.get("errors", []))
                s = clean(json.dumps(rec, indent=1, sort_keys=True) + "\n", pn)
                with open(os.path.join(od, "%s.json" % pn), "w") as f:
                    f.write(s)
            print("wrote", od)


if __name__ == "__main__":
    main()
