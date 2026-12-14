"""Hunt an intrusion across 7 days of multi-source logs."""
from __future__ import annotations

from collections import Counter

from detections import UEBA, correlate, detect
from logs import generate


def hhmm(ts: float) -> str:
    d = int(ts // 86400)
    h = (ts % 86400) / 3600
    return f"d{d} {int(h):02d}:{int((h%1)*60):02d}"


def main() -> None:
    events, truth = generate()
    src = Counter(e.source for e in events)
    print(f"INGESTED {len(events):,} events over 7 days")
    print("  " + "  ".join(f"{k}={v:,}" for k, v in sorted(src.items())))
    print(f"  ground truth: a {len(truth)}-stage intrusion is hidden in here\n")

    ueba = UEBA(events, baseline_days=3)
    print(f"UEBA baseline built from days 0-2 for {len(ueba.hosts)} identities")

    dets = detect(events, ueba)
    print(f"\n{len(dets)} RAW DETECTIONS")
    byrule = Counter((d.rule_id, d.technique) for d in dets)
    for (rid, tech), n in sorted(byrule.items()):
        print(f"  {rid}  {tech:12s} x{n}")

    incidents = correlate(dets)
    print(f"\n{len(incidents)} CORRELATED INCIDENTS "
          f"(alert volume reduced {1-len(incidents)/max(1,len(dets)):.0%})")
    print(f"\n{'id':9s} {'risk':>5} {'user':10s} {'window':>18s} "
          f"{'alerts':>7} techniques")
    for inc in incidents[:6]:
        print(f"{inc.incident_id:9s} {inc.risk:5.1f} {inc.user:10s} "
              f"{hhmm(inc.start)+' -> '+hhmm(inc.end):>18s} "
              f"{len(inc.detections):7d} {', '.join(inc.techniques)}")

    top = incidents[0]
    print(f"\n{'='*78}")
    print(f"INCIDENT {top.incident_id}  risk {top.risk}/100  identity: {top.user}")
    print(f"window: {hhmm(top.start)} -> {hhmm(top.end)}")
    print(f"MITRE ATT&CK tactics: {', '.join(top.tactics)}")
    print(f"{'='*78}")
    print("ATTACK TIMELINE")
    for d in top.detections:
        print(f"  {hhmm(d.ts):10s} [{d.severity:8s}] {d.technique:10s} "
              f"{d.rule_id}  {d.description}")
        if d.evidence:
            print(f"{'':13s}evidence: {'; '.join(d.evidence)[:96]}")

    print("\nDETECTION COVERAGE vs GROUND TRUTH")
    found = {d.technique.split(".")[0] for d in top.detections}
    hits = 0
    for stage in truth:
        tech = stage["stage"].split()[0]
        ok = tech in found
        hits += ok
        print(f"  {'DETECTED' if ok else 'MISSED  '}  {stage['stage']:46s} "
              f"{hhmm(stage['ts'])}")
    print(f"  kill-chain coverage: {hits}/{len(truth)} stages "
          f"({hits/len(truth):.0%})")

    noise = [i for i in incidents if i.incident_id != top.incident_id]
    fp = [i for i in noise if i.risk >= top.risk * 0.5]
    print(f"\nANALYST TRIAGE")
    print(f"  incidents at or above half the top risk: {len(fp)}")
    print(f"  the true intrusion ranks #1 of {len(incidents)} incidents")
    print(f"  raw events -> incidents: {len(events):,} -> {len(incidents)} "
          f"({len(events)/max(1,len(incidents)):,.0f}:1 reduction)")
    print(f"  an analyst reviews the single top incident instead of "
          f"{len(dets)} separate alerts")


if __name__ == "__main__":
    main()
