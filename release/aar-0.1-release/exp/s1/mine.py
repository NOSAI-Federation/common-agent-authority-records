# Claude's independent interval evaluator (round 7). Different algorithm from GPT's:
# it cuts the possible signing window W = (-inf, u] into elementary pieces at every
# binding boundary and asks, piece by piece, which parties the context says held the key.
# Bindings are half-open [from, until); None means explicitly unbounded.
import json, sys
from math import inf
def lo(r): return -inf if r["from"] is None else r["from"]
def hi(r): return inf if r["until"] is None else r["until"]
def contains(r, t): return lo(r) <= t < hi(r)
def pieces(rows, u):
    """Representative points, one per elementary piece of W. -inf stands for (-inf, first cut)."""
    cuts = sorted({x for r in rows for x in (r["from"], r["until"]) if x is not None and x <= u})
    pts = [-inf] + cuts
    if u != inf and u not in pts: pts.append(u)
    return pts
def holds(r, p):
    # membership of a piece: for -inf, binding must be unbounded below; else point test
    return r["from"] is None and (r["until"] is None or r["until"] > -inf) if p == -inf else contains(r, p)
def upper(case):
    b = [p["upper"] for p in case.get("proofs", []) if p["state"] == "established"]
    o = case.get("observation")
    if o and o.get("trusted") and o.get("artifact") == case["artifact"]: b.append(o["upper"])
    return min(b, default=inf)
def attribution(case):
    rows = case["bindings"]
    if not rows: return "unresolved:KEY_BINDING_UNAVAILABLE"
    parties = case["parties"]
    if case["issuer"] not in parties: return "unresolved:ISSUER_IDENTITY_UNRESOLVED"
    me = parties[case["issuer"]]
    if not {r["party"] for r in rows} <= set(parties.values()): return "unresolved:CONTEXT_INVALID"
    u = upper(case)
    seen_conflict = all_me = all_other = True; any_me = False
    seen_conflict = False
    for p in pieces(rows, u):
        owners = {r["party"] for r in rows if holds(r, p)}
        if len(owners) > 1: seen_conflict = True
        if owners != {me}: all_me = False
        if not owners or me in owners: all_other = False
        if me in owners: any_me = True
    if seen_conflict: return "unresolved:CONTEXT_CONFLICT"
    if all_me: return "established"
    if all_other and not any_me: return "failed:ATTRIBUTION_FAILED"
    return "unresolved:KEY_VALIDITY_UNRESOLVED"
def representation(case):
    if case.get("attribution") != "established": return "unresolved:RECIPIENT_UNRESOLVED"
    if case["same_party"] is None: return "unresolved:RECIPIENT_UNRESOLVED"
    if case["same_party"]: return "established"
    u = upper(case); k = case["kind"]
    auth = [r for r in case["authorizations"] if r["kind"] == k]
    comp = [r for r in case["complete"] if r["kind"] == k]
    pts = pieces(auth + comp, u)
    if all(any(holds(r, p) for r in auth) for p in pts): return "established"
    if all(any(holds(r, p) for r in comp) for p in pts) and not any(holds(r, p) for r in auth for p in pts):
        return "failed:RECIPIENT_MISMATCH"
    return "unresolved:RECIPIENT_UNRESOLVED"
def run(path):
    data = json.load(open(path)); bad = 0
    for c in data:
        got = (attribution if c["type"] == "attribution" else representation)(c)
        ok = got == c["expected"]; bad += not ok
        print(("PASS" if ok else "FAIL"), c["id"], got, "" if ok else "expected " + c["expected"])
    print(f"{len(data)-bad}/{len(data)}")
if __name__ == "__main__": run(sys.argv[1])
