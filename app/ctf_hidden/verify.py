"""python -m app.ctf_hidden.verify [lab ...]: check the hidden tests discriminate.

For every exercise with hidden tests:
  * the lab's reference solution passes all of them,
  * an empty function fails at least one,
  * every NAIVE defense for that layer fails at least one (for some exercise that grades it).
"""
from __future__ import annotations

import sys

from app.defense_grader import grade_code, layer_by_id
from app.labs import LABS
from app.ctf_hidden import load


def verify(lab_id: str) -> bool:
    lab, mod = LABS[lab_id], load(lab_id)
    if not mod:
        print(f"{lab_id}: no hidden tests module"); return False
    ok = True
    naive_caught: dict[tuple[str, int], bool] = {}
    for ex, layers in sorted(mod.HIDDEN.items()):
        ref = {lid: layer_by_id(lab, lid)["solution"] for lid in layers}
        res = grade_code(lab, ex, ref, layers)
        bad = [r["name"] + (f" ({r['error']})" if r["error"] else "") for r in res if not r["ok"]]
        n = len(res)
        print(f"{lab_id} ex{ex}: reference {n - len(bad)}/{n}" + (f"  FAILS: {bad}" if bad else ""))
        ok &= not bad
        empty = grade_code(lab, ex, {lid: "function x(){}" for lid in layers}, layers)
        if all(r["ok"] for r in empty):
            print(f"  ✗ an empty function passes every test"); ok = False
        for lid in layers:
            for k, src in enumerate(getattr(mod, "NAIVE", {}).get(lid, [])):
                r = grade_code(lab, ex, {**ref, lid: src}, {lid: layers[lid]})
                naive_caught[(lid, k)] = naive_caught.get((lid, k), False) or not all(x["ok"] for x in r)
    for (lid, k), caught in sorted(naive_caught.items()):
        print(f"  NAIVE {lid}[{k}]: {'caught' if caught else '✗ PASSES EVERY TEST'}")
        ok &= caught
    print(f"{lab_id}: {'OK' if ok else 'PROBLEMS'}")
    return ok


if __name__ == "__main__":
    labs = sys.argv[1:] or sorted(l for l in LABS if load(l))
    sys.exit(0 if all([verify(l) for l in labs]) else 1)
