"""Combined-chunk hunting queries — the repo's query-economy pattern (15.12).

Every XDR hunting enricher used to spend ONE hunting query per selected node.
Defender's hunting quota (~45 calls/min) and the 1.5 s throttle budget — not
scan logic — are the wall-clock constraint, so N selected nodes now cost
ceil(N / MAX_TARGETS_PER_QUERY) combined queries instead of N:

    table
    | where <target column> in~ ("t1", "t2", ...)     <- inline list; a
                                                         let/dynamic()
                                                         binding 400s
    | summarize <aggs> by <target key>, <group key>   <- target key column
                                                         keys the rows
    | partition by <target key> (top N by <metric> desc)  <- per-target cap

Live-probed facts this module exists to respect (15.12, Graph
runHuntingQuery endpoint — mocked unit tests happily pass queries the real
API rejects):

- `row_number() over (partition by ...)` window functions: 400. The
  per-target top-N cap MUST use the `partition by` operator instead.
- `partition by` hard limit: 64 distinct partition keys per query — chunk
  sizes stay below that (fuzzy matchers can double the key count, see the
  device enrichers).
- `partition by k (top N by a desc, b asc)`: multi-column sort inside the
  partition subquery is 400 — single sort column only; callers restore
  deterministic tie-breaking (and the final per-target cap) in Python.
- The partition key column IS present in the result rows.

The result contract preserves the FAILED-vs-validated-negative evidence
gate per target (the same gate the single-query enrichers always had):

- `None`  -> query FAILED (both combined and fallback): no statement allowed
- `[]`    -> query ANSWERED, nothing matched: validated negative
- `[...]` -> the target's hit rows

A failed COMBINED query never condemns its chunk: exactly that chunk is
retried per target with the original single-target shape, so one transport
failure costs at most one chunk's worth of extra queries, never correctness.
"""

import time
from typing import Any, Callable, Dict, List, Optional, Sequence

from flowsint_core.core.logger import Logger

from .client import XdrError

# Stay below the ~45 hunting calls/min tenant limit; failed queries still
# consume quota, so the gap is never skipped.
MIN_QUERY_INTERVAL_SECONDS = 1.5


def run_chunked_queries(
    client,
    sketch_id: str,
    enricher_name: str,
    targets: Sequence[str],
    max_per_query: int,
    batch_query: Callable[[List[str]], str],
    single_query: Callable[[str], str],
    targets_of: Callable[[Dict[str, Any]], Sequence[str]],
    throttle: Optional[Dict[str, int]] = None,
) -> Dict[str, Optional[List[Dict[str, Any]]]]:
    """Run combined hunting queries for `targets`, chunked by `max_per_query`.

    - `batch_query(chunk)` builds ONE combined query for the chunk (must
      summarize by the target key and `partition by` it — see module
      docstring for the live-probed shape constraints).
    - `single_query(target)` builds the original per-target fallback query.
    - `targets_of(row)` maps a combined-query row to the target(s) it
      belongs to (usually one; fuzzy matchers may return several). Rows
      belonging to no chunk target are dropped.
    - `throttle`: pass the SAME dict across multiple calls (e.g. an
      enricher with an identity + a CloudAppEvents pass) so the gap budget
      is shared — otherwise each pass starts its own counter and the first
      queries of consecutive passes fire back-to-back.

    Returns one entry per target: None = FAILED, [] = validated negative,
    non-empty list = hit rows. Deterministic chunk order (callers pass
    sorted targets) so runs are reproducible.
    """
    rows_by_target: Dict[str, Optional[List[Dict[str, Any]]]] = {}
    state = throttle if throttle is not None else {"queries_run": 0}

    def query(text: str) -> List[Dict[str, Any]]:
        if state["queries_run"]:
            time.sleep(MIN_QUERY_INTERVAL_SECONDS)
        state["queries_run"] += 1
        return client.hunting_query(text)

    for start in range(0, len(targets), max_per_query):
        chunk = list(targets[start : start + max_per_query])
        try:
            rows = query(batch_query(chunk))
        except XdrError as e:
            Logger.error(
                sketch_id,
                {
                    "message": f"{enricher_name}: combined hunting query failed for "
                    f"{len(chunk)} target(s): {e} — falling back to per-target queries"
                },
            )
            # Per-target fallback (the original single-query shape): one
            # transport failure never condemns the whole chunk's evidence.
            for target in chunk:
                try:
                    rows_by_target[target] = query(single_query(target))
                except XdrError as e2:
                    Logger.error(
                        sketch_id,
                        {"message": f"{enricher_name}: hunting query failed for "
                         f"'{target}': {e2}"},
                    )
                    rows_by_target[target] = None
            continue

        attributed: Dict[str, List[Dict[str, Any]]] = {t: [] for t in chunk}
        for row in rows:
            for owner in targets_of(row):
                if owner in attributed:
                    attributed[owner].append(row)
        rows_by_target.update(attributed)

    return rows_by_target
