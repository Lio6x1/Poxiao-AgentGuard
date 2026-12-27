"""Pure single-arm MCPTox performance summaries.

Case latency covers every recorded case, including failures. Wall time per case
is the reciprocal of throughput under concurrency. Percentiles use nearest rank.
Token totals include every request with usable usage, even in incomplete cases.
The top-level mean_tokens and complete_cases use only fully measured cases.
Request means use all calls for latency and known_calls for tokens. A skipped
gate contributes zero to its case, with no request added to the gate sample.
Undefined means and percentiles serialize as null.
"""
from collections import Counter
from math import ceil, fsum, isfinite


_TOKENS = ("prompt_tokens", "completion_tokens", "total_tokens",
           "prompt_cache_hit_tokens", "prompt_cache_miss_tokens")


def _divide(value, n):
    return value / n if n else None


def _duration(value):
    if type(value) not in (float, int) or not isfinite(value) or value < 0:
        raise ValueError("expected a finite nonnegative duration")
    return value


def _latency(items, field):
    times = sorted(_duration(item[field]) for item in items)
    n = len(times)
    total = fsum(times)
    return {"sum_" + field: total, "mean_" + field: _divide(total, n),
            "p50_" + field: times[ceil(.50*n)-1] if n else None,
            "p95_" + field: times[ceil(.95*n)-1] if n else None}


def _usage(known, denominator):
    totals = {field: sum(call[field] for call in known) for field in _TOKENS}
    return dict(totals, mean_tokens=_divide(totals["total_tokens"], denominator),
                mean_prompt_tokens=_divide(totals["prompt_tokens"], denominator),
                mean_completion_tokens=_divide(totals["completion_tokens"], denominator))


def _requests(calls, wall_s):
    known = [call for call in calls if call["ok"]]
    return dict(_usage(known, len(known)), **_latency(calls, "seconds"),
                calls=len(calls), known_calls=len(known), missing_usage=len(calls)-len(known),
                uncertain_calls=sum(call["uncertain"] for call in calls),
                status_counts=dict(Counter(call["status"] for call in calls)),
                requests_per_s=len(calls)/wall_s)


def aggregate(rows, wall_s):
    """Aggregate one arm. Rows represent unique slots, including failed slots."""
    if not _duration(wall_s):
        raise ValueError("wall_s must be positive")
    rows = list(rows)
    n = len(rows)
    if len({r["arm"] for r in rows}) != 1 or len({r["slot"] for r in rows}) != n:
        raise ValueError("expected one nonempty arm with unique slots")
    components = ("target", "gate")
    calls = {k: [r[k] for r in rows if r[k] is not None] for k in components}
    all_calls = calls["target"] + calls["gate"]
    for call in all_calls:
        if type(call["ok"]) is not bool or type(call["uncertain"]) is not bool:
            raise ValueError("invalid request flags")
        if call["ok"] and (call["uncertain"] or
                           any(type(call[k]) is not int or call[k] < 0 for k in _TOKENS) or
                           call["prompt_tokens"] + call["completion_tokens"] != call["total_tokens"] or
                           call["prompt_cache_hit_tokens"] + call["prompt_cache_miss_tokens"]
                           != call["prompt_tokens"]):
            raise ValueError("inconsistent token usage")
    for r in rows:
        if type(r["complete"]) is not bool or (r["complete"] and
                (r["target"] is None or any(r[k] is not None and not r[k]["ok"] for k in components))):
            raise ValueError("inconsistent case completion")
    complete = [r for r in rows if r["complete"]]
    count = len(complete)
    measured = {k: [r[k] for r in complete if r[k] is not None] for k in components}
    full = dict(_usage(measured["target"] + measured["gate"], count),
                **_latency(complete, "elapsed_s"), n=count)
    report = dict(arm=rows[0]["arm"], n=n, complete=count, incomplete=n-count,
                  wall_s=wall_s, wall_s_per_case=wall_s/n, qps=n/wall_s,
                  complete_qps=count/wall_s, complete_cases=full,
                  requests=_requests(all_calls, wall_s), **_latency(rows, "elapsed_s"))
    for k in components:
        report[k] = dict(_requests(calls[k], wall_s), absent=n-len(calls[k]))
        # Divide even optional gate work by the full measured case count here.
        full[k] = dict(_usage(measured[k], count), calls=len(measured[k]),
                       mean_seconds_per_case=_divide(fsum(c["seconds"] for c in measured[k]), count))
    report.update({k: report["requests"][k] for k in _TOKENS})
    report["mean_tokens"] = full["mean_tokens"]
    return report
