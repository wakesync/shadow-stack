"""Independent integer-state implementations. Mutations change behavior, not verdicts."""

type State = dict[str, int]


def exclusive_lease(s: State, event: str, m: str, limit: int) -> State:
    if event == "silence":
        s["silent"] = 1
    if event == "death":
        s["dead"] = 1
    if event in ("takeover", "wrongHead"):
        expected = s["head"] - int(event == "wrongHead")
        if (s["dead"] or m == "steal_live") and (expected == s["head"] or m == "ignore_head"):
            s.update(
                owner=3 - s["owner"],
                oldGen=s["gen"],
                gen=s["gen"] + int(m != "reuse_generation"),
                dead=0,
                silent=0,
            )
    if event in ("writeCurrent", "staleWrite"):
        token = s["gen"] if event == "writeCurrent" else s["oldGen"]
        s["wrote"] = int(not s["dead"] and (token == s["gen"] or m == "allow_stale"))
    return s


def idempotency_dedup(s: State, event: str, m: str, limit: int) -> State:
    if event == "tick":
        s["ttl"] = max(0, s["ttl"] - 1)
    elif event == "evict":
        if not s["ttl"] or m == "early_evict":
            s["payload"] = 0
    else:
        payload = 1 if event == "submit" else 2
        if not s["ttl"] and not (m == "cache_forever" and s["applied"]):
            s.update(payload=payload, ttl=limit, applied=s["applied"] + 1)
        elif m == "double_apply":
            s["applied"] += 1
        s["result"] = s["applied"] if s["payload"] == payload or m == "accept_conflict" else 0
    return s


def bounded_drain_quarantine(s: State, event: str, m: str, limit: int) -> State:
    if (
        event == "admit"
        and (not s["blocked"] or m == "bypass_block")
        and (not s["draining"] or m == "admit_late")
    ):
        s.update(active=1, jobs=s["jobs"] + 1)
    if event == "quarantine":
        s.update(active=0, blocked=1)
    if event == "release":
        s["blocked"] = 0
    if event == "drain":
        s["draining"] = 1
    if event == "finish":
        s["jobs"] = max(0, s["jobs"] - 1)
    if event == "tick" and s["draining"]:
        s["left"] = max(0, s["left"] - 1)
        if (not s["left"] and m != "skip_force") or m == "drop_early":
            s["jobs"] = 0
    return s


def monotonic_conservation(s: State, event: str, m: str, limit: int) -> State:
    if event == "advance":
        s["frontier"] += 1
    if event == "older" and m == "regress":
        s["frontier"] = 0
    if event == "transfer" and s["debit"] and (not s["spent"] or m == "replay_spend"):
        s["spent"] = 1
        s["debit"] -= 1
        s["credit"] += 2 if m == "mint" else 1
    if event == "overdraw" and m == "overdraft":
        s.update(debit=-1, credit=limit + 1)
    return s


def review_fsm(s: State, event: str, m: str, limit: int) -> State:
    h = s["head"]
    if event == "authorVote" and m == "self_approve":
        s["a"] = h
    if event == "familyA":
        s["a"] = h
    if event == "familyB":
        s["b"] = h
    if event == "green":
        s["ci"] = h
    if event == "pushHead":
        s.update(head=h + 1, merged=0)
    if (
        event == "merge"
        and not s["parked"]
        and s["a"] == h
        and (s["b"] == h or m == "one_family")
        and (s["ci"] == h or m == "stale_ci")
    ):
        s["merged"] = 1
    if event == "retry" and not (s["merged"] or s["parked"]):
        s["retries"] += 1
        s["parked"] = int(s["retries"] >= limit and m != "unbounded")
    return s
