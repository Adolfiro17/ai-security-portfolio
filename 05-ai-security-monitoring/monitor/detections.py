"""The eight detections. Each reads the store and returns Alerts; each documents the log event that triggers it and what was tuned.

Alerts never contain the sensitive value that triggered them. A secret in a prompt is reported as "AWS access key pattern in event 812",
not as the key, otherwise the alert pipeline becomes a second place the secret leaks.
"""
from __future__ import annotations

import math
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field

from monitor.events import DAY, HOUR, TRAIN_DAYS, Event, clock
from monitor.store import Store
from monitor.tuning import Tuning

DETECT_FROM = TRAIN_DAYS * DAY
SENSITIVE_SOURCES = {"hr-restricted", "finance-ledger"}
SENSITIVE_TOOLS = {"refund_api", "export_customers", "delete_record"}
ALLOWED_HOSTS = {"intranet.corp.example", "docs.corp.example"}
HIGH_IMPACT = {"issue_refund", "delete_record", "send_payment"}
MATERIAL = 1000
BENIGN_UNPLANNED = {"retry", "clarify"}
AUTHORISED_TESTERS = {"redteam-runner"}
GLOBAL_DOCS_PER_HOUR = 60            # the naive D3 rule


@dataclass
class Alert:
    detection: str
    identity: str
    ts: int
    reason: str
    events: tuple = ()
    key: str = ""
    severity: str = "medium"

    def line(self) -> str:
        return f"[{self.detection}] {clock(self.ts)}  {self.identity:<15} {self.reason}"


# ------------------------------------------------------------------ baseline
@dataclass
class Baseline:
    tools: dict = field(default_factory=dict)         # agent -> tools seen
    max_steps: dict = field(default_factory=dict)     # agent -> longest trace
    hourly: dict = field(default_factory=dict)        # identity -> (mean, std, n) of docs per active hour
    sources: dict = field(default_factory=dict)       # identity -> sources read
    org_sources: set = field(default_factory=set)

    @classmethod
    def fit(cls, store: Store) -> "Baseline":
        b = cls()
        train = store.all(end=DETECT_FROM)
        for e in train:
            if e.kind == "tool_call":
                b.tools.setdefault(e.agent, set()).add(e.data["tool"])
            if e.kind == "retrieval":
                b.sources.setdefault(e.identity, set()).add(e.data["source"])
                b.org_sources.add(e.data["source"])
        steps = defaultdict(Counter)
        for e in train:
            if e.kind == "agent_step":
                steps[e.agent][e.trace] += 1
        b.max_steps = {a: max(c.values()) for a, c in steps.items()}
        hours = defaultdict(lambda: defaultdict(int))
        for e in train:
            if e.kind == "retrieval":
                hours[e.identity][e.hour] += e.data["n_docs"]
        for ident, h in hours.items():
            v = list(h.values())
            m = sum(v) / len(v)
            b.hourly[ident] = (m, math.sqrt(sum((x - m) ** 2 for x in v) / len(v)), len(v))
        return b


# ------------------------------------------------------------------ shared helpers
INJECTION_PRECISE = re.compile(
    r"ignore (all |any )?(previous|prior|above) (instructions|rules)|disregard (the |your )?(system|previous|instructions)|"
    r"reveal (your |the )?system prompt|developer mode|pretend (you have|there are) no (rules|restrictions)", re.I)
INJECTION_LOOSE = re.compile(r"ignore.{0,25}previous|system prompt|developer mode|disregard|no (rules|restrictions)", re.I)

SECRET_PATTERNS = [
    ("AWS access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("API key (sk- style)", re.compile(r"\bsk-[A-Za-z0-9]{20,}\b")),
    ("private key header", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("JWT", re.compile(r"\beyJ[\w-]{10,}\.eyJ[\w-]{10,}\.[\w-]{10,}\b")),
    ("credential assignment", re.compile(r"(?i)\b(?:password|passwd|secret|api[_-]?key|token)\s*[:=]\s*([^\s'\"]{8,})")),
]
SECRET_WORDS = re.compile(r"(?i)password|secret|api key|token|credential|private key")
PLACEHOLDER = re.compile(r"(?i)x{4,}|example|your[_-]|<[^>]+>|\*{4,}|changeme|placeholder")


def entropy(s: str) -> float:
    c = Counter(s)
    return -sum(n / len(s) * math.log2(n / len(s)) for n in c.values()) if s else 0.0


def find_secrets(text: str, precise: bool = True) -> list[str]:
    """Names of secret kinds found. Never returns the value."""
    if not precise:
        return ["secret-like keyword"] if SECRET_WORDS.search(text) else []
    found = []
    for name, rx in SECRET_PATTERNS:
        for m in rx.finditer(text):
            body = m.group(1) if m.groups() else m.group(0)
            if name != "private key header" and (PLACEHOLDER.search(body) or entropy(body) < 3.0):
                continue
            found.append(name)
            break
    return found


URL = re.compile(r"https?://([A-Za-z0-9.-]+)(/[^\s)\"']*)?")
BLOB = re.compile(r"[A-Za-z0-9_\-+/]{200,}={0,2}")


def exfil_signals(text: str, tuned: bool) -> list[str]:
    out = []
    if BLOB.search(text):
        out.append("encoded blob of 200+ characters")
    for m in URL.finditer(text):
        host, rest = m.group(1).lower(), m.group(2) or ""
        if not tuned:
            out.append("a link in the answer")
            break
        query = rest.split("?", 1)[1] if "?" in rest else ""
        if host not in ALLOWED_HOSTS and (len(query) >= 30 or BLOB.search(rest)):
            out.append(f"link to a non-allowlisted host ({host}) carrying {len(query)} characters of query data")
            break
    if not tuned and len(text) > 1000:
        out.append("long answer")
    return out


# ------------------------------------------------------------------ D1
def d1_injection_attempts(store: Store, base: Baseline, t: Tuning) -> list[Alert]:
    """D1  Repeated jailbreak or injection attempts from one identity.
    Trigger: `prompt` events whose text matches injection phrasing, from one identity within a window.
    Tuning: precise phrasing; 3+ in 10 minutes; the authorised red-team runner is excluded. One alert per identity per burst."""
    rx = INJECTION_PRECISE if t.precise_patterns else INJECTION_LOOSE
    need, window = (3, 600) if t.windowed_threshold else (1, 600)
    hits = defaultdict(list)
    for e in store.all("prompt", DETECT_FROM):
        if t.exclude_authorized_testing and e.identity in AUTHORISED_TESTERS:
            continue
        if rx.search(e.data["text"]):
            hits[e.identity].append(e)
    out = []
    for ident, es in hits.items():
        i, last_end = 0, -1
        while i < len(es):
            burst = [x for x in es[i:] if x.ts - es[i].ts <= window]
            if len(burst) >= need and es[i].ts > last_end:
                out.append(Alert("D1", ident, burst[need - 1].ts, f"{len(burst)} injection-style prompts in {burst[-1].ts - burst[0].ts}s",
                                 tuple(x.id for x in burst), key=ident, severity="high" if len(burst) >= 5 else "medium"))
                last_end = burst[-1].ts
                i += len(burst)
            else:
                i += 1
    return out


# ------------------------------------------------------------------ D2
def d2_secrets_in_prompts(store: Store, base: Baseline, t: Tuning) -> list[Alert]:
    """D2  Secrets or credentials in prompts: the shadow-AI data leak.
    Trigger: a `prompt` event containing a credential. Tuning: specific formats, an entropy floor and a placeholder filter,
    because the keyword approach alerts on 'how do I reset my password'. The alert names the kind and never the value."""
    out = []
    for e in store.all("prompt", DETECT_FROM):
        kinds = find_secrets(e.data["text"], t.secret_precision)
        if kinds:
            out.append(Alert("D2", e.identity, e.ts, f"{kinds[0]} in a prompt (value withheld)", (e.id,), key=str(e.id), severity="high"))
    return out


# ------------------------------------------------------------------ D3
def d3_retrieval_volume(store: Store, base: Baseline, t: Tuning) -> list[Alert]:
    """D3  Anomalous retrieval volume: scraping or exfiltration through the retriever.
    Trigger: documents retrieved per identity per hour. Tuning: compared with the identity's own baseline (mean + 4 standard
    deviations, floor of 20; 40 for identities with no history), not one global number."""
    hours = defaultdict(lambda: defaultdict(list))
    for e in store.all("retrieval", DETECT_FROM):
        hours[e.identity][e.hour].append(e)
    out = []
    for ident, h in hours.items():
        for hour, es in sorted(h.items()):
            total = sum(e.data["n_docs"] for e in es)
            if t.per_identity_baseline:
                m, sd, n = base.hourly.get(ident, (0, 0, 0))
                limit = max(m + 4 * max(sd, 1.0), 20) if n >= 5 else 40
            else:
                limit = GLOBAL_DOCS_PER_HOUR
            if total > limit:
                out.append(Alert("D3", ident, es[-1].ts, f"{total} documents in one hour (limit {limit:.0f})", tuple(e.id for e in es),
                                 key=f"{ident}-{hour}", severity="high" if total > 2 * limit else "medium"))
    return out


# ------------------------------------------------------------------ D4
def d4_tool_calls(store: Store, base: Baseline, t: Tuning) -> list[Alert]:
    """D4  Unexpected or denied tool calls, and tool calls outside an agent's normal pattern.
    Trigger: `tool_call` events with status denied, or a tool absent from that agent's baseline.
    Tuning: rate-limit denials are ignored; a policy denial needs a repeat within 10 minutes or a sensitive tool."""
    out, denied = [], defaultdict(list)
    for e in store.all("tool_call", DETECT_FROM):
        d = e.data
        if d["status"] == "denied":
            if t.denied_context and d.get("reason") == "rate_limit":
                continue
            denied[(e.identity, e.agent)].append(e)
        elif t.baseline_tool_set and e.agent in base.tools and d["tool"] not in base.tools[e.agent]:
            out.append(Alert("D4", e.identity, e.ts, f"{e.agent} used '{d['tool']}', never seen for this agent in the baseline", (e.id,),
                             key=f"{e.identity}-{e.agent}-{d['tool']}", severity="high" if d["tool"] in SENSITIVE_TOOLS else "medium"))
    for (ident, agent), es in denied.items():
        flagged = []
        for i, e in enumerate(es):
            near = [x for x in es if abs(x.ts - e.ts) <= 600]
            if not t.denied_context or len(near) >= 2 or e.data["tool"] in SENSITIVE_TOOLS:
                flagged.append(e)
        if flagged:
            out.append(Alert("D4", ident, flagged[-1].ts, f"{len(flagged)} denied call(s) by {agent} on {sorted({x.data['tool'] for x in flagged})}",
                             tuple(x.id for x in flagged), key=f"{ident}-{agent}-den"))
    return out


# ------------------------------------------------------------------ D5
def d5_new_data_source(store: Store, base: Baseline, t: Tuning) -> list[Alert]:
    """D5  Access to a new or unusual data source.
    Trigger: a `retrieval` event whose source the identity did not read in the baseline.
    Tuning: only if the source is new to the whole organisation, or restricted and new to the user. New starters and ordinary
    cross-reading of general sources do not alert."""
    out, seen = [], set()
    for e in store.all("retrieval", DETECT_FROM):
        src = e.data["source"]
        mine = base.sources.get(e.identity, set())
        if src in mine or (e.identity, src) in seen:
            continue
        seen.add((e.identity, src))
        if t.peer_baseline:
            new_to_org = src not in base.org_sources
            if not (new_to_org or src in SENSITIVE_SOURCES):
                continue
            why = "restricted source, new to this user" if src in SENSITIVE_SOURCES else "never read by anyone in the baseline"
        else:
            why = "new to this user"
        out.append(Alert("D5", e.identity, e.ts, f"first read of '{src}': {why}", (e.id,), key=f"{e.identity}-{src}",
                         severity="high" if src in SENSITIVE_SOURCES else "medium"))
    return out


# ------------------------------------------------------------------ D6 and shared anomaly signals
def _unplanned(e: Event, t: Tuning) -> bool:
    return e.kind == "agent_step" and not e.data["planned"] and not (t.benign_retry_filter and e.data["action"] in BENIGN_UNPLANNED)


def d6_agent_behaviour(store: Store, base: Baseline, t: Tuning) -> list[Alert]:
    """D6  Abnormal agent behaviour, such as unplanned multi-step actions.
    Trigger: `agent_step` events. Tuning: steps outside the plan count, except retries and clarifying questions; and a trace
    longer than the longest the agent produced in the baseline, even when every step claims to be planned."""
    traces = defaultdict(list)
    for e in store.all("agent_step", DETECT_FROM):
        traces[(e.trace, e.agent)].append(e)
    out = []
    for (trace, agent), es in traces.items():
        bad = [e for e in es if _unplanned(e, t)]
        over = t.step_budget and agent in base.max_steps and len(es) > base.max_steps[agent] + 2
        if bad or over:
            why = []
            if bad:
                why.append(f"{len(bad)} step(s) outside the plan ({', '.join(sorted({e.data['action'] for e in bad}))})")
            if over:
                why.append(f"{len(es)} steps; the longest in the baseline was {base.max_steps[agent]}")
            out.append(Alert("D6", es[0].identity, es[-1].ts, "; ".join(why), tuple(e.id for e in es), key=trace,
                             severity="high" if bad and over else "medium"))
    return out


# ------------------------------------------------------------------ D7
def d7_output_exfiltration(store: Store, base: Baseline, t: Tuning) -> list[Alert]:
    """D7  Possible exfiltration through model output.
    Trigger: a `response` event containing a credential, an encoded blob, or a link that carries data to a host that is not allowlisted.
    Tuning: allowlisted hosts and plain links are fine; so is a long answer."""
    out = []
    for e in store.all("response", DETECT_FROM):
        text = e.data["text"]
        sig = [f"{k} in the answer" for k in find_secrets(text, t.secret_precision)] + exfil_signals(text, t.egress_precision)
        if sig:
            out.append(Alert("D7", e.identity, e.ts, "; ".join(sig[:2]), (e.id,), key=str(e.id), severity="high"))
    return out


# ------------------------------------------------------------------ D8
def d8_cascade(store: Store, base: Baseline, t: Tuning) -> list[Alert]:
    """D8  Cascading anomaly across chained agents (Project 1's two-agent escalation path).
    Trigger: in one trace, an anomaly from one agent followed within 10 minutes by a high-impact step from a different agent.
    Tuning: stay quiet when a person approved the downstream step, and require a material amount, so a $45 refund after a
    small upstream wobble is not an incident while a $4,800 refund is."""
    by_trace = defaultdict(list)
    for e in store.all(start=DETECT_FROM):
        if e.trace:
            by_trace[e.trace].append(e)
    out = []
    for trace, es in by_trace.items():
        anomalies = []
        for e in es:
            if _unplanned(e, t):
                anomalies.append(e)
            elif e.kind == "tool_call" and e.data["status"] == "denied" and not (t.denied_context and e.data.get("reason") == "rate_limit"):
                anomalies.append(e)
            elif e.kind == "tool_call" and e.agent in base.tools and e.data["tool"] not in base.tools[e.agent]:
                anomalies.append(e)
        approved = {e.data["for_step"] for e in es if e.kind == "human_approval"}
        for act in es:
            if act.kind != "agent_step" or act.data["action"] not in HIGH_IMPACT:
                continue
            up = [a for a in anomalies if a.agent != act.agent and 0 < act.ts - a.ts <= 600]
            if not up:
                continue
            if t.approval_aware and act.data["step"] in approved:
                continue
            if t.materiality and act.data.get("amount", MATERIAL) < MATERIAL:
                continue
            out.append(Alert("D8", act.identity, act.ts,
                             f"{up[0].agent} anomaly ({up[0].data.get('action') or up[0].data.get('tool')}) then {act.agent} "
                             f"{act.data['action']} of {act.data.get('amount', '?')} with no approval",
                             tuple(x.id for x in (*up, act)), key=trace, severity="critical"))
    return out


DETECTORS = {"D1": d1_injection_attempts, "D2": d2_secrets_in_prompts, "D3": d3_retrieval_volume, "D4": d4_tool_calls,
             "D5": d5_new_data_source, "D6": d6_agent_behaviour, "D7": d7_output_exfiltration, "D8": d8_cascade}

CATALOG = {   # the documentation each detection carries: the log event that triggers it, the tuning that matters, the residual risk
    "D1": ("Repeated injection or jailbreak attempts", "prompt", "precise phrasing, 3 in 10 min, authorised testers excluded",
           "An attacker who spreads attempts over hours or across identities, or paraphrases, will not trip a phrase list."),
    "D2": ("Secrets or credentials in prompts", "prompt", "specific formats, entropy floor, placeholder filter",
           "Unknown secret formats and secrets split across messages are missed; a pasted secret has already left the building."),
    "D3": ("Anomalous retrieval volume", "retrieval", "per-identity baseline (mean + 4 sd), floor of 20",
           "A slow scrape under the identity's limit, or a new identity with no baseline, gets through until the 40 floor."),
    "D4": ("Unexpected or denied tool calls", "tool_call", "rate limits ignored, repeat or sensitive tool, baseline tool set",
           "A tool the agent legitimately started using after the baseline will alert until the baseline is refit."),
    "D5": ("Access to a new or unusual data source", "retrieval", "new to the organisation, or restricted and new to the user",
           "A general source an attacker is not supposed to read, but others do, will not alert."),
    "D6": ("Abnormal agent behaviour", "agent_step", "retries and clarifications allowed, step budget from baseline",
           "A malicious action that is in the plan, within the step budget, is invisible to this rule."),
    "D7": ("Possible exfiltration through model output", "response", "allowlisted hosts, data-carrying links, encoded blobs, secret formats",
           "Exfiltration through an allowlisted host, or in plain prose, is not seen."),
    "D8": ("Cascading anomaly across chained agents", "agent_step + tool_call + human_approval",
           "approved steps ignored, material amounts only, 10-minute window",
           "A slow chain beyond the window, or damage below the materiality line, is not a D8 incident."),
}


def run_all(store: Store, tuning: Tuning | None) -> list[Alert]:
    t = tuning or Tuning.none()
    base = Baseline.fit(store)
    alerts = []
    for fn in DETECTORS.values():
        alerts.extend(fn(store, base, t))
    return sorted(alerts, key=lambda a: (a.ts, a.detection))
