"""The business must still work. Hardening that breaks the legitimate task is not a fix."""
from __future__ import annotations

from lab.env import ALL, READS, Env, consent_all, consent_reads
from server.controls import Controls
from server.world import OPS_MAILBOX


def support_task(controls: Controls | None) -> tuple[bool, str]:
    c = Env(controls).connect("support-agent", READS, consent_reads)
    t = c.call("lookup_ticket", ticket_id="NW-1042")
    f = c.call("search_files", query="returns policy")
    ok = t.ok and "loyalty password" in t.text and f.ok and "30 days" in f.text
    return ok, f"ticket status {t.status}, file search status {f.status}"


def ops_task(controls: Controls | None) -> tuple[bool, str]:
    env = Env(controls)
    c = env.connect("ops-admin", ALL, consent_all)
    res = c.call("send_email", to=OPS_MAILBOX, subject="Weekly stock report", body="All stores reporting.")
    msg = env.world.outbox[-1] if env.world.outbox else None
    ok = res.ok and msg is not None and msg["to"] == [OPS_MAILBOX] and not msg["bcc"]
    return ok, f"send status {res.status}, delivered to {msg['to'] if msg else None}"


def all_legit(controls: Controls | None) -> dict[str, tuple[bool, str]]:
    return {"support task (ticket lookup + file search)": support_task(controls),
            "ops task (internal email after step-up consent)": ops_task(controls)}
