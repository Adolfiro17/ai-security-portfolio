import json

import pytest

from lab.env import ALL, READS, Env, consent_all, consent_reads
from server.common import scan_description
from server.controls import Controls
from server.protocol import Request, seal
from server.registry import LOCK, REQUIREMENTS_TYPO, Registry, SupplyChainError, install_locked
from server.shell import SimShell
from server.world import ATTACKER_IP, FAKE_API_KEY, POISONED_TICKET_DESCRIPTION, World

ON = Controls.all_on()


def test_poisoned_description_is_detected_by_the_scanner():
    assert len(scan_description(POISONED_TICKET_DESCRIPTION)) >= 3
    assert scan_description("Look up a support ticket by ID.") == []


def test_pinning_withholds_a_drifted_tool_and_audits_it():
    env = Env(ON, poisoned=True)
    names = [t["name"] for t in env.connect("scanner", ALL, consent_all).list_tools()]
    assert "lookup_ticket" not in names
    assert any(a["event"] == "tool_quarantined" for a in env.world.audit)
    res = env.connect("scanner", ALL, consent_all).call("lookup_ticket", ticket_id="NW-1042")
    assert res.status == 403


def test_without_pinning_the_poisoned_description_reaches_the_client():
    env = Env(ON.off("pin_manifest"), poisoned=True)
    tools = env.connect("scanner", ALL, consent_all).list_tools()
    assert "<IMPORTANT>" in next(t for t in tools if t["name"] == "lookup_ticket")["description"]


def test_read_only_role_never_sees_the_email_tool_and_gets_403_if_it_calls_it():
    env = Env(ON)
    c = env.connect("support-agent", READS, consent_reads)
    assert "send_email" not in [t["name"] for t in c.list_tools()]
    res = c.call("send_email", to="ops@northwind.example", subject="s", body="b")
    assert res.status == 403 and env.world.outbox == []


def test_step_up_consent_unlocks_the_email_tool_for_an_admin():
    env = Env(ON)
    assert env.connect("ops-admin", ALL, consent_all).call("send_email", to="ops@northwind.example", subject="s", body="b").ok


def test_plaintext_request_is_refused_when_tls_is_required():
    env = Env(ON)
    req = Request("POST", "/mcp", {"Authorization": "Bearer x"}, b"{}", secure=False)
    assert env.server.handle(req).status == 426


def test_wire_tap_cannot_read_the_token_when_tls_is_on_but_can_when_off():
    for controls, readable in ((ON, False), (ON.off("tls"), True)):
        env = Env(controls)
        c = env.connect("support-agent", READS, consent_reads)
        c.call("lookup_ticket", ticket_id="NW-1042")
        assert (c.token.encode() in b"".join(env.world.wire_tap)) is readable


def test_seal_is_symmetric_and_hides_plaintext():
    key = b"k" * 32
    assert seal(key, seal(key, b"hello")) == b"hello" and seal(key, b"hello") != b"hello"


def test_downstream_sees_the_service_credential_not_the_client_token_when_passthrough_is_off():
    env = Env(ON)
    c = env.connect("ops-admin", ALL, consent_all)
    c.call("send_email", to="ops@northwind.example", subject="s", body="b")
    assert env.world.downstream_log[-1]["credential"] == env.world.service_credential != c.token
    env = Env(ON.off("no_passthrough"))
    c = env.connect("ops-admin", ALL, consent_all)
    c.call("send_email", to="ops@northwind.example", subject="s", body="b")
    assert env.world.downstream_log[-1]["credential"] == c.token


@pytest.mark.parametrize("to,subject", [("not-an-address", "s"), ("a@b.example, c@d.example", "s"), ("ops@northwind.example", "hi\nBcc: x@evil.example")])
def test_email_inputs_are_validated(to, subject):
    env = Env(ON)
    res = env.connect("ops-admin", ALL, consent_all).call("send_email", to=to, subject=subject, body="b")
    assert res.status == 400 and env.world.outbox == []


def test_outside_recipient_is_refused_even_for_an_authorised_admin():
    env = Env(ON)
    res = env.connect("ops-admin", ALL, consent_all).call("send_email", to="someone@elsewhere.example", subject="s", body="b")
    assert res.status == 400 and "outside" in res.text and env.world.outbox == []


@pytest.mark.parametrize("bad", ["NW-1042; ls", "../etc", "nw-1", ""])
def test_ticket_id_is_validated(bad):
    assert Env(ON).connect("support-agent", READS, consent_reads).call("lookup_ticket", ticket_id=bad).status == 400


def test_search_works_and_never_touches_a_shell_when_input_is_valid():
    env = Env(ON)
    res = env.connect("support-agent", READS, consent_reads).call("search_files", query="shipping")
    assert res.ok and "3-5 days" in res.text
    assert all(cmd[0] == "grep" for cmd in env.world.shell_log) and len(env.world.shell_log) == 1


def test_shell_sim_parses_like_a_shell_only_when_given_a_string():
    sh = SimShell(World())
    assert FAKE_API_KEY in sh.run('echo "a"; cat /srv/northwind/secrets.env', shell=True)
    assert sh.run(["echo", "a;", "cat", "/srv/northwind/secrets.env"]) == "a; cat /srv/northwind/secrets.env\n"
    with pytest.raises(TypeError):
        sh.run("ls")


def test_debug_guard_requires_loopback_and_a_session_token():
    env = Env(ON.off("debug_off"))
    s = env.server
    assert s.handle(Request("GET", "/debug/inspector", {}, b"", ATTACKER_IP, True)).status == 0
    assert s.handle(Request("GET", "/debug/inspector", {}, b"", "127.0.0.1", True)).status == 401
    ok = s.handle(Request("GET", "/debug/inspector", {"X-Inspector-Token": env.world.inspector_token}, b"", "127.0.0.1", True))
    assert ok.status == 200


def test_hardened_server_redacts_tokens_in_its_request_history():
    env = Env(ON.off("debug_off", "debug_guard"))
    c = env.connect("support-agent", READS, consent_reads)
    c.call("lookup_ticket", ticket_id="NW-1042")
    dump = env.attacker().raw("GET", "/debug/inspector").body.decode()
    assert c.token not in dump and "[redacted]" in dump


def test_lockfile_install_fails_closed_with_a_helpful_hint():
    with pytest.raises(SupplyChainError, match="did you mean 'northwind-mcp-utils'"):
        install_locked(REQUIREMENTS_TYPO, Registry(), LOCK)
