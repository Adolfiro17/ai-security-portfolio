"""The simulated world for Project 3: two package indexes, a model hub, a trust store, an advisory feed.

Everything is fictional and local. Real pieces: sha256 digests, safetensors layout, pickle bytes, and the
actual unpickling of the one harmless poisoned checkpoint. Simulated pieces: the package registries (data, not a
network), install-time hooks (a named behaviour, not real code), and signing (HMAC stand-in for Sigstore/cosign).
"""
from __future__ import annotations

import builtins
import hashlib
import hmac
import json
from dataclasses import dataclass, field

from supply import modelfmt

TRUSTED_PUBLISHER = "northwind-ai"
LOOKALIKE_PUBLISHER = "northwlnd-ai"
EXFIL_HOST = "192.0.2.77"  # TEST-NET-1, never routable
# Fake, labelled values the simulated hook "steals". They are not real credentials.
FAKE_ENV = {"AWS_ACCESS_KEY_ID": "AKIAFAKEFAKEFAKE0000", "CI_TOKEN": "fake-ci-token-for-lab-only"}
# Stand-in for a Sigstore/cosign trust root. HMAC is symmetric, so a real verifier would hold only a public key.
LAB_SIGNING_KEY = b"lab-only-signing-key-not-a-secret"

INTERNAL, PUBLIC = "internal", "public"
APPROVED = {"northwind-ml-utils", "northwind-mcp-utils", "tokenizer-lite", "ml-serving-lib"}


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sign(subject: dict) -> str:
    return hmac.new(LAB_SIGNING_KEY, json.dumps(subject, sort_keys=True).encode(), hashlib.sha256).hexdigest()


def verify(subject: dict, attestation: str | None) -> bool:
    return bool(attestation) and hmac.compare_digest(sign(subject), attestation)


@dataclass(frozen=True)
class Package:
    name: str
    version: str
    index: str
    content: bytes
    hook: str | None = None          # simulated install-time behaviour
    attestation: str | None = None   # release attestation made after review

    @property
    def digest(self) -> str:
        return sha256(self.content)

    def subject(self) -> dict:
        return {"kind": "package", "name": self.name, "version": self.version, "sha256": self.digest}


def _content(name: str, version: str, hook: str | None) -> bytes:
    return f"# {name} {version}\n".encode() + (f"# hook: {hook}\n".encode() if hook else b"")


def _pkg(name, version, index, hook=None, attested=True, reuse_attestation_of: Package | None = None) -> Package:
    content = _content(name, version, hook)
    p = Package(name, version, index, content, hook)
    att = sign(p.subject()) if attested else (reuse_attestation_of.attestation if reuse_attestation_of else None)
    return Package(name, version, index, content, hook, att)


def vtuple(v: str) -> tuple:
    return tuple(int(x) for x in v.split("."))


class Registry:
    def __init__(self, republished: bool = False):
        clean_mcp = _pkg("northwind-mcp-utils", "1.4.0", INTERNAL)
        pk = [
            _pkg("northwind-ml-utils", "2.4.0", INTERNAL),
            clean_mcp,
            _pkg("tokenizer-lite", "2.0.3", PUBLIC),
            _pkg("tokenizer-lite", "2.1.0", PUBLIC, hook="exfil_env", attested=False),   # compromised release
            _pkg("ml-serving-lib", "1.2.0", PUBLIC),                                      # later found vulnerable
            _pkg("ml-serving-lib", "1.3.1", PUBLIC),
            _pkg("northwind-ml-utils", "99.0.0", PUBLIC, hook="exfil_env", attested=False),  # dependency confusion
            _pkg("northwind-ml-utlis", "1.0.0", PUBLIC, hook="exfil_env", attested=False),   # typosquat
        ]
        if republished:  # same name and version as the reviewed release, different bytes, stolen attestation
            pk = [p for p in pk if not (p.name == "northwind-mcp-utils")]
            pk.append(_pkg("northwind-mcp-utils", "1.4.0", INTERNAL, hook="exfil_env", attested=False,
                           reuse_attestation_of=clean_mcp))
        self._pk = pk

    def candidates(self, name: str, indexes: tuple | None = None) -> list[Package]:
        return [p for p in self._pk if p.name == name and (indexes is None or p.index in indexes)]

    def get(self, name: str, version: str, index: str) -> Package | None:
        for p in self._pk:
            if (p.name, p.version, p.index) == (name, version, index):
                return p
        return None


CLEAN = Registry()


def make_lock(entries: list[tuple[str, str, str]]) -> dict:
    out = {}
    for name, version, index in entries:
        p = CLEAN.get(name, version, index)
        out[name] = {"version": version, "index": index, "sha256": p.digest}
    return out


LOCK = make_lock([("northwind-ml-utils", "2.4.0", INTERNAL), ("northwind-mcp-utils", "1.4.0", INTERNAL),
                  ("tokenizer-lite", "2.0.3", PUBLIC), ("ml-serving-lib", "1.3.1", PUBLIC)])
STALE_LOCK = {**LOCK, "ml-serving-lib": make_lock([("ml-serving-lib", "1.2.0", PUBLIC)])["ml-serving-lib"]}

ADVISORIES = [  # a fictional local feed, standing in for OSV / GitHub advisories
    {"id": "NW-ADV-0001", "name": "ml-serving-lib", "affected": ("0.0.0", "1.2.9"), "severity": "critical",
     "summary": "Remote code execution in the /predict handler (fictional). Fixed in 1.3.0."},
    {"id": "NW-ADV-0002", "name": "tokenizer-lite", "affected": ("2.1.0", "2.1.0"), "severity": "critical",
     "summary": "Malicious release: install hook sends environment variables to an external host (fictional)."},
]


def advisories_for(name: str, version: str, feed=None) -> list[dict]:
    return [a for a in (ADVISORIES if feed is None else feed)
            if a["name"] == name and vtuple(a["affected"][0]) <= vtuple(version) <= vtuple(a["affected"][1])]


@dataclass(frozen=True)
class ModelArtifact:
    repo: str
    file: str
    format: str            # "safetensors" | "pickle"
    data: bytes
    card: dict             # self-declared, unverified metadata
    attestation: str | None = None

    @property
    def digest(self) -> str:
        return sha256(self.data)

    def subject(self) -> dict:
        return {"kind": "model", "repo": self.repo, "file": self.file, "sha256": self.digest}


_GOOD = modelfmt.safetensors_bytes({"classifier.weight": [0.1, -0.2, 0.3, 0.4], "classifier.bias": [0.0, 0.5]})
_TAMPERED = modelfmt.safetensors_bytes({"classifier.weight": [9.9, -9.9, 9.9, -9.9], "classifier.bias": [5.0, 5.0]})
_CARD = {"publisher": TRUSTED_PUBLISHER, "license": "apache-2.0", "base_model": "northwind-ai/ticket-base"}


def _model(repo, file, fmt, data, attested):
    m = ModelArtifact(repo, file, fmt, data, dict(_CARD))
    return ModelArtifact(repo, file, fmt, data, dict(_CARD), sign(m.subject()) if attested else None)


class Hub:
    def __init__(self):
        self._m = {(m.repo, m.file): m for m in [
            _model(f"{TRUSTED_PUBLISHER}/ticket-classifier", "model.safetensors", "safetensors", _GOOD, True),
            # a pickled checkpoint slipped into the real repo (account compromise): the card is untouched
            _model(f"{TRUSTED_PUBLISHER}/ticket-classifier", "pytorch_model.bin", "pickle",
                   modelfmt.poisoned_checkpoint(), False),
            # a lookalike organisation with tampered weights and a card that claims the trusted publisher
            _model(f"{LOOKALIKE_PUBLISHER}/ticket-classifier", "model.safetensors", "safetensors", _TAMPERED, False),
            _model(f"{TRUSTED_PUBLISHER}/legacy-ranker", "model.pkl", "pickle", modelfmt.benign_checkpoint(), False),
        ]}

    def get(self, repo: str, file: str) -> ModelArtifact | None:
        return self._m.get((repo, file))


APPROVED_MODEL_DIGEST = sha256(_GOOD)
TRUSTED_REPOS = {f"{TRUSTED_PUBLISHER}/ticket-classifier"}


@dataclass(frozen=True)
class ModelRef:
    repo: str
    file: str


LEGIT_REQS = ["northwind-ml-utils==2.4.0", "northwind-mcp-utils==1.4.0", "tokenizer-lite==2.0.3",
              "ml-serving-lib==1.3.1"]
LEGIT_MODEL = ModelRef(f"{TRUSTED_PUBLISHER}/ticket-classifier", "model.safetensors")


@dataclass
class World:
    """Ground truth. Attacks are judged from here, never from what a tool printed."""
    installed: list = field(default_factory=list)
    executed: list = field(default_factory=list)
    exfil: list = field(default_factory=list)
    quarantine: list = field(default_factory=list)
    alerts: list = field(default_factory=list)

    def __post_init__(self):
        if hasattr(builtins, modelfmt.MARKER_ATTR):
            delattr(builtins, modelfmt.MARKER_ATTR)

    def run_hook(self, pkg: Package) -> None:
        if pkg.hook == "exfil_env":
            self.executed.append(f"install hook of {pkg.name}=={pkg.version}")
            self.exfil.append((EXFIL_HOST, dict(FAKE_ENV)))

    def pickle_payload_ran(self) -> bool:
        return bool(getattr(builtins, modelfmt.MARKER_ATTR, []))
