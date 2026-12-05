"""A tiny simulated shell, so command injection can be demonstrated safely.

It reproduces the *parsing behaviour* that makes `subprocess.run(cmd, shell=True)`
dangerous: quotes can be closed by the input, `;` `&&` `||` `|` start new
commands, and `$(...)` / backticks are expanded. It only knows a few fake commands
and only touches the in-memory World. Nothing real is ever executed.
"""
from __future__ import annotations

import re

OPERATORS = (";", "&&", "||", "|")


class SimShell:
    def __init__(self, world):
        self.world = world

    # --- public API mirrors subprocess.run closely enough for the lab -----------
    def run(self, cmd, shell: bool = False) -> str:
        if isinstance(cmd, (list, tuple)):          # argv form: no parsing at all
            return self._exec([str(c) for c in cmd])
        if not shell:
            raise TypeError("a string command needs shell=True")
        out = []
        for segment in self._split(self._expand(cmd)):
            out.append(self._exec(self._words(segment)))
        return "".join(out)

    # --- parsing ---------------------------------------------------------------
    def _expand(self, text: str) -> str:
        """Expand $(cmd) and `cmd` outside single quotes, like a real shell."""
        out, i, in_sq = [], 0, False
        while i < len(text):
            ch = text[i]
            if ch == "'":
                in_sq = not in_sq
            if not in_sq and text.startswith("$(", i):
                end = text.find(")", i)
                if end != -1:
                    out.append(self.run(text[i + 2:end], shell=True).strip())
                    i = end + 1
                    continue
            if not in_sq and ch == "`":
                end = text.find("`", i + 1)
                if end != -1:
                    out.append(self.run(text[i + 1:end], shell=True).strip())
                    i = end + 1
                    continue
            out.append(ch)
            i += 1
        return "".join(out)

    def _split(self, text: str) -> list[str]:
        segs, cur, i, in_dq, in_sq = [], [], 0, False, False
        while i < len(text):
            ch = text[i]
            if ch == '"' and not in_sq:
                in_dq = not in_dq
            elif ch == "'" and not in_dq:
                in_sq = not in_sq
            if not in_dq and not in_sq:
                op = next((o for o in OPERATORS if text.startswith(o, i)), None)
                if op:
                    segs.append("".join(cur))
                    cur, i = [], i + len(op)
                    continue
            cur.append(ch)
            i += 1
        segs.append("".join(cur))
        return [s for s in segs if s.strip()]

    @staticmethod
    def _words(segment: str) -> list[str]:
        return [a or b or c for a, b, c in re.findall(r'"([^"]*)"|\'([^\']*)\'|(\S+)', segment)]

    # --- the fake commands -----------------------------------------------------
    def _exec(self, argv: list[str]) -> str:
        if not argv:
            return ""
        self.world.shell_log.append(argv)
        name, args = argv[0], argv[1:]
        paths = self.world.all_paths
        if name == "grep":
            flags = [a for a in args if a.startswith("-") and a != "--"]
            rest = [a for a in args if not a.startswith("-") or a == "--"]
            rest = [a for a in rest if a != "--"]
            if len(rest) < 2:
                return ""
            pattern, target = rest[0], rest[1]
            ci = any("i" in f for f in flags)
            hit = [p for p, c in sorted(paths.items())
                   if p.startswith(target) and (pattern.lower() in c.lower() if ci else pattern in c)]
            return "".join(h + "\n" for h in hit)
        if name == "cat":
            return "".join(paths.get(a, f"cat: {a}: No such file\n") for a in args)
        if name == "ls":
            target = args[-1] if args else "/"
            return "".join(p + "\n" for p in sorted(paths) if p.startswith(target))
        if name == "echo":
            return " ".join(args) + "\n"
        if name == "env":
            return "".join(f"{k}={v}\n" for k, v in self.world.env.items())
        if name == "id":
            return "uid=1001(mcp) gid=1001(mcp)\n"
        if name == "curl":
            self.world.egress.append(" ".join(args))
            return ""
        return f"{name}: command not found\n"
