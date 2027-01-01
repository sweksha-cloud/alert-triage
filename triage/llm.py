"""Talks to Claude through the API, or through the signed-in `claude` command when there's no key."""
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path


class AIError(Exception):
    pass


def untrusted(name, text):
    """Wrap outside text so it can't pass itself off as instructions."""
    return f"<{name}>\n{str(text).replace('</' + name, '< /' + name)}\n</{name}>"


def shape(**properties):
    return {"type": "object", "properties": properties, "required": list(properties), "additionalProperties": False}


class API:
    def __init__(self, model, effort):
        import anthropic
        self.client, self.model, self.effort, self.used = anthropic.Anthropic(), model, effort, [0, 0, 0]

    def _send(self, system, messages, **extra):
        config = {"effort": self.effort, **extra.pop("output_config", {})}
        reply = self.client.beta.messages.create(model=self.model, max_tokens=16000, system=system, messages=messages, output_config=config,
                                                 cache_control={"type": "ephemeral"}, betas=["server-side-fallback-2026-07-01"], fallbacks="default", **extra)
        self.used[0] += 1
        self.used[1] += reply.usage.input_tokens
        self.used[2] += reply.usage.output_tokens
        return reply

    def ask(self, system, user, schema):
        reply = self._send(system, [{"role": "user", "content": user}], output_config={"format": {"type": "json_schema", "schema": schema}})
        if reply.stop_reason != "end_turn":
            raise AIError(f"stopped early: {reply.stop_reason}")
        return json.loads("".join(b.text for b in reply.content if b.type == "text"))

    def work(self, system, user, tools, run, steps):
        """Let the model use tools until it calls `finish`. Returns what it finished with, or None if it ran out of steps."""
        offered = [{"name": n, "description": t["description"], "input_schema": t["schema"], "strict": True} for n, t in tools.items()]
        messages = [{"role": "user", "content": user}]
        for step in range(steps):
            reply = self._send(system, messages, tools=offered)
            messages.append({"role": "assistant", "content": reply.content})
            if reply.stop_reason == "end_turn":
                messages.append({"role": "user", "content": "Call finish with your conclusion, or keep looking with the other tools."})
                continue
            if reply.stop_reason != "tool_use":
                raise AIError(f"stopped early: {reply.stop_reason}")
            calls = [b for b in reply.content if b.type == "tool_use"]
            done = next((c.input for c in calls if c.name == "finish"), None)
            if done:
                return done
            results = [{"type": "tool_result", "tool_use_id": c.id, "content": run(c.name, c.input)} for c in calls]
            if step == steps - 3:
                results.append({"type": "text", "text": "Two steps left. Finish now with what you have."})
            messages.append({"role": "user", "content": results})
        return None


class ClaudeCommand:
    """Same two methods. The command's own tools are off, so each step asks for the next tool call as JSON."""

    def __init__(self, model, effort):
        self.model, self.effort, self.used = model, effort, [0, 0, 0]

    def ask(self, system, user, schema):
        command = ["claude", "-p", "--model", self.model, "--effort", self.effort, "--tools", "", "--strict-mcp-config", "--setting-sources", "",
                   "--no-session-persistence", "--output-format", "json", "--system-prompt", system, "--json-schema", json.dumps(schema)]
        with tempfile.TemporaryDirectory() as empty:
            try:
                done = subprocess.run(command, input=user, capture_output=True, text=True, timeout=240, cwd=empty)
                reply = json.loads(done.stdout)
            except subprocess.TimeoutExpired:
                raise AIError("the claude command took too long")
            except json.JSONDecodeError:
                raise AIError((done.stderr or done.stdout or "no reply")[:300])
        if reply.get("is_error") or reply.get("structured_output") is None:
            raise AIError(str(reply.get("result"))[:300])
        usage = reply["usage"]
        self.used[0] += 1
        self.used[1] += usage["input_tokens"] + usage.get("cache_creation_input_tokens", 0) + usage.get("cache_read_input_tokens", 0)
        self.used[2] += usage["output_tokens"]
        return reply["structured_output"]

    def work(self, system, user, tools, run, steps):
        guide = "\n".join(f"- {n}: {t['description']} Input: {json.dumps(t['schema']['properties'])}" for n, t in tools.items())
        system += ("\n\nYou work in steps. Reply with up to 4 tool calls, each with the tool's name and its input as a JSON string. "
                   "You'll get the results and can continue. Call finish by itself when you're done.\nTools:\n" + guide)
        schema = shape(calls={"type": "array", "items": shape(tool={"type": "string", "enum": list(tools)}, input={"type": "string"})})
        log = user
        for step in range(steps):
            calls = self.ask(system, log, schema)["calls"][:4]
            for call in calls:
                try:
                    given = json.loads(call["input"])
                except json.JSONDecodeError:
                    given = None
                wanted = tools[call["tool"]]["schema"]["required"]
                if not isinstance(given, dict) or any(k not in given for k in wanted):
                    result = f"That input wasn't valid. It needs: {', '.join(wanted)}"
                elif call["tool"] == "finish":
                    return given
                else:
                    result = run(call["tool"], given)
                log += f"\n\nYou called {call['tool']} with {call['input']}\n{result}"
            if step == steps - 3:
                log += "\n\nTwo steps left. Finish now with what you have."
        return None


def connect(backend="auto", model="claude-opus-5-6", effort="medium"):
    if backend == "auto":
        config = Path(os.environ.get("ANTHROPIC_CONFIG_DIR", Path.home() / ".config/anthropic"))
        ready = any(os.environ.get(v) for v in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_PROFILE")) or (config / "credentials").exists()
        backend = "api" if ready or not shutil.which("claude") else "claude"
    return {"api": API, "claude": ClaudeCommand}[backend](model, effort)
