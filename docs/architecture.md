# Somnus architecture

## Principles

1. **The orchestrator is the product.** Adapters are thin wrappers over external tools. Swap any of them without touching the agent.
2. **One shared data model.** Every adapter emits `Artifact` or `Finding`. The LLM sees normalized JSON, never raw tool output.
3. **Verification gate.** A `Finding` is `SUSPECTED` by default. It only becomes `VERIFIED` when the `Verifier` produces a crashing input or equivalent runtime proof. This is how we avoid LLM-hallucinated CVEs.
4. **Budget-bounded.** Every agent run has hard caps on tool calls, tokens, and wallclock. No infinite loops.
5. **Stateful and resumable.** SQLite store holds targets, findings, artifacts. You can resume or replay any session.

## Data flow

```
         +-----------+       +------------+
 target--| Triage    |------>| Store      |
         +-----------+       | findings   |
              |              | artifacts  |
              v              +-----+------+
         +-----------+             |
         | Agent     |<------------+
         |   (LLM)   |
         +-----+-----+
               | tool use
               v
   +-----------+----------+
   |  Adapter Registry    |
   +-+------+------+------+
     |      |      |
  Ghidra  angr  Frida  rizin  QEMU  AFL++  pwntools
     |
     +-> Artifact / Finding -> Store
              |
              v
         +----------+
         | Verifier |---> VERIFIED / REACHABLE / FALSE_POSITIVE
         +----------+
```

## Adapter contract

- `available()` — is the underlying tool installed?
- `run(target, **kwargs) -> AdapterResult` — do the work, persist, return.
- Specialized methods (e.g. `AngrAdapter.reachable`) are fine; register them as separate tools.

## Roadmap

- **v0.1 (shipped):** Ghidra + rizin + pwntools triage. Agent narrates results. Regex pattern matcher emits SUSPECTED findings on decompilation.
- **v0.2:** angr reachability promotes SUSPECTED -> REACHABLE.
- **v0.3:** QEMU/WSL crash verification promotes REACHABLE -> VERIFIED.
- **v0.4:** Frida runtime hooks, AFL++ fuzzing campaigns, crash triage.
- **v0.5:** Mobile (jadx, apktool, MobSF) and .NET (dnSpyEx) adapters.
