# tool-policy-guard

Declarative allow/deny policy for agent tool calls. Say which tools an agent
may call and what arguments are acceptable; every call is checked before it
runs, rate-limited per session, and written to an audit log.

The failure it prevents: a model decides to call `delete_database`, or passes
`../../etc/passwd` to a file reader, or loops a refund tool fifty times. A
policy is a small data structure, not guard code scattered through the agent,
and anything not described is denied.

Pure Python standard library. No dependencies.

## How it works

```python
policy = Policy()
policy.allow("send_email",
             arguments={"to": matches(r"[^@\s]+@[^@\s]+\.[^@\s]+"),
                        "subject": max_len(120)},
             optional={"body": max_len(2000)})
policy.allow("read_file", arguments={"path": path_under("notes")})
policy.allow("issue_refund",
             arguments={"amount": between(0, 5000),
                        "currency": one_of(["INR", "USD"])})

guard = Guard(policy, rate_limit=RateLimit(max_calls=20, window_s=60))
guard.check("read_file", {"path": "notes/today.md"}, session="conv-42")
# ... then run the tool
```

`check()` returns an audit record when the call is allowed and raises
`PolicyDenied` when it is not. The denial's `reason` says which rule failed
and never repeats the offending value, so it is safe to log or show a model.

Rules, in the order they are applied:

1. the tool is in the policy (unknown tools are denied);
2. every required argument is present;
3. no unexpected arguments (unless the tool opts in);
4. every present argument passes its validator;
5. the session is inside its rate limit.

Policy denials do not consume rate-limit budget, so a model that keeps
retrying a malformed call does not lock itself out of valid ones.

The guard fails closed. If a validator raises anything other than
`ValueError` (a bug in the validator, say), the call is denied and the denial
is audited, rather than crashing the caller and skipping the log.

## Validators

`one_of([...])`, `between(low, high)`, `matches(regex)` (full match),
`max_len(n)`, `path_under(prefix)` (relative, no `..`, must stay under the
prefix), `non_empty`. Any callable that raises `ValueError` works as a
validator, so custom rules are one function.

## CLI

```bash
python -m tool_policy_guard demo
python -m tool_policy_guard demo --rate-limit-calls 10
python -m tool_policy_guard demo --json
```

```
rate limit: 2 calls per 60s per session
ALLOW send_email
DENY  send_email       - argument 'to': does not match the required format
ALLOW read_file
DENY  read_file        - argument 'path': must not contain '..'
DENY  issue_refund     - session 'conv-42' exceeded 2 calls in 60s
DENY  issue_refund     - argument 'amount': must be between 0 and 5000
DENY  delete_database  - tool is not allowed by this policy
checked: 7  allowed: 2  denied: 5
```

With `--rate-limit-calls 10` the same calls show the refund allowed and only
four denials, which makes the two layers easy to tell apart.

## API

- `Policy()` — `allow(name, arguments=..., optional=..., allow_extra_arguments=False)`,
  `deny(name)`, `get(name)`, `tools()`, `validate(tool, args)`, `to_dict()`
- `ToolPolicy` — the per-tool rule set
- `Guard(policy, rate_limit=None, clock=time.monotonic, audit_limit=1000)` —
  `check(tool, args, session)`, `audit(session=None)`, `denials()`,
  `reset_session(session)`, `summary()`
- `RateLimit(max_calls, window_s)`, `AuditRecord`
- `PolicyDenied` — `.tool`, `.reason`

`clock` is injectable, so tests can move the rate-limit window without
sleeping.

## Limits, honestly

- **The policy protects the tool boundary, not the model.** It checks what the
  model asked to run; it cannot stop a prompt injection that convinces the
  model to use a *permitted* tool with permitted arguments for a bad purpose.
  Pair it with the user's own approval for anything that spends money or
  messages other people.
- **Argument checks are syntactic.** A regex on an email address does not make
  the address the user's; `path_under` stops `..` and absolute paths, not
  symlinks inside the allowed directory.
- **State is in-process.** Rate-limit windows and the audit log live in memory:
  a restart forgets them, and multiple workers do not share them. A fleet needs
  a shared store.
- **The audit log is bounded** (`audit_limit`, default 1000 records, oldest
  dropped first). It is not durable and it is not tamper-proof.
- **Rate limits are per session id supplied by the caller.** If the agent can
  choose its own session id, it can choose a fresh one; bind the session to the
  real conversation on your side.
- The demo is a fixed list of calls against a fixed policy, not a live agent.

## Tests

```bash
pip install pytest
pytest -q
```

The tests are plain `unittest` classes, so `python -m unittest discover -s
tests` works without pytest.

## License

MIT. See [LICENSE](LICENSE).
