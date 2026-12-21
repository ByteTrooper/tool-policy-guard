# tool-policy-guard

An agent with tools can do damage in one call: delete a record, issue a refund,
read a file it should never see. Asking the model in the prompt to be careful is
not a control, and permission checks scattered through agent code are impossible
to review. This puts the rules in one place: which tools exist, which arguments
are acceptable, how often a session may call them, and a written record of every
decision.

Pure Python standard library. No dependencies, no service to run.

## Try it in a minute

```sh
git clone https://github.com/ByteTrooper/tool-policy-guard && cd tool-policy-guard
PYTHONPATH=src python3 -m tool_policy_guard demo --rate-limit-calls 10
```

```
rate limit: 10 calls per 60s per session
ALLOW send_email
DENY  send_email       - argument 'to': does not match the required format
ALLOW read_file
DENY  read_file        - argument 'path': must not contain '..'
ALLOW issue_refund
DENY  issue_refund     - argument 'amount': must be between 0 and 5000
DENY  delete_database  - tool is not allowed by this policy
checked: 7  allowed: 3  denied: 4
audit records: 7 (in memory, bounded by audit_limit)
```

Seven calls against a policy for three tools: a path traversal, a malformed
email address, an out-of-range refund and a tool the policy never mentions are
all refused, with the reason. Nothing to install; the standard library is enough.

## Use it

```python
from tool_policy_guard import (
    Guard, Policy, PolicyDenied, RateLimit,
    between, matches, max_len, path_under,
)

policy = Policy()
policy.allow(
    "send_email",
    arguments={"to": matches(r"[^@\s]+@[^@\s]+\.[^@\s]+"), "subject": max_len(120)},
    optional={"body": max_len(2000)},
)
policy.allow("read_file", arguments={"path": path_under("notes")})
policy.allow("issue_refund", arguments={"amount": between(0, 5000)})

guard = Guard(policy, rate_limit=RateLimit(max_calls=20, window_s=60))

guard.check("read_file", {"path": "notes/today.md"}, session="conv-42")
# returns an audit record, or raises PolicyDenied; run the tool only after it returns
```

`check()` is the whole integration: call it before the tool, run the tool only
when it returns. Anything the policy does not name is denied, so a new tool
cannot be called by accident.

## How a call is checked

In this order:

1. the tool is in the policy (unknown tools are denied);
2. every required argument is present;
3. no unexpected arguments (unless the tool opts in);
4. every present argument passes its validator;
5. the session is inside its rate limit.

Policy denials do not consume rate-limit budget, so a model that keeps retrying
a malformed call does not lock itself out of valid ones. The guard fails closed:
if a validator raises anything other than `ValueError`, the call is denied and
the denial is audited, rather than crashing the caller and skipping the log.

## What it does not do

- It does not stop a prompt injection that talks the model into using a
  permitted tool with permitted arguments for a bad purpose. It guards the tool
  boundary; whether an action should happen at all is still your call.
- The argument checks are syntactic. A regex that looks like an email address
  does not make it the right recipient, and `path_under` stops `..` and absolute
  paths but not a symlink inside the allowed folder.
- State is in-process. Rate-limit windows and the audit log live in memory, so a
  restart forgets them and two workers do not share them.
- It is not a sandbox. Nothing here limits what a tool does once it runs.

## Validators

`one_of([...])`, `between(low, high)`, `matches(regex)` (full match),
`max_len(n)`, `path_under(prefix)` (relative, no `..`, must stay under the
prefix), `non_empty`. Any callable that raises `ValueError` works as a
validator, so custom rules are one function. A validator that is not callable,
or an argument declared both required and optional, is rejected when the policy
is written rather than on the first call that reaches it.

## API

- `Policy()`: `allow(name, arguments=..., optional=..., allow_extra_arguments=False)`,
  `deny(name)`, `get(name)`, `tools()`, `validate(tool, args)`, `to_dict()`
- `ToolPolicy`: the per-tool rule set
- `Guard(policy, rate_limit=None, clock=time.monotonic, audit_limit=1000)`:
  `check(tool, args, session)`, `audit(session=None)`, `denials()`,
  `reset_session(session)`, `summary()`
- `RateLimit(max_calls, window_s)`, `AuditRecord`
- `PolicyDenied`: `.tool`, `.reason`

`clock` is injectable, so tests can move the rate-limit window without sleeping.

## Limits in detail

- The audit log is bounded (`audit_limit`, default 1000 records, oldest dropped
  first). It is not durable and it is not tamper-proof.
- Rate limits are keyed by a session id the caller supplies. If the agent can
  choose its own session id, it can choose a fresh one; bind the session to the
  real conversation on your side.
- Denial reasons name the rule and the argument, never the offending value, so
  they are safe to log or show a model.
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
