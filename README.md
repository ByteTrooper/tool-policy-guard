# tool-policy-guard

An agent with tools can do damage in one call: delete a record, issue a refund,
read a file it should never see. Asking the model in the prompt to be careful is
not a control, and permission checks scattered through agent code are impossible
to review. This puts the rules in one place, as data: which tools exist, which
arguments are acceptable, how often a session may call them, and a written
record of every decision.

Pure Python standard library. No dependencies, no service to run.

## Try it in a minute

```sh
git clone https://github.com/ByteTrooper/tool-policy-guard && cd tool-policy-guard
PYTHONPATH=src python3 -m tool_policy_guard check --policy policy.example.json \
  --tool read_file --args '{"path": "../../etc/passwd"}'
```

```
DENY  read_file
reason: argument 'path': must not contain '..'
audit: {"session": "cli", "tool": "read_file", "allowed": false, "reason": "argument 'path': must not contain '..'", "at": 1233.651445812}
```

The same command on a call the policy allows:

```sh
PYTHONPATH=src python3 -m tool_policy_guard check --policy policy.example.json \
  --tool read_file --args '{"path": "notes/today.md"}'
```

```
ALLOW read_file
audit: {"session": "cli", "tool": "read_file", "allowed": true, "reason": "allowed", "at": 1233.680852658}
```

Exit code is 0 for allow, 1 for deny, 2 for a broken policy or arguments, so it
drops into a script or a CI step without parsing the output.

## The policy is a file

```json
{
  "version": 1,
  "rate_limit": {"max_calls": 20, "window_s": 60},
  "tools": {
    "read_file": {
      "required": {"path": {"type": "path_under", "prefix": "notes"}}
    },
    "issue_refund": {
      "required": {
        "amount": {"type": "between", "low": 0, "high": 5000},
        "currency": {"type": "one_of", "values": ["INR", "USD"]}
      }
    }
  }
}
```

It sits in the repo next to the agent, so a change to what a tool may do is a
diff someone reviews, not a code change buried in a prompt. `policy.example.json`
is the full example, four tools including email and order lookup.

A policy can also be built in Python and dumped back out, and the two forms are
the same data: `Policy.to_dict()` and `Policy.from_dict()` round-trip. A custom
Python validator serialises as `{"type": "custom"}` and refuses to load back,
because a function cannot come from a file; that tool has to stay in code.

## Reviewing a policy change

A policy file is data, so editing it is the dangerous change in the repo: one
line can hand a tool an argument it never had, or widen a rule until it stops
meaning anything. `diff_policies` reads two documents and says what changed in
plain terms, so a pull request can carry the meaning of the diff and not only
the JSON.

```python
from tool_policy_guard import diff_policies

before = {
    "version": 1,
    "tools": {
        "issue_refund": {
            "required": {
                "amount": {"type": "between", "low": 0, "high": 5000},
                "currency": {"type": "one_of", "values": ["INR", "USD"]},
            }
        }
    },
}
after = {
    "version": 1,
    "rate_limit": {"max_calls": 20, "window_s": 60},
    "tools": {
        "issue_refund": {
            "required": {"amount": {"type": "between", "low": 0, "high": 1000}}
        },
        "delete_record": {"required": {"id": {"type": "non_empty"}}},
    },
}

for line in diff_policies(before, after):
    print(line)
```

```
added tool 'delete_record': required: id (non-empty text)
tool 'issue_refund': required argument 'currency' removed
tool 'issue_refund': required argument 'amount' changed from between 0 and 5000 to between 0 and 1000
rate limit added: 20 calls per 60s
```

It compares tools added and removed, arguments added, removed or moved between
required and optional, the rule for each argument, whether extra arguments are
allowed, and the rate limit. Both sides can be a JSON document or a built
`Policy`, and an empty list means the two allow exactly the same calls.

The rate limit is compared only when both sides are documents, because a
`Policy` object does not carry one. A custom Python validator appears as its
function name, so a change inside the function body is invisible here.

## See the whole guard at once

```sh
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
all refused, with the reason.

## Use it in code

```python
from tool_policy_guard import PolicyDenied, load_guard

guard = load_guard("policy.json")          # or guard_from_dict(data)

try:
    guard.check("read_file", {"path": "notes/today.md"}, session="conv-42")
except PolicyDenied as exc:
    print("refused:", exc.reason)
else:
    run_the_tool()                          # only after check() returns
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

In a policy file, by name: `one_of` (with `values`), `between` (with `low`,
`high`), `matches` (with `pattern`, full match), `max_len` (with `limit`),
`path_under` (with `prefix`: relative, no `..`, must stay under it), and
`non_empty`.

In Python, those same functions are importable, and any callable that raises
`ValueError` works as a validator, so a custom rule is one function. A validator
that is not callable, or an argument declared both required and optional, is
rejected when the policy is written rather than on the first call that reaches
it.

## API

- `Policy()`: `allow(name, arguments=..., optional=..., allow_extra_arguments=False)`,
  `deny(name)`, `get(name)`, `tools()`, `validate(tool, args)`, `to_dict()`,
  `from_dict(data)`, `load(path)`
- `ToolPolicy`: the per-tool rule set
- `Guard(policy, rate_limit=None, clock=time.monotonic, audit_limit=1000)`:
  `check(tool, args, session)`, `audit(session=None)`, `denials()`,
  `reset_session(session)`, `summary()`
- `diff_policies(old, new)`: one plain line per change between two policies,
  each a document or a `Policy`
- `load_guard(path)`, `guard_from_dict(data)`, `rate_limit_from(data)`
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
  they are safe to log or show a model. `AuditRecord.at` is wall-clock seconds,
  while the rate-limit window runs on a monotonic clock internally, so a system
  clock change cannot widen a window.
- A policy file is data, so it can be edited by anyone who can write to the repo.
  Review it like any other permission change; nothing here signs it.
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
