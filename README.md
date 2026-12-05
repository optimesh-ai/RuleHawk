# RuleHawk

**Check a firewall or ACL rule set for mistakes before you push it.** RuleHawk
reads the rules in a config file and points out the ones that are wrong: a deny
that never takes effect because an earlier permit already lets the traffic
through, a rule that never fires because an earlier one catches everything it
would, duplicates you can delete, `permit ip any any`, and risky services
(telnet, SMB, RDP, databases and similar) open to any source.

**What you give it:** a config file or text export (or paste it on stdin). It
reads:

- Cisco IOS access lists (extended, standard and IPv6)
- Cisco ASA access-lists, including object-groups
- Cisco NX-OS and Arista EOS access-lists
- Juniper Junos firewall filters (brace form or `show configuration | display set`)
- Palo Alto PAN-OS security rules (set format)
- Linux iptables / ip6tables filter rules (`iptables-save` output or commands)
- AWS Security Groups (the JSON from `aws ec2 describe-security-groups`)

The vendor is detected automatically.

**What you get back:** findings, worst first. Each names the rule, its line in
your file, why it is a problem and, for some kinds, a suggested change (never
a remove / move / reorder of rules). Add `--json` for
machine-readable output; the exit code tells a CI job whether to stop. Given a
small policy file ("CORP must not reach PCI"), it also checks that, and on a
violation shows an example packet the rules let through.

**It tells you when it cannot tell.** A line it cannot model is listed in the
report, never silently skipped. A rule it can only approximate is marked
"indeterminate, review" instead of being counted as safe. A file it cannot read
fails the run. It checks the rules only: routing, NAT and the rest of the
network are out of scope (see [*Scope & limits*](#scope--limits-what-it-does-not-model)).

**Free and open source** under the Apache-2.0 licence. It runs on your machine,
your config never leaves it, and there is no account, no API key and no paid
tier.

> **Read this first: version 0.4.2, like 0.4.1, never reports PASS.** While a soundness
> review is under way, a config with no problems at or above your threshold
> comes back **UNKNOWN** with exit code **3** (reason `fail-closed-stopgap`),
> not PASS. Problems it finds still come back FAIL (exit 1), and a file it
> cannot read still exits 2. For a CI gate this means a clean change also fails
> the check, so a gate that blocks on problems blocks every run.
> `--fail-on none` (Action input `fail-on: none`) stops all blocking, FAIL
> included; to block on FAIL and exit 2 but let UNKNOWN through, use the
> short workflow recipe in [CHANGELOG.md](CHANGELOG.md) under "If you use
> `optimesh-ai/RuleHawk@v1`". Where this README describes a PASS,
> `segmentation-ok` or a `VERIFIED` claim, this release reports UNKNOWN or
> INDETERMINATE instead.

## Try it

```
pip install "git+https://github.com/optimesh-ai/RuleHawk"     # Python 3.9+, no dependencies
rulehawk - <<'EOF'
ip access-list extended EDGE_IN
 permit tcp any any eq 3389
 permit ip any any
 deny tcp any any eq 22
EOF
```

One of the three findings it prints:

```
[CRITICAL] intent-inversion-deny-dead  (EDGE_IN:3)
   rule : deny tcp any any eq 22
   line : 4
   cause: permit ip any any
   why  : This deny NEVER takes effect — an earlier permit (rule 2, line 3)
          already allows the same traffic. The traffic you meant to block is
          ALLOWED.
```

RuleHawk names a rule that never takes effect and the rule that shadows it.
It does not tell you to remove, move or reorder rules: what to change is
your call.

Then `rulehawk edge-fw.txt` for one config, `rulehawk gate configs/` for a
directory, `--json` for machines. The exit code is 1 on a critical/high
finding, 2 when nothing could be audited, and 3 (UNKNOWN) otherwise in this
release, so it drops into CI. Every command uses one exit-code table:

<!-- rulehawk:exit-codes:begin (generated from rulehawk/exitcodes.py) -->
| outcome | `rulehawk FILE` | `rulehawk gate` | `rulehawk combine` | Actions (`action.yml`, `comment/action.yml`) |
|---|---|---|---|---|
| PASS (certified). Not emitted by this release (fail-closed stopgap) | 0 | 0 | 0 | not emitted; an enforced exit 0 fails the step closed |
| FAIL | 1 | 1 | 1 | `verdict=FAIL`; the step fails |
| config parsed to zero rules, unreadable or invalid input, usage | 2 | 2 | 2 (usage only) | the step fails (fail-closed) |
| UNKNOWN (reason `fail-closed-stopgap`: this version of RuleHawk never gives an all-clear (PASS), even when it reports no blocking finding (see 'Read this first' in the README)) | 3 | 3 | 2 | `verdict=UNKNOWN`; the step fails |
| ACCEPTED (reserved: not emitted until ACCEPTED ships) | 4 | 4 | 4 | not emitted; any code but 0 fails the step |
| advisory: `gate --fail-on none`, or combine with no enforced check | n/a | 0, with the verdict (UNKNOWN or FAIL) reported; 2 on unreadable or malformed input or zero rules | 0 | the step succeeds with a warning naming the verdict |
| `--help` | 0 | 0 | 0 | n/a |

Precedence on `rulehawk FILE` and `rulehawk gate`: 2, then 1, then 3, then 4, then 0. The Actions never report an exit code as a PASS, and `comment/action.yml` fails its step only with `fail: true`.
<!-- rulehawk:exit-codes:end -->

**[Quickstart](docs/quickstart.md)**: install, first audit, agents (Claude, Cursor,
NetClaw) and what to do when something goes wrong.

## CI gate — audit a whole repo on every PR (GitHub Action)
Keep your firewall configs in git and let RuleHawk check the rule layer of every
change. The `rulehawk gate` subcommand audits many files at once and emits a SARIF report
(inline diff annotations), a sticky PR comment, and a job summary; it fails the
check at a severity threshold you choose:

```
rulehawk gate 'firewall/**/*.txt' --policy policy.json --fail-on high
```

Quote the pattern. Unquoted, the shell expands it first, and bash without
`globstar` reads `**` as `*`, so files in deeper directories are silently left
out of the audit. Quoted, RuleHawk expands `**` itself, at every depth.

As a GitHub Action it's a **composite, pure-Python, zero-install** step (no Docker
pull, no `pip install` — it runs from its own checkout; a full repo audits in
under a second) and your config never leaves the runner:

```yaml
permissions: { contents: read, security-events: write, pull-requests: write }
jobs:
  gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: optimesh-ai/RuleHawk@v1
        with:
          configs: 'firewall/**/*.txt'
          policy:  .rulehawk/policy.json
          fail-on: high
```

A bad change that opens CORP→PCI on SMB/445 gets blocked with the witness packet
`10.20.0.1 -> 10.10.0.1:445` annotated on the exact line. A file that parses to
**zero** rules **fails closed** (exit 2) — RuleHawk never certifies isolation it
could not verify. See [`docs/github-action.md`](docs/github-action.md) for all
inputs/outputs and the [worked example repo](https://github.com/optimesh-ai/rulehawk-demo)
for a copy-pasteable setup with a live bad-PR demo.

The gate audits the **rules in the changed files**, not the change's effect on
forwarding, and every PR comment says so in one line.

## Use it from an agent (MCP server + skill)
RuleHawk ships a local MCP server, so an agent can audit a firewall change
before it pushes it. It runs over stdio, reads only the files you point it at,
makes no network calls and writes nothing.

```
pip install "rulehawk[mcp] @ git+https://github.com/optimesh-ai/RuleHawk"   # Python 3.10+
rulehawk-mcp --version
claude mcp add --transport stdio rulehawk --env RULEHAWK_MCP_ROOT="$PWD" -- rulehawk-mcp
```

| Tool | What it does |
|---|---|
| `rulehawk_audit` | Audit a config file or a directory: verdict `FAIL` / `UNKNOWN` / `INCOMPLETE` / `ERROR` (`ADVISORY` with `fail_on` none; this release never returns `PASS`), the blocking findings, and what was and wasn't analysed |
| `rulehawk_list_findings` | Every finding, worst first, filterable by severity and kind, each with a stable id |
| `rulehawk_explain_finding` | One finding by id (rule, source line, witness, fix), or what a finding kind means |
| `rulehawk_compare` | Before vs after (files or directories): the findings a change introduces or resolves, and the rules it adds |
| `rulehawk_supported_inputs` | The formats RuleHawk reads and what it does not model |

Every result carries a `coverage` block (files analysed, files **not**
analysed and why, config lines the parser could not model) and the scope
statement: rule layer only, routing/NAT/topology not evaluated. A file no
parser recognises makes the result `INCOMPLETE`, never `PASS`; errors carry an
`error_code` and a `hint`. `rulehawk_compare` is a rule-layer finding delta
matched on rule text, not a forwarding diff. `RULEHAWK_MCP_ROOT` confines the
server to one directory, and relative paths resolve against it.

Claude Desktop, Cursor, NetClaw and `uvx` setups:
[docs/quickstart.md](docs/quickstart.md#3-let-an-agent-call-it-mcp).

**The skill.** [`skills/rulehawk-preflight/SKILL.md`](skills/rulehawk-preflight/SKILL.md)
teaches an agent to run the audit before it pushes an ACL or firewall change,
and to stop on a high or critical finding, or on input RuleHawk could not
read, unless a human overrides. Copy the folder into your agent's skills
directory (for Claude Code, `~/.claude/skills/` or `.claude/skills/`).

## Segmentation-intent (the audit/compliance layer)
Declare zones + `must_not_reach` rules in a JSON policy, and RuleHawk proves the
ACL isolates them or reports a **concrete witness packet** the ACL wrongly permits — the
auditor-grade evidence a manual review or a $100k AlgoSec deploy produces today:

```
SEGMENTATION VIOLATION (CORP must not reach PCI): the ACL PERMITS
10.20.0.1 -> 10.10.0.1:445 (tcp) via rule 8.
```
An earlier `deny` that already blocks the flow yields PASS (no false alarm); a
rule we can't model exactly (neq/complex mask) is flagged "indeterminate, review"
rather than a false pass. See `samples/policy.json` for an example and
[`docs/policy.md`](docs/policy.md) for the full policy schema.

The policy also takes **`must_reach`** — positive connectivity assertions for
deployment prechecks ("users must reach the Zscaler/proxy egress ranges on
80/443", "the appliance must reach its update CDN"). A provably permitted flow
is attested with a concrete witness packet (`connectivity-ok`); a flow no
ruleset permits **fails the gate** (`connectivity-broken`, high) before the
rollout ships instead of during it. Filter-layer proof only — routing/NAT and
the proxy itself are out of scope (see *Scope & limits*).

The optional `--hh-snapshot` / `--hh-from` / `--hh-ingress` flags work only with
a separate commercial product and are not needed for anything above; they are
documented in [docs/beyond-rulehawk.md](docs/beyond-rulehawk.md).

## Compliance evidence (`--evidence`)
A finding is not evidence. Auditors and GRC platforms need to know *what was
audited, when, with which tool*, which *requirement* it speaks to, and — the part
tools usually skip — an explicit record of what **passed**:

```
rulehawk acl.txt --policy policy.json --evidence     > evidence.json
rulehawk acl.txt --policy policy.json --evidence-md  > evidence.md   # for a human
```

```jsonc
{
  "coverage": { "subjects": 2, "subjects_audited": 2, "complete": true },
  "subjects": [ { "sha256": "sha256:7c80ba76…", "vendor": "ios-asa", "rules_parsed": 10 } ],
  "attestations": [
    { "claim": "DMZ cannot reach PCI", "status": "VERIFIED",
      "basis": "no audited ruleset permits this flow" },
    { "claim": "CORP cannot reach PCI on tcp/445", "status": "FAILED",
      "witness": "10.20.0.1 -> 10.10.0.1:445 (tcp)",   // the packet, not a screenshot
      "failed_on": [ { "subject": "edge-fw.txt", "witness": "10.20.0.1 -> …" } ] }
  ],
  "controls": [ { "framework": "PCI-DSS-4.0", "control": "11.4.5", "status": "FAILED" }, … ]
}
```

Findings and attestations cross-reference **PCI DSS v4.0, NIST SP 800-53 Rev. 5,
ISO/IEC 27001:2022, CIS v8, SOC 2 (TSC 2017), and the HIPAA Security Rule**, so an
evidence vault has somewhere to file the result. Each `subjects[].sha256` is the
digest of the *exact bytes audited* — re-hash with `sha256sum` and it matches,
which is what makes the artifact re-verifiable rather than merely printed.

Four honesty rules are enforced by tests, not convention:
- **A control appears only when something audited bears on it.** No padding the
  artifact with untested requirements to look thorough.
- **`VERIFIED` means something was proved.** Only a passing assertion earns it.
  With no policy the artifact makes *no isolation claim at all* and says so.
- **An unaudited config poisons the claim.** If any supplied config fails to
  parse, *no* attestation in that run is `VERIFIED` — the leak could be in the
  file we couldn't read, and the report says coverage is incomplete.
- **The claim is scoped to the rulesets audited, never to the network.** With no
  routing or NAT model, a pass proves "no audited ruleset permits this flow" —
  the exact sentence the artifact carries.

`tool.generator` records whether an artifact came from the CLI, CI, or the hosted
page: evidence a pipeline produced on every merge is not evidence someone
generated by hand in a browser, and a reviewer is entitled to tell them apart.

For the whole fleet on every PR, set `evidence: true` on the Action — see
[`docs/github-action.md`](docs/github-action.md#continuous-compliance-evidence).

## What it finds (today)
- **Intent inversions** — a `permit` that never fires because an earlier `deny`
  covers it (silent connectivity loss), or a `deny` that never fires because an
  earlier `permit` covers it (silent security hole). Each cites the exact rule.
- **Redundant rules** — rules that never decide a packet because earlier
  rules already match all of their traffic (an observation; RuleHawk gives
  no remove / move / reorder advice).
- **Overly-permissive** — `permit ip any any` and broad `any` rules.
- **Dangerous exposure** — sensitive services (telnet/SMB/RDP/DB/...) permitted
  from `any` source.
- A hygiene **score** and an exportable **JSON** report.

## Vendors today
Cisco IOS access lists (extended, standard and IPv6), Cisco NX-OS access-lists,
Cisco ASA access-lists (with object-group resolution), Arista EOS access-lists,
Juniper Junos firewall filters (brace form, or `display set` form), Palo Alto
PAN-OS security policy (set format), Linux iptables/ip6tables filter rules
(`iptables-save` output or commands), and **AWS Security Groups**
(`aws ec2 describe-security-groups` JSON) — vendor auto-detected.
(Roadmap: FortiGate, AWS Network ACLs, nftables.)

```
aws ec2 describe-security-groups > sgs.json
rulehawk sgs.json --policy policy.json          # same audit, same evidence
```

Security Groups are allow-only and order-independent, so the shadowing analysis
correctly produces nothing for them — but segmentation is *exact* (a permit-only
ruleset is precisely the union of its permits, which is what the engine's
implicit default-deny already models), and least-privilege is where the value is:
`0.0.0.0/0` on 22/3389/3306 is the archetypal cloud exposure. A source RuleHawk
cannot resolve from the export — a `UserIdGroupPairs` reference to another group,
or a prefix list — is never dropped and never guessed: it becomes one opaque
`imprecise` rule, so that part of the space stays **indeterminate** rather than
silently passing.

## Scope & limits (what it does *not* model)
RuleHawk is a fast, sound **rule-layer gate** for config changes, not a
network-wide reachability or change-impact verifier. It reasons about the
**layer-3/4 packet space** only
`(action, proto, src-net, dst-net, src-port, dst-port, icmp-type)`:
- **NAT is not modeled** — it audits the filter (ACL/policy) layer; verify address
  translation separately (ASA `nat`/`static` are out of scope; the iptables `nat`
  table is surfaced as a note).
- **No routing/topology** — a `segmentation-violation` means "a ruleset on the
  path permits the forbidden flow," not a full end-to-end reachability proof
  (that needs a forwarding model such as the open-source
  [Batfish](https://github.com/batfish/batfish)).
- **Interface bindings** (Cisco IOS/ASA/NX-OS/EOS, Junos): when a file shows
  interfaces, bindings or other uses of a list, a policy finding only comes from
  a list bound as a packet filter where the flow crosses it, judged from the
  file's own connected subnets. An unbound list, or one used only by vty, SNMP,
  NAT or a route-map, is audited for hygiene only. A list bound where the flow
  may or may not cross it can still show a leak that every such list permits,
  but an outage it alone causes is indeterminate. A bare list with no
  interfaces is audited as the filter of the path, as before.
- **L7/identity** (PAN-OS app-ID, source-user), `time-range`, `inactive`, vendor
  default actions (PAN-OS zone defaults, an iptables chain with no policy),
  and fragments are over-approximated/treated conservatively and surfaced
  as notes — RuleHawk errs toward over-reporting and **fails closed**, never toward a
  false "isolated."

Every report states that scope (JSON: `verification_boundary`). When a result
raises a question only a forwarding model can answer (a live segmentation
violation, or a broken `must_reach` flow), the report adds one "Next:" line
saying so and naming Batfish as an open-source forwarding model. It stays quiet
for hygiene-only results, for `*-indeterminate` findings (those need the rule
fixed, not a forwarding model), for accepted risks, and for findings already
checked with `--hh-snapshot`.

## Hosted page analytics
The hosted page sends nothing unless its operator sets an endpoint, and never
sends config text or findings. See [docs/hosted-analytics.md](docs/hosted-analytics.md).

## License
RuleHawk is Apache-2.0 — see `LICENSE`.

## Layout
- `rulehawk/model.py` — normalized ACE + `covers()` (packet-space containment).
- `rulehawk/parse.py` — IOS/ASA parser (unmodeled lines are surfaced, not dropped).
- `rulehawk/parse_nxos.py` / `parse_eos.py` / `parse_junos.py` / `parse_panos.py` / `parse_iptables.py` — vendor frontends.
- `rulehawk/analyze.py` — the rule-space analysis engine (the core IP).
- `rulehawk/segcheck.py` — segmentation-intent proof (witness packets).
- `rulehawk/pathground.py` — optional path check of segmentation witnesses (`--hh-snapshot`/`--hh-from`; see [docs/beyond-rulehawk.md](docs/beyond-rulehawk.md)).
- `rulehawk/boundary.py` — the verification boundary: the scope every report states, and when a finding needs a forwarding model.
- `rulehawk/report.py` — text + JSON reports.
- `rulehawk/gate.py` — the CI gate: multi-file audit → SARIF + PR comment + summary.
- `rulehawk/cli.py` — `python -m rulehawk` (+ the `gate` subcommand).
- `rulehawk/mcp_server.py` — the MCP server (`rulehawk-mcp`, the optional `mcp` extra); not loaded by the hosted tool.
- `skills/rulehawk-preflight/` — the agent skill that runs the audit before a firewall change is pushed.
- `action.yml` — the composite GitHub Action (see `docs/github-action.md`).
- `tests/` — correctness tests for the analysis engine and the gate.
- `scripts/check_vendor_sync.py` — stdlib-only sync guard (called by the test suite).

## Contributing — keeping the hosted tool in sync

`docs/rulehawk/` is a vendored copy of the canonical engine (`rulehawk/`) that
the public hosted tool loads client-side via Pyodide.  **These two trees must
remain byte-identical at all times.**  If they drift the hosted page silently
serves a stale parser while the CLI is already fixed — this has happened before.

**Workflow:**

1. Edit the engine under `rulehawk/` (never edit `docs/rulehawk/` directly).
2. Re-sync the vendored copy: `make sync-web`
3. Confirm byte-identity: `make check-vendor-sync` (exits 0 if in sync).
4. Commit both `rulehawk/` and `docs/rulehawk/` changes together.

CI enforces this automatically: `tests/test_vendor_sync.py` runs on every
`python -m pytest` invocation and will fail the build if any `.py` file drifts.

## Who maintains this

RuleHawk is maintained by Optimesh. It is free, with no paid tier; what it does
not check is described in [docs/beyond-rulehawk.md](docs/beyond-rulehawk.md).

<!-- mcp-name: io.github.optimesh-ai/rulehawk -->
