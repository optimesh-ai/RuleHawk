# Segmentation policy reference

A RuleHawk segmentation policy is a small JSON file that declares your network's
**zones** and the flows that must **never** be possible between them. RuleHawk
proves each promise on every run by searching for a concrete packet the config
would permit across the forbidden boundary — and reports that packet as the
finding if it finds one.

Pass it with `--policy path/to/policy.json` (CLI) or the `policy:` input (Action).

## Schema

```jsonc
{
  "zones": {
    "<ZONE_NAME>": ["<CIDR>", "<CIDR>", ...],   // one or more networks per zone
    ...
  },
  "must_not_reach": [
    {
      "src":   "<ZONE_NAME>",   // required — source zone (must be a key in "zones")
      "dst":   "<ZONE_NAME>",   // required — destination zone
      "proto": "<protocol>",    // optional — default "ip" (any protocol)
      "ports": [<int>, ...]     // optional — default: all ports
    },
    ...
  ],
  "must_reach": [               // optional — POSITIVE connectivity assertions
    { "src": "...", "dst": "...", "proto": "...", "ports": [...] },
    ...
  ]
}
```

### `zones`
An object mapping a zone name to a list of CIDR networks.

- Networks are parsed non-strictly, so `10.20.0.0/16` and `10.20.5.0/24` both work,
  and host bits are tolerated.
- **IPv4 and IPv6** are both supported (`2001:db8::/32`).
- A zone may contain several disjoint networks: `"CORP": ["10.20.0.0/16", "172.16.0.0/12"]`.

### `must_not_reach`
An array of assertions. Each says "`src` must not be able to reach `dst`" — over a
protocol/ports you optionally narrow.

| Field | Required | Default | Notes |
|---|---|---|---|
| `src` | yes | — | a zone name defined in `zones` |
| `dst` | yes | — | a zone name defined in `zones` |
| `proto` | no | `"ip"` | `ip` = **any** protocol. Otherwise the rule's protocol must match. |
| `ports` | no | all ports | a JSON **array of integers**. Only meaningful for `tcp`/`udp`. |

**Valid `proto` values:** `ip` (wildcard — any protocol), `tcp`, `udp`, `icmp`,
`icmpv6`, and other IP protocols the parsers recognize (`gre`, `esp`, `ah`,
`ospf`, `sctp`, `eigrp`, `pim`, `vrrp`, `dccp`, `udplite`). An unrecognized
protocol **fails closed**: it emits a high-severity `segmentation-error` and the
assertion is never given a PASS (nor a phantom connectivity failure) — a typo
like `"tpc"` must not certify isolation over a search space nothing can match. Use `ip` when *any* reachability is forbidden (the strongest
assertion); use `tcp`/`udp` + `ports` when only specific services are forbidden.

**`ports` is an integer array only** — there is **no range syntax** here (`"80-443"`
is not valid in the policy; that belongs in the *config*, not the policy). List the
exact ports: `"ports": [445, 3389, 22, 1433]`. Omit `ports` to forbid all ports of
that protocol.

### `must_reach` — deployment / vendor connectivity prechecks
The mirror of `must_not_reach`: each entry declares a flow that **must be
possible** — the shape of a third-party rollout precheck ("workstations must
reach the proxy egress ranges", "the appliance must reach its update CDN").
Same fields, same exact search engine, flipped labeling:

- **`connectivity-ok`** (info) — **every** declared combination (each listed
  port × each src-subnet × each dst-subnet) is provably permitted; reported
  with a concrete witness packet and the permitting rule + line, the evidence
  you attach to the change ticket before a rollout. One reachable port is
  never taken as proof for its siblings — `ports: [500, 4500]` with 4500
  blocked is `connectivity-broken`, naming the failing combination.
- **`connectivity-broken`** (high — **blocks the gate** at the default
  threshold) — *no* parsed ruleset permits any packet of the flow; the
  deployment traffic will be dropped at the filter layer.
- **`connectivity-indeterminate`** (medium, fail-closed) — a rule on the path
  uses an unmodeled form; the flow is never claimed open on a guess.

**Proxy example (Zscaler-style egress):** before cutting user traffic over to
a cloud proxy, assert the egress firewall actually permits the tunnel/proxy
flows. Substitute your vendor's published ranges (for Zscaler, take the ZEN
ranges for your cloud from config.zscaler.com — they change, so keep the zone
definition in version control next to the configs):

```json
{
  "zones": {
    "USERS":       ["10.20.0.0/16"],
    "ZSCALER_ZEN": ["185.46.212.0/23", "104.129.192.0/20"]
  },
  "must_reach": [
    { "src": "USERS", "dst": "ZSCALER_ZEN", "proto": "tcp", "ports": [80, 443, 9400, 9480] },
    { "src": "USERS", "dst": "ZSCALER_ZEN", "proto": "udp", "ports": [443] }
  ]
}
```

**Scope caveat (read this):** `connectivity-ok` proves the **filter layer does
not block the flow** in the audited configs. RuleHawk does not model routing,
NAT, or the proxy itself (see the README's *Scope & limits*) — it is the
firewall-side precheck, not an end-to-end path proof. An end-to-end answer
needs a forwarding model; Batfish is an open-source one. The optional
`--hh-snapshot DIR` and `--hh-from DEVICE` flags read a Hammerhead snapshot
directory and a source device for path grounding (see `rulehawk --help`).

## Examples

**Minimal — CORP must never reach PCI on SMB/RDP:**
```json
{
  "zones": { "PCI": ["10.10.0.0/16"], "CORP": ["10.20.0.0/16"] },
  "must_not_reach": [
    { "src": "CORP", "dst": "PCI", "proto": "tcp", "ports": [445, 3389] }
  ]
}
```

**Total isolation — the DMZ must never reach the CDE at all (any protocol):**
```json
{ "src": "DMZ", "dst": "PCI", "proto": "ip" }
```

**Multi-zone (the worked example) — PCI / CORP / DMZ / OT:**
```json
{
  "zones": {
    "PCI":  ["10.10.0.0/16"],
    "CORP": ["10.20.0.0/16"],
    "DMZ":  ["203.0.113.0/24"],
    "OT":   ["10.30.0.0/16"]
  },
  "must_not_reach": [
    { "src": "CORP", "dst": "PCI", "proto": "tcp", "ports": [445, 3389, 22, 1433] },
    { "src": "DMZ",  "dst": "PCI", "proto": "ip" },
    { "src": "CORP", "dst": "OT",  "proto": "tcp", "ports": [502, 20000] },
    { "src": "DMZ",  "dst": "OT",  "proto": "ip" }
  ]
}
```

**IPv6:**
```json
{
  "zones": { "MGMT": ["2001:db8:0:1::/64"], "PROD": ["2001:db8:0:2::/64"] },
  "must_not_reach": [ { "src": "PROD", "dst": "MGMT", "proto": "tcp", "ports": [22] } ]
}
```

## What RuleHawk reports per assertion

For `must_reach` entries: `connectivity-ok` (info, witness packet),
`connectivity-broken` (high), `connectivity-indeterminate` (medium) — see the
section above. For `must_not_reach` entries:

- **`segmentation-violation`** (critical) — the config permits a concrete witness
  packet across the boundary; reported with the exact packet and the rule that
  allowed it. An earlier `deny`/`DROP` that already blocks the flow yields **no**
  finding (first-match semantics are honored).
- **`segmentation-indeterminate`** (medium) — a rule on the path uses a form
  RuleHawk can't model exactly (a non-contiguous mask, an unresolved object-group,
  a `neq` operator, a line it could not read), or two lists that may both be on
  the path disagree. RuleHawk **fails closed** and asks you to review, rather than
  guess "isolated."

A violation or a `connectivity-broken` is only reported from a list that
filters the flow: in a file that shows interfaces, the list must be bound as a
packet filter (not only used by vty, SNMP, NAT or a route-map), and a broken
flow needs the list bound where the flow crosses it, judged from the file's
own interface subnets. Zones with no address family in common, a list with no
rule of the flow's address family, a default action the file does not state
(PAN-OS zone defaults, an iptables chain with no policy) and a file with no
filtering rule give `connectivity-indeterminate`, never `connectivity-broken`.
- **`segmentation-unknown`** (info) — no permitted witness flow was found, but
  RuleHawk 0.4.1 does not certify the assertion: reason `fail-closed-stopgap`,
  "this version of RuleHawk never gives an all-clear (PASS), even when it reports no blocking finding (see 'Read this first' in the README)". It is not an isolation claim.
  (Before 0.4.1 this case was reported as `segmentation-ok`; that ID is no
  longer emitted.)
- **`segmentation-error`** (high) — the policy itself is invalid: a
  `src`/`dst` naming a zone that isn't defined, an unparseable CIDR in `zones`,
  or an unusable `ports` value. RuleHawk **fails closed**: the affected
  assertion is never certified until the policy is fixed (a typo must not
  certify isolation over an empty search space).

## AWS Security Groups

A Security Group has no deny rules and no ordering, so a policy assertion means
the same thing but is proven differently: an assertion PASSES when no rule in the
group permits the forbidden flow. Two caveats specific to AWS:

- **A flow needs the source's egress AND the destination's ingress.** RuleHawk
  evaluates each group's ingress and egress as independent contexts, so a
  reported violation means *a ruleset on the path permits the flow* — the same
  deliberately over-reporting claim it makes for every vendor, not an end-to-end
  reachability proof.
- **A rule sourced from another security group or a prefix list cannot be
  resolved** from `describe-security-groups` output. Those become one opaque
  rule, so the affected assertion is `segmentation-indeterminate` — never a PASS.
  Export the referenced group's members as CIDRs if you need a decisive verdict.

## Risk acceptance (`exceptions`)

Point this at a real estate of firewalls and the first run is red: our own scale
test on 300 devices produced **62 pre-existing CRITICAL violations**, none of them
introduced by the pull request being gated. A gate that is red on day one and
stays red gets switched off — so the policy can carry *time-boxed, attributed*
risk acceptances:

```jsonc
"exceptions": [
  {
    "id":          "RISK-4471",              // your ticket
    "claim":       {"src": "CORP", "dst": "PCI", "proto": "tcp", "ports": [1433]},
    "subjects":    ["firewall/dc-core-asa.txt"],   // optional; omit = fleet-wide
    "reason":      "Reporting server requires SQL to the CDE. Compensating control: jump-host allowlist + query audit (SEC-88).",
    "approved_by": "jane.doe@acme.com",
    "expires":     "2027-03-31"              // required, and enforced
  }
]
```

This is **not** a suppression list, and the difference is the whole point:

| | ignore-list | RuleHawk exception |
|---|---|---|
| the finding | disappears | still reported, with its witness packet |
| the claim | reads as passing | reads `ACCEPTED_RISK` — never `VERIFIED` |
| who owns it | nobody | `approved_by`, in the evidence artifact |
| when it ends | never | `expires` — the gate re-arms itself |
| if it's stale | invisible forever | reported `unused` |

Five rules are enforced, each pinned by tests:

1. **Nothing disappears.** An accepted finding keeps its kind, severity and
   witness packet; the artifact gains an `accepted_risks` section naming the
   ticket, the approver and the expiry. A claim covered only by acceptances is
   `ACCEPTED_RISK`, never `VERIFIED` — isolation was *not* proven.
2. **Expiry is mandatory and enforced.** A missing or past `expires` means the
   exception does not apply: the finding is enforced again and the gate goes red
   on its own, with no config change.
3. **Accountability is mandatory.** Missing `id`, `reason` or `approved_by`
   makes the exception **invalid** — it suppresses nothing and is reported at
   *high* severity, because an exception that looks like protection and gives
   none is worse than no exception.
4. **Anything unparseable fails closed** — a malformed date, a claim that does
   not name zones, a non-object entry.
5. **Dead exceptions are surfaced** as `unused`, so the list gets pruned instead
   of accreting forever.

An exception matches its claim exactly on zones and protocol; a portless
exception covers every port of that protocol, but a narrow one never waives a
broader assertion. The accepted risk is the one the approver actually read.

## Gotchas

- **Zone names must match exactly.** A `src`/`dst` that isn't a key in `zones`
  raises `segmentation-error` (high) — it can never vacuously "pass."
- **Ports may be integers or numeric strings** (`[445]` and `["445"]` both
  work); anything else is a `segmentation-error`. There is **no range
  syntax** in the policy.
- **`ports` with `proto: "ip"`** restricts the check to port-carrying protocols
  (tcp/udp/sctp/...). Omit `ports` for total isolation.
- An unknown `proto` value is probed as-written: only wildcard (`ip`-proto)
  rules can match it, so a `permit ip any any` still trips it, but a typo like
  `"tpc"` will not match your tcp rules — stick to the protocols listed above.
- The policy declares **forbidden** flows. Everything not forbidden is allowed by
  the policy; the configs decide what is actually permitted.
