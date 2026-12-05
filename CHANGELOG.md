# Changelog

## Unreleased

### No remove or reorder advice from a field RuleHawk does not model

A PAN-OS rule that matches on a field RuleHawk does not model (source-user,
HIP, source/destination device, URL category, schedule, a non-universal
rule-type, target, a specific zone or application, negation,
`application-default`, or a security profile on an allow rule) gets one parse
note, `not assessed for removal or reordering: <fields> not modelled`, and
takes part in no `redundant`, `intent-inversion-*` or `union-*` finding, as
the earlier rule or the later one. Before, a deny restricted to
`source-user known-user` made a later deny for everyone read as "safe to
remove", and removing it opened the traffic. Fields that narrow the match
(all of the above except a security profile) also make the rule imprecise,
so a policy check over it is indeterminate, never a witness.

### Malformed input exits 2

A non-integer AWS `FromPort` / `ToPort`, a policy whose `src`, `dst` or
`proto` is not a string, whose `zones` is not an object, or whose
`must_not_reach` / `must_reach` is not a list, and any other input a parser
cannot read, now give a one-line diagnostic and exit 2 (invalid input) from
`rulehawk FILE`, `rulehawk gate` and the MCP tools, never a traceback and
never exit 1. `rulehawk FILE --json` prints `{"status": "invalid_input", ...}`.
An inverted AWS port range is widened to any port and marked imprecise.
Malformed input exits 2 from the gate in every mode, advisory
(`--fail-on none`) included, so an advisory Action step no longer goes green
on a file RuleHawk could not read; a gate that stops early records verdict
FAIL. A PAN-OS rule with a missing or unknown action is kept as an
unreadable rule in IPv4 and IPv6 instead of being skipped.

### No remove, move or reorder advice

RuleHawk no longer tells you to remove, move or reorder a rule: no `fix`
line on `redundant`, `union-redundant`, `intent-inversion-*` or `union-*`
findings, no "safe to remove", and the text report's "Cleanup plan" is now
a plain list of redundant rules. Those findings are observations: the rule
that never decides a packet, and the rule (with its line) that decides it
first. A wrong reading of one rule could otherwise turn into advice that
opens traffic.

A finding that a rule never takes effect needs the whole native rule (a
PAN-OS address list, an ASA object-group, an iptables multiport match, a
Junos term with a port list) to be matched first by other rules, and a
check, with RuleHawk's own first-match evaluator over the rule's packet
space in each address family, that the list without the rule decides
every packet the same way. If the check cannot finish, or a rule that
meets the space has a field RuleHawk does not model (or an `established`
/ connection-state match), there is no such finding. A rule only partly
shadowed is reported as partly dead (permit or deny), and a partly
redundant rule is not reported.

### ASA unified `any`, per-scope PAN-OS objects, Junos `replace:`

- ASA named lists: a literal `any` is IPv4 and IPv6 (ASA 9.x unified ACLs);
  `any4` / `any6` stay one family. `deny tcp any any eq 443` after a
  `deny tcp any4 any4 eq 443` is no longer called a duplicate, and an IPv6
  query no longer skips it.
- PAN-OS: a rule's service is read from its own vsys / device-group, else
  `shared`. In an export with more than one vsys / device-group, a service
  defined only in another one is unresolved for the rule (indeterminate),
  never borrowed; a name defined in two vsys resolves for each rule from
  its own. An address-group defined differently in more than one scope is
  unresolved, never the union of the definitions.
- ASA object-group services: the address family is chosen per expanded
  protocol, so an ICMP member is IPv4 only and an ICMPv6 member IPv6 only,
  under `any`, `any4` and `any6`.
- Junos: with a `replace:` copy of a filter, no dead-rule finding rests on
  either copy, and the copies outside the `replace:` block are unreadable rules,
  since which terms are in force depends on how the file is loaded.
- `--fail-on none`: a file that parses to zero rules (an empty export, or a
  pattern that matched an unrelated file) exits 2 with a FAIL record, like
  malformed input.

### A policy finding needs a list that filters the flow

`segmentation-violation`, `connectivity-broken` and FAILED evidence now need
their prerequisites; otherwise the answer is indeterminate (exit 3):

- Cisco IOS/ASA/NX-OS/EOS and Junos files that show interfaces, bindings or
  other uses of a list: a list bound nowhere, or used only by vty
  `access-class`, SNMP, NAT, a route-map or a class-map, or a Junos filter on
  lo0, is audited for hygiene only, with a note. Placement uses the file's
  connected subnets, split per connected subnet when a zone spans several:
  a binding on the wrong interface, in the wrong direction or for the other
  address family (`ip access-group` vs `ipv6 traffic-filter`, Junos `family
  inet` vs `inet6`) does not apply; an inactive Junos binding binds nothing.
  A leak is a packet that a list known to be on the path permits and that
  every other list that is or may be on the path also permits (the search
  intersects the lists, so two filters that each permit part of a flow still
  leak their common part); an outage must come from a list known to be on
  the path. An ASA interface list is read before the global list, and the
  global list before the implicit deny.
- PAN-OS traffic that matches no rule, and an iptables base chain with rules
  but no policy, have no known default: no outage is reported from the fall
  through.
- A flow whose zones have no address family in common, or a list with no rule
  of the flow's family (ASA 9.x and PAN-OS `any` covers IPv6), gives no outage.
- An IOS numbered `access-list N permit ...` line reads its masks as
  wildcards (`192.0.2.128 255.255.255.0` fixes the last octet; wildcard
  `255.255.255.255` matches any address and `0.0.0.0 0.0.0.0` only 0.0.0.0).
  A named flat `access-list NAME permit ...` line is ASA, with netmasks.
- A must_reach result reported UNKNOWN carries no witness and no claim that
  the flow is permitted. A zone with no CIDR leaves nothing to search: the
  assertion is indeterminate (exit 3), not an error (exit 1).
- An AWS TCP/UDP permission with only one of FromPort / ToPort is invalid
  input (exit 2), never widened to the end of the port range.
- An IOS/ASA entry with an unresolved object-group member is undecided:
  its unreadable remainder is read first, so no witness is cited from a
  member that resolves.
- A PAN-OS rule with no or an unknown action, an unreadable line inside an
  IOS named list, and an iptables-save `*filter` table without `COMMIT` are
  kept as indeterminate rules, never skipped.
- No transit rule read at all: `connectivity-indeterminate`, not
  `connectivity-broken`.
- PAN-OS `any` (source, destination, and the stand-in for an unresolved
  or negated address) is IPv4 and IPv6, like ASA's unified `any`: a deny
  with `any` decides an IPv6 packet before a later IPv6 allow, so no IPv6
  witness is cited past it. Hygiene findings for the two halves of one
  `any` rule are reported once.
- A list bound both `in` on one interface and `out` on another (ASA, IOS)
  filters the packet in each direction: an outbound miss is a deny even when
  the inbound miss hands the packet to an ASA global list that permits it.
- The search across several lists on a path starts the next list's search
  for every slice one list permits, and advances all open searches in turn,
  one step of the shared budget at a time, so a cheap witness is never
  hidden behind an expensive search; when the budget runs out the answer is
  indeterminate (exit 3), never a pass.
- An ASA / IOS entry with an unresolved object-group member stands in for
  the unread members in IPv4 and IPv6 (ASA unified ACLs, or an IPv6
  operand), so no IPv6 witness is cited past it.
- A Junos `input-list` / `output-list` reads its filters one after another
  (an accept or discard in one ends it): no filter of the list is read as
  deciding alone, so no outage is invented from a later filter's discard.

### Advisory mode says it is not a pass

Under `--fail-on none` the gate's summary, PR comment and console now say
"advisory mode: not a pass". docs/github-action.md lists what that mode does
with UNKNOWN, FAIL and zero-rule files. Recursive globs in the README and the
Action docs are quoted, and the quickstart activates its venv before the
first bare `rulehawk` command.

## 0.4.2: Plain reason text for UNKNOWN

### What a clean run says (message text only)

Message text only; no verdict or exit code changes. A run with no blocking
finding used to say `fail-closed-stopgap: fail-closed stopgap pending
soundness review`, which reads as if the tool were broken. The text that goes
with reason code `fail-closed-stopgap` is now:

> this version of RuleHawk never gives an all-clear (PASS), even when it
> reports no blocking finding (see 'Read this first' in the README)

It is the same sentence on every surface: the CLI, `--json` `reasons`, the
evidence report, the gate's markdown, console and PR comment, the SARIF note,
`rulehawk combine`, the MCP tools (UNKNOWN, and ADVISORY under
`fail_on=none`), `--help` and the exit-code table. It does not say the config
is safe or that nothing is wrong: with a policy, a run can have no blocking
finding while a problem RuleHawk does not model is still there.

Unchanged: the reason code `fail-closed-stopgap`, every verdict, every exit
code, every JSON key, the SARIF rule ids and `passed`. This version still
never reports PASS. The two Actions keep their own annotation text for now.
`server.json` now carries the package version (it said 0.4.0).

### README rewritten for a first-time reader (docs only)

The README now opens with what RuleHawk checks, which config formats it reads,
what it gives back, that it is free (Apache-2.0, no account, no API key, no
paid tier) and that it says so when it cannot tell. The 0.4.1 notice (never
PASS; a clean config is UNKNOWN, exit 3) stays near the top and says what that
means for a CI gate. The vendor list now names what the parsers read today
(Junos `display set` form, IOS standard and IPv6 ACLs, `iptables-save` or
commands). The `--hh-snapshot` path-grounding feature, which needs a separately
licensed product, and the list of what RuleHawk does not check moved to
`docs/beyond-rulehawk.md`. Stale text fixed: the report's "Next:" line names
Batfish, not a commercial product; the MCP `rulehawk_audit` verdict list no
longer shows PASS; the exit-code summary mentions exit 3. No behaviour change.

### One exit-code table (#42 phase 2)

Every command now takes its exit codes from one table, `rulehawk/exitcodes.py`.
README, `docs/github-action.md` and the `--help` of `rulehawk`, `rulehawk gate`
and `rulehawk combine` are generated from it. No exit code changes in this
release: 1 FAIL, 2 parse failure, invalid input or usage, 3 UNKNOWN (combine:
2), 0 only for the advisory `--fail-on none`, a combine with no enforced
check, or `--help`. PASS is still never reported.

Every would-be all-clear (PASS, VERIFIED, NO_NEW_RISK, `passed: true`, an
enforced exit 0) now goes through one function, `rulehawk.allclear.emit`. It
gives the stopgap's answer (UNKNOWN, exit 3) because its compiled-in switch is
off; it is not read from the environment, and nothing overrides it at run
time. Tests fail on an all-clear outside that module that is not on a pinned,
reviewed exemption list: an all-clear literal; an exit-code constant or exit
call worth 0; a PASS or VERIFIED constant, keyed by what the use does (a
comparison by the whole condition it sits in); an assignment to, or a
`setattr`/`delattr`/`vars` call on, a name bound to `allclear`; any reference
to `allclear.certified` (a call, the function held as a value, or an import of
it by name); a `passed` name, attribute, keyword argument, dict key or
`["passed"]` item given anything but an `allclear.passed()` call, by
assignment (an augmented one always counts), by `setattr(x, "passed", ...)`,
`x.setdefault("passed", ...)` or `x.__setitem__("passed", ...)`, or by a
`return` in a function named `passed`, and any `passed` bound by unpacking or
as a `for`, `with` or comprehension target; in any engine module (both
copies), `sys.modules`, `exec`/`eval`/`compile`, an `importlib` import,
`__dict__` and the other rebinding dunders, `setattr`/`delattr` on anything
but `self`, or an absolute `rulehawk` import; outside their own
files, a private (`_name`) attribute of `allclear` or `exitcodes`, either
module object used as a value, `getattr`/`hasattr`/`setattr`/`delattr`/`type`/
`vars`/`dir` on either or on a member of either, a method call on a member of
either, or an assignment to or deletion of a member of `exitcodes`; any
`operator.attrgetter` or `methodcaller`; or an environment write naming
RULEHAWK_*. This is a static scan of spellings and structure, not of data
flow: it catches the forms listed here, a spelling it does not recognise
remains possible, and code review is the backstop. An override gated on an
environment variable that no test sets is not caught by the behavioural tests
either.
`allclear.py` itself may import nothing but `typing` and `exitcodes`, may
use no decorator, dunder attribute or environment and module hooks, has a
fixed list of top-level statements, and is pinned whole, byte for byte, in
both copies. The stopgap's guard blocks in `action.yml`,
`comment/action.yml`, `docs/index.html` and `docs/worker.js` are pinned byte
for byte as the 0.4.1 stopgap wrote them (`scripts/gen_stopgap_guards.py`
re-derives the pins from git), and both Actions' enforce steps are run under
bash.

### Dialect boundary, computed in shadow only (#42 phase 2)

A file can only ever be certified if it clears a boundary check on its raw
lines: exactly one non-Cisco dialect is detected (every detector runs; there is
no first match), and `--vendor`, read through its aliases, names no other;
no Cisco-family form fires (the IOS, ASA, NX-OS and EOS marker lines, the
NX-OS and EOS detectors, the IOS/ASA parser finding a rule, a top-level
`interface X` or ` ip access-group X in|out` line, or a Cisco-shaped line
inside a comment); no line holds a line separator other than LF, or a
backslash together with a quote; in iptables, no `#` stands anywhere but at
line start or inside a quote closed on its line, and no line holds both quote
kinds or a `<<`; no line starts with a pager prompt or ends in a backslash
continuation; and no comment or quoted string runs onto a second line. Only Junos, PAN-OS and iptables are planned
to be certifiable; an AWS security-group file clears the boundary but stays
uncertified.
This release computes that check and nothing reads it: verdicts, exit codes and
every output are unchanged, and PASS is still never reported. With
`RULEHAWK_SHADOW=1` in the environment, `rulehawk FILE --json` and
`rulehawk gate --json` add a `shadow` block per file: the dialects detected,
the Cisco lines that vetoed, `would_pass: false`, and the first reason the
file could not be certified (`dialect-not-exclusive`, `dialect-undetected`,
`line-not-allowlisted`, or `file-uncertified` when it clears the boundary,
since no grammar exists yet). The block is for testing the allowlist; it is
not an interface, the Action and the MCP server never set the variable, and it
may change in any release.

### Citation registry for the allowlist grammar (#42 phase 2)

`rulehawk/citations.py` records the first-party Junos documentation rows the
allowlist grammar may rest on: the URL, the page title, the release the page
states, a verbatim quote confirmed by a second fetch, and the dates. Rows not
yet confirmed are listed as pending and cannot be cited. It is data only: no
verdict, exit code or output changes, and PASS is still never reported.

The v4 section 14 fetches add three cited rows (Junos static next-hop, its
directly connected default, and iptables `-p`) that no production uses yet,
and keep PAN-OS static routes and Layer 3 interfaces, iptables `--dport` and
the iptables-save format pending, each with the reason.

### Junos grammar, computed in shadow only (#42 phase 2)

`rulehawk/grammar_junos.py` is the first allowlist grammar: the Junos brace
form, with a production only for a construct a cited row covers (interfaces
with `unit`, `family inet`, `address` and `filter input`; firewall filters
with terms, `source-address` and `destination-address` lists, and
`then accept` / `then discard`). It reads LF line ends, printable ASCII,
four-space indentation per level, single spaces between tokens, exact
lowercase keywords, and whole-line comments; a Junos tag (`delete:`,
`replace:`, `inactive:` ...) or a set-form command matches nothing. The
citation registry gains the rows it rests on. Nothing reads the result:
verdicts, exit codes and every output are unchanged, and PASS is still never
reported. With `RULEHAWK_SHADOW=1`, a file the boundary lets through as Junos
gets a `grammar` entry in its `shadow` block, and its blocking reason becomes
the grammar's (`line-not-allowlisted`, `parse-ambiguous`, or
`config-incomplete` for a file that ends inside a stanza) or, when it parses,
still `file-uncertified`: parsing is not a certificate, and `would_pass` stays
false.

After review, the grammar also takes off, at their line, the forms whose
Junos meaning differs from a statement-by-statement reading: a stanza or a
single-valued leaf (`then`, `input`, `address`) written twice
(`write-merge-uncited`), the same interface address on two units, a term
with no `then`, a match prefix with host bits set, out-of-range unit and
interface names, and a filter reference with no filter
(`config-incomplete`). A tag in a comment means no parse. The grammar entry's
key is `parses`, and it lists under `pending` the uncited rows the parse
rests on (unit number, interface name, IPv4 prefix, address-list meaning).
The grammar is imported only in a shadow run, so a row that went pending
cannot affect a run with the switch unset; a shadow run then reports
`grammar_unavailable` and stays `file-uncertified`.

### PAN-OS grammar, computed in shadow only (#42 phase 2)

`rulehawk/grammar_panos.py` is the second allowlist grammar: PAN-OS set
form, and of it only a whole security rule on one line,
`set rulebase security rules NAME from any to any source ADDR destination
ADDR application any service any action allow|deny`, with an address `any` or
one IPv4 prefix. Zone names, address objects, lists, quotes, per-attribute
lines, a rule name set twice, `move`, `delete`, `disabled`, `vsys` and every
other construct match nothing, because no fetched first-party row covers them
yet. The citation registry gains the PAN-OS rows (the 11.1 "Components of a
Security Policy Rule" page and two knowledge-base articles) and lists rule
order, release scope, lexing and set-CLI list semantics as pending. Nothing
reads the result: verdicts, exit codes and every output are unchanged. With
`RULEHAWK_SHADOW=1`, a file the boundary lets through as PAN-OS gets a
`grammar` entry in its `shadow` block, as Junos files do, and `would_pass`
stays false. The #51 review rules apply here too: a rule name written twice
is `write-merge-uncited`, a prefix with host bits is off, and the rule-name
character set and the prefix form are listed under `pending`.
After the #52 review, the grammar reads one security rule per file: a second
rule is off at its line, and the predefined names `intrazone-default` and
`interzone-default` (in any case) are never a user rule's name. The default
rules' fall-through, the meaning of `any`, the rule-type default and session
semantics are pending rows, and every production lists the file-level rows
(release scope, lexing, list semantics and those four) under `pending`; the
Junos productions now list `junos-lexing` and `junos-evolved-scope` too. The
one-line form is cited from a knowledge-base article that sets several
attributes on one line. Rule order (quoted from the unversioned "Security
Policy Rules" page, which states evaluation order but not where a new rule
lands) and the grammar's fixed token order stay pending, in every
production's `needs`. A grammar that fails to load for any reason leaves a shadow run
`file-uncertified` with a `grammar_unavailable` entry.

### iptables grammar, computed in shadow only (#42 phase 2)

`rulehawk/grammar_iptables.py` is the third allowlist grammar: `iptables`
commands one per line, `iptables -P CHAIN ACCEPT|DROP` and
`iptables -A CHAIN [-s PREFIX] [-d PREFIX] -j ACCEPT|DROP`, on the filter
table's INPUT, FORWARD and OUTPUT chains, with every row quoted from
iptables(8) 1.8.13. No shell syntax is read (shebang, comments, variables,
quotes, functions, conditionals, heredocs, `exit`), nor any other command,
match, target, long or abbreviated option, or the iptables-save format. A
chain policy set twice is `write-merge-uncited` and the same rule appended
twice is off. The script's scope (the rule set it runs against), lexing,
release scope and the save format are pending rows. Nothing reads the
result: verdicts, exit codes and every output are unchanged. With
`RULEHAWK_SHADOW=1`, an iptables file gets a `grammar` entry, and
`would_pass` stays false.
After the #53 review, every production lists the script scope, lexing and
release scope under `pending`; the script-scope row says that only the filter
table is read, and that the security, nat, mangle and raw tables, ip6tables
and nftables are not seen; and the filter-chains row quotes OUTPUT too.

### Final model and merge rules, computed in shadow only (#42 phase 2)

Every production of the Junos, PAN-OS and iptables grammars now declares the
write it makes: an attribute and a merge rule (`create`, `append-in-order`
or `error`; none replaces or deletes, because no row cites that). The final
model is the fold of every write in text order, and a second write to one
(object, attribute) is `write-merge-uncited`. Ordered children rest on a
cited order row (Junos term order, iptables append order); PAN-OS rule order
is not cited (the unversioned "Security Policy Rules" page states evaluation
order, not where a new rule lands), so each PAN-OS rule records
`panos-rule-order` under `pending`, and a PAN-OS file holds one rule. Nothing reads the model: verdicts, exit codes and every output
are unchanged. With `RULEHAWK_SHADOW=1`, a file the grammar parses gets a
`model` entry beside `grammar`, and `would_pass` stays false.

### The checker's own assertion evaluation, computed in shadow only (#42 phase 2)

The independent checker now evaluates each policy assertion from its own
reading of the raw bytes, never from the record:
- it walks the bindings by its own per-role rules: a Junos `input` filter
  on the unit that holds the source, the PAN-OS rulebase, the iptables
  FORWARD chain;
- it runs its own exact first-match search over the address space;
- it applies only cited defaults: Junos implicit discard, or an iptables
  chain policy.

Its answer per assertion (`witness`, `no-witness`, `hole`,
`all-permitted` or `indeterminate`) sits beside the engine's own reading
in a separate shadow field, `checker_verdict`. A disagreement is
`checker-disagrees`. No record can be eligible: `eligible()` is false for
every input, `checker-verdict-deferred` stays on every record, and pending
rows always block. Nothing reads the result: verdicts, exit codes and
every output are unchanged, and `would_pass` stays false.

After the #58 review: a Junos source may enter at any unit, so for
`must_not_reach` every other unit's filter is walked too and a unit with
no filter is `indeterminate`; a destination that is a supernet of the
source's segment is `indeterminate`; `all-permitted` needs a cited
forwarding row, so without one `must_reach` is `hole` or `indeterminate`
on every dialect; an error in the engine's reading is `error` and
`checker-disagrees`; and the checker evaluates the raw policy.

### Certificate record and independent checker, computed in shadow only (#42 phase 2)

For each file the grammar parses, `rulehawk/certificate.py` builds a
certificate record. The record holds:
- the SHA-256 of the exact input bytes;
- the policy's assertions as canonical JSON, with zones resolved to CIDRs;
- the engine version;
- the declaration (none yet);
- one sub-record per reading, with the final model, the cited and pending
  rows, and the scope assumptions;
- its blockers.

The new `rulehawk_check/` package is the independent checker. It loads
only the standard library and `rulehawk/citations.py`, which it reads by
file path, so importing it loads no engine module. With its own byte
splitter and its own reader per dialect, it re-reads the final model from
the raw bytes, and it checks the hash, the assertions, the version, the
declaration and every citation. Any difference, or anything it cannot
read, is `checker-disagrees`, which becomes the shadow blocking reason in
place of `file-uncertified`.

After the #57 review, the checker takes the raw policy and resolves the
zones itself. From its own reading it also re-derives the pending rows the
file's constructs rest on (any IPv4 prefix, an interface address included,
needs `junos-v4-prefix`) and, in full, the cited rows: a dropped or added
cited row disagrees. It checks the scope
sentence and that the blockers name every pending row and
`checker-verdict-deferred`; a record with any of these emptied or thinned
is `checker-disagrees`. A record that fails to build is
`checker-disagrees` too, and the engine uses only the `rulehawk_check`
next to its own package.

No record is eligible yet, whatever its blockers say. Every record lists
its blockers:
- pending rows;
- the dual read and placement;
- legacy reason codes and parse notes;
- always `checker-verdict-deferred`, because the checker's own evaluation
  of each assertion comes in a later part.

Nothing reads the result: verdicts, exit codes and every output are
unchanged. With `RULEHAWK_SHADOW=1`, a parsed file gets a `certificate`
entry, and `would_pass` stays false.

### Legacy-parser dual read, computed in shadow only (#42 phase 2)

`rulehawk/dualread.py` reads each file the grammar parses a second time
with the existing dialect parser (`parse_junos`, `parse_panos`,
`parse_iptables`), and compares the two readings of every access list:
entries in order, grouped by the term, rule or line that made them, with
action, protocol, addresses, ports, ICMP type and state flags. Any
difference, a legacy parse note, or a legacy parser that fails is
`reading-mismatch`, and that becomes the shadow blocking reason ahead of
placement. Fields the legacy parser does not expose (Junos interface
addresses and filter bindings, PAN-OS zones, application and service) are
listed under `single` (`reading-single`); those files stay
`file-uncertified`. The module imports no grammar module, and the dual read
is an extra check, not independence. Nothing reads the result: verdicts,
exit codes and every output are unchanged. With `RULEHAWK_SHADOW=1`, a
parsed file gets a `dual_read` entry, and `would_pass` stays false.

After the #56 review: every iptables file lists the chain hook (the legacy
parser's `transit`) under `single`, and so does every compared Junos filter's
binding, bound or not; an error anywhere in the dual read is
`reading-mismatch`, not a traceback.

### Zone placement, computed in shadow only (#42 phase 2)

With `RULEHAWK_SHADOW=1` and a policy, a file the grammar parses gets a
`placement` entry read from its final model. Addressed Junos units are
segments; a segment that overlaps two asserted zones is
`zones-share-segment` (design rule (a)). A zone not contained in a segment
of its own is unpinned: the entry then carries the placement assumption
(`scope_assumptions`, `headline_assumptions`, row `zone-placement-assumed`),
and `blocking_reason_strict` gives `zone-placement-unpinned` for the strict
mode. Bridging, PAN-OS zones, static routes and `rule-type` have no grammar
production, so files holding them do not parse. Nothing reads the result:
verdicts, exit codes and every output are unchanged, `would_pass` stays
false, and no `--strict-placement` option is added yet.

After the #55 review: a zone with any CIDR placement cannot read as IPv4
(IPv6 or invalid) turns placement off (`zones-share-segment`, both modes)
instead of dropping out of rule (a); the units of one physical interface are
one segment, since no VLAN separation is cited; a placement error is
`zone-placement-unpinned` in both modes, not a traceback; and the scope
sentence no longer says static routes were checked.

### No file is certified, so code scanning and MCP coverage say so (#42 phase 2)

**Under the stopgap, every config gets a standing `rulehawk/uncertified`
note (SARIF level `note`) in code scanning.** RuleHawk certifies no file in
this release, so the SARIF report of every file in every dialect carries one
`rulehawk/uncertified` result at level `note`: "<file> is not certified. ... a
run with nothing flagged is UNKNOWN, not a clean result." An empty SARIF run no
longer stands for a clean file. The note sits on line 1, and its fingerprint is
the rule id plus the file path (no line number), so it is one alert per file
that stays open across runs instead of churning; a file given twice (`a.cfg`
and `./a.cfg`) gets one note. It is level `note` so a repository that blocks
merges on code-scanning warnings or errors is not newly blocked; the exit code
(3) is still what fails the check. Findings, their levels, fingerprints and
lines are unchanged.

**Cisco-family configs are planned to keep this note permanently (a later
release).** When certificates ship, a certified file will lose its note. The
plan is that a Cisco-family file (IOS, IOS XE, NX-OS, ASA, EOS, IOS XR) will
not be certified, so it will keep its `rulehawk/uncertified` note.

The MCP server's `coverage.state` is now `partial` unless every file is
certified, which none is: a file that parsed with every line modelled used to
report `complete` and now reports `partial`, with an explanation that gives
the number of uncertified files, and a new count,
`coverage.files_uncertified`: every input file that is not certified, analysed
or not (in this release, every input). `incomplete` (an input not analysed) is
unchanged, and so are every verdict and exit code.

### Compatibility

- **`rulehawk/uncertified` in code scanning:** every config in every dialect
  gets one `rulehawk/uncertified` note, from this release until the flip that
  restores certified answers. After the flip, Cisco-family configs are
  planned to keep it. A SARIF consumer that counts results, or treats
  any result as non-clean, now sees one result per file; filter on `ruleId`
  to skip it.
- **MCP `coverage.state`** is `partial`, never `complete`, until a file is
  certified. A client that went ahead on `complete` will not go ahead; it
  already could not on the verdict, which is never PASS in 0.4.1.
- **Exit code 4 is reserved for ACCEPTED** (a run whose only violations are
  covered by a risk acceptance). It is not emitted by this release, and no
  command uses 4 for anything else. When ACCEPTED ships, such a run exits 4 on
  `rulehawk FILE`, `rulehawk gate` and `rulehawk combine`.
- **Upgrading from 0.4.0 or earlier straight to the release that ships
  ACCEPTED:** a run whose only violations are accepted risks exited `0` there
  (reported PASS). It will exit `4`, never `0`, so a wrapper that treats any
  non-zero code as a failure will stop on it. In 0.4.1 the same run already
  exits `3`. To let such runs through once ACCEPTED ships, treat `4` as
  success in the wrapper, or use the opt-in `--accepted-exit 0`, which makes
  ACCEPTED and PASS indistinguishable to the exit code. `--accepted-exit 1`
  will not exist, because 1 is FAIL's.

## 0.4.1: Fail-closed stopgap

RuleHawk no longer emits PASS or VERIFIED, on any surface. Wherever it used to
report a pass (a clean run, `segmentation-ok`, `connectivity-ok`, "policy is
clean", a VERIFIED evidence claim, an MCP `PASS` or `NO_NEW_RISK`, a ✅ PR
comment, the hosted page's "Segmentation holds"), it now reports **UNKNOWN**,
with reason code `fail-closed-stopgap` and the message "fail-closed stopgap
pending soundness review".

**FAIL is unchanged:** the same findings, severities, messages, witness
packets, SARIF results and failed evidence claims, and the same exit 1.

### Why

RuleHawk could print PASS on configurations it could not fully read or model
(for example an ACL with no interface binding, a line it did not model, or a
vendor default it does not model). A wrong PASS is worse than an honest
UNKNOWN: it says a boundary holds when nothing proved it. Until RuleHawk can
prove a PASS, no run reports one. PASS returns, where proven, in the next
release.

### Exit codes

| Run | 0.4.0 | 0.4.1 |
|---|---|---|
| nothing at or above the threshold (with or without a policy) | `0` PASS | **`3` UNKNOWN** |
| a finding at or above the threshold | `1` FAIL | `1` FAIL (unchanged) |
| a config parsed to zero rules, or invalid input or usage | `2` | `2` (unchanged) |
| `--fail-on none` (advisory) | `0`, reported PASS | `0`, reported UNKNOWN (or FAIL), never PASS |

Precedence: 2, then 1, then 3. The single-file CLI (`rulehawk FILE`) uses the
same codes with its fixed critical/high threshold, so a clean config now exits
3, including a hygiene-only run with no policy. `rulehawk combine` keeps its
own codes (1 FAIL, 2 UNKNOWN; 0 only when no check is enforced, and it never
reports PASS): a check that reports UNKNOWN makes it exit 2, and a `fail-on
none` check is shown as "UNKNOWN (not enforced)" or "FAIL (not enforced)"
without changing its exit code, so the headline can read FAIL while combine
exits 2. `--help` still exits 0.

### What each surface reports

- CLI text: `VERDICT: UNKNOWN (exit 3) — fail-closed-stopgap: fail-closed
  stopgap pending soundness review`. `--json` adds `verdict` (`FAIL` |
  `UNKNOWN`) and `reasons`, and `verdict` / `reasons` on each finding.
- Policy assertions: `segmentation-ok` is now `segmentation-unknown` and
  `connectivity-ok` is now `connectivity-unknown` (info, verdict UNKNOWN, with
  the stopgap reason; a `must_reach` witness packet is still shown).
- `--evidence`: an unproven claim is `INDETERMINATE` with `reasons`, never
  `VERIFIED`. FAILED and ACCEPTED_RISK claims are unchanged.
- `rulehawk gate`: JSON `verdict`, `enforced`, `reasons` and
  `undecided_assertions`; `passed` is always false. The PR comment and step
  summary lead with **UNKNOWN** and the reason; the console prints
  `VERDICT: UNKNOWN (exit 3)`. SARIF carries the FAIL findings unchanged and
  no pass result.
- GitHub Action: exit 3 fails the check with an error annotation naming the
  stopgap. New outputs `verdict` and `exit-code`; `passed` is never true.
  Under `fail-on: none` the step succeeds with a warning that names the
  verdict. The exit code is now the gate step's own output, not a file shared
  by every RuleHawk step in the job: a step whose gate was skipped or aborted
  fails with "gate did not complete" instead of reading an earlier step's.
- `rulehawk combine` and `optimesh-ai/RuleHawk/comment`: a gate result with
  exit 3 is UNKNOWN; new `--verdict PATH`; `fail-on none` checks are shown but
  not enforced. A result file from a gate before 0.4.1 (`passed: true`) is read
  as UNKNOWN, never PASS, and the comment action never maps an exit 0 to PASS:
  its `verdict` output is `FAIL` or `UNKNOWN`, and it no longer prints "Every
  RuleHawk check in this run passed."
- MCP server: `rulehawk_audit` returns `UNKNOWN` (with `reasons` and
  `segmentation_unknown`) where it returned `PASS`, and `rulehawk_compare`
  returns `UNKNOWN` where it returned `NO_NEW_RISK`.
- Hosted page: shows the verdict UNKNOWN and the reason. It no longer says
  "Segmentation holds" or "No issues found".

### If you use `optimesh-ai/RuleHawk@v1`

When `v1` moves to the stopgap, a workflow with `fail-on` set (the default is
`high`) fails its RuleHawk check with exit 3 on every run that does not
already fail, until PASS returns in the next release. Steps that read
`outputs.passed` see `false`. To keep a non-blocking run meanwhile, set
`fail-on: none`: the step exits 0 and reports the verdict without enforcing
it.

`fail-on: none` turns off **all** blocking, not just UNKNOWN: a FAIL (exit 1)
and a config that parses to zero rules (exit 2) no longer fail the step
either. To keep blocking on everything except UNKNOWN, keep `fail-on` at
your threshold, let the RuleHawk step continue on error, and fail the job
unless the step failed with exit code 3:

```yaml
- id: rh
  uses: optimesh-ai/RuleHawk@v1
  continue-on-error: true
  with:
    configs: 'firewall/**/*.txt'
    fail-on: high
- if: steps.rh.outcome == 'failure' && steps.rh.outputs.exit-code != '3'
  run: exit 1
```

This blocks on FAIL (exit 1), on exit 2, on a crash, and when the step failed
before RuleHawk recorded an exit code (a setup failure, or "gate did not
complete"). Only an explicit UNKNOWN (exit 3) passes. Do not use it on a
step with `share-results: true`: on an UNKNOWN run it would also hide a failed
result upload (see docs/github-action.md).

### Other changes you may notice

- CLI text output now carries a `VERDICT:` line on every run, FAIL runs
  included, so the text output is not byte-identical to 0.4.0; the findings
  themselves are unchanged.
- A run whose only findings are accepted risks (`--accept`) exited 0 in 0.4.0
  and now exits 3 (UNKNOWN).
- Evidence control rows that read REVIEW now read UNKNOWN.
- MCP `rulehawk_audit`: `segmentation_passed` is now always empty (`[]`);
  undecided assertions are listed in `segmentation_unknown`.
- SARIF: a run that is UNKNOWN with no FAIL findings uploads an **empty**
  SARIF file. GitHub code scanning reads that as "no alerts", and it can close
  alerts left open by an earlier run. It is not a pass; read the check's
  verdict, not the alert count.
