# CVSS scoring that survives contact with an exploit chain: severity is intrinsic, risk is positional

Twelve years of triage meetings and the same moment keeps appearing: a 9.8 Critical is scheduled, a 6.5 Medium is deferred, and the 6.5 is the one with a working exploit chain that ends at a domain administrator session. That inversion is not a scoring mistake -- it is what happens when people use CVSS to answer a question it was never designed to answer. CVSS v4.0 promises a comparable, repeatable characterization of a vulnerability's intrinsic properties. It says nothing about whether the vulnerable asset is reachable, what its compromise authorizes, or whether anyone is actively exploiting it this week. This note is my working discipline for using the score as an input to triage instead of a replacement for judgment, with the v4.0 metric semantics, the scoring errors I correct most often, and worked examples from real engagements.

## What v4.0 actually changed, metric by metric

The v4.0 base metric group restructured the old flat list into exploitability metrics (Attack Vector, Attack Complexity, Attack Requirements, Privileges Required, User Interaction, plus the vulnerable-system and subsequent-system split that replaces v3's Scope) and impact metrics, where the six impact slots -- vulnerable-system C/I/A and subsequent-system C/I/A -- moved from binary High/Low to a graded scale (High, Low, None). Two changes matter operationally. First, the scope split finally gives honest language to the container escape versus in-container buffer-overflow distinction practitioners always scored dishonestly. Second, Attack Requirements (AT) replaces the abused Attack Complexity distinction: AT accounts for conditions beyond the attacker's control -- a race window that must be won, a specific configuration state that must already exist. Where does the honesty in v4.0 live? In the Threat and Environmental groups. Threat metrics record observed exploitation through Exploit Maturity (X, A, P, U: Attacked, POC, Unreported), and Environmental metrics carry CR/IR/AR requirement vectors that say this particular internet-facing Jenkins with stored credentials is not the same Jenkins on an isolated lab VLAN. A base score without Threat and Environmental context is a guess wearing a decimal point. When I score, the base score is the opening position of an argument, never its conclusion.

The vector string itself is evidence of how the analyst thinks. Two scores for the same bug:

```
# SSRF that can reach the cloud metadata endpoint and read IAM role credentials
CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:H/SI:N/SA:N

# Same bug, analyst who did not understand the deployment scored it
CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:L/VI:N/VA:N/SC:L/SI:N/SA:N
```

The second vector is not slightly wrong -- it mislocates the finding by two impact classes, because the analyst scored what the SSRF returns (a response body) instead of what the response authorizes (an STS credential set for a cloud role). Scoring reachability as impact, or impact as reachability, is the single most common error I correct, and no scanner fixes it, because scanners have never seen the deployment. The score is a compression of an argument; ship the argument or the compression will be quoted as fact.

## The arithmetic of the metric space

It is worth knowing how big the scoring language actually is, because teams that think the base group is "a few options" treat scoring as an opinion rather than a lookup. Count the v4.0 base group: AV has 3 values, AC has 2, AT has 2, PR has 3, UI has 2, then VC/VI/VA carry 3 each and SC/SI/SA carry 3 each. Multiply it out: 3 x 2 x 2 x 3 x 2 = 72 exploitability combinations, times 27 impact combinations on the vulnerable system, times 27 on the subsequent system -- 72 x 27 x 27 = 52,488 raw base vectors before the calculator collapses equivalences. Add the Threat group (Exploit Maturity plus the automatable/recovery/value-density split in v4.0's supplemental set) and the six Environmental CR/IR/AR slots, each of which can take L/M/H, and the full expression space lands in the hundreds of thousands. Nobody hand-navigates that space, which is exactly why the discipline matters: two analysts who "score from the gut" on a 52k-space problem will diverge by two or three points, and both will sound confident. The lookup discipline -- fix the exploitability vector from the advisory, argue only about impact and environment -- collapses the disagreement to the one axis where judgment is legitimate.

The same honesty applies to time. The CISA KEV catalog has hovered around 1,200 to 1,400 entries in recent years, and Mandiant's published measurement found the median gap between disclosure and observed in-the-wild exploitation of KEV vulnerabilities was about five days. Compare that with the median enterprise patch cycle for a non-critical finding, which industry surveys consistently place between 30 and 60 days. Five days versus a month: the exploitation clock runs six to twelve times faster than the remediation clock for everything not in the critical lane. That ratio, not the base score, is the number that should organize your queue.

## The operator decision path at triage

Here is the fork I actually walk when a scanner dump lands. First decision: sort by base score or by exploitation reality? The tempting option is sorting by base score, because it is the column that is already filled in. It is the wrong turn. Sorting by score puts an unweaponized internal RCE with a fat base number in front of a KEV-listed internet-facing bug scored 7.5, and the 7.5 is the one being scanned for and exploited by botnets this afternoon. The correct first pass is a KEV intersect: any finding on the catalog jumps the queue regardless of score, then everything else re-sorts by score within its asset class.

Second fork: the advisory says Exploit Maturity U -- Unreported. The tempting reading is "nobody is exploiting this," and that is the wrong turn, because Unreported means nobody has reported public exploitation, which is a statement about reporting, not about botnets. Private exploitation has never once waited for a public report. The honest move is to treat U as P until you have a reason not to, and let the Threat metrics decay back over time rather than gambling on silence.

Third fork: scoring an SSRF or a file-read, the analyst asks "what data does this return?" and stops there. The wrong turn is scoring the response body as the impact. The right question is "what does the returned material authenticate me as?" -- a metadata endpoint returning an access key converts VC:L into VC:H plus subsequent-system impact, and the whole ordering of the queue flips with it. Every one of these forks is decided in under a minute when the discipline is written down, and re-litigated for twenty minutes in every meeting when it is not.

## The half-life of a severity

The model I use to keep this straight is what I call severity half-life: every severity has one, and the base score is only its value at time zero. A 9.8 with Exploit Maturity U and no public PoC has a long half-life -- it can sit mid-queue for a sprint without the risk changing much. The moment a weaponized exploit lands, the half-life collapses: the same number now represents a risk that halves in days, because exploitation probability per unit time jumps by orders of magnitude. Mandiant's five-day median is the empirical shadow of exactly this collapse. The model earns its keep in two places. In queue design, it tells you the queue cannot be a static sort -- it needs event triggers (KEV listing, PoC publication, exploit-chatter detection) that re-stamp the half-life, because a weekly batch job guarantees that some findings spend most of their compressed half-life waiting for the next batch. In communication, it gives you honest language with management: "this number is stable" versus "this number went unstable on Tuesday" carries more decision content than the score itself ever did. A 6.5 with a collapsed half-life is a 9.8 wearing yesterday's label, and a 9.8 with a two-month half-life can safely wait behind it.

## Worked contrast -- two findings that nearly collide on the number

Take CVE-2024-3400, the PAN-OS GlobalProtect command injection: network vector, no privileges, no user interaction, no attack requirements, confidentiality and integrity impact on both the vulnerable and the subsequent system. It sits at the ceiling of the v4.0 scale and earned it -- exploited in the wild, and the attacker's primary obstacle was finding the appliance, not exploiting it. Now take a comparable-scored but environmentally trivial finding: a stored XSS in an internal ticketing tool reachable only by authenticated staff, with no sensitive cross-user data in the DOM. With careless subsequent-system impact and a lazy Exploit Maturity value, the base scores land within a point of each other. In one, threat intelligence says "weaponized, watch your perimeter this week"; in the other, maturity is "PoC exists" and the environment strips most of the impact. The v4.0 answer is not "adjust the number by feel" -- it is to record the Threat and Environmental vectors alongside the base score so the number carries its context with it. That is the actual design intent of the supplemental groups, and the practice most organizations miss entirely: they compute base scores and treat the rest of the vector string as optional decoration.

## Where the number and the queue disagree: a triage table

The table below is the operational heart of my scoring discipline -- what each signal does to the fix order, independent of the base score:

```
# Exploit Maturity is a lookup, not a mood -- check it before every triage meeting
curl -s https://cisa.download/kev.json | jq -r '.vulnerabilities[] | select(.cveID=="CVE-2024-3400")'
```

| Signal | Source | Effect on fix order | Typical false confidence |
|---|---|---|---|
| CISA KEV membership | KEV catalog lookup | Front of queue regardless of base score | "9.8 first" sorting ignores this |
| Exploit Maturity = A (attacked) | Vendor advisory, intel feeds | Front of queue, re-check daily | Mature exploits on Medium scores rot in queue |
| Subsequent-system impact ceiling | Manual analysis of deployment | Overrides base ordering | Scanner defaults cap it at Low |
| Identity-plane asset class | Asset inventory | Escalates one tier, standing IR/AR applies | Treated as decorative CR/IR/AR values |
| PoC public, no weaponization | GitHub/Exploit-DB watch | Raise one tier, re-evaluate weekly | Treated as final on the day it lands |

The meaning of the table: severity re-evaluation is an event-driven process, not a weekly batch. A vulnerability that gains a public weaponized exploit six months after disclosure is a different risk on the day the exploit ships, and a static queue sorted once never notices. I have watched teams patch a KEV-listed bug three weeks after its KEV date because "the scanner said 7.5."

## The environmental scoring that actually gets done

Environmental scoring fails in practice because doing it per-finding does not scale. The fix is to score by asset class, not by finding: an internet-facing class, an identity-plane class (anything touching AD, IdP, or certificate services), a data-plane class, and everything else, each with standing CR/IR/AR values that feed every finding touching that class. This converts Environmental scoring from per-ticket analysis into a maintained four-row table. The effect is political in a useful way: asset-class requirements have named owners, and the argument "this system is more important than the default says" now happens once, in a review, instead of being re-litigated on every finding. In one engagement the client's identity-plane class carried IR:A/AR:A, which single-handedly promoted a medium-severity certificate-template misconfiguration above a queue of nineties -- and that promotion was correct, because that template was one ESC1 away from a forged DA certificate.

## Cost accounting: what a mis-score actually costs

Triage errors are rarely priced, so price them. A deferred finding that was actually exploitable costs the median incident response cycle -- for a real intrusion, count 40 to 120 engineering hours of containment, forensics, and rebuild, which dwarfs the patching hours the deferral saved by a factor of ten or more. In the other direction, over-escalation has a quieter cost: every false Critical that consumes the top of the sprint trains engineers to distrust the queue, and within two cycles people start silently re-sorting by their own judgment, which is worse than the original mis-scoring because now it is undocumented. There is a meeting cost too: a triage meeting that re-argues metric semantics for thirty minutes burns, at eight participants, four engineer-hours per session; a written decision path cuts that to ten minutes of genuine edge cases. The cheapest thing on this list -- an asset-class table and a KEV cron job -- costs an afternoon to build and eliminates most of the other line items.

## Failure modes and how they announce themselves

The failure I see most: the KEV lookup silently returns nothing. The jq path changes, the mirror lags, or the egress proxy eats the request, and the script prints an empty line, which reads as "not on KEV." Wrong recovery is trusting the empty result; right recovery is making the script fail loudly on zero matches and caching the catalog locally with a freshness timestamp. Second: the calculator rejects a vector with no explanation -- usually an invalid combination such as Safety (S) requirements applied to a finding whose subsequent system is None, or a Threat metric pasted into a base-only tool. Wrong recovery is deleting the offending metric to make the error go away, which quietly changes the score's meaning; right recovery is fixing the group structure, because a rejected vector is information about the analyst's reasoning, not about the tool. Third: the asset-class table goes stale -- a host moves from lab to internet-facing and inherits the wrong CR/IR/AR for a quarter. The tell is an environmental vector that contradicts the ticket's own asset tags during review. Right recovery is a periodic reconciliation between the class table and the CMDB, run by the same job that refreshes exploit maturity. Each of these failures looks like a normal day in the queue, which is what makes them expensive.

## What I write down

My scoring records carry: the full vector string (base, Threat, Environmental), the exploit-maturity date stamp, the asset-class annotation, and one sentence of reasoning for any accepted risk.

## What I refuse to write

A single number without its vector, or a "risk score" that multiplies CVSS by an asset value in secret. A severity claim for a finding whose exploitability I have not reasoned about at all. The refusal matters because scores outlive context -- that 6.5 will be quoted in a management deck two years from now, and if the vector string is not attached, nobody will know it was an internal-only, credentialed, race-condition-dependent finding.

CVSS tells you how bad a vulnerability is in the abstract. Your job is to answer the question the score cannot ask -- how bad it is here, today, for you -- and anyone who sorts by the number alone has outsourced their judgment to a calculator that has never seen their network.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
