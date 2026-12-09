# CVSS scoring that survives contact with an exploit chain: severity is intrinsic, risk is positional

Every vulnerability triage meeting I have sat in for twelve years has contained the same moment: a 9.8 Critical is scheduled, a 6.5 Medium is deferred, and the 6.5 is the one with a working exploit chain that ends at a domain administrator session. That inversion is not a scoring mistake -- it is what happens when people use CVSS to answer a question it was never designed to answer. CVSS v4.0 promises a comparable, repeatable characterization of a vulnerability's intrinsic properties. It says nothing about whether the vulnerable asset is reachable, what its compromise authorizes, or whether anyone is actively exploiting it this week. This note is my working discipline for using the score as an input to triage instead of a replacement for judgment, with the v4.0 metric semantics, the scoring errors I correct most often, and worked examples from real engagements.

## What v4.0 actually changed, metric by metric

The v4.0 base metric group restructured the old flat list into exploitability metrics (Attack Vector, Attack Complexity, Attack Requirements, Privileges Required, User Interaction, plus the vulnerable-system and subsequent-system split that replaces v3's Scope) and impact metrics, where the six impact slots -- vulnerable-system C/I/A and subsequent-system C/I/A -- moved from binary High/Low to a graded scale (High, Low, None). Two changes matter operationally. First, the scope split finally gives honest language to the container escape versus in-container buffer-overflow distinction practitioners always scored dishonestly. Second, Attack Requirements (AT) replaces the abused Attack Complexity distinction: AT accounts for conditions beyond the attacker's control -- a race window that must be won, a specific configuration state that must already exist. The Threat and Environmental groups are where the honesty lives. Threat metrics record observed exploitation through Exploit Maturity (X, A, P, U: Attacked, POC, Unreported), and Environmental metrics carry CR/IR/AR requirement vectors that say this particular internet-facing Jenkins with stored credentials is not the same Jenkins on an isolated lab VLAN. A base score without Threat and Environmental context is a guess wearing a decimal point. When I score, the base score is the opening position of an argument, never its conclusion.

The vector string itself is evidence of how the analyst thinks. Two scores for the same bug:

```
# SSRF that can reach the cloud metadata endpoint and read IAM role credentials
CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:H/SI:N/SA:N

# Same bug, analyst who did not understand the deployment scored it
CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:L/VI:N/VA:N/SC:L/SI:N/SA:N
```

The second vector is not slightly wrong -- it mislocates the finding by two impact classes, because the analyst scored what the SSRF returns (a response body) instead of what the response authorizes (an STS credential set for a cloud role). Scoring reachability as impact, or impact as reachability, is the single most common error I correct, and no scanner fixes it, because scanners have never seen the deployment.

## The scanner-score problem is structural, not incidental

Base scores from scanners are a starting inventory, never a finished triage, and the reason is architectural: a scanner knows the CVE, the version string, and nothing about where the host sits in your architecture. The reverse error is just as common as the SSRF case -- an internal-only service with a pre-auth RCE scored at the ceiling and queued behind a stored XSS in an admin panel scored 6.1, when the XSS is the more reachable and more damaging finding in that environment. The score is intrinsic; the risk is positional. Organizations that sort by score alone are sorting by a number that has no idea where the vulnerable host sits in their own network. My rule, enforced in the triage process rather than in anyone's memory: every scanner finding gets an environment annotation before it enters the queue -- asset class (internet-facing, identity-plane, data-plane, internal), authentication reach, and blast radius -- because those three annotations change the order more than the base score does.

## Worked contrast: two findings that nearly collide on the number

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
| Identity-plane asset class | Asset inventory | Ad documented accepted risk | Compensating control noted, owner named |
| PoC public, no weaponization | GitHub/Exploit-DB watch | Raise one tier, re-evaluate weekly | Treated as final on the day it lands |

The second-order meaning of the table: severity re-evaluation is an event-driven process, not a weekly batch. A vulnerability that gains a public weaponized exploit six months after disclosure is a different risk on the day the exploit ships, and a static queue sorted once never notices. I have watched teams patch a KEV-listed bug three weeks after its KEV date because "the scanner said 7.5."

## The environmental scoring that actually gets done

Environmental scoring fails in practice because doing it per-finding does not scale. The fix is to score by asset class, not by finding: an internet-facing class, an identity-plane class (anything touching AD, IdP, or certificate services), a data-plane class, and everything else, each with standing CR/IR/AR values that feed every finding touching that class. This converts Environmental scoring from per-ticket analysis into a maintained four-row table. The second-order effect is political in a useful way: asset-class requirements have named owners, and the argument "this system is more important than the default says" now happens once, in a review, instead of being re-litigated on every finding. In one engagement the client's identity-plane class carried IR:A/AR:A, which single-handedly promoted a medium-severity certificate-template misconfiguration above a queue of nineties -- and that promotion was correct, because that template was one ESC1 away from a forged DA certificate.

## What I write down, and what I refuse to

My scoring records carry: the full vector string (base, Threat, Environmental), the exploit-maturity date stamp, the asset-class annotation, and one sentence of reasoning for any accepted risk. What I refuse to write: a single number without its vector, a "risk score" that multiplies CVSS by an asset value in secret, or a severity claim for a finding whose exploitability I have not reasoned about at all. The refusal matters because scores outlive context -- that 6.5 will be quoted in a management deck two years from now, and if the vector string is not attached, nobody will know it was an internal-only, credentialed, race-condition-dependent finding. The score is a compression of an argument; ship the argument or the compression will be quoted as fact.

**The quotable version I give clients: CVSS tells you how bad a vulnerability is in the abstract -- your job is to answer the question the score cannot ask, which is how bad it is here, today, for you; anyone who sorts by the number alone has outsourced their judgment to a calculator that has never seen their network.**

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
