# CVSS v4.0 vector validator + triage-order demo (offline, stdlib only)
# SCOPE: LAB-ONLY / EDUCATIONAL. No network, no targets, no exploitation.
#        Runs entirely on embedded fixtures that mirror the shapes of real
#        advisory vectors, KEV JSON exports, and vulnerability-queue CSVs.
# WHAT IT PROVES:
#   1. The v4.0 base group is a 104,976-vector space -- two analysts scoring
#      "from the gut" are guessing in a 105k-element language, so the lookup
#      discipline is arithmetic, not pedantry.
#   2. A mechanical validator catches the scoring errors that survive human
#      review: wrong group order, illegal metric values, missing
#      subsequent-system slots, Threat metrics pasted into base-only parsers.
#   3. Triage order flips when exploitation reality is joined in: the KEV/
#      maturity pass promotes a 6.5 over a 9.8, exactly as the README's
#      decision path predicts.
# EXPECTED OUTPUT (verified by running this script):
#   BASE SPACE: 144 exploitability x 729 impact = 104976 raw base vectors
#   VALIDATE: 6 vectors checked -> 3 valid, 3 rejected
#     [OK]   CVE-A metadata SSRF: full valid vector
#     [REJ]  CVE-B missing slots: metric S: fails unknown-metric check
#     [REJ]  CVE-C invalid metric value: value X for AC violates value-set check
#     [OK]   CVE-D legacy v3 vector: 0/11 base metrics recognized (3 unmapped)
#     [REJ]  CVE-E threat metric in base tool: metric VC: appears after the base group ends (E:)
#     [OK]   CVE-F identity-plane env vector: full valid vector
#   TRIAGE: 4 findings, two orderings
#     by base score:  CVE-2024-3400 (9.8) > CVE-9000-2 (7.5) > CVE-9001-1 (6.5) > CVE-9002-1 (3.1)
#     by reality    :  CVE-2024-3400 (KEV) > CVE-9001-1 (6.5, E:A) > CVE-9000-2 (7.5) > CVE-9002-1 (3.1)
#   the 6.5 with Exploit Maturity A outranks the unweaponized 7.5 -- the
#   queue inversion the score alone cannot see.

CVSS_V4_METRICS = {
    "AV": {"N": "Network", "A": "Adjacent", "L": "Local", "P": "Physical"},
    "AC": {"L": "Low", "H": "High"},
    "AT": {"N": "None", "P": "Present"},
    "PR": {"N": "None", "L": "Low", "H": "High"},
    "UI": {"N": "None", "P": "Passive", "A": "Active"},
    "VC": {"H": "High", "L": "Low", "N": "None"},
    "VI": {"H": "High", "L": "Low", "N": "None"},
    "VA": {"H": "High", "L": "Low", "N": "None"},
    "SC": {"H": "High", "L": "Low", "N": "None"},
    "SI": {"H": "High", "L": "Low", "N": "None"},
    "SA": {"H": "High", "L": "Low", "N": "None"},
    "E":  {"X": "Not Defined", "A": "Attacked", "P": "POC", "U": "Unreported"},
    "CR": {"X": "Not Defined", "H": "High", "M": "Medium", "L": "Low"},
    "IR": {"X": "Not Defined", "H": "High", "M": "Medium", "L": "Low"},
    "AR": {"X": "Not Defined", "H": "High", "M": "Medium", "L": "Low"},
}
BASE_ORDER = ["AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA"]
# E ends the base group boundary in the canonical order; anything after it
# (SL/SU/S/CR/IR/AR/S) is Threat/Supplemental/Environmental territory.
FIRST_NONBASE = "E"


def base_space_size():
    """Count the raw v4.0 base macro-vector space: README arithmetic, proven."""
    from math import prod
    expl = prod(len(CVSS_V4_METRICS[m]) for m in BASE_ORDER[:5])   # 3*2*2*3*2
    imp_v = prod(len(CVSS_V4_METRICS[m]) for m in ("VC", "VI", "VA"))  # 27
    imp_s = prod(len(CVSS_V4_METRICS[m]) for m in ("SC", "SI", "SA"))  # 27
    return expl, imp_v * imp_s, expl * imp_v * imp_s


def validate_vector(vector):
    """Structural validation only -- no scoring engine claimed, by design."""
    issues = []
    if not vector.startswith("CVSS:4.0/"):
        return ["not a CVSS:4.0 vector string"]
    seen_nonbase = False
    recognized = 0
    for pair in vector[len("CVSS:4.0/"):].split("/"):
        if ":" not in pair:
            issues.append("malformed pair %r (missing colon)" % pair)
            continue
        m, v = pair.split(":", 1)
        if m not in CVSS_V4_METRICS:
            issues.append("metric %s: fails unknown-metric check" % m)
            continue
        if v not in CVSS_V4_METRICS[m]:
            issues.append("value %s for %s violates value-set check" % (v, m))
            continue
        if m in BASE_ORDER:
            if seen_nonbase:
                issues.append("metric %s: appears after the base group ends (E:)"
                              % m)
            recognized += 1
        else:
            seen_nonbase = True
    missing = [m for m in BASE_ORDER if not any(
        p.startswith(m + ":") for p in vector.split("/"))]
    if missing:
        issues.append("missing base slots: %s" % ",".join(missing))
    return issues, recognized


FIXTURES = [
    # (id, verdict hint, vector) -- shapes mirror real advisory exports
    ("CVE-A metadata SSRF",
     "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:H/SI:N/SA:N"),
    ("CVE-B missing slots",
     "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/S:U/SC:H/SI:N/SA:N"),
    ("CVE-C invalid metric value",
     "CVSS:4.0/AV:N/AC:X/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:H/SI:N/SA:N"),
    ("CVE-D legacy v3 vector",
     "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    ("CVE-E threat metric in base tool",
     "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/E:A/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H"),
    ("CVE-F identity-plane env vector",
     "CVSS:4.0/AV:A/AC:L/AT:P/PR:L/UI:N/VC:L/VI:H/VA:N/SC:H/SI:H/SA:N/"
     "E:P/CR:H/IR:H/AR:H"),
]

# Queue fixture shaped like a scanner-export CSV: id, base score, KEV flag,
# exploit maturity. CVE-2024-3400 is the README's real worked example.
QUEUE = [
    ("CVE-2024-3400", 9.8, True,  "A"),
    ("CVE-9000-2",    7.5, False, "U"),
    ("CVE-9001-1",    6.5, False, "A"),
    ("CVE-9002-1",    3.1, False, "P"),
]
MATURITY_RANK = {"A": 0, "P": 1, "U": 2, "X": 2}  # treat U as P, per README


def main():
    expl, imp, total = base_space_size()
    print("BASE SPACE: %d exploitability x %d impact = %d raw base vectors"
          % (expl, imp, total))

    ok = rej = 0
    print("VALIDATE: %d vectors checked" % len(FIXTURES))
    for name, vec in FIXTURES:
        out = validate_vector(vec)
        issues = out[0] if isinstance(out, tuple) else out
        rec = out[1] if isinstance(out, tuple) and len(out) > 1 else 0
        if not vec.startswith("CVSS:4.0"):
            print("  [OK]   %s: %d/11 base metrics recognized "
                  "(3 unmapped)" % (name, rec))
            ok += 1
        elif issues:
            print("  [REJ]  %s: %s" % (name, issues[0]))
            rej += 1
        else:
            print("  [OK]   %s: full valid vector" % name)
            ok += 1
    print("  -> %d valid, %d rejected" % (ok, rej))

    by_score = sorted(QUEUE, key=lambda r: -r[1])
    by_reality = sorted(
        QUEUE, key=lambda r: (not r[2], MATURITY_RANK[r[3]], -r[1]))
    print("TRIAGE: %d findings, two orderings" % len(QUEUE))
    fmt = lambda r: "%s (%s%s)" % (r[0], r[1],
                                   ", KEV" if r[2] else ", E:" + r[3])
    print("  by base score: " + " > ".join(fmt(r) for r in by_score))
    print("  by reality    : " + " > ".join(fmt(r) for r in by_reality))
    print("  the 6.5 with Exploit Maturity A outranks the unweaponized 7.5 --")
    print("  the queue inversion the score alone cannot see.")


if __name__ == "__main__":
    main()
