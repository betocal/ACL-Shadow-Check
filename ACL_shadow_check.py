# acl_shadow_check_study.py
# This script reads firewall rules from a CSV file and detects:
# 1) SHADOWED RULES: a later rule that is fully covered by an earlier rule (same action).
# 2) REDUNDANT RULES: an earlier rule that is completely covered by a later rule (same action).
# This matches real firewall audit logic used in enterprise rulebase cleanup.
# Helps with reducing configuration size of  environments with ACLS. Can be tweaked as needed.


import csv           # used to parse CSV rule file
import ipaddress     # used to mathematically compare IP subnets + containment
from collections import namedtuple  # easy tuple-like object to store each rule cleanly


# We represent each rule as a named tuple to keep the code easy to reason about.
Rule = namedtuple("Rule", "idx src dst svc action")


def parse_ip(s):
    # Convert a string to an ip_network object.
    # If user writes 'any' in CSV, that means universal match (wildcard).
    if s.lower() == "any":
        return None  # we represent None = ANY match
    # IPs without "/" mask get treated as /32 for matching fairness.
    if "/" not in s:
        s += "/32"
    return ipaddress.ip_network(s, strict=False)  # strict=False allows non-aligned masks


def parse_svc(s):
    # Services are either exact ("tcp/443") or ANY.
    if s.lower() == "any":
        return ("any", None)  # ("any", None) = wildcard
    proto, port = s.split("/")
    return (proto.lower(), int(port))  # normalized structure: (protocol, port)


def covers_ip(a, b):
    # Does IP/A wildcard or subnet A cover subnet B?
    if a is None: return True    # ANY covers everything
    if b is None: return False   # ANY cannot be covered by a subnet
    return b.subnet_of(a)        # mathematical subnet check


def covers_svc(a, b):
    # Does service A cover service B?
    if a[0] == "any": return True     # ANY protocol covers everything
    if b[0] == "any": return False    # specific service does NOT cover a wildcard
    return a == b                     # exact match required otherwise


def load_rules(csv_path):
    # Parse CSV rows into structured Rule objects.
    rules = []
    with open(csv_path, newline="") as f:
        r = csv.DictReader(f)  # DictReader maps header->value per row
        for i,row in enumerate(r, start=1):
            rules.append(Rule(
                i,                                # rule index for identifying pair relationships
                parse_ip(row["src"]),             # parsed SRC network
                parse_ip(row["dst"]),             # parsed DST network
                parse_svc(row["service"]),        # parsed service structure
                row["action"].lower()             # action normalized (allow/deny)
            ))
    return rules


def is_subset(r_small, r_big):
    # True if r_big fully covers r_small with same action.
    # This logic is the core firewall audit math.
    return (covers_ip(r_big.src, r_small.src) and
            covers_ip(r_big.dst, r_small.dst) and
            covers_svc(r_big.svc, r_small.svc) and
            r_big.action == r_small.action)


def main():
    import sys
    # Expect exactly 1 CSV argument from CLI
    if len(sys.argv) != 2:
        print("Usage: python acl_shadow_check_study.py rules.csv")
        sys.exit(1)

    rules = load_rules(sys.argv[1])

    # Two categories we will store results for:
    shadowed = []  # (later_rule, earlier_rule) meaning later is useless
    redundant = [] # (earlier_rule, later_rule) meaning earlier could be removed

    # Compare every rule to all earlier rules only (order matters)
    for j in range(len(rules)):
        for i in range(j):  # only rules BEFORE j
            # If earlier i covers later j -> later j is shadowed
            if is_subset(rules[j], rules[i]):
                shadowed.append((rules[j].idx, rules[i].idx))
            # If later j covers earlier i -> earlier i is redundant
            elif is_subset(rules[i], rules[j]):
                redundant.append((rules[i].idx, rules[j].idx))

    # Print results
    print("Shadowed Rules (later, covered_by_earlier):", shadowed or "None")
    print("Redundant Rules (earlier subset of later):", redundant or "None")


if __name__ == "__main__":
    main()
