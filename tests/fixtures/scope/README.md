# Scope import fixtures

Patterns copied from the published scope of public programs (HackerOne scope CSV exports of three
programs, and recent Bugcrowd scope changes), with every company domain swapped for a fictional
`.test` name. They exist to cover the shapes real scopes come in:

- out-of-scope assets marked by `eligible_for_submission=false`, including a wildcard under an
  in-scope wildcard (`*.pages.acme.test` vs `*.acme.test`) and a URL with a scheme
- in scope but no bounty (`eligible_for_bounty=false`, a disclosure-only program)
- wildcards typed as `URL`, and wildcards typed as `OTHER`
- CIDR ranges, including one that isn't on its network boundary (`82.196.42.196/28`)
- mobile app ids, executables, hardware and "other" assets that are not network rules
- trailing spaces, `{placeholder}` hosts, store links for mobile apps, a redacted value and a
  blanket `*` out-of-scope entry
- the same asset listed twice, and an asset listed both in and out of scope

No request is ever sent to any of these hosts.
