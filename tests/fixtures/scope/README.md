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

Later fixtures, from running the importer over the published scopes of 27 public HackerOne
programs (also renamed to `.test`):

- `hackerone_edge_cases.csv`: comma separated lists in one row, an out-of-scope path on every host
  (`*/xmlrpc.php`), stand-ins for the tester's own account (`your-store.…`), brand names typed as
  `OTHER`, wildcards glued to a label (`*eats.acme.test`, `dev*.games.test`, `status.*.acme.test`),
  a scheme with a wildcard and a trailing slash, a trailing dot, a trailing comment in brackets, a
  unicode host, a `?query` and a `#fragment`, an IP range written `a-b`, `acme.*`, free text with
  a host in it, and source code written without a scheme.
- `bugcrowd_scope_changelog.json`: the layout of a Bugcrowd engagement's scope changelog
  (`data.scope[]` groups named "In Scope Targets" and "Out of Scope Targets", each with
  `targets[]` of `name`, `uri`, `category`), with the same kinds of edge cases. Live Bugcrowd
  scopes couldn't be collected for this, so the layout follows open-source scope tools that read it.
