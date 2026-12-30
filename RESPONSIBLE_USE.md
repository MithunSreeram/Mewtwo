# Responsible use

Mewtwo is a tool for **authorized** security testing. Use it only on:

- bug bounty programs, within their published scope and rules;
- applications and infrastructure you own;
- engagements where you have written permission from the owner.

Before you scan anything:

1. **Set scope first.** With no in-scope rules, Mewtwo sends nothing. Add the program's out-of-scope
   assets as `--type out`; they always win.
2. **Set the program's rules.** Its rate limit (`mewtwo program set --rate N`) and any required header
   (`--header "X-Bug-Bounty: yourhandle"`).
3. **Use your own test accounts.** Auth profiles and the authz tools are for accounts you created for
   testing, never someone else's credentials or data.
4. **Prove, don't exploit.** Mewtwo's checks are proof-of-concept only and drop payloads that look
   destructive. Don't change that to read, modify or delete real users' data, and don't run
   denial-of-service style tests.
5. **Report through the program.** Mewtwo never submits for you. Read every finding, confirm it by hand,
   and follow the program's disclosure policy.

The guardrails (scope guard, destructive-payload denylist, rate limits and request budgets, request log)
live in code and are there to keep you inside the rules. Pull requests that weaken them won't be merged.

If you find a security issue **in Mewtwo itself**, please open a private
[security advisory](https://github.com/MithunSreeram/Mewtwo/security/advisories/new) rather than a public issue.
