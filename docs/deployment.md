# Deploying the Mewtwo web dashboard safely

The dashboard has no accounts or passwords. Each `mewtwo serve` run makes a fresh random access
token, and the network boundary does the rest. So the rules are simple: keep it on loopback, reach
it over a tunnel, never expose the port, and don't share the link `mewtwo serve` prints.

---

## Security model (what protects it)

1. **Loopback bind**: `mewtwo serve` binds `127.0.0.1` by default. The socket never listens
   on a routable interface, so no other machine can connect. This is the primary control.
2. **Host-header allowlist**: requests are rejected unless the `Host` header is a loopback
   name (`localhost` / `127.0.0.1`). Browsers can't forge the `Host` header, so this defeats
   **DNS-rebinding** (a malicious site that re-points its domain at `127.0.0.1` still sends
   `Host: evil.com`, which is rejected).
3. **Loopback client guard**: while bound to localhost, any request (HTTP or WebSocket) whose
   peer IP is not `127.0.0.1`/`::1` is refused (defence in depth).
4. **Per-launch token**: `mewtwo serve` prints and opens `http://127.0.0.1:8000/#token=…`. The token
   is in the URL fragment, which browsers never send to the server. The page keeps it in
   `sessionStorage` for that tab and removes it from the address bar, then sends it as
   `X-Mewtwo-Token` on every `/api/` call and as `?token=` on `/ws`. Without it the API answers
   401 and the WebSocket closes, so other programs and users on the same machine can't start
   scans, edit scope or read findings and JS secrets. A new run makes a new token; old links stop
   working. The page itself and its static files load without it (they hold no data).
5. **CSRF guard**: every state-changing request (POST/PUT/PATCH/DELETE) must carry the
   `X-Mewtwo: 1` header and an `Origin` that is one of the allowed hosts; a change with no
   `Origin` is refused, since browsers always send one on a page's POST. A page
   on another site can't add that header without a CORS preflight, so it can't start scans,
   edit scope or switch workspaces through your browser.
6. **WebSocket origin check**: browsers don't apply the same-origin policy to WebSockets, so
   `/ws` refuses any `Origin` that isn't an allowed host (no cross-site WebSocket hijacking of
   the live job log).
7. **No CORS, strict headers**: no CORS headers are sent, so the same-origin policy blocks other
   sites from reading the API. Responses carry a Content-Security-Policy (`script-src 'self'`,
   `connect-src` limited to the dashboard's own address, `frame-ancestors 'none'`), `X-Frame-Options: DENY` (no clickjacking of the Run buttons),
   `nosniff` and `Referrer-Policy: no-referrer`.
8. **Secrets stay server-side**: `ANTHROPIC_API_KEY` and authz session headers are never sent
   to the browser; the UI only sees whether AI is configured, and only the *names* of the
   program's required headers.
9. **Scope guard**: the dashboard never talks to a target itself. Recon and hunt jobs call the
   same runners as the CLI, so every request goes through `mewtwo/guard.py` (scope, program rate
   limit and headers, `requests.jsonl` log). Each job starts from the active workspace's current
   scope, and you can't switch workspaces while a job runs. `mewtwo --dry-run serve` makes every
   job dry-run.

The page loads its fonts from Google Fonts; that is the only third-party request it makes.

What it is **not** safe from: being bound to a routable address with `--host`. Don't.

---

## Recommended setup: Linux VM + NAT + SSH tunnel

Run Mewtwo inside a disposable Linux VM (isolates the payload-firing tooling from your host,
and you can snapshot/revert per engagement), and reach the dashboard from your host browser
through an SSH tunnel.

### 1. In the VM

```bash
sudo apt install openssh-server          # once
git clone https://github.com/MithunSreeram/Mewtwo.git && cd Mewtwo
python3 -m venv .venv && . .venv/bin/activate
pip install -e '.[web]'
mewtwo serve --no-open                    # stays bound to 127.0.0.1 inside the VM
ip a                                      # note the VM's IP (e.g. 192.168.x.x)
```

Use **NAT** networking in VMware: the VM gets outbound internet (recon needs crt.sh, the
Wayback CDX API, and the target), and your host can still reach the VM's IP over SSH.

### 2. On your host (Windows PowerShell or macOS/Linux terminal)

```bash
ssh -L 8000:localhost:8000 youruser@<vm-ip>
```

Leave that session open, then open the link `mewtwo serve` printed in the VM
(`http://127.0.0.1:8000/#token=…`) in your host's browser.

Why this is safe: the Mewtwo server only ever listens on the VM's loopback. The SSH tunnel
carries your host's `localhost:8000` into the VM over an encrypted, authenticated channel.
The request arrives at Mewtwo as `Host: localhost` from client `127.0.0.1`, so it passes both
guards. Nothing is exposed on any network except the VM's SSH daemon (port 22).

---

## If you really must expose it (not recommended)

Only on a trusted, isolated network. The per-launch token is the only lock, and it travels over plain HTTP:

```bash
mewtwo serve --host 0.0.0.0 --allow-host <vm-ip>
```

`--host 0.0.0.0` disables the loopback guard (you've opted into non-loopback clients), and
`--allow-host <vm-ip>` adds that IP to the Host allowlist so `http://<vm-ip>:8000` is accepted.
Anyone who can reach that IP:port *and* has the printed link (or sniffs it off the network) can drive scans
(within your scope) and read findings. The SSH tunnel above
avoids all of this — prefer it.

---

## Quick reference

| Goal | Command |
|------|---------|
| Normal local use | `mewtwo serve` (opens browser) |
| Rehearse without sending anything | `mewtwo --dry-run serve` |
| Headless / server | `mewtwo serve --no-open` |
| Host browser → VM | VM: `mewtwo serve --no-open` · Host: `ssh -L 8000:localhost:8000 user@vm` |
| Direct exposure (risky) | `mewtwo serve --host 0.0.0.0 --allow-host <ip>` |
