# proxy-config

Runs on each reverse proxy, next to nginx. security-admin tells it which hosts changed; it reads those hosts from
security, writes their server blocks and certificates into `/etc/nginx/conf.d`, checks them with `nginx -t` and
reloads nginx. The whole list is compared at start and every ten minutes. It replaces `nginxconf.js` and its cron line.

- A change nginx refuses is taken back, and only that host is reported as failed.
- A host that security no longer lists loses its files. More than 5 at once, or a tenth of all hosts if that is
  more, are held back and logged until someone forces it.
- Only files made by this service or by `nginxconf.js` are ever deleted. A default host never is.

Routes and settings are described at the top of `src/server.rs` and `src/config.rs`.

## Putting it on a reverse proxy

It is one static file, built for the machine's processor (`<arch>` is `x86_64` or `aarch64`):

    cargo build --release --locked -p proxy-config --target <arch>-unknown-linux-musl

1. Run `sql/security/V95` and deploy security-internal and security-admin with `[reverse_proxies] secret`. Leave
   `[reverse_proxies.urls]` empty for now.
2. Copy the file to `/usr/local/bin/proxy-config` and write `/etc/proxy-config.toml`, owned by root with mode 600. Each
   environment has its own secret. On dev and stage set `https_redirect = 301`, as `nginxconf.js` did there.
3. Run `sudo proxy-config check`. It changes nothing and lists every difference from the files there now. Go on only
   when each line is explained. `no longer listed` is expected: `nginxconf.js` never deleted a file.
4. Take the `nginxconf.sh` line out of root's crontab. Keep the script: it is the way back.
5. Install `deploy/proxy-config.service`, then `sudo systemctl enable --now proxy-config`. Read
   `journalctl -u proxy-config`: hosts held back are listed there. When the list is right:
   `curl -X POST -H "X-Proxy-Key: ..." "http://<listen>/compare?force=true"`.
6. Open the port in the machine's firewall to security's private address only, and add the address to
   `[reverse_proxies.urls]` of security-admin. A push that worked shows as `DONE` in
   `security_client_url_proxy`.

A new reverse proxy needs nothing copied: at start it writes every host from security's list. Its rows in the table begin
with the first change after its address is added. One that is down is tried again later, and never holds up the screens
or the other proxies.

Way back: `sudo systemctl disable --now proxy-config`, put the crontab line back, and run
`sudo /home/opc/scripts/nginxconf.sh force`. That one stops and starts nginx, so run `sudo nginx -t` first.
