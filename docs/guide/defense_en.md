# Defence guide

[日本語](defense_ja.md)

Install defences such as the firewall, automatic blocking, a WAF, backups and automatic updates, chosen per server. This is a separate playbook from the one that deploys the audit agent (`audited.yml`, [deployment guide](deploy_en.md)); auditing works without any defence. The design is in the "防御" (Defence) section of [docs/ai/DESIGN.md](../ai/DESIGN.md) and D46 to D52, D75 and D94 (Japanese).

## Installing

`ansible/defense.yml` installs only the defences chosen in `host_vars`. With nothing set it does nothing. Each one is installed with `present` and removed with `absent`.

```yaml
# host_vars/web1.yml
helldef_allow: [203.0.113.10]            # never blocked (your own client address, for example)
helldef_firewall: present
helldef_firewall_rules: [{port: 22}, {port: 80}, {port: 443}]
helldef_portscan: present
helldef_geoblock: present
helldef_geoblock_countries: [XX]          # countries to block (ISO 3166-1 alpha-2)
```

```bash
cd ansible
ansible-playbook -i <inventory> defense.yml --limit web1 --check --diff   # only show what would change
ansible-playbook -i <inventory> defense.yml --limit web1
```

| Variable | What it installs |
| --- | --- |
| `helldef_sysctl` | kernel hardening settings |
| `helldef_auditd` | auditd rules and the boot option `audit=1` (from the next reboot) |
| `helldef_firewall` | adds the listed rules to ufw (Ubuntu) or firewalld (RHEL family). Rules not listed are left alone |
| `helldef_scanblock` | blocks listed addresses in every direction. When learning sources the firewall dropped (optional), learned addresses are blocked inbound only |
| `helldef_geoblock` | blocks the listed countries, rebuilt weekly from RIR statistics |
| `helldef_portscan` | blocks sources that probe closed ports, and repeat offenders for longer ([details](#longer-blocks-for-repeat-offenders-webscan-and-portscan)) |
| `helldef_webscan` | nginx marks web probing, and the marks are counted and blocked (needs nginx). Repeat offenders are blocked for longer ([details](#longer-blocks-for-repeat-offenders-webscan-and-portscan)). Slow probing and 404s are counted too ([details](#counting-slow-probing-and-404s-webscan)) |
| `helldef_manual` | the gate that lets an administrator on the hell-mon screen block a chosen address for a limited time, and lift manual and automatic blocks one at a time ([details](#blocking-and-unblocking-by-hand-from-the-screen)) |
| `helldef_modsecurity` | ModSecurity and the OWASP CRS, detection only by default. Put the CRS archive in `ansible/files/` ([steps](#installing-modsecurity)) |
| `helldef_backup` | a daily restic backup. Put the repository and password in `host_vars`, encrypted with `ansible-vault` |
| `helldef_updates` | runs automatic package updates at the times you set ([details](#setting-the-times-of-automatic-updates)) |
| `helldef_lynis` | the Lynis suggestions that can be fixed on any server ([details](#fixing-lynis-suggestions)) |

Commonly used settings are in the commented sample [host_vars/web1.yml](../../ansible/inventories/example-basic/host_vars/web1.yml). All settings are in `ansible/roles/hell_defense_*/defaults/main.yml`.

- Before each change a timer is armed to undo it after 10 minutes; it is stopped once SSH works again after the change. If the host cannot be reached, it undoes the change by itself. Logs are in `/var/lib/hell-defense/rollback/`
- On RHEL-family systems (Rocky Linux, AlmaLinux and others), ModSecurity and restic need EPEL. If EPEL is disabled, the role installs `epel-release` to enable it. Set `helldef_epel: false` to prevent that (the role then stops). On RHEL itself, enable CRB first
- On a server that runs the same defence from another tool (a firewall blocklist, a WAF and so on), stop that first

### Spoofed source addresses

portscan and scanblock learning decide on the source of a single unverified packet (such as a SYN). From a network that allows spoofing, someone can get another party's address blocked.

- Put parties you cannot afford to block in `helldef_allow`: your own connection, monitoring services, a CDN or reverse proxy in front (the role adds the server's own addresses). Put VPN ranges such as Tailscale in `helldef_trusted_networks` (empty by default; for Tailscale, `[100.64.0.0/10, "fd7a:115c:a1e0::/48"]`)
- Addresses scanblock learned are blocked inbound only, so a learned spoofed source cannot stop outgoing DNS or package mirror traffic
- portscan blocks new connections from a banned address, public ports included: 24 hours the first time, and up to 30 days for a repeat offender. If someone spoofs the same address again and again over time, that party can be cut off for up to 30 days. Parties without fixed addresses, such as Let's Encrypt validation, cannot be listed in `helldef_allow`. If that worries you, `helldef_portscan_repeat_ban_days: []` keeps every block at 24 hours
- webscan cannot tell whether a request was the visitor's own intention. A malicious page can make a visitor's browser request `https://<server>/.env` and the like a few times, and that visitor's address is then blocked for 24 hours. Exempting requests by the browser's `Sec-Fetch-Site` header would let attackers send the same header to avoid being blocked, so it is not done. Put the fixed addresses of people you cannot afford to block in `helldef_allow`
- webscan also looks at the query (after `?`). With an app that takes URLs or search words in the query, a normal request such as `/app/add?url=https://example.com/wp-login.php` is marked and the visitor is blocked. List the start of that app's path in `helldef_webscan_ignore_query_prefixes: [/app/]`, and only the path without the query is checked there (`/app/.env` is still marked). Do not use `helldef_webscan_ignore_prefixes` for this, because it also stops marking probes in the path. Attacks inside the query are no longer counted there; leave those to ModSecurity
- webscan remembers at most 30000 marks per rule, and forgets the source that has been quiet the longest first. Someone with a very large number of addresses can use this to make it forget their own older marks. 404s and dangerous marks are counted separately, so 404s alone cannot push out the dangerous marks. When a rule overflows, `[webscan error]` is logged (`webscan_errors` in the audit)
- A source that causes 404s in bulk hits journald's rate limit, and some of the 404 lines are dropped. The dangerous marks are written at another priority, so they are not dropped with them. The journal still uses disk space meanwhile. If that worries you, set `helldef_webscan_notfound: false`
- webscan counts by `$remote_addr`. Behind a CDN or reverse proxy, set up nginx realip first, or it will block the proxy and nobody will reach the site
- Against SYN floods, `helldef_sysctl` sets `net.ipv4.tcp_syncookies=1` so legitimate connections are still accepted when the queue overflows. A DDoS large enough to fill the link cannot be stopped inside the server; use your provider's DDoS protection or a CDN
- The safety timer is lost if the server reboots within the 10 minutes (the change stays). Do not reboot while applying

### Longer blocks for repeat offenders (webscan and portscan)

A source that does the same thing again after its block ends is blocked for longer the next time. The number of days is configurable.

| Time in a row | Length (default) | webscan variable | portscan variable |
| --- | --- | --- | --- |
| 1st | 24 hours | `helldef_webscan_ban_seconds` (seconds) | `helldef_portscan_ban_hours` (hours) |
| 2nd | 7 days | first item of `helldef_webscan_repeat_ban_days` | first item of `helldef_portscan_repeat_ban_days` |
| 3rd and later | 30 days | last item of the same variable | last item of the same variable |

```yaml
helldef_webscan_repeat_ban_days: [3, 7, 14]   # 2nd: 3 days, 3rd: 7 days, 4th and later: 14 days
helldef_portscan_repeat_ban_days: []          # do not extend; always 24 hours
```

- Each item is 1 to 30 days, in ascending order, at most 10 items, and not shorter than the 1st block
- After 30 quiet days since the block ended (`helldef_webscan_repeat_forget_days`, `helldef_portscan_repeat_forget_days`), the source starts over at the 1st step. The number of requests that triggers a block is the same for repeat offenders
- Only a single source (a /64 for IPv6) is extended. A block of a whole IPv4 /24 stays at 24 hours because it also hits unrelated people
- The 1st portscan block is made by the nftables rules, so 24-hour blocks still work when the service that extends them (`hell-defense-portscan-ban.service`) is stopped
- Blocks come back with their remaining time when the service or the OS restarts
- If you shorten the days or set `[]` and run `defense.yml`, blocks already in place shrink to the new length, counted from their start
- A source that a person lifts before the block ends does not come back when the service or the OS restarts, and its next block is a 1st one. If the service crashes, the lift cannot be recorded, so the block may come back
- False positives are blocked for longer too. Do not only lift parties you cannot afford to block; put them in `helldef_allow`
- The records (address, count, times) are in `/var/lib/hell-defense-webscan/bans.txt` and `/var/lib/hell-defense-portscan/bans.txt`, readable only by root. `absent` removes them

### Counting slow probing and 404s (webscan)

Besides the counts within 10 minutes, these rules are used. By default only `probe_slow` blocks; the others only record.

| Rule | What is counted (per source) | Limit (default) | Default | Variable |
| --- | --- | --- | --- | --- |
| `probe_slow` | different dangerous paths (`probe`) in 24 hours | 3 | block | `helldef_webscan_slow_limits.probe` |
| `bad_slow` | broken requests (`bad`) in 24 hours | 30 (provisional) | record | `helldef_webscan_slow_limits.bad` |
| `notfound` | different paths answered with 404 in 10 minutes | 20 (provisional) | record | `helldef_webscan_notfound_limit` |
| `notfound_slow` | different paths answered with 404 in 24 hours | 60 (provisional) | record | `helldef_webscan_slow_limits.notfound` |
| `net_slow` | different dangerous paths from one /24 in 24 hours | 4 (provisional) | always record | `helldef_webscan_slow_limits.net` |

- Paths are compared without the query (after `?`). Probes that change only the query count one by one in the 10-minute rule, but as one path in `probe_slow`
- The 404 mark (`notfound`) is put only on requests without any other mark. What browsers and crawlers fetch by themselves (`/favicon.ico`, `/robots.txt`, `/.well-known/security.txt` and so on) is not marked
- A block caused by 404s always lasts 24 hours (`helldef_webscan_ban_seconds`). The visitor may only have opened a malicious page, so it is never extended, and counts neither towards other blocks nor towards the /24 block
- A block resets the counts. After a restart of the service or the OS, the counts are rebuilt from journald (if the journal was not kept, counting starts from there)
- Sites that redirect everything on port 80, and sites that answer 200 to every path (SPA), get no 404 marks. Dangerous paths are still marked
- For a site with its own `access_log` inside `server { }`, add the line for the 404 mark as well (see `defaults/main.yml`)

What is kept: the source, the method and the first 512 characters of the path of requests answered with 404 stay in journald. The query is not kept. If an app has personal data in its paths, list it in `helldef_webscan_notfound_ignore_prefixes` below, or turn the mark off with `helldef_webscan_notfound: false`.

#### Deciding whether a recorded rule should block

1. When installing, list the paths of apps with real users in `helldef_webscan_notfound_ignore_prefixes: [/app/]`. Only the 404 mark is left out there (`/app/.env` is still marked). `helldef_webscan_ignore_query_prefixes` is a different setting: it only ignores the query, so 404s are still marked
2. For 14 days, read `webscan_watched` in the daily report. Look at the sources without other marks. A source that also has dangerous marks can be taken as probing
3. Add the rule to `helldef_webscan_ban_rules` if, for 14 days in a row, none of these reached it: your own and your users' connections, search crawlers confirmed by reverse and forward DNS, monitoring services
4. If one of them did, do not add it. Exclude the path that caused it, or raise the limit to twice that source's count, and watch for 7 more days
5. If nothing reached the rule in 14 days, or everything that did was already blocked by other rules, blocking gains nothing. Leave it recording

```yaml
helldef_webscan_ban_rules: [probe_slow, notfound]   # block on 404s too. [] makes every long rule record only
```

Sources that keep coming without reaching a limit are listed in `webscan_persistent` in the report. To block one, add it to `helldef_scanblock_list` or block it from the screen.

### Blocking and unblocking by hand from the screen

Only when an administrator presses a button on the hell-mon screen does hell-mon connect to this server over SSH, to block an address for a limited time or to lift a block. The server never polls, so the load does not grow with the number of servers.

```yaml
# host_vars/web1.yml
helldef_manual: present
helldef_manual_key: "ssh-ed25519 AAAA... hell-mon-manual-block"   # public key made on the hell-mon machine
helldef_manual_from: [100.64.0.1]                                  # where that key may connect from (the hell-mon machine)
```

Order of installation:

1. On the hell-mon machine, make a key used for nothing else (`[manual_block]` in hell-mon's `docs/config.md`). Do not reuse a key that has another purpose
2. Write the public key and the address of the hell-mon machine as above, and run `defense.yml`
3. Write this server's address and host key in the hell-mon configuration

| Setting | Default | Meaning |
| --- | --- | --- |
| `helldef_manual_key` | (required) | one public key line. Only `ssh-ed25519` is accepted |
| `helldef_manual_from` | (required) | addresses or CIDRs the key may connect from. From anywhere else the key is refused |
| `helldef_manual_max` | 200 | how many blocks may exist at once |
| `helldef_manual_max_hours` | 168 | the longest a single block may last (hours) |
| `helldef_manual_max_releases` | 20 | how many addresses may be held out of the automatic blocks at once. With 0, automatic blocks cannot be lifted |

What the key can do:

| It can | It cannot |
| --- | --- |
| block one address or a /24 (a /64 for IPv6) for a limited time | get a shell, run another command, transfer files, forward ports or forward an agent |
| lift one manual block | block without an expiry, or block a range wider than a /24 |
| hold one address out of the webscan and portscan automatic blocks for 1 to 24 hours | lift blocks in bulk, or lift scanblock and geoblock (the lists) |
| | block an address in `helldef_allow`, a special range such as internal networks and VPNs, or the address it is connecting from |

- The key is placed in `authorized_keys` of a dedicated user, `hell-block`, with `restrict`, `from=` and `command=`. The command the client sends is never read; the only program that runs passes one line to the gate. The checks are made by a separate service that is not root and holds only the capability to change nftables
- Blocks go into the table `inet hell_manual` and stop only connections that begin inbound. nftables counts the expiry, so a block ends even if the gate or hell-mon is down. After a reboot, blocks are put back for the time that remains
- An address held out of the automatic blocks is removed again every 15 seconds for the chosen time, even if it is blocked again. During that time its attacks are not stopped automatically. Stopping the gate returns the automatic blocks to their normal behaviour
- Blocks and lifts are also logged on the server (`journalctl -u hell-defense-manual`). Dropped packets appear in the kernel log with the prefix `[nft manual in] ` (at most 20 a minute)
- On the server, `sudo /usr/local/sbin/hell-defense-manual list` shows the blocks, and `unblock <address>`, `release <address>` and `clear` (lift every manual block) are available
- With `absent`, every manual block is lifted and the key, the user and the gate are removed
- If sshd uses `AllowUsers` or `AllowGroups`, add `hell-block` first. Otherwise the role stops without changing anything

Remaining risk:

- Anyone who obtains the key, or the administrator's screen in hell-mon, can block addresses of their choice (by default 200 at once, each up to a /24, for up to 7 days) and hold addresses out of the automatic blocks (20 at once, for up to 24 hours), within the limits above. List the addresses that must never be blocked in `helldef_allow`. The limits decide how much damage is possible, so keep them as low as you need
- The key is kept on the hell-mon machine without a passphrase (it is used automatically when a person presses the button). Protect that machine and the permissions of the key file
- On a server with Tailscale SSH enabled, Tailscale itself answers port 22 on the Tailscale path and the restrictions in `authorized_keys` are not applied. Unless the Tailscale ACL limits who may log in as `hell-block`, the restrictions on this key have no effect. On such a server, put an address or port that sshd answers in `[manual_block]` (this combination has not been tested)

### Setting the times of automatic updates

```yaml
# host_vars/web1.yml
helldef_updates: present
helldef_updates_times: ["04:30", "12:00"]   # keep the quotes; read in the server's time zone
helldef_updates_scope: all                  # ordinary updates too. The default, security, installs security updates only
helldef_updates_reboot_time: "12:30"        # when to reboot after updates that need it. Leave it out for no reboot
```

Ubuntu uses unattended-upgrades and RHEL-family systems use dnf-automatic. Both refresh the package lists just before updating.

- With one run before the audit collection (`hellaudit_on_calendar`, 05:00 by default), that day's report shows the result
- The reboot must be at least 30 minutes after every update time (the role stops otherwise). It happens even while someone is logged in. Keep backups and daily jobs that take hours away from the update and reboot times; starting them after the reboot works best
- On Ubuntu, leaving out `helldef_updates_reboot_time` also turns off an automatic reboot enabled in another file
- An update may run right after installing, because systemd catches up on a time missed while the timer was stopped
- On Ubuntu, list other vendors such as Tailscale in `helldef_updates_origins`. On RHEL-family systems, `all` covers every enabled repository and `security` only updates that carry security information
- On RHEL-family systems a reboot is scheduled only when the updates installed in that run need one, not for updates installed by hand. The audit's `updates` module reports pending reboots
- If another tool added settings to the same timer (`/etc/systemd/system/apt-daily-upgrade.timer.d/`), remove them first; the times can add up

### Fixing Lynis suggestions

```yaml
# host_vars/web1.yml
helldef_lynis: present
#helldef_lynis_ssh_no_forwarding: true   # also forbid SSH port forwarding
#helldef_lynis_permissions: false        # each item can be turned off
```

| Item | Lynis ID | What changes | Default |
| --- | --- | --- | --- |
| `helldef_lynis_protocols` | NETW-3200 | the kernel modules dccp, sctp, rds and tipc can no longer be loaded | on |
| `helldef_lynis_ssh_verbose` | SSH-7408 | `LogLevel VERBOSE` for sshd | on |
| `helldef_lynis_ssh_no_forwarding` | SSH-7408 | `AllowTcpForwarding no` for sshd | **off** |
| `helldef_lynis_mail_banner` | MAIL-8818 | removes the OS and software name from the postfix greeting (when postfix is installed) | on |
| `helldef_lynis_permissions` | FILE-7524 | only root can read the cron configuration and `sshd_config` | on |
| `helldef_lynis_nginx_tls` | HTTP-6710 | adds the TLS settings that appear nowhere in the nginx configuration (when nginx is running) | on |

- `helldef_lynis_ssh_no_forwarding` stops `ssh -L`, `-R` and `-D`, `ssh -J` through this server, and tools such as VS Code Remote-SSH. Agent forwarding and Tailscale SSH are not affected
- With `LogLevel VERBOSE`, a client that offers several keys leaves one `Failed publickey` per key that does not match. The failure count of the audit module `logins` grows even when the login succeeds
- After the permission change, `sshd -T` and `cat /etc/crontab` need sudo. cron and sshd read the files as root and are not affected
- The nginx settings only affect sites that do not set their own. Clients that only have old TLS 1.2 ciphers can no longer connect. Ubuntu's `nginx.conf` contains `ssl_prefer_server_ciphers off`, so to clear the Lynis suggestion, write `ssl_prefer_server_ciphers on;` in the site configuration
- `absent`, or turning an item off, restores the earlier values. Permissions and a banner that someone changed afterwards are left alone

### Installing ModSecurity

The distribution's nginx must be installed. The role does not install nginx.

1. Put the OWASP CRS archive on the distribution machine; the servers never fetch it. Get `coreruleset-4.32.0-minimal.tar.gz` and its `.asc` from the [releases page](https://github.com/coreruleset/coreruleset/releases), check the signature, and put it in `ansible/files/` (kept out of git). To keep it elsewhere, set `helldef_modsecurity_crs_archive`. The role pins the version and SHA-256 and stops if the file differs

   ```bash
   gpg --fetch-key https://coreruleset.org/security.asc
   gpg --verify coreruleset-4.32.0-minimal.tar.gz.asc coreruleset-4.32.0-minimal.tar.gz
   ```

   The key fingerprint is `3600 6F0E 0BA1 6783 2158 8211 38EE ACA1 AB8A 6E72`

2. Decide the following for each site and use the WAF lines of the [host_vars sample](../../ansible/inventories/example-basic/host_vars/web1.yml)

   | Decision | Setting | Default |
   | --- | --- | --- |
   | Only watch, or block | `helldef_modsecurity_engine` | `DetectionOnly` (only watch) |
   | Strictness (1 to 4) | `helldef_modsecurity_paranoia` | `1` |
   | Size of files you accept | `helldef_modsecurity_body_limit` | about 13 MB. Match nginx's `client_max_body_size` |
   | Exclusions for false positives | `helldef_modsecurity_exclusions` | only Let's Encrypt validation |
   | Whether the site uses `return 444` | if it does and you also install webscan, `helldef_webscan_attack_status: []` | assumed not |
   | URLs that must not be blocked | `helldef_modsecurity_check_urls` | none |
   | Whether to refuse kinds of requests that are costly to inspect | `helldef_modsecurity_max_cookies`, `helldef_modsecurity_deny_multipart`, `helldef_modsecurity_deny_json` | not refused ([details](#refusing-requests-that-are-costly-to-inspect)) |

3. Install with `DetectionOnly` and run it for about a week. Requests it would have blocked are kept in `/var/log/modsecurity/audit.json` on the server (readable only by root, because it contains request contents)

   ```bash
   sudo jq -r '.transaction | "\(.request.uri) \([.messages[].details.ruleId] | join(","))"' /var/log/modsecurity/audit.json
   ```

4. If requests of ordinary users appear, exclude only that path and rule number, and install again
   - Excluding rules one by one does not keep up with an API that an outside service calls with arbitrary text in the body, such as an MCP endpoint called by an AI service. For example, the `_meta` field names in requests from Claude connectors can match 930120 (reading OS files). That counts as a severe attack, so the request is dropped; if webscan is also installed, the source is banned on the first hit, and the whole /24 once it happens from a second address in it
   - For such a path, skip inspection only for requests from the source ranges the service publishes (the two `/mcp` lines in the sample). Adding the ranges to the ban allowlist (`helldef_allow`) does not help: the requests are still dropped
   - Do this only where nginx restricts the path to the same ranges and the application authenticates callers. Published ranges can change, so review them together with the nginx settings
5. Set `helldef_modsecurity_engine: "On"` and install. Requests with a high enough attack score get 406; severe attacks (OS commands, reading files and so on) are dropped without a response

### Refusing requests that are costly to inspect

libmodsecurity up to 3.0.18 has bugs that let one small request take seconds to tens of seconds to inspect, or use several gigabytes of memory. The nginx worker stalls or dies, so every site on the server becomes hard to reach. They are fixed in 3.0.18 and 3.0.19, which distribution packages may not have yet (the 3.0.14 in Ubuntu 26.04 has no fix as of 2026-12-25). Check the version with `dpkg -l 'libmodsecurity3*'` or `rpm -q libmodsecurity`.

Until a fixed version is installed, refuse the kinds of requests your site does not use, before their body is read.

| Setting | Requests refused | What stops working | Response |
| --- | --- | --- | --- |
| `helldef_modsecurity_max_cookies: 100` | more than 100 cookies | normally nothing | 400 |
| `helldef_modsecurity_deny_multipart: true` | multipart | forms that upload files | 415 |
| `helldef_modsecurity_deny_json: true` | JSON | APIs that take JSON. Keep the paths you use with `helldef_modsecurity_json_paths: [/api/]`, but the problem remains there | 415 |

- These requests are refused even with `DetectionOnly`: the cost is the inspection itself, so only watching does not prevent it
- Requests that an exclusion sets to `ctl:ruleEngine=Off` are not refused
- If webscan is also installed, a 400 counts as a broken request, and 10 of them in 10 minutes cause a ban. A 415 does not count
- The remedy for the bug that keeps responses in memory (up to 3.0.17) is always installed and needs no setting

## Checking

On a disposable Linux machine, install everything, check that a second run changes nothing, that a failed check undoes the change, and remove it again.

```bash
HELL_AUDIT_DISPOSABLE=1 tools/test-defense.sh [CRS archive]
HELL_AUDIT_DISPOSABLE=1 tools/test-manual-block.sh        # manual blocks and lifts (as root; uses the real sshd and nftables)
HELL_AUDIT_DISPOSABLE=1 tools/test-webscan.sh             # web probe blocks and their extension (as root; uses the real nginx and nftables)
HELL_AUDIT_DISPOSABLE=1 tools/test-portscan.sh            # port scan blocks and their extension (as root; uses the real nftables and kernel log)
tools/test-boot.sh                                        # a server with the roles still boots, with its network and block tables back (needs docker)
```

The audit modules `blocks`, `nftables`, `modsecurity`, `webscan` and `auditd` check that the installed defences are working ([module list](../modules_en.md)).
