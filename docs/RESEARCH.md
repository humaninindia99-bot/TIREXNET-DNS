# DNS tunneling research — SlipGate / SlipNet / Soar ("Soaar") / CottenDNS ("Cutton") / WhiteDNS

Date checked: 2026-12-29 (web/GitHub). No secrets; all examples use placeholders.
Note on names: no distinct projects found named **Soaar** or **Cutton** — these are almost certainly
**Soar** (Lantern) and **CottenDNS** (MasterDnsVPN→StormDNS→CottenDNS lineage).

## TL;DR / خلاصه
- **SlipGate** = server manager (Linux/systemd) deploying many DNS tunnels behind one :53 router.
- **SlipNet** = its Android+CLI client. Config = `slipnet://<base64 profile>` (plain, decodable!).
- **Soar** = newest protocol (Lantern): multipath over *all* resolvers at once, authenticated
  discovery incl. IR list, TCP/53 fallback, forward-secret crypto. Pre-release, Apache-2.0.
  Best candidate for national-intranet (اینترنت ملی) conditions on paper + emulator benchmarks.
- **CottenDNS** = speed-first MasterDnsVPN fork: shared static key, ARQ/FEC/duplication, many
  record types, UDP/TCP/DoT/DoH. MIT. Slower connect (tens of seconds per Soar bench), China-like best.
- **WhiteDNS** = polished Android/Desktop client (source-available, NOT open source) bundling
  MasterDNS/StormDNS/CottenDNS/Soar + a Soar+Cotten server panel with accounts/quota/subscriptions.
  Cannot legally rebrand/redistribute; engines underneath are reusable per their licenses.

---

## 1. SlipGate (server)
- Repo: https://github.com/anonvector/slipgate — **AGPL-3.0**, Go, ~463★ (2026-12-29).
- Unified tunnel manager: DNSTT, NoizDNS, Slipstream (QUIC-over-DNS), VayDNS, Soar (built-in),
  NaiveProxy (Caddy HTTPS), StunTLS (SSH over TLS+WS), direct SSH/SOCKS5, external DNS routing
  (forward a subdomain to a custom local port — useful to plug CottenDNS in beside it).
- DNS router on 53/udp+tcp, single/multi-tunnel domain dispatch; backends: built-in SOCKS5 or SSH
  (per-user auth, bulk up to 500 users), optional Cloudflare WARP egress.
- TUI + scriptable CLI, systemd units, dashboard, backup/restore (config+keys+users as one file),
  diagnostics, self-update, Auto-TLS (Let's Encrypt via Caddy), generates `slipnet://` URIs.
- Requirements: Ubuntu 20.04+/Debian 10+, domain A→server, 53/udp+tcp, 443/tcp.
- Strengths: one installer for every SlipNet protocol; user management; multi-protocol on one IP/:53.
- Weaknesses: AGPL (network copyleft — offering modified version as a service triggers source offer);
  young project (created 2026-02); Soar direct mode = anyone with pubkey can use server (no auth)
  unless SSH backend used.

Config examples (no secrets):
```bash
curl -fsSL https://raw.githubusercontent.com/anonvector/slipgate/main/install.sh | sudo bash
sudo slipgate tunnel add --transport dnstt  --backend both   --tag mydnstt --domain t.example.com
sudo slipgate tunnel add --transport soar   --backend direct --tag mysoar  --domain r.example.com --allow-ports 80,443
sudo slipgate tunnel add --transport soar   --backend ssh    --tag mysoar-ssh --domain rs.example.com
sudo slipgate tunnel add --transport vaydns --backend socks  --tag myvaydns --domain v.example.com --record-type txt
sudo slipgate tunnel add --transport external --tag cotten --domain c.example.com --port 5301
sudo slipgate tunnel share mydnstt        # prints slipnet:// URI
sudo slipgate users bulk_add --count=50 --prefix=user
sudo slipgate config export               # config.json without keys
```

## 2. SlipNet (client)
- Repo: https://github.com/anonvector/SlipNet — **AGPL-3.0** (changed from source-available;
  name/logo not covered), Android (Kotlin/Compose) + Go CLI (macOS/Linux/Windows), ~1633★.
  Not on app stores; official = GitHub + Telegram @SlipNet_app. EN+FA user guide PDFs in repo.
- Tunnel types: DNSTT, NoizDNS, VayDNS, Soar, Slipstream — each optionally +SSH chaining;
  plus SSH, NaiveProxy, DoH-only, Tor (Snowflake/obfs4/Meek). Local SOCKS5 / VPN mode.
- Built-in DNS scanner: EDNS probing, NXDOMAIN-hijack detection, country IP-range scan,
  E2E tunnel test, "Prism" HMAC server-verified scan (needs SlipGate).
- Config formats:
  - `slipnet://<base64>` — plain base64 of pipe-delimited profile (v2 fields seen in source:
    `v2|tunnelType|name|domain|resolvers|authMode|keepAlive|cc|port|host|gso|dnsttPublicKey|socksUsername|socksPassword|…`).
    **Anyone can decode — contains credentials; never post publicly.**
  - `slipnet-enc://` — single locked profile, AES-256-GCM but key baked into app (obfuscation-grade,
    optional expiry/device-binding/hidden resolvers/no-reshare).
  - `slipnet-bundle-enc://` — multi-profile, password-derived key (real encryption).
  - Plain/encrypted JSON profile import/export; manual profile (domain + key + resolvers).
- Per-tunnel profile fields: domain, resolvers, pubkey (DNSTT/NoizDNS/VayDNS: Curve25519 hex;
  Soar: Ed25519 base64/hex), DNS transport UDP/TCP/DoT/DoH, VayDNS record type/QNAME len/rate,
  Soar discovery on/off + list (built-in country IR/RU/CN/global, app list, custom ≤5000) +
  DNS-over-TCP Auto/On/Only/Off, SSH host/port/user/pass/cipher + TLS-SNI/WS/HTTP-CONNECT/payload.
- CLI: `./slipnet [--dns 1.1.1.1] [--port 9050] [--max-query-size 80] [--query-padding 20] 'slipnet://…'`
  → local SOCKS5 127.0.0.1:1080. Smaller queries = stealthier/slower.

### Wire protocols inside SlipNet
| Protocol | Stack | Upstream encoding | Downstream | Query types | Notes |
|---|---|---|---|---|---|
| DNSTT | smux→Noise_NK(Curve25519)→KCP→DNS | lowercase base32 (no padding), 8-byte ClientID + len-prefixed pkts, labels ≤63, name ≤255 | TXT RDATA | TXT (EDNS0) | Classic, stable; single resolver path; slow loss recovery. Upstream dnstt itself CC0/public domain (bamsoftware). |
| NoizDNS | DNSTT fork | base36/hex variants, CDN prefix stripping, stealth mode | TXT | TXT etc. | DPI-evasion tweaks; trades speed. |
| VayDNS | KCP+Curve25519 | configurable QNAME length (default 101), ClientID 2B (8B dnstt-compat) | TXT/CNAME/A/AAAA/MX/NS/SRV | configurable | Rate limiting, idle/keepalive tuning. |
| Slipstream | QUIC over DNS | QUIC packets in QNAME | DNS answers | TXT-ish | Fast, loss-tolerant; upstream archived; breaks on truncating/dead resolvers. |
| Soar | see §3 | base32 QNAME | TXT / AAAA chunks | TXT, AAAA fallback | Multipath. |
Transport to resolver: UDP/53 default; TCP/53, DoT, DoH selectable (DNSTT family). Note: DoT/DoH
only help if those endpoints are reachable — in a national intranet they usually are not; plain
UDP/TCP 53 via in-country recursive resolvers is the relevant path.

## 3. Soar ("Soaar") — Lantern
- Repo: https://github.com/getlantern/soar (+ soar-rs Rust, soar-site) — **Apache-2.0**, Go,
  pre-release (protocol may change, no compat promise). Last-resort transport in Lantern "kindling".
  Iran resolver/range lists bundled (from KevinNet DNS, MIT) — `Discovery{Enabled:true, Country:"IR"}`.
- Design strengths:
  - **Every resolver at once**: each resolver = path with own RTT/loss/QNAME-length/answer-size
    budgets + congestion window; retransmissions re-cut to fit the path they leave on.
  - **Answer = ACK** (authenticated), client reports LOST query pns → server resends exactly those;
    RFC9002-style loss detection; tail sent twice on two paths; held polls for downstream.
  - Small upstream overhead: 4B header + 8B tag; starts at safe ~101-char QNAME (≈50B/query),
    probes up to 253. Forged/injected UDP answers ignored (can't authenticate).
  - TCP/53 paths (RFC7766 pipelining) when UDP/53 intercepted; AAAA answers when TXT refused;
    authenticated resolver discovery (signed handshake vets each resolver).
  - Crypto: ephemeral X25519 + server Ed25519 signature (forward secret, server authenticated),
    ChaCha20-Poly1305 per direction, 8B truncated tag, QUIC-style packet-number protection.
  - TCP streams only (no UDP carriage). Server default: public IPs, ports 80/443 only
    (`-allow-ports`, `-allow-private` — careful: pubkey holders could reach localhost services).
- Wire format: upstream lowercase **base32** in QNAME under delegated zone;
  downstream **TXT** character-strings or numbered 15-byte **AAAA** chunks.
  Frames: PADDING/PING/ACK/LOST/STREAM/OPENED/RESET/MAX_STREAM_DATA/CLOSE.
- Benchmarks (their emulator, 100KB fetch, median): clean 476 KB/s, realistic 124, 10% loss 91,
  rate-limited 78, **Iran-like 69 KB/s connect 0.8s** (CottenDNS 31, 21s), Russia-like UDP-blocked
  130 (Cotten 13), China-like 49 (Cotten 74 best). Emulator, not field-verified in Iran by upstream.
- Config: no official share link. Server:
```bash
# DNS: ns.example.com A -> VPS IP ;  t.example.com NS -> ns.example.com
go install github.com/getlantern/soar/cmd/soar-server@latest
(umask 077; soar-server keygen | awk '$1=="private"{print $2}' > key)
soar-server pubkey key                       # Ed25519 pubkey -> clients
soar-server -zone t.example.com -key-file key -listen :53
```
  Client (Go): `soar.Config{Zone:"t.example.com", ServerKey:pub, Resolvers:[]string{"8.8.8.8:53"}, Discovery:soar.Discovery{Enabled:true,Country:"IR"}}`
  De-facto links: WhiteDNS `soar://<base64url JSON>` (schema `whitedns.profile`: domain, public_key,
  resolvers, soarSettings); Hiddify also reads `soar://t.example.com?pk=<b64url>&resolvers=8.8.8.8,1.1.1.1&country=ir#name`.
  Hiddify sing-box outbound fields: `domain`, `public_key`, `resolvers` (or `auto`), `smart_pool`,
  `safe_qname` (101), `max_qname` (253), `max_answer` (1232), `hold` (500ms).
- Weakness: direct mode has **no per-user auth/quota** — anyone with the (public) key + zone can
  use it. Per-user control needs SSH chaining (SlipGate) or WhiteDNS panel fork, or own wrapper.

## 4. CottenDNS ("Cutton")
- Repos: https://github.com/WhiteDNS/CottenDNS and https://github.com/TaJirax/cottenDNS —
  **MIT** lineage (MasterDnsVPN by Amin Mahmoudi → StormDNS by NullRoute1970 → CottenDNS by tajirax;
  CottenMax module embeds Soar v0.2.3, Apache-2.0 notice). Go. FA README available.
  Companion: TaJirax/CottenRouter (MIT) — one public :53 fronting multiple DNS-tunnel backends
  by longest suffix, DoT/DoH/Naive/StunTLS passthrough.
- Strengths: resolver balancing/scoring per (resolver,transport,direction), per-path MTU discovery,
  ARQ + ACK/NACK + replay + adaptive duplication + Reed–Solomon FEC/Super-FEC, striping across
  comparable paths, QNAME label reshaping (63→42/32), 0x20 case randomization, EDNS/ID/cookie
  randomization, compression (Snappy/LZ4/ZSTD/Gzip/Zlib), SOCKS5 TCP + UDP ASSOCIATE (normal mode),
  Master/Storm client compatibility, flood/abuse ceilings on server, presets speed/survival/tcp-survival.
- Transports: per-resolver `auto` UDP/53↔TCP/53; explicit DoT/DoH (normal mode may fall back to
  plain; CottenMax also DoH3/DoQ, no silent downgrade). IPv4/IPv6 resolver modes.
- Query/record types: payload always in QNAME labels; client rotates `QUERY_TYPES`, server answers
  matching type, no server config: **TXT** (default, highest capacity via recursors), **NULL**
  (raw frame in RDATA, direct path), **HTTPS/SVCB** (frame in SvcParam), **A** (index+3B/record,
  opt-in), **AAAA**, CNAME/other→CNAME target (TXT fallback for large frames).
  Recognized: TXT CNAME A AAAA NULL MX NS PTR SRV SVCB CAA NAPTR SOA HTTPS.
  Caveat from WhiteDNS changelog: non-TXT rotation gets dropped on filtered networks → default TXT-only.
- Encoding: DNS-safe label encoding of encrypted/compressed frames (`BASE_ENCODE_DATA` optional
  extra base-encoding); session multiplexing, custom ARQ (not KCP).
- Crypto: **one shared static key for all clients** (`encrypt_key.txt` / `ENCRYPTION_KEY`),
  method 0 none / 1 XOR / 2 ChaCha20 (both unauthenticated legacy) / 3-4-5 AES-128/192/256-GCM
  (authenticated). Server `ENCRYPTION_AUTO_DETECT=true` accepts 1–5. Use method 5 + auto-detect off
  if all clients controlled. Key leak = anyone can use/abuse server; no per-user revocation.
- CottenMax beta: Soar-derived adaptive sizes/windows/held polls/multipath CC, ChaCha20-Poly1305
  8B tag fresh session keys, same domain+key, server serves Normal+Max together; opt-in, needs
  matching new server+client; no SOCKS UDP / hard rate-limit in Max.
- Config (TOML; client `client_config.toml`, server `server_config.toml`, resolvers file IP[:port]/CIDR):
```toml
# client (placeholders only)
DOMAINS = ["v.example.com"]
DATA_ENCRYPTION_METHOD = 5
ENCRYPTION_KEY = "<shared-key-from-server-encrypt_key.txt>"
QUERY_TYPES = ["TXT"]            # or ["TXT","NULL","HTTPS","SVCB"] opt-in
CONFIG_PRESET = "speed"          # speed | survival | tcp-survival
RESOLVER_TRANSPORT = "auto"      # auto | udp | tcp | dot | doh
TUNNEL_MODE = "legacy"           # or "cottenmax" (beta)
# server: DOMAIN = "v.example.com", DATA_ENCRYPTION_METHOD, ENCRYPTION_KEY_FILE, UDP/TCP 53
```
  Links in ecosystem: `masterdns://` / `stormdns://` / `cottendns://<base64 JSON>`,
  also `masterdns://v.example.com?key=<key>&resolvers=8.8.8.8,1.1.1.1&encryption=xor#name` (Hiddify).
- Weaknesses: slow connect/scan (Soar bench: 13–21s), shared-key model, huge config surface,
  legacy unauthenticated ciphers still accepted by default auto-detect.

## 5. WhiteDNS
- Repos: https://github.com/WhiteDNS/WhiteDNS-Android, …/WhiteDNS-Desktop, …/CottenDNS,
  …/Soar-Server (panel), org has ~22 repos. Channel https://t.me/whitedns.
- **License: source-available proprietary — NOT open source.** Transparency/contribution to the
  official project only; no redistribution, modified builds, repackaging, or branding reuse.
  Engines inside keep their own licenses (MasterDNS/Storm/Cotten MIT, Soar Apache-2.0, tun2proxy,
  Xray-core in desktop proxy hop).
- Client: Android (Kotlin/Compose, VPN via VpnService+tun2proxy or proxy mode, SOCKS5+HTTP) and
  Desktop macOS/Windows/Linux (Wails, managed system proxy). Engines: CottenDNS, MasterDNS,
  StormDNS, Soar. Resolver profiles/scanning, split tunnel, stats, F-Droid repo, APK ~1.6.8.
  Not on Google Play.
- Config/profile formats: `stormdns://`, `soar://<base64url JSON whitedns.profile>`, Cotten/Master
  links; **subscriptions**: HTTPS URL (credential!) returning base64 (or `?format=plain`) list of
  profile URIs, headers `Subscription-Userinfo` (upload/download/total/expire), `Profile-Title`,
  `Profile-Update-Interval`; importer caps 1MiB/128 profiles/3 redirects; auto-refresh.
- Server panel (WhiteDNS/Soar-Server): 3x-ui-style dashboard (original code, no Xray), Ubuntu/Debian
  systemd, one delegated zone runs **Soar + Cotten accounts together** (same quota/expiry/speed/
  stream limit, shared subscription), per-account quota GiB/expiry/speed KiB/s/concurrent streams,
  Link/QR direct profile + subscription URL, backup/restore, HTTPS via panel domain.
  Install: `bash <(curl -fsSL https://raw.githubusercontent.com/WhiteDNS/Soar-Server/main/panel-setup.sh)`
  DNS: `ns-soar.example.com A -> IP`, `soar.example.com NS -> ns-soar.example.com`, `panel.example.com A -> IP` (no CDN proxy).
- Strengths: most complete *product* (accounts/quota/subscription UX Iranians already know from
  Sanaei), dual-engine fallback in one subscription, IR discovery settings documented.
- Weaknesses: proprietary shell — for TirexNet-branded product you'd need own client/panel around
  the MIT/Apache engines, not a WhiteDNS rebrand. Panel young/beta, amd64-first (arm64 later).

## 6. Anti-censorship / national-intranet (اینترنت ملی) relevance
- All need: (a) client can reach *some* recursive resolver (ISP/in-country) that still recurses to
  the outside authoritative server, or direct UDP/TCP 53 to server; (b) delegated zone NS→VPS
  outside; (c) resolver not stripping long QNAME/TXT/EDNS. If intranet DNS is fully walled
  (only whitelisted domestic zones resolve), **none** of these work — DNS tunneling exploits
  "DNS must keep working", it cannot beat a resolver that refuses foreign delegation.
- Ranking for Iran-like conditions (evidence: Soar emulator + SlipNet/WhiteDNS IR features +
  third-party claims of Soar working on Irancell/MCI/home broadband — vendor claims, treat cautiously):
  1. **Soar** — multipath + IR resolver discovery + TCP/53 + AAAA fallback + fast connect; designed
     exactly for "everything but DNS censored". Risk: pre-release protocol churn.
  2. **CottenDNS** — best resolver-path management/FEC on lossy paths, many record types, but slow
     scan/connect and shared key; China-like (injection/rate-limit) it beat Soar in emulator.
  3. **DNSTT/NoizDNS/VayDNS via SlipNet** — proven/simple, single-path; NoizDNS/VayDNS help vs DPI
     fingerprinting of long base32 TXT. Slipstream fast when resolvers behave.
- Practical product shape (TirexNet): SlipGate or CottenRouter on VPS :53 routing subdomains to
  Soar (direct+SSH) + Cotten + DNSTT/VayDNS simultaneously; per-user auth/quota must be added
  (SSH backend or panel-style account layer) since Soar-direct and Cotten shared-key have none.
  Client: SlipNet (AGPL — modifications offered as service need source) or own client embedding
  Soar (Apache) + Cotten (MIT) engines. WhiteDNS app/panel cannot be rebranded.
- Speed reality: tens–hundreds KB/s per user typical; fine for messaging/web, not video-heavy use.
  Resolver rate-limits and QNAME-length filters are the main throughput ceilings.

## Sources (main)
- https://github.com/anonvector/slipgate · https://github.com/anonvector/SlipNet
- https://github.com/getlantern/soar (README/SPEC, benchmarks) · https://hiddify.com/core/features/protocols/soar/
- https://github.com/WhiteDNS/CottenDNS · https://github.com/TaJirax/cottenDNS
- https://github.com/WhiteDNS/WhiteDNS-Android · https://github.com/WhiteDNS/WhiteDNS-Desktop · https://github.com/WhiteDNS/Soar-Server
- SlipNet user guide (EN/FA) in repo docs/; PremierVPN Soar-in-SlipNet KB (vendor, Iran claims).
