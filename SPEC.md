# ServerCheck: SPEC

Single source of truth. Prompts P0-P5 refer to sections by number. If a prompt and this file disagree, this file wins; if something is unclear or impossible, stop and ask me instead of guessing.

## 1. Purpose

A one-shot diagnostic tool for a Linux server. The owner runs it on a server they may buy or already rent, ticks tests in a TUI, presses Run, and gets an HTML + JSON report and a verdict: BUY / ACCEPTABLE / SKIP.

It answers: (1) what is this server (hardware, NICs, IPs, usage); (2) which services (dev repos, Iran filtering, social, SMS/OTP, payment, email, AI, Iranian services, infra) are open / filtered / sanctioned from it; (3) is the hardware and network good enough; (4) is the server's IP reachable from inside Iran.

## 2. Hard rules

1. Everything runs from the server itself. No accounts, API keys, secrets or manual steps. The user only ticks tests in the TUI.
2. One-shot. No background monitoring, no long sampling. Every test is bounded and ends the moment it has its answer (early-exit rules below). Hardware tests are a snapshot of that moment. Only `net.throttle` may run long: 30 s hard limit, 3 GB hard cap.
3. Non-destructive. Never change system settings, install packages or kill processes. Allowed side effects: files in our own temp dir (size-capped, free-space checked), one temporary TCP listener (`iran.reach`), one throw-away docker network/container (`docker.runtime`). All of it is cleaned up on finish, cancel, Ctrl+C, SIGTERM and crash (`finally` + signal handlers).
4. Root. Some tests need root (`needs_root`). Warn at start (TUI banner + CLI line) listing exactly which tests need it. Without root they end as SKIPPED with reason "needs root". Never crash because of it.
5. Honest results. If unsure, status is UNKNOWN. Never guess FILTERED. Every result carries evidence (IP, HTTP code, error text, timings).
6. Disclose network side effects in the TUI next to the test: `info.ip` and `iran.reach` send this server's public IP to third-party services; availability tests contact the listed hosts.
7. No circumvention tooling (no proxy, tunnel, VPN code). Measurement only.
8. Stack. Python >= 3.10 (target: Ubuntu 22.04/24.04 x86_64, other Linux best effort). Stdlib first (asyncio, ssl, socket, hashlib). UI: Textual. Only pure-Python dependencies, pinned. No psutil or compiled wheels: read /proc and /sys directly. Do not depend on fio, sysbench or iperf. System binaries (ping, traceroute/tracepath, ip, nft/iptables, timedatectl, docker) are used only if present; otherwise the test is SKIPPED with a reason.
9. Code the owner can debug alone (they do not know Go or advanced Python): small modules (about 300 lines max), plain code, type hints, comments on non-obvious logic, no metaprogramming. One test = one function.
10. Language: TUI, CLI and log strings in English. HTML report and README in Persian (RTL); technical terms may stay English.
11. Ships as one file `dist/servercheck.pyz` (shiv or zipapp), run with `python3 servercheck.pyz`. The server may not reach PyPI, so everything is bundled.
12. Global watchdog: a run is aborted after 15 minutes total and still writes a partial report marked INCOMPLETE.

## 3. Core model

- Statuses: OK, SLOW, FILTERED, SANCTIONED, GEO_BLOCKED, UNSTABLE, UNKNOWN, SKIPPED, ERROR.
- Grade for measured metrics: GOOD, OK, POOR, BAD (from `thresholds.yaml`).
- `Result`: test_id, status, grade (optional), summary (one line), metrics (dict), evidence (list), duration, skipped_reason (optional).
- Test registry: each test is registered with id, group, title, description, needs_root, discloses (text or none), est_seconds, default_on, locked_on (for `info.*`), and `async run(ctx) -> list[Result]`. TUI, CLI `list-tests` and the report all read the registry, so adding a test means registering one function.
- `ctx` gives: `log(level, msg)`, `progress(fraction, note)`, a cancel event, config, tmpdir, `is_root`, and HTTP/DNS helpers.
- Isolation: an exception inside a test becomes an ERROR result (traceback in the log); other tests continue.
- Scheduling: groups run in the order info, avail, dns/time, net.latency/ports/ipv6/mtu/dnsbl, hw, net.speed, net.throttle, traceroute, fw/docker, iran.reach. `avail.*` uses bounded concurrency (16). `hw.*`, `net.speed` and `net.throttle` run alone, with nothing in parallel.
- Cancel stops within 2 s, cleans up, and still writes a partial report.

## 4. Test catalog

| id | what it does | bound | root |
|---|---|---|---|
| info.system | OS/distro, kernel, hostname, uptime, virtualization (systemd-detect-virt or DMI/hypervisor flag), load | 1 s | no |
| info.cpu | model, sockets/cores/threads, MHz, caches, flags (aes, avx2, sha_ni, vmx/svm), current usage % from one 1 s /proc/stat sample | 1 s | no |
| info.memory | total/used/free/available/cache, swap total/used | instant | no |
| info.disks | each device/mount: size, used, free, %, fs type, SSD/HDD, NVMe/virtio, inode use | instant | no |
| info.network | each NIC: state, MAC, IPv4/IPv6, MTU, speed, driver, rx/tx counters; default route; resolvers from /etc/resolv.conf | instant | no |
| info.ip | public IPv4/IPv6, reverse DNS (PTR), country/ASN/org. Try several lookup services in order, stop at first answer, 5 s each. Verify each works without a key. | 15 s | no |
| avail.<set> | one test per YAML set in `lists/` (see 5.1) | per set | no |
| hw.cpu | single-thread and all-thread hashlib SHA-256 throughput, 4 s each; steal% and iowait from /proc/stat during the multi run; scaling efficiency = multi / (single x threads) | 9 s | no |
| hw.memory | memory copy bandwidth, 256 MB buffer | 2 s | no |
| hw.disk | seq write, seq read (defeat page cache with posix_fadvise DONTNEED or O_DIRECT; label the result "cached" if impossible), 4K random read and write IOPS + latency (QD1, 4 s each), fsync latency (300 x 4K write + fsync; p50/p95/p99). File size min(512 MB, 10% of free space); skip if under 200 MB free. Default dir `/var/tmp` (never assume /tmp: it may be tmpfs = RAM). Warn if the target fs is tmpfs or overlay. `--disk-path` overrides. | 25 s | no |
| net.latency | TCP connect RTT, 20 samples per host, `lists/latency.yaml` (at least 4 international and 4 Iranian hosts); median, p95, jitter, loss | 30 s | no |
| net.speed | download from `lists/speed.yaml` sources, each at most 5 s or 25 MB; Mbps per source; best domestic and best international. Empty domestic list = skip that half with a note. | 40 s | no |
| net.ports | outbound connect to 22, 25, 465, 587, 80, 443 via a port-probe host (YAML, with fallbacks) | 6 s | no |
| net.ipv6 | IPv6 connectivity + latency | 6 s | no |
| net.mtu | interface MTU + path MTU with `ping -M do` if present | 10 s | no |
| net.dnsbl | public IPv4 against DNSBL zones (YAML). Answers that mean "query refused / open resolver" (e.g. Spamhaus 127.255.255.x) are UNKNOWN, never "listed". | 10 s | no |
| dns.quality | resolvers: system, 1.1.1.1, 8.8.8.8, 9.9.9.9 + YAML extras. Per resolver 10 queries: latency, success. Integrity: a nonexistent name must stay NXDOMAIN; fixed-answer names (one.one.one.one -> 1.1.1.1/1.0.0.1, dns.google -> 8.8.8.8/8.8.4.4) must match. Compare system resolver vs DoH. Report if UDP/53 to public resolvers is blocked. | 20 s | no |
| time.sync | NTP (UDP 123) to pool.ntp.org, time.cloudflare.com, time.google.com: offset + RTT. Fallback: HTTP Date header of 3 HTTPS hosts (label as +-1 s precision). Also local sync state via timedatectl/chronyc if present. | 10 s | no |
| net.traceroute | system `traceroute`/`tracepath` if present, else pure-Python probes (ICMP receive needs root; otherwise SKIPPED). 2 international + 2 Iranian targets (YAML). Max 20 hops, 1 s per hop, stop as soon as the target answers. Report hop count, latency jumps, where timeouts begin. | 40 s | partly |
| fw.prereq | ip_forward, br_netfilter, iptables backend (legacy vs nft) and mismatch, FORWARD policy, Docker chains present, ufw/firewalld active, conntrack size. Output: ready / not ready for Docker, with reasons. | 3 s | yes |
| docker.registry | Pull simulation WITHOUT Docker, for Docker Hub, ghcr.io, quay.io: anonymous token, manifest of a small public image (linux/amd64), download the first at most 1 MB of one layer blob with Range, speed. Images in YAML. Catch CDN-host failures (blobs come from a different host than the registry). | 20 s | no |
| docker.runtime | Only if the docker CLI exists and the daemon is reachable, else SKIPPED "Docker not installed". Pull a tiny image, create a throw-away bridge network, run a container testing DNS, outbound HTTP and reaching its gateway, then remove everything we created (the image only if we pulled it). | 60 s | usually |
| iran.reach | see 5.2 | 45 s | maybe |
| net.throttle | see 5.3 | 30 s | no |
 
## 5. Detailed rules
 
### 5.1 Availability detection (`avail.*`)
 
Entry YAML fields: `name`, `url`, `domestic` (bool, Iranian service), `critical` (bool), `expected_codes` (optional), `download_url` (optional), `verified` (bool). Set YAML: `title`, scoring per profile (section 6), `entries`.
 
Stages per entry: DNS (system resolver, compared with DoH when DoH is reachable) -> TCP connect -> TLS handshake -> HTTP request (small GET/HEAD) -> bounded download (only if `download_url`, at most 2 MB).
 
Reachable = ANY genuine HTTP response from the real service, including 401/403/404. `expected_codes` is optional and only confirms service identity (e.g. Docker registry `/v2/` answers 401 with a www-authenticate header).
 
Classification:
- DNS answer in a private/bogon range (e.g. 10.10.34.0/24) or redirect to a block page -> FILTERED.
- DNS timeout/NXDOMAIN while DoH resolves it -> FILTERED (DNS tampering).
- TCP timeout/reset, or TLS handshake reset that depends on SNI (works by IP, fails with name) -> FILTERED; say which stage in the evidence; use wording "likely" when there is only one signal.
- HTTP 451, or a block body matching sanction/region patterns (patterns in YAML) -> SANCTIONED.
- Entry has `domestic: true`, server country is not IR, and the service refuses/drops only us (TCP or HTTP rejection while DNS works) -> GEO_BLOCKED, evidence "likely".
- 5xx -> UNKNOWN (service-side), evidence shown.
- Total time above the entry's slow limit (default 3 s) -> SLOW.
 
Attempts and early exit: attempt 1 OK -> done (OK or SLOW), no more attempts. Otherwise two more attempts; same failure three times -> that status; mixed -> UNSTABLE. Timeouts: connect 5 s, total 10 s per attempt.
 
Per set summary: counts of open / filtered / sanctioned / geo / unknown / unstable.
 
The `iran-filtering` set is diagnostic: compare control sites (google.com, cloudflare.com, wikipedia.org), typically filtered sites, and Iranian sites. Summary: International = connected / limited / cut; Domestic = connected / cut; plus the type of failure (DNS / TCP / TLS-SNI / HTTP).
 
### 5.2 `iran.reach` (is this server's IP reachable from inside Iran)
 
Uses the free public API of check-host.net, no account. Read https://check-host.net/about/api if you can reach it and follow it; if you cannot, implement from this outline and say so in a code comment.
 
1. Choose Iranian nodes: ids starting with `ir` from the node list (`/nodes/hosts`); fallback list ir1, ir3, ir4, ir5, ir6. Choose 2 control nodes outside Iran (for example Germany or Netherlands).
2. Open a temporary listener only if nothing already answers on the port: TCP 80 (replies 200 "ok") and TCP 443 (accepts connections). Without root (cannot bind below 1024), use 8080/8443 and say that 80/443 were not tested. If a real service already listens, test it as is and do not bind. The listener is closed in `finally`, on cancel and on signals, with a hard 60 s lifetime.
3. Request `check-ping`, `check-tcp` (443 and 80) and `check-http` (port 80) for this server's public IP with `Accept: application/json`, passing the chosen nodes. Poll `check-result/<id>` every 3 s, 30 s maximum, one request per check type, send a User-Agent naming the tool, no retry storms.
4. Interpret: reachable from Iran nodes and from control = OK. Control OK but Iran nodes fail = "IP/port likely blocked from Iran" (FILTERED, evidence per node). Both fail = inbound blocked by this server's firewall or provider, not Iran-specific (UNKNOWN + explanation). If the server itself is in Iran (info.ip country IR), report it as a domestic reachability test.
5. Always state in the result: node cities, that nodes are public probes (probably datacenter networks, not mobile operators), and that this is an indication and not proof. If check-host.net is unreachable or rate-limits, the result is UNKNOWN with the reason.
 
### 5.3 `net.throttle`
 
Detects speed that collapses after a burst. Pre-probe each source in `lists/speed.yaml` for 3 s and pick the best two. Then download with 4 parallel streams, for at most 30 s or 3 GB total, whichever comes first. Sample Mbps every second. Compute: first-5 s average, last-10 s average, min, max, coefficient of variation, ratio = last10 / first5. Grade by thresholds. If the 3 GB cap ends the test early, report "fast line, no throttling seen in the window" and the average. Save the per-second series in the result metrics (the report draws a chart from it). The window is short on purpose; say in the result that long-term credit exhaustion (minutes) cannot be detected by this test.
 
## 6. Profiles, scoring, thresholds
 
Profiles select tests and decide which sets affect the score. Only scored sets count toward the verdict; the rest are reported only.
 
| profile | tests | scored sets |
|---|---|---|
| developer | all | packages, os, containers, code-tools |
| online-shop (default) | all | packages, os, containers, code-tools, payment, sms-otp, iran-services, email, ai |
| filtering-only | info, avail.*, dns.quality | none (no verdict, summary only) |
| all | all | all with `critical` flags |
 
Social and messaging sets are never scored.
 
Default thresholds (all in `thresholds.yaml` with comments; these are rough starting values the owner will tune):
- steal%: GOOD < 2, POOR 2-10, BAD > 10. Scaling efficiency: GOOD >= 0.8, POOR 0.5-0.8, BAD < 0.5. Single-thread SHA-256: GOOD >= 300 MB/s, OK 150-300, POOR < 150 (never BAD).
- memory copy: GOOD >= 4 GB/s, OK 2-4, POOR < 2.
- disk fsync p99: GOOD < 10 ms, OK 10-20, POOR 20-30, BAD > 30. Seq write: GOOD >= 200 MB/s, OK 100-200, POOR 50-100, BAD < 50. 4K random read QD1: GOOD >= 5000 IOPS, OK 2000-5000, POOR 500-2000, BAD < 500.
- packet loss: GOOD < 1%, POOR 1-3%, BAD > 3%. Jitter: GOOD < 10 ms, POOR > 30 ms. Best international speed: GOOD >= 200 Mbps, OK 50-200, POOR 10-50, BAD < 10.
- throttle ratio: GOOD >= 0.8, POOR 0.6-0.8, BAD < 0.6.
- NTP offset: GOOD < 100 ms, OK < 500 ms, POOR < 1 s, BAD >= 1 s.
- DNS: success below 90% = POOR; any tampering = BAD.
 
Scoring: start at 100. Scored test with grade POOR -5, BAD -15. Scored entry that is FILTERED/SANCTIONED/GEO_BLOCKED/UNKNOWN: -10 if `critical`, else -2. Floor at 0.
Verdict: SKIP if any critical failure (critical entry unreachable, outbound 443 blocked, DNS broken or tampered, fsync BAD, steal BAD, severe throttling, IP blocked from Iran on profile online-shop) or score < 50. ACCEPTABLE if score 50-84, or any POOR on a critical item. BUY otherwise (score >= 85).
Confidence: share of critical tests that actually ran (not SKIPPED/UNKNOWN/ERROR): >= 90% high, 60-90% medium, below 60% low. Always list what is missing. Every verdict comes with a reasons list ordered by severity, each linking to its test id.
 
## 7. Report
 
One self-contained HTML file plus JSON, in `./servercheck-reports/<YYYYmmdd-HHMMSS>/` (`report.html`, `report.json`, `run.log`), or `--out DIR`.
 
HTML: Persian, RTL (`lang="fa" dir="rtl"`), no external requests at all (no CDN, no web fonts, no remote images). Font stack: Vazirmatn, Vazir, Tahoma, Segoe UI, system-ui. Latin digits for measurements. CSS variables, light/dark (prefers-color-scheme + a toggle), responsive, print stylesheet, status shown with icon + text (not color alone). File under 1.5 MB. Sections, in order:
1. Header: verdict badge (Persian: بخر / قابل قبول / نخر), score ring (inline SVG), confidence, date (Gregorian + Jalali), duration, tool version.
2. Reasons: ordered by severity, linking to sections.
3. Server overview cards: OS/virtualization/uptime; CPU with usage bar; RAM and swap bars; each disk with usage bar; NIC table with IPs/MAC/MTU/speed; public IP card (IP, country, ASN, PTR).
4. Availability: one card per set with counts and a chip grid; each entry expands (`<details>`) to its evidence. `iran-filtering` summary banner on top.
5. Reachability from Iran (`iran.reach`): table of node cities and control nodes.
6. Hardware and network metrics: tiles colored by grade with small inline-SVG bars; throttle line chart with first-5 s / last-10 s marks; traceroute hop table; DNS table; NTP offset; firewall/Docker checklist.
7. Skipped / unknown / error tests with reasons.
8. Notes and limits (filter detection is not 100%; results are for this moment and network only; thresholds are tunable).
 
JSON: `schema_version`, tool version, run metadata, system info, results[], verdict. `--redact` masks the last two octets of IPs, MAC addresses and hostname in HTML, JSON and log. `compare a.json b.json` prints a side-by-side terminal table (verdict, score, key metrics with better/worse markers, availability differences per set) and writes `compare.html`.
 
## 8. TUI (Textual)
 
- Layout: header (name, hostname, root yes/no); left pane = tree grouped by area with a checkbox per test and tri-state per group; right pane = tabs Details / Log / Results; bottom = overall progress bar with %, plus one bar with % per group; footer = key hints.
- `info.*` are locked on. A lock icon marks tests that need root; a globe icon marks tests that send this server's IP out; both explained in Details. If not root, a banner lists the tests that will be skipped.
- Buttons: Run selected, Cancel, Select all, Clear, Profile (cycle), Open report path. Keys: space toggle, a all, n none, p profile, r run, c cancel, l log, q quit, ? help. Mouse and keyboard both work. Run is disabled while running.
- During a run each test row shows: queued, spinner, % and elapsed time, then a final status icon. The Log tab streams timestamped lines prefixed with the test id; lines are also written to run.log.
- After a run: verdict panel, path to the report, results table (id, status, summary).
- Works at 80x24 (collapse to tabs). No TTY or `--no-tui` = plain-text mode with the same registry. Ctrl+C cancels cleanly; a second Ctrl+C exits.
 
## 9. CLI
 
```
servercheck                         # TUI
servercheck run --profile online-shop --sets a,b --tests id,id --no-tui --out DIR --disk-path DIR --redact --debug
servercheck list-tests
servercheck compare a.json b.json
servercheck verify-lists            # developer command: sets verified:true from live results, never downgrades
```
 
## 10. Quality bar
 
- pytest, offline, with mocked network: classification rules, early exit, scoring/verdict, thresholds, registry, cancellation cleanup, YAML loading, redaction, report rendering (HTML contains no `http://` or `https://` in `src`/`href` except plain text), Textual Pilot (headless) for the TUI.
- Each prompt P0-P5 ends with: a summary (15 lines at most), the exact commands to try, known limitations, then wait for my confirmation.
- Do not re-print files you wrote. Read only what you need.
 
### Acceptance checklist (used by P5)
1. Non-root run: banner, root tests SKIPPED with reason, no crash.
2. No internet: every network test ends inside its bound with a clear status; the report is still written.
3. No Docker: `docker.runtime` SKIPPED, `docker.registry` works.
4. 80x24 terminal: TUI usable.
5. Cancel mid-run, Ctrl+C and SIGTERM: temp files removed, listener closed, partial report written.
6. Default full run: normal case under about 6 minutes; worst case (everything times out) under 12 minutes; watchdog at 15.
7. Report opens offline with zero network requests.
8. `dist/servercheck.pyz` runs on a clean Ubuntu 22.04 and 24.04 container with only python3 and no pip/internet for dependencies.
9. `--redact` masks IPs, MACs and hostname everywhere.
10. `compare` works on two real JSON files.
11. All pytest green offline.
12. The disk test leaves no files, refuses under 200 MB free, and warns on tmpfs/overlay.
13. With `--debug`, a log of every path written shows nothing outside the temp dir and the output dir.
 

