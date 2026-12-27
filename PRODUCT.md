# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

The owner of a Keenetic router who runs AmneziaWG / Cloudflare WARP tunnels on it. Technically capable (installs Entware packages, edits configs), but uses the panel as a utility: opens it occasionally from a desktop computer on the home network, checks whether the tunnels are alive, fixes or adds one, and closes it.

## Product Purpose

awg-lite is a minimal tunnel manager that runs on the router itself (Entware, aarch64). It accepts and brings up AmneziaWG tunnels from `.conf` files or `vpn://` links, generates and connects WARP tunnels on its own, monitors every active tunnel, and automatically replaces degraded WARP connections. Success: the owner sees at a glance that every tunnel works, and never needs SSH to repair or add one.

## Positioning

Runs on the router with no external services, and self-heals WARP: it rotates the local UDP port, scans Cloudflare endpoints with real handshakes plus a held ping, rotates obfuscation profiles, and re-registers if needed. It deliberately does no routing; traffic is steered into the tunnels by other means.

## Operating Context

- Opened in a desktop browser on the LAN at `http://<router>:2223`, without a password. Visits are occasional and short.
- The page polls every 3 seconds. It shows tunnel cards (status, endpoint, handshake age, RTT/loss sparkline, traffic counters), active background jobs (WARP creation and scanning), and an event log.
- Dialogs: import, create WARP, per-tunnel settings (profile, endpoint, parameter mixing), and global monitoring/scanner settings.
- Interface language: Russian.

## Capabilities and Constraints

- A single embedded HTML file (vanilla JS, no build step, no external network requests: no web fonts, no CDNs), served by a Go binary of about 7.6 MB on a router with about 500 MB RAM.
- AWG versions 1.0, 1.5, 2.0, 3.0 and 3.1, including mixing their parameters. IPv4 only. Any number of tunnels.
- Tunnel states: starting (запускается), connecting (подключается: nothing has answered yet), up (работает), unchecked (не проверяется: it answered once, monitoring is off), degraded (деградация), healing (лечение), down (выключен), error (ошибка).
- The API requires the header `X-Awg-Lite: 1`.

## Product Principles

1. Tunnel status first: whether each tunnel works must be readable before anything else.
2. Minimal and local: nothing that needs the internet or extra weight on the router.
3. Repair without SSH: every fix the monitor can make, the owner can also trigger by hand.
4. Honest state: show what the monitor actually measured, never an optimistic summary.
