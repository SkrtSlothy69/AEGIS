# AEGIS — defensive / OPSEC panel

AEGIS is the defensive companion to LANCUT. It audits this Linux host, shows
what it is exposing, watches for nearby network threats, and offers reversible
hardening actions. It is a single Python file and uses only the standard
library.

AEGIS does not invent detections. A missing tool, unavailable privilege, or
failed change is reported as such. Wi-Fi monitoring and hardening are intended
only for hardware and networks you own or are authorized to assess.

## Quick start

```bash
python3 aegis.py             # host audit and user-level monitors
sudo python3 aegis.py        # Wi-Fi monitor-mode defenses and hardening
python3 aegis.py --selftest  # deterministic checks + read-only live smoke test
python3 aegis.py --scan      # one non-interactive audit for a scheduler
python3 aegis.py --watch     # headless sentinel: re-audit + drift + correlate, alert on change
python3 aegis.py --watch=600 # same, custom interval in seconds (default 300)
```

The default work directory is `~/AEGIS`. Settings are stored in
`~/.config/aegis/settings.json`.

## What is in the panel

- **Audit:** MAC exposure, listeners, DNS, VPN/egress, Bluetooth, firewall,
  name broadcasts, kernel settings, IPv6 privacy, SSH, and credential-file
  permissions.
- **Monitor:** nearby tracker sweep, new LAN/USB devices, deauthentication,
  ARP/DHCP spoofing, failed logins, camera/microphone use, and OMNIVIEW.
- **Harden:** Bluetooth, MAC randomization, nftables, encrypted DNS, and noisy
  name-broadcast services.
- **Max defense:** LOCKDOWN and GO DARK, both backed by a persistent recovery
  record and reversed with **Restore**.
- **Wi-Fi defense:** evil-twin, WPS, deauthentication, probe-request, beacon
  flood, Karma/MANA, handshake-harvest, and clientless-PMKID-harvest checks.
  Each ends with a severity verdict and a link to the exact LANCUT attack it
  counters.

### Correlation and sentinel

These make AEGIS more than a set of independent checks:

- **Threat Center** is one timeline of every hostile event across all four
  domains — RF/WiFi, LAN, host/network, and physical — with per-domain counts
  and the confirmed attack-chain count. Every detector (including SSH
  brute-force, evil-maid USB inserts, recurring BLE stalkers, and C2/exfil
  connections) feeds this single feed, so the correlator and dossiers cover more
  than WiFi.
- **Kill-chain correlation** fuses the separate detections (deauth, EAPOL,
  Karma, ARP, DHCP) into incidents and recognizes whole attack playbooks — for
  example deauth followed by a handshake burst is a capture-to-crack attempt —
  clustered by shared attacker/BSSID/target even when per-frame MACs are
  spoofed, with a confidence verdict. It reasons only over events that were
  actually logged.
- **Attacker intelligence** profiles the adversary rather than the attack: a
  per-attacker dossier with identity (MAC/vendor, or a per-BSSID bucket for a
  MAC-rotating source), activity timeline, whether they singled you out, how many
  days they keep returning (targeted vs drive-by), the toolkit inferred from
  their behaviour, a threat score, the exact counter, and — when radiotap signal
  was captured — whether they are approaching, with a distance estimate. Public
  IPs are enriched offline with scope/country/ASN/org from a local MaxMind
  database if one is installed — never an online lookup that would leak the IP.
- **Baseline drift** records this host's normal fingerprint — listeners,
  critical-config hashes, persistence (units/autostart/cron), gateway MAC, LAN
  devices, and AEGIS's own script hash — then reports exactly what changed: a new
  listener, a tampered config, new persistence, a swapped gateway MAC (possible
  MITM), or a new device. A gateway-MAC change is fed back into the correlator.
- **Evidence bundle:** one key in the kill-chain view writes a timestamped
  incident report (text + JSON) with each incident's timeline, attribution, and
  the live posture at export time. The HTML audit report is a full forensic
  package too — it folds in correlated attack chains, attacker dossiers, and
  baseline-drift status alongside the posture findings.
- **Detection coverage (`rc`)** closes the loop with the offensive side. A
  companion tool (LANCUT) self-reports the actions it actually put on the air to
  a shared activity bus; `rc` reads that as ground truth and scores AEGIS's *own*
  detections against it — DETECTED / MISSED / no-detector with a coverage %, and
  a "close the gaps" list naming the exact detector and channel that would have
  caught each miss. The bus is explicitly self-reported ground truth and is never
  relabeled as an AEGIS detection; a MISS means no detector was listening then,
  not that detection is broken. It reasons only over real logged events on both
  sides.
- **Headless `--watch`** runs all of the above on an interval with no TUI,
  desktop-notifying only when posture gets worse, drift turns HIGH, or a new
  confirmed attack chain appears.

The full OPSEC audit runs its checks in parallel, shows per-check timing and a
delta against the previous run, and offers one-key application of the top fixes.
`?` help is searchable by keyword.

The symbols beside menu items are deliberate:

- `○` is read-only/passive reception.
- `◐` emits traffic, such as BLE or ARP discovery.
- `◆` changes machine state and asks before acting.

## Optional system tools

AEGIS degrades gracefully when a tool is missing. Useful packages include
`iproute2`, `iw`, `ethtool`, `bluez`, `nftables`, `tshark`, `aircrack-ng`,
`reaver` (for `wash`), `arp-scan`, `usbutils`, and `lsof`.

## Recovery guarantees

LOCKDOWN and GO DARK write `lockdown_state.json` into the work directory before
each state-changing step. Restore removes only the steps it successfully
reverted; if anything fails, the recovery record remains for another attempt.
A failed MAC change always attempts to bring the interface back up.

If the panel is interrupted, reopen it and choose **9 — Restore**. Do not delete
`lockdown_state.json` until Restore reports completion.

## Important limits

- A duplicate SSID or unusual frame burst is evidence to investigate, not proof
  of a specific attacker.
- BLE tracker classifications are signature-based and require physical
  verification by moving away and rescanning.
- AEGIS cannot read a router's private configuration; router hardening is an
  explicit checklist followed by live over-the-air verification.
- Monitor mode briefly disconnects the selected adapter. AEGIS restores its
  original interface mode when the check ends.
