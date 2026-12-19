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
  flood, Karma/MANA, and handshake-harvest checks.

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
