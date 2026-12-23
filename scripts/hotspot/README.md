# Backup Wi-Fi hotspot

For a Pi that reaches its users over Wi-Fi. When the normal Wi-Fi network is
gone for a minute (router down, power cut, AP reboot), the Pi starts its own
WPA2 hotspot so phones and laptops can still reach kerchunk. When the normal
network is back, the Pi rejoins it.

Needs NetworkManager (Raspberry Pi OS Bookworm or later) and one Wi-Fi
interface. The hotspot gives out addresses itself; the Pi is `10.42.0.1`. It
does not route to the internet.

## Install

```bash
sudo ./kerchunk-hotspot-setup.sh 'a long password' temp-repeater
```

The second argument is the SSID (default: the hostname). Settings are in
`/etc/default/kerchunk-hotspot`. Watch it with `journalctl -u kerchunk-hotspot -f`.

kerchunk must listen on every interface for the web dashboard to answer on
the hotspot: `[web] bind = 0.0.0.0`. If `admin_acl` is set, add
`10.42.0.0/24` to it.

## How it switches

- Normal Wi-Fi not connected for `DOWN_SECS` (60): hotspot on.
- On the hotspot, every `RECHECK_SECS` (300):
  - nobody connected: drop the hotspot for up to `TRY_SECS` (45) and try to
    rejoin a saved network; if that fails the hotspot comes back.
  - someone connected: scan only, and rejoin if a saved network is seen
    (set `SWITCH_WITH_CLIENTS=0` to wait until the hotspot is empty).

A single Wi-Fi chip can't scan well while it is an access point, so the
"nobody connected" try is what normally brings the Pi back.

## Test it

```bash
sudo kerchunk-hotspot-test 10      # hotspot on for 10 minutes (1-120)
kerchunk-hotspot-test status       # what the Wi-Fi is doing, devices joined
sudo kerchunk-hotspot-test off     # end early
```

Within about 10 seconds the Pi leaves the normal Wi-Fi (an SSH session over it
drops) and starts the hotspot. Join it and open `https://10.42.0.1:8080/admin/`
or `ssh <user>@10.42.0.1`. When the time is up the Pi rejoins the normal Wi-Fi
by itself; a reboot also ends the test (the end time is kept in /run).

## Remove

```bash
sudo ./kerchunk-hotspot-setup.sh --remove
```
