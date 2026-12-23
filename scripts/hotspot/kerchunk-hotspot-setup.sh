#!/bin/bash
# Set up the backup Wi-Fi hotspot for a kerchunk Pi.
#
#   sudo ./kerchunk-hotspot-setup.sh 'hotspot password' [ssid]
#
# Creates a NetworkManager hotspot profile (Pi at 10.42.0.1, not started
# automatically), installs kerchunk-hotspot-watchdog and its systemd service,
# and starts the watchdog. Run it again to change the password or SSID.
# Undo with: sudo ./kerchunk-hotspot-setup.sh --remove
set -e

CON=kerchunk-hotspot
IFACE=wlan0
HERE=$(cd "$(dirname "$0")" && pwd)

[ "$(id -u)" -eq 0 ] || { echo "run with sudo"; exit 1; }

if [ "${1:-}" = "--remove" ]; then
    systemctl disable --now kerchunk-hotspot.service 2>/dev/null || true
    nmcli connection delete "$CON" 2>/dev/null || true
    rm -f /etc/systemd/system/kerchunk-hotspot.service \
          /usr/local/sbin/kerchunk-hotspot-watchdog \
          /usr/local/sbin/kerchunk-hotspot-test
    systemctl daemon-reload
    echo "hotspot removed (kept /etc/default/kerchunk-hotspot)"
    exit 0
fi

PSK=${1:-}
SSID=${2:-$(hostname)}
if [ ${#PSK} -lt 8 ] || [ ${#PSK} -gt 63 ]; then
    echo "usage: sudo $0 'password (8-63 chars)' [ssid]"; exit 1
fi

if ! systemctl is-active --quiet NetworkManager; then
    echo "NetworkManager is not running. This needs Raspberry Pi OS Bookworm"
    echo "or later (or NetworkManager enabled with sudo raspi-config,"
    echo "Advanced Options > Network Config)."
    exit 1
fi

if command -v iw >/dev/null && iw reg get 2>/dev/null | grep -q 'country 00'; then
    echo "WARNING: Wi-Fi country is not set. Set it with:"
    echo "  sudo raspi-config nonint do_wifi_country US"
fi

nmcli connection delete "$CON" >/dev/null 2>&1 || true
nmcli connection add type wifi ifname "$IFACE" con-name "$CON" \
    autoconnect no ssid "$SSID" \
    802-11-wireless.mode ap 802-11-wireless.band bg 802-11-wireless.channel 6 \
    wifi-sec.key-mgmt wpa-psk wifi-sec.proto rsn \
    wifi-sec.pairwise ccmp wifi-sec.group ccmp wifi-sec.psk "$PSK" \
    ipv4.method shared ipv4.addresses 10.42.0.1/24 \
    ipv6.method disabled >/dev/null
echo "hotspot profile '$CON' created: SSID '$SSID', Pi at 10.42.0.1"

install -m 755 "$HERE/kerchunk-hotspot-watchdog" "$HERE/kerchunk-hotspot-test" /usr/local/sbin/
install -m 644 "$HERE/kerchunk-hotspot.service" /etc/systemd/system/
[ -e /etc/default/kerchunk-hotspot ] ||
    install -m 644 "$HERE/kerchunk-hotspot.default" /etc/default/kerchunk-hotspot
systemctl daemon-reload
systemctl enable kerchunk-hotspot.service >/dev/null
systemctl restart kerchunk-hotspot.service
echo "watchdog running: journalctl -u kerchunk-hotspot -f"
echo "try it: sudo kerchunk-hotspot-test 10"
