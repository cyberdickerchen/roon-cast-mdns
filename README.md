# roon-cast-mdns

Stops Roon from creating a new zone each time a Google Cast group moves to another speaker.

## The problem

You play to a speaker group (Google Home or Nest) from Roon, and every so often the group turns up as a new zone. Its
settings and queue are gone, or the same group is listed twice.

A Cast group is hosted by one of its speakers and announces itself on the network as
`Google-Cast-Group-<id>`. When that speaker restarts, another one takes over. If the old name still seems to be in use,
the new host calls itself `Google-Cast-Group-<id>-1`. Roon seems to identify Cast devices by this name, so to
Roon it is a different device.

## The fix

This service removes the `-1` (or `-2`, …) from the announcements before Roon sees them, so Roon always finds the same
name. It doesn't change Roon or the speakers, and nothing is sent to the network. It rests on how Roon behaves today; a
Roon update could change that.

When a speaker gives up one of the names while the group is still there under another or on another speaker, Roon must
not hear "this group is gone". That message then goes through under a name Roon doesn't know.

It is careful about what it touches. Only names of Cast groups are changed, and only if two independent parsers agree on
the result. Everything else passes unchanged, and so does everything while the service is stopped. If the service hangs,
mDNS to this machine is lost until systemd restarts it, after about half a minute. If someone on your network floods it
with crafted packets, it lets some pass unchanged rather than fall behind.

One thing it can't hide: while two speakers announce the group at the same time, Roon may switch between their addresses.

## Requirements

- Roon Server on Linux, with this service **on the same machine**. It can't help a Nucleus, ROCK, Windows or macOS
  server, and Roon in Docker only with host networking.
- systemd and nftables. Built and tested on Debian 13; other distributions are untested.

Other programs on the machine that look for Cast devices, such as Home Assistant, see the changed names too. Home
Assistant has had no trouble with that here.

## Installation

```sh
sudo apt install git nftables python3-dnslib python3-netfilterqueue python3-zeroconf
sudo git clone https://github.com/cyberdickerchen/roon-cast-mdns.git /opt/roon-cast-mdns
cd /opt/roon-cast-mdns
```

**Check first that this is your problem.** This only listens. Use the name of your network interface, which
`ip -br addr` shows, and stop it with Ctrl+C:

```sh
sudo python3 cast_mdns_fix.py --mode log --iface eth0
```

`name_seen` lines show the names in use, and `would_rewrite` lines what the service would change. Restarting the speaker
that hosts the group can trigger it. If only names without `-1` or similar show up over a few days, this is not your
problem.

Then install it:

```sh
sudo cp roon-cast-mdns.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now roon-cast-mdns
```

**Restart Roon Server once, right afterwards.** It still remembers the old name, and would otherwise list the group
twice. If it knew the group under the `-1` name, you have to set that zone up one last time.

`rewrite` lines in the log show it at work. The same line is repeated at most every 5 minutes, and `seen=` counts the
packets in between:

```sh
sudo tail -f /var/log/roon-cast-mdns/events.log
```

To run the service without changing any packets, put `MODE=passthrough` in `/etc/default/roon-cast-mdns` and restart it.
The log then has `would_rewrite` lines. Remove the setting and restart it again to turn the fix on.

The service adds its own nftables table and puts it back within 30 seconds if something removes it, such as reloading
your firewall.

If a packet can't be handled, a copy goes to `packets.log`
next to the log. Both contain names and addresses from your network, so look through them before you share them. Together
they stay below about 20 MB.

## Update

```sh
cd /opt/roon-cast-mdns
sudo git pull
sudo cp roon-cast-mdns.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl restart roon-cast-mdns
```

## Removal

```sh
cd /
sudo systemctl disable --now roon-cast-mdns
sudo rm -rf /etc/systemd/system/roon-cast-mdns.service /etc/default/roon-cast-mdns \
    /opt/roon-cast-mdns /var/log/roon-cast-mdns
sudo systemctl daemon-reload
```

Then restart Roon Server. The packages from `apt` stay installed.

## Tests

```sh
python3 tests/test_unit.py
python3 cast_mdns_fix.py --selftest tests/packets.jsonl
sudo python3 tests/test_netns.py tests/packets.jsonl rewrite      # also: passthrough, bypass
```

The last one sends the packets through the real queue inside temporary network namespaces and needs the `ip`
command (package `iproute2`). The packets are made up by
`tests/make_packets.py`, together with what should come out.

## Licence

MIT. Not affiliated with Roon Labs or Google.
