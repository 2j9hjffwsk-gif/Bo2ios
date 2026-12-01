# Private servers, relays and verification

This page covers joining and hosting LAN-mode matches, the Mac relay, the USB fallback, the offline match verifiers and the optional installation service. For installing and playing, see [INSTALL.md](INSTALL.md).

## Join a private server

Package the app with `--lan-root "$LAN_BUILD"`. Under each of `mps/` and `zms/`, provide the LAN-capable mode framework and its `pluto_pe_sections.bin`. In the launcher choose **Join Private Server**, pick the mode and enter the server's IPv4 address, port and 64-character pairing key printed by the host command. The launcher authenticates the server's nonce-bound challenge response, protocol, session mode and active-match flag before it starts the game. Choose your team and class in the game's own menus.

## Host a private match

On Windows, supply a private installation directory containing `Plutonium/bin/plutonium-bootstrapper-win32.exe`, the r5369 runtime and storage files, and your licensed installation under `game/`. These commands each start a dedicated process plus its authenticated gateway, then print the PID and a fresh pairing key. Supply the Windows host's LAN IPv4 address in `$env:SERVER_LAN_IP` and leave the command running while playing.

```powershell
py -3 lan/serve_private.py aftermath $env:SERVER_LAN_IP --root $env:PRIVATE_INSTALL
py -3 lan/serve_private.py tranzit $env:SERVER_LAN_IP --root $env:PRIVATE_INSTALL
```

Aftermath uses UDP port 24985 and TranZit uses UDP port 24988. Permit incoming traffic on the selected ports from the players' local network. In **Join Private Server**, choose the matching mode and enter the Windows host's LAN address, port and printed pairing key. Each server writes its log inside the private installation directory. The game server itself binds to loopback; the gateway derives a separate nonce-bound session for each Join and rejects modified or replayed datagrams before forwarding them.

### Optional relay through a Mac

Use this setup when the Windows game host is on a different network and the iPhone shares Wi-Fi with a Mac. The Mac and Windows host must be connected to the same Tailscale network. The iPhone only needs access to the Mac's Wi-Fi address.

1. On Windows, start each required dedicated server bound to loopback, substituting `127.0.0.1` for `$env:SERVER_LAN_IP` in the commands above.
2. On the Mac, start the gateway with its Wi-Fi interface address and subnet prefix, its Tailscale IPv4 address, and the Windows host's Tailscale IPv4 address. Permit UDP 24985 and 24988 from the Wi-Fi subnet and TCP 29489 from the Windows host over Tailscale.

   ```sh
   python3 lan/lan_tunnel.py gateway "$MAC_WIFI_CIDR" "$MAC_TAILNET_IP" "$WINDOWS_TAILNET_IP"
   ```

3. On Windows, run the forwarder and leave both bridge processes running while playing.

   ```powershell
   py -3 lan/lan_tunnel.py forward $env:MAC_TAILNET_IP
   ```

4. Join the Mac's Wi-Fi IPv4 address with the selected game port and the Windows host command's pairing key on the phone. The gateway accepts traffic from its configured Wi-Fi subnet and accepts a tunnel from the specified Windows peer. The forwarder sends the end-to-end authenticated datagrams to the loopback gateway on Windows.

The gateway permits eight concurrent relay channels and four new channels per second from one LAN address. New channels must receive a game-server response within ten seconds; responsive channels retain the normal 90-second idle timeout. When unanswered channels consume the admission pool, the oldest is replaced so another LAN client can try to join.

### USB fallback for a Mac-connected iPhone

When packaging the app, pass `--private-server "$GATEWAY_IP"` (with `ios/setup.sh`, set `SERVER_IP="$GATEWAY_IP"`). Choose the private LAN IPv4 address that the Mac can use to reach the game server. In the separate Mac relay setup above, use the Mac gateway's Wi-Fi address and keep both relay processes running.

Plug one trusted iPhone into the Mac. In Finder, select the phone and click its serial number to reveal and copy its UDID. Start the USB helper with that stable identifier and the same server address.

```sh
python3 lan/usb_join_fallback.py "$GATEWAY_IP" --device "$IPHONE_UDID"
```

In **Join Private Server**, use the configured address, the selected mode's standard port and the pairing key printed by the Windows host command. The phone first sends an authenticated UDP query. If it times out, the phone opens a loopback control port and the helper uses the Mac's system usbmuxd service to forward that opaque query. After an authenticated compatible reply, it forwards authenticated game datagrams over the cable. The helper never receives the pairing or session key, and the launcher displays the selected transport while the match loads.

The helper accepts control and game streams only from that UDID. The phone creates a fresh 256-bit token for each verified control request, and every game connection must present the same token. If the cable or stream drops during a match, the helper keeps the verified session for two minutes and lets the same phone reconnect on the same gateway socket; seeing a different USB device ends the session. The launcher sends the join command 65 seconds after the mode starts and repeats it up to twice if the client state has not changed; pass `-BO2ConnectDelay <seconds>` or `-BO2MenuKeyDelay <seconds>` as launch arguments to adjust the waits. The reconnect and retry paths have not yet been exercised on a device.

On the tested iPhone, the direct Wi-Fi query timed out. The USB path returned the compatibility reply, established the game connection and loaded the map. The private server recorded the client joining.

## Verify an instrumented two-player run

The offline verifiers read an existing `match.log`, `ios.jsonl.gz` and `windows.jsonl` in a private run directory. They require the staged event and snapshot records produced by the game test instrumentation. Ordinary server logs alone do not contain those records.

Run `python3 lan/verify_pair.py "$PRIVATE_RUN"` for Aftermath or `python3 lan/verify_tranzit.py "$PRIVATE_RUN"` for Zombies. The Aftermath verifier checks observed movement, damage, kills and armed respawns. The Zombies verifier checks observed movement, zombie kills and reciprocal revives. Results print to the terminal.

## Optional installation service

Stage only game files in a private directory named `steam-library`, next to the ownership receipt. Run the following commands to index the files and start the owner-restricted service.

```sh
python3 ios/index_library.py "$PRIVATE/steam-library" "$PRIVATE/steam-index.json"
python3 -c 'import secrets; print(secrets.token_urlsafe(32))' > "$PRIVATE/library-token"
chmod 600 "$PRIVATE/library-token"
python3 ios/steam_install_server.py "$PRIVATE" "$TAILNET_HTTPS_ORIGIN" \
    --pairing-token-file "$PRIVATE/library-token" --port 8080
```

Expose the loopback service through the supplied tailnet HTTPS origin and pass the same origin and pairing token to the packager with `LIBRARY_ORIGIN="$TAILNET_HTTPS_ORIGIN" LIBRARY_TOKEN="$PRIVATE/library-token"`. The service requires the paired app credential before allocating Steam login state, then validates Steam OpenID sign-in against the account in the private receipt. The phone verifies each downloaded file against the supplied manifest.

The Metal library compiler takes separately provided shader source files. The archive assembler takes a locally signed application shell and a private game ZIP, then verifies each file against the app's resource seal. Each tool accepts `--help`.

The Git allowlist covers only the source files and this README. Keep account receipts, signing material, server addresses, private libraries, compiled frameworks, archives and device reports outside the repository.
