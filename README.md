# ViFi

A Windows 10/11 hotspot whose internet can **only** come through your VPN or proxy.
Devices that join the hotspot never get your normal connection, not even for a single packet.

Open source (MIT) · Rust · single small executable · portable and installed editions.

> **Status: first release, written without access to a Windows machine.**
> The safety logic is covered by automated tests and the Windows code type-checks against the
> real Windows API, but it has not yet been run on real hardware. Please read
> [Verify it yourself](#verify-it-yourself) before trusting it with anything important, and
> open an issue with what you find.

## How it protects you

1. **Fail-closed kill switch.** Before the hotspot starts, ViFi installs Windows Filtering Platform
   rules that block everything forwarded for hotspot devices. It then allows traffic *only* between the
   hotspot and the VPN/proxy adapter, matched by the adapter's unique ID.
2. **VPN drops = internet stops.** The allow-rules are tied to the tunnel adapter. When the tunnel disappears the rules
   stop matching and everything is blocked by the OS, without waiting for ViFi to notice. ViFi also blocks
   explicitly, reconnects with back-off, and re-opens the path only to the *new* tunnel once it is verified.
3. **Survives a crash.** The rules are persistent. If ViFi crashes, is killed or the PC restarts, the rules stay and the
   hotspot stays blocked. On the next start ViFi tells you and offers to release it.
4. **Order matters.** Guard first, then hotspot, then permit. On stop it is block, then stop, then remove. If the hotspot cannot be
   stopped, the block stays. If the guard cannot be installed, the hotspot is not started. These orderings are unit tested,
   including a randomised fault-injection test.
5. **IPv6 is blocked** on the hotspot, so nothing leaks around an IPv4-only tunnel.
6. **Passwords are encrypted** in the settings file with Windows DPAPI (current user, this PC only).
   Config files containing keys are written to an admin-only folder and wiped after use. WireGuard configs with
   `PostUp`-style scripts and OpenVPN configs with script hooks are refused.

What it does **not** do: it does not change how *your own PC* connects. The VPN handshake itself has to use your normal
connection, and so do apps on this PC. ViFi protects the **hotspot devices**.

## Using it

Run `vifi.exe` (it asks for administrator rights; they are needed for firewall rules, the hotspot and network adapters).

**Home**
1. *Internet source*: pick which connected network (Ethernet, Wi-Fi, cellular…) carries the VPN/proxy.
2. *VPN or proxy*: choose a type, fill in the details, press **Connect**. You see *Connected* or the error.
   - VPN: WireGuard, OpenVPN, or Windows' built-in IKEv2 / SSTP / L2TP.
   - Proxy: SOCKS5 or HTTP (CONNECT).
3. *Hotspot*: choose the antenna (all, or a specific connected Wi-Fi adapter), name, password, band, then **Start hotspot**.

**Clients**: connected devices with name, IP, MAC, time connected and live and total traffic.

**Settings**: theme (system/light/dark), three profiles (each with its own VPN/proxy), backup and restore, restore defaults.
Everything is saved automatically and is back the next time you open the app.

### Requirements

| Feature | Needs |
|---|---|
| Everything | Windows 10 (1607+) or 11, administrator rights, a Wi-Fi adapter that supports hosting |
| WireGuard | [WireGuard for Windows](https://www.wireguard.com/install/) installed |
| OpenVPN | [OpenVPN](https://openvpn.net/community-downloads/) installed |
| IKEv2 / SSTP / L2TP | nothing |
| Proxy | `tun2socks` + `wintun.dll` (bundled in the releases) |
| Per-device data usage | `WinDivert` (bundled in the releases, optional) |

### Portable vs installed

- **Installer** (`ViFi-x.y.z-setup.exe`): installs to Program Files, settings in `%APPDATA%\ViFi`.
  Uninstalling also removes any leftover protection rules.
- **Portable** (`ViFi-portable-windows-x64.zip`): unzip anywhere. A `portable.flag` file next to the exe keeps all settings in
  a `data` folder beside it. Nothing is written to your profile.

## Verify it yourself

You should not take "no leaks" on faith. With the hotspot running and a phone connected:

1. On the phone, open any "what is my IP" site. It must show the **VPN/proxy** address, never your home/ISP address.
2. Press **Disconnect** on the PC, or kill the VPN. The phone must immediately have **no internet** (and DNS must fail).
3. Close ViFi from Task Manager while the hotspot is on. The phone must still have no internet.
4. Reconnect; internet returns through the VPN again.
5. Inspect the rules: `netsh wfp show filters file=filters.xml` and search for `ViFi`.
6. Emergency removal: run `vifi.exe --remove-protection`.

Things worth testing on real hardware, and where I would expect problems first:

- Whether Windows Mobile Hotspot will share a tunnel adapter's connection on your build (it needs a connection profile for it).
- The exact WFP layer behaviour with your VPN client.
- Adapter detection on unusual drivers.

## Build from source

```
cargo build --release      # needs Rust (stable) and, on Windows, the MSVC build tools
cargo test                 # runs everywhere, including Linux (the safety logic uses in-memory fakes)
```

Layout:

```
src/engine.rs      state machine and all safety rules (platform independent, fully tested)
src/backend.rs     traits the engine uses; src/fake.rs is the in-memory test double
src/win/           Windows: adapters, WFP kill switch, hotspot, tunnels, per-device counters
src/config.rs      settings, profiles, validation, backup/restore
src/app.rs         the interface (egui)
```

Releases are built by GitHub Actions (`.github/workflows/build.yml`). Push a `v*` tag to publish.

Third-party components that are bundled in release builds keep their own licences:
[tun2socks](https://github.com/xjasonlyu/tun2socks) (GPL-3.0), [Wintun](https://www.wintun.net/) and
[WinDivert](https://reqrypt.org/windivert.html) (LGPL-3.0 / GPL-2.0). They run as separate programs or libraries next to ViFi.

## Licence

MIT. See [LICENSE](LICENSE).
