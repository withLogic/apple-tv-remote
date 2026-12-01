# Apple TV Remote for PS Vita

An unofficial native homebrew remote for Apple TV HD and Apple TV 4K, built for the PlayStation Vita. Control a paired Apple TV over your local network using the Vita's buttons, analog stick and touchscreen.

**Status:** 1.0 release candidate 1 (Vita package version 01.00). This initial source prerelease is intended for review and development. An official downloadable VPK is pending the release checklist in [RELEASE.md](RELEASE.md).

## Features

- Automatically discover Apple TVs on the local network, pair using an on-screen PIN, and reconnect using saved per-device profiles.
- Navigate using the D-pad, left stick or touchscreen; control playback, volume and sleep.
- Switch between paired TVs without restarting the application.
- Browse and launch installed apps, manage favorites, and reuse locally cached artwork.
- View Now Playing metadata, progress and available artwork on supported tvOS versions.
- Use the Vita keyboard to enter text into a focused field on the TV.
- Recover from dropped connections without replaying old commands.

## Installation and pairing

1. Build `apple-tv-remote.vpk` from source using the instructions below, then install it using VitaShell on a homebrew-enabled Vita.
2. Connect the Vita and Apple TV to the same local network, wake the Apple TV, and launch the app.
3. Select your Apple TV and press Cross. If prompted, enter the four-digit PIN displayed on the television.
4. Use Left/Right to select a PIN digit, Up/Down to change it, and Cross to confirm.

Square rescans for devices. Triangle forces a new pairing. Circle cancels a pending operation. On subsequent launches, select the same TV to reuse its saved pairing.

## Controls

| Button / gesture | Action |
| --- | --- |
| D-pad / left stick | Navigate |
| Cross | Select or launch |
| Circle | Back |
| Triangle | Home (Remote); favorite (Apps) |
| Square | Play/pause (Remote or Playing); filter apps (Apps) |
| L / R | Volume (Remote); browse app grids (Apps) |
| Start | Switch TVs |
| Select | Switch between Remote, Apps and Playing |
| Start + Select | Exit |
| Swipe within remote pad | Send live touch movement |
| Swipe outside remote pad / tap tabs | Change pages |

The Vita's LiveArea manual includes additional instructions. On the Playing tab, choose **Pair AirPlay** if a separate PIN is required. Available playback metadata and controls depend on the Apple TV, tvOS version and streaming app.

## Troubleshooting and privacy

- Make sure both devices are on the same reachable network; guest isolation can prevent discovery. Wake the TV and press Square to rescan.
- For manual connection, put the actual IPv4 address and advertised Companion TCP port on one line in `ux0:data/apple-tv-remote/endpoint.txt`, then press L in the device picker. The Companion port is not fixed.
- Pairing profiles and favorites are stored locally in `ux0:data/apple-tv-remote/profiles/`. **Never share credential files or their backups:** they contain private controller keys and are not encrypted at rest by the application.
- External artwork lookup requests send app bundle identifiers and the storefront to Apple's catalog. Create `ux0:data/apple-tv-remote/artwork-offline.txt` and restart to disable external artwork lookups. Pairing and local remote control do not require those lookups.
- Create `ux0:data/apple-tv-remote/artwork-country.txt` with a two-letter country code (default `us`) to change the storefront. Valid cached art is reused; Refresh requests updated artwork. Delete the artwork-cache directory only while the app is closed.
- For troubleshooting, create an empty `ux0:data/apple-tv-remote/diagnostics.txt` and restart. This enables local startup, Companion, Now Playing and artwork logs. Remove the marker and restart to disable logging. Old logs are not automatically deleted. Review logs before sharing; they may contain local endpoints and app identifiers.

## Build from source

Requires a C++17 compiler, CMake, Python 3 and a compatible hard-float VitaSDK installation with libvita2d, OpenSSL, libsodium, curl, FreeType, libpng, libjpeg-turbo, zlib, bzip2 and zstd. The tested SDK is a July 2025 build with legacy OpenSSL; see [release notes and dependency review](RELEASE.md). Newer SDK versions may require source adjustments.

Linux or WSL:

```sh
# Host protocol regression tests (requires host OpenSSL development headers)
bash scripts/build-host.sh
python3 tests/check-rti.py

# Vita release-candidate build (set VITASDK if installed elsewhere)
export VITASDK=/usr/local/vitasdk
bash scripts/build-vita.sh
```

Output: `build-vita/apple-tv-remote.vpk` (title ID `ATVR00001`). The build validates archive integrity, LiveArea images, manual and controller icons. For a local symbolized build, set `ATV_DEBUG_SYMBOLS=ON` when running the Vita script.

Tests and the host CLI are developer tools, not packaged in the VPK. See [CONTRIBUTING.md](CONTRIBUTING.md) for their usage.

## Credits and licensing

This project builds on [AppleTV-Remote](https://github.com/msthind04/AppleTV-Remote) and [pyatv](https://github.com/postlund/pyatv), using VitaSDK and libvita2d. See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) and `licenses/` for attribution and upstream terms. The license for newly authored project code is pending maintainer approval.

Thanks to Maxx for the Live Area assets.

Independent homebrew; not affiliated with or endorsed by Apple or Sony Interactive Entertainment.
