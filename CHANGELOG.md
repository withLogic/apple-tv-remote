# Changelog

## 1.0.0-rc.1

- Prepare source and documentation for publication.
- Disable routine diagnostic output by default; enable it with the local diagnostics marker.
- Remove launcher-specific crash investigation instrumentation.
- Make local Vita debug symbols optional.
- Add repository ignore rules, host CI and release checklist.
- Initial source prerelease; binary distribution remains pending the release checklist.

## 0.22

- Original colored controller button textures, loaded once with a vector fallback.

## 0.21

- Native Vita I/O for configuration, credentials and logs; verified saves and backup recovery.
- Bound protocol expansion and player history; retry missing media artwork.
- Improve reconnect discovery, timeout behavior and input prioritization.
- Cache unavailable artwork and replace idle artwork polling with condition waits.

## 0.20

- Improve live Now Playing updates across app and player changes.

## 0.18–0.19

- Separate artwork cache and network workers, verify cache saves and use native filesystem operations.

## 0.1–0.17

- Initial Companion pairing and discovery, native remote UI, app launcher, saved per-device profiles, favorites, touchpad and keyboard.
- AirPlay Now Playing support, artwork and rolling launcher preloading.
