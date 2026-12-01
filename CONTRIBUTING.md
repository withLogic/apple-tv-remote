# Development and testing

The portable C++ protocol library lives in `include/atv/` and `src/`. Vita-specific UI, networking, persistence and workers are in `src/vita.cpp` and `src/vita_artwork.hpp`.

## Test commands

```sh
bash scripts/build-host.sh
python3 tests/check-rti.py
bash scripts/build-vita.sh
```

The host suite covers OPACK, TLV8, cryptographic vectors, mDNS, artwork catalog parsing and simulated encrypted AirPlay sessions. Hardware tests are still necessary for actual Vita I/O, graphics, suspend/resume and tvOS interoperability. The CLI is for local interoperability tests only:

```sh
./build-host/atv-cli pair 192.168.1.10 49152 livingroom.credentials
./build-host/atv-cli remote 192.168.1.10 49152 livingroom.credentials up
```

Replace the example IP and port with the endpoint advertised by your TV via mDNS (`_companion-link._tcp.local.`). Keep credentials, logs, builds and reference checkouts out of Git. Do not include PINs, keys, viewing titles or raw authenticated traffic in issue reports.

## Assets

`scripts/generate-button-icons.py` generates the four original face-button textures. The checked-in LiveArea art is authoritative; do not overwrite it with legacy artwork generators. `scripts/generate-manual.py` regenerates the manual with FFmpeg and the bundled Inter fonts. `scripts/fetch-app-logos.py` retrieves optional pinned Simple Icons marks. Regular builds use checked-in assets and do not fetch logos or upstream repositories.

The Vita package verifier runs after each build. Changes to package art should be tested on physical hardware.
