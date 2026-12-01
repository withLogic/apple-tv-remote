# Third-party notices

This is independent homebrew for PS Vita. It is not affiliated with or endorsed by Apple, Sony Interactive Entertainment or the streaming services whose names may appear in the interface. Their trademarks belong to their respective owners.

## Source and bundled assets

| Component | Source / revision | License and attribution |
| --- | --- | --- |
| AppleTV-Remote | [msthind04/AppleTV-Remote](https://github.com/msthind04/AppleTV-Remote), `d72fd6d75d4ba0a9fb140c85136985e8bdf4fcba` | Apache-2.0; adapted protocol, test vectors and bundled system application artwork. See `licenses/AppleTV-Remote-LICENSE.txt` and `licenses/AppleTV-Remote-NOTICE.txt`. |
| pyatv | [postlund/pyatv](https://github.com/postlund/pyatv), `b277a4c8222ecdcbaab8a24e3e713ca44765adb4` | MIT; protocol semantics, message formats and reference implementation. See `licenses/pyatv-LICENSE.txt`. |
| PicoJSON | [kazuho/picojson](https://github.com/kazuho/picojson), vendored v1.3.0 | BSD-2-Clause; copyright and terms in `third_party/picojson/picojson.h`. |
| Inter | [rsms/inter](https://github.com/rsms/inter) | SIL Open Font License 1.1; `assets/fonts/Inter-OFL.txt`. |
| Simple Icons | [simple-icons/simple-icons](https://github.com/simple-icons/simple-icons/tree/14.0.0), v14.0.0 | CC0 project; individual trademarks remain subject to their owners' rights. See `assets/apps/LICENSE.txt` and `assets/apps/NOTICE.txt`. |
| Mozilla CA bundle | [curl CA Extract](https://curl.se/docs/caextract.html), dated 2026-11-05 in the bundled file | Mozilla trust data distributed via curl; preserve the bundle's provenance header and confirm applicable redistribution terms. |
| Controller button symbols | `scripts/generate-button-icons.py` | Original generated artwork; not copied from Sony assets. |

The `pair_ap` project was consulted for comparison only; no code is linked or bundled from it.

## Native build dependencies

The Vita executable links libraries supplied by the VitaSDK toolchain and portlibs. See the [VitaSDK package recipes](https://github.com/vitasdk/packages) and the relevant upstream projects. The exact installed revisions and corresponding license texts must be recorded and included before distributing a public binary. The following is an inventory, not a completed binary-license clearance.

| Library | Upstream |
| --- | --- |
| libvita2d | https://github.com/xerpi/libvita2d |
| pthread-embedded | https://github.com/vitasdk/pthread-embedded |
| VitaSDK headers, stubs and runtime | https://github.com/vitasdk |
| OpenSSL | https://github.com/openssl/openssl |
| libsodium | https://github.com/jedisct1/libsodium |
| curl | https://github.com/curl/curl |
| FreeType | https://freetype.org/ |
| libpng | https://www.libpng.org/pub/png/libpng.html |
| libjpeg-turbo | https://github.com/libjpeg-turbo/libjpeg-turbo |
| bzip2 | https://sourceware.org/bzip2/ |
| zlib | https://zlib.net/ |
| Zstandard | https://github.com/facebook/zstd |
| GCC runtime and newlib | https://gcc.gnu.org/ and https://sourceware.org/newlib/ |

The current tested SDK is a July 2025 hard-float build. Its headers report OpenSSL 1.0.2i-dev and curl 8.17.0. The legacy OpenSSL dependency requires a separate security review; the portable host build uses the host's OpenSSL development package.

## Online artwork

Downloaded catalog artwork and artwork supplied by a paired Apple TV are not included in the source repository or VPK. The app's optional external catalog lookup uses Apple's Search API. Its [usage terms](https://performance-partners.apple.com/search-api) limit promotional artwork usage; the current launcher use must be reviewed before public distribution. The runtime file `artwork-offline.txt` disables external lookups. This notice is not an assertion that the current use has been authorized.

The project's own license is awaiting the maintainer's selection. Existing upstream license obligations remain applicable.
