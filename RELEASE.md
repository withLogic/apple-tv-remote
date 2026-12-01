# Release checklist — 1.0 RC1

This is the initial source release candidate. The checklist below tracks the outstanding requirements before a public binary release.

## Before publication

- [ ] Maintainer selects the license for new project code (Apache-2.0 is suggested given the adapted Apache-licensed reference). Add the approved root LICENSE and include it in binary packages.
- [ ] Record exact linked native library versions and collect their license/attribution texts; ensure required notices accompany the VPK. See THIRD_PARTY_NOTICES.md.
- [ ] Resolve use of Apple Search API promotional artwork. Apple's published terms limit use of app icons and album art to promotional contexts. Current catalog lookup behavior is preserved for RC testing; obtain appropriate authorization or redesign/disable that functionality in the public release. Review individual bundled marks and the CA bundle terms as well.
- [ ] Review the legacy OpenSSL dependency and upgrade to a supported crypto/TLS stack or document an approved mitigation. Current tested SDK headers report OpenSSL 1.0.2i-dev, curl 8.17.0.
- [ ] Test 1.0 RC1 on Vita: fresh and upgrade installation, device switching, reconnect, suspend/resume, keyboard, Now Playing, launcher scrolling, favorites and LiveArea appearance. Existing v0.21 hardware feedback was positive, but does not validate the changed RC.
- [ ] Review final source file list, screenshots, README, title ID and release notes.
- [ ] Set version to final 1.0.0, rebuild, generate SHA-256, and publish source/tag/VPK to the maintainer's GitHub repository; then submit to VitaDB if desired.

## Build provenance

Tested local SDK: July 20, 2025 hard-float distribution (GCC 10.3).
Toolchain revision `71f3789342f610a4eb3ba50fc33292c4900c6666`;
vita-headers `a1bc71a05f503641ab2ec226b0ee9fa37e3977e8`;
newlib `5f6d38c8e77d53be0e36065bbb2527512bf19d5e`;
pthread-embedded `63e1cd9152082d9ccb1b38d67a4caf975562fbeb`.
This is not a fully pinned, independently reproducible dependency manifest.

Version source: CMakeLists.txt. RC package SFO version is 01.00; when publishing final 1.0.0, remove the RC suffix and rebuild. Keep historical builds and crash-analysis ELFs locally, outside Git.
