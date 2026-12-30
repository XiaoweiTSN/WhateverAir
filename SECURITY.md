# Security Policy

## Scope

**WhateverAir** and **WhateverBT** run inside the macOS kernel (`x86_64`) and process untrusted over-the-air 802.11 / AWDL / Bluetooth frames as well as DMA descriptors and host IOCTLs.

Examples of high-priority security issues include:
- Remote or nearby over-the-air kernel panics, out-of-bounds reads/writes, use-after-free, or memory corruption triggered by crafted 802.11, EAPOL, AWDL, or Bluetooth HCI frames.
- WPA2 / CCMP key-handling flaws, nonce reuse, or sensitive key material leaking into logs or IORegistry properties.
- Local privilege escalation or arbitrary kernel memory corruption via IOCTL, IORegistry, or Lilu patcher paths.
- Supply-chain issues in pinned upstream firmware/source verification (`upstream/`, `tools/core/upstream.py`).

## Reporting a Vulnerability

**Please do not open a public GitHub issue for security vulnerabilities.**

Instead, report them privately using GitHub's **Private Vulnerability Reporting** ("Security" → "Advisories" → "Report a vulnerability" on this repository).

Please include:
- Affected kext(s), version or commit hash, and macOS version/build.
- Clear technical description and reproduction steps (or minimal captured frame / offline test case).
- Impact assessment (e.g., remote crash vs. memory corruption vs. key exposure).

## Supported Versions

Security fixes are maintained on the latest `1.x` release line on `main`.
