# Open-Source Video Conferencing Framework Research (Tentative / 待定)

- **Status:** Tentative / 待定（仅供后续评估与选型参考，当前 `0.5.0` 不恢复自研会议模块）
- **Date:** 2026-11-28
- **Context:** MeshHarbor `0.5.0` pruned the legacy in-repo conference/chat stack to focus on Fleet, Remote Control, SSH, File Transfer, and Overlay Network. This note records the 2025–2026 open-source state-of-the-art (SOTA) landscape for a Tencent Meeting / Zoom-class conferencing system should MeshHarbor later integrate or deploy a standalone meeting service.

---

## 1. Executive Summary

The modern open-source real-time conferencing ecosystem has converged onto a two-layer split:

1. **SFU Media Foundation (SOTA):** **[LiveKit](https://github.com/livekit/livekit)** (Apache 2.0, Go / Pion WebRTC) is the leading turnkey media server and SDK ecosystem, while **[mediasoup](https://github.com/versatica/mediasoup)** (C++ / Node.js) remains the ceiling for low-level RTP / media-plane control. **[OpenVidu v3](https://github.com/openvidu/openvidu)** has re-architected around 100% LiveKit API/SDK compatibility paired with mediasoup and self-hosted cluster operations.
2. **Ready-to-Use Meeting Apps (Tencent Meeting / Google Meet-like):** Rather than building a conferencing UI and signaling layer from scratch, the strongest 2025–2026 self-hosted meeting products are built directly on top of **LiveKit SFU**—notably **[La Suite Meet](https://github.com/suitenumerique/meet)**, **[plugNmeet](https://github.com/mynaparrot/plugNmeet-server)**, and **[LiveKit Meet](https://github.com/livekit-examples/meet)**—alongside the battle-tested **[Jitsi Meet](https://github.com/jitsi/jitsi-meet)** and Matrix-federated **[Element Call](https://github.com/element-hq/element-call)**.

---

## 2. Ready-to-Use Self-Hosted Conferencing Apps

| Project | Media / Stack | License | Key Capabilities | Trade-offs / Caveats | Best Fit |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **[La Suite Meet](https://github.com/suitenumerique/meet)** | **LiveKit SFU** + Django + React | Open Source (MIT / DINUM) | Modern Google Meet / Tencent Meeting-style UI, 100+ participants, **simultaneous multi-screen sharing**, lobby & auth controls, Docker Compose self-hosting | Focused on pure meetings (no heavy whiteboard/LMS suite) | Cleanest modern self-hosted team / private meeting service |
| **[plugNmeet](https://github.com/mynaparrot/plugNmeet-server)** | **LiveKit SFU** + Go + NATS JetStream + React | Apache 2.0 core (some LMS plugins GPL) | Screen sharing, collaborative whiteboard, breakout rooms, polls/raise hand, waiting room, moderation, MP4 cloud recording, white-label & LMS/iframe embed | UI is heavier and oriented toward meetings + virtual classrooms | Closest turnkey match to full Tencent Meeting / Zoom feature matrix |
| **[LiveKit Meet](https://github.com/livekit-examples/meet)** | **LiveKit SFU** + Next.js | Apache 2.0 | Official LiveKit reference web app; adaptive Simulcast/SVC, optional E2EE, local/AI transcript & summary hooks, Egress recording ready | Reference app; org account/RBAC/meeting management must be added | Fast starting point for deep UI customization and AI meeting assistants |
| **[Jitsi Meet](https://github.com/jitsi/jitsi-meet)** | JVB (Java/Kotlin) + Prosody (XMPP) + Jicofo + Jibri | Apache 2.0 | Mature zero-code deployment; VP9/AV1 SVC-first forwarding, lobby, breakout rooms, SIP dial-in (Jigasi), LDAP/Keycloak integration | Multi-component stack (JVM + XMPP + headless Chrome Jibri); painful to heavily customize UI/signaling | Turnkey intranet deployment with LDAP/SIP requirements |
| **[MiroTalk SFU](https://github.com/miroslavpejic85/mirotalksfu)** | **mediasoup** + Node.js | Open Source | Lightweight Zoom/Meet alternative with chat, whiteboard, screen share, recording, file transfer | Smaller native mobile/SDK ecosystem than LiveKit | Single-host lightweight meetings |
| **[Element Call](https://github.com/element-hq/element-call)** | **MatrixRTC + LiveKit SFU** + React | Open Source (AGPL/Apache components) | Federated, decentralized, E2EE group calling, multi-user screen sharing, guest join, standalone or Matrix widget | Coupled to Matrix protocol / homeserver topology | Strict E2EE & Matrix-ecosystem deployments |
| **[BigBlueButton](https://github.com/bigbluebutton/bigbluebutton)** | HTML5 / TS / Ruby + LiveKit audio bridge | LGPL | Built for 300+ user online classes: tldraw whiteboard, breakout rooms, polling, shared notes, analytics | Heavy virtual-classroom focus rather than business meetings | Large online lectures / training |

---

## 3. SOTA Underlying Media Frameworks (If Building Custom)

1. **LiveKit (`livekit/livekit`, Apache 2.0, Go / Pion WebRTC)**
   - **Media plane:** Full **Simulcast**, **Dynacast** (pauses unsubscribed layers to save uplink), and **VP9 / AV1 SVC** (`L3T3_KEY` temporal/spatial layering).
   - **Architecture:** Single modular Go SFU binary horizontally scaled via Redis; optional decoupled services for **Egress** (recording / RTMP / HLS), **Ingress** (RTMP / WHIP), and **SIP** telephony.
   - **Client & AI ecosystem:** First-party SDKs for Web/React, Swift, Kotlin, Flutter, Rust, and Unity, plus **`LiveKit Agents`** (Python/Node) for real-time ASR/LLM/TTS voice/video participants (live captions, translation, meeting summaries).
2. **OpenVidu v3 (`openvidu/openvidu`)**
   - Re-architected as a **LiveKit-API-compatible platform** backed by **mediasoup (C++)**, packaged with self-hosted HA clustering, observability, and deployment automation.
3. **mediasoup (`versatica/mediasoup`)**
   - C++ SFU library with Node.js/Rust bindings offering fine-grained RTP, Simulcast, and SVC control. Provides the media engine only—signaling, room auth, UI, and recording must be built separately.

---

## 4. Honest Gaps vs. Tencent Meeting / Zoom (Self-Hosted Caveats)

Even with LiveKit as the SOTA open-source foundation, self-hosted deployments still differ from commercial giants in four concrete areas:

1. **Neural Noise Suppression & AEC (e.g., Tencent Ethereal Audio / Krisp):**
   - LiveKit's **self-hosted open-source** build does **not** bundle proprietary **Krisp** or **ai-coustics** models (those are LiveKit Cloud features or require commercial licensing).
   - Self-hosted setups rely on browser WebRTC 3A by default and need explicit integration of open-source processors (e.g., **RNNoise**, **DTLN**, or **DeepFilterNet**) to approach commercial audio clarity.
2. **Global Cross-Region Media Cascading:**
   - Self-hosted LiveKit supports region-aware node selection (`node_selector: kind: regionaware`) and Redis-backed clustering, but does not automatically provide a global private-backbone multi-region media relay mesh like commercial cloud meetings. Cross-border stability depends on placing SFU/TURN nodes on well-peered relay hosts (e.g., HK/IPLC vantage points).
3. **Native Desktop Screen-Share Ergonomics:**
   - Browser WebRTC screen sharing lags behind native Electron/C++/Swift clients for high-FPS window capture, system audio mixing, and overlay annotations; closing this gap requires building native clients with LiveKit's Rust/Swift/Kotlin SDKs.
4. **Composite Cloud Recording Cost:**
   - Both `livekit-egress` composite recording and Jitsi `Jibri` run headless Chromium pipelines (typically ~4 vCPU / 4 GiB RAM recommended per concurrent composite recorder).

---

## 5. Tentative Recommendation for MeshHarbor (If Re-introduced Later)

- **Do not rebuild a bespoke SFU/meeting stack inside MeshHarbor.**
- **Option A — Standalone Deployment + SSO Link (Lowest Risk / Recommended):** Deploy **La Suite Meet** (cleanest meeting UX) or **plugNmeet** (full feature set with whiteboard/breakout/recording) as an independent Docker service on existing well-peered relay infrastructure and link via SSO/navigation if desired.
- **Option B — Custom Embedded Experience + AI Meeting Notes:** Self-host **LiveKit Server + LiveKit Egress + LiveKit Agents** and build a minimal dedicated meeting UI on `@livekit/components` / `livekit-examples/meet`, reusing MeshHarbor's existing auth/tenant identity only at the token-minting boundary.

---

## 6. Primary References (Checked 2026-11-28)

- LiveKit Server & Architecture: https://github.com/livekit/livekit , https://docs.livekit.io
- LiveKit Meet Reference App: https://github.com/livekit-examples/meet
- La Suite Meet (DINUM): https://github.com/suitenumerique/meet
- plugNmeet: https://github.com/mynaparrot/plugNmeet-server , https://www.plugnmeet.org
- OpenVidu v3: https://github.com/openvidu/openvidu , https://openvidu.io
- Jitsi Meet / Videobridge: https://github.com/jitsi/jitsi-meet
- Element Call (MatrixRTC): https://github.com/element-hq/element-call
- mediasoup: https://github.com/versatica/mediasoup
- BigBlueButton: https://github.com/bigbluebutton/bigbluebutton
