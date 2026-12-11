/**
 * PlayDateTech — Interactive Protocol Explorer, Mesh Visualizer & Developer Workbench
 * Vanilla ES6 — Zero Build Dependencies
 */

(function () {
  'use strict';

  /* ========================================================================
     1. Sticky Header Scroll Shadow & Mobile Drawer
     ======================================================================== */
  const siteHeader = document.getElementById('siteHeader');
  const mobileMenuBtn = document.getElementById('mobileMenuBtn');
  const mobileDrawer = document.getElementById('mobileDrawer');

  function syncHeaderShadow() {
    if (!siteHeader) return;
    siteHeader.classList.toggle('scrolled', window.scrollY > 8);
  }

  window.addEventListener('scroll', syncHeaderShadow, { passive: true });
  syncHeaderShadow();

  function setDrawerOpen(open) {
    if (!mobileDrawer || !mobileMenuBtn) return;
    mobileDrawer.classList.toggle('open', open);
    mobileDrawer.setAttribute('aria-hidden', String(!open));
    mobileMenuBtn.setAttribute('aria-expanded', String(open));
  }

  if (mobileMenuBtn && mobileDrawer) {
    mobileMenuBtn.addEventListener('click', () => {
      setDrawerOpen(!mobileDrawer.classList.contains('open'));
    });

    mobileDrawer.addEventListener('click', (e) => {
      if (e.target === mobileDrawer || e.target.closest('a')) {
        setDrawerOpen(false);
      }
    });

    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') setDrawerOpen(false);
    });
  }

  /* ========================================================================
     2. Active Navigation Link Highlight on Scroll
     ======================================================================== */
  const navLinks = Array.from(document.querySelectorAll('.nav-link[href^="#"]'));
  const observedSections = navLinks
    .map((link) => document.querySelector(link.getAttribute('href')))
    .filter(Boolean);

  if ('IntersectionObserver' in window && observedSections.length > 0) {
    const observer = new IntersectionObserver(
      (entries) => {
        entries.forEach((entry) => {
          if (entry.isIntersecting) {
            const id = '#' + entry.target.id;
            navLinks.forEach((l) => l.classList.toggle('active', l.getAttribute('href') === id));
          }
        });
      },
      { rootMargin: '-25% 0px -65% 0px', threshold: 0 }
    );
    observedSections.forEach((sec) => observer.observe(sec));
  }

  /* ========================================================================
     3. Interactive Hero Mesh & Onion Visualizer
     ======================================================================== */
  const MESH_MODES = {
    onion3: {
      nodes: [
        { x: 58, y: 74, label: 'Origin A', sub: 'did:key:z6Mk...a1', role: 'origin' },
        { x: 230, y: 52, label: 'Relay B', sub: 'Onion Hop 1', role: 'relay' },
        { x: 402, y: 74, label: 'Target C', sub: 'Signed ACK', role: 'target' },
      ],
      forwardEdges: [
        [0, 1],
        [1, 2],
      ],
      reverseEdges: [
        [2, 1],
        [1, 0],
      ],
      caption: 'Encrypted Onion Forward Path  |  Reverse-Routed Signed ACK',
      specs: [
        { label: 'Outer Routing Envelope', value: "senderId/recipientId: 'onion-sealed' · hopPath: []" },
        { label: 'Inner Authentication', value: 'Ed25519 (pdt-onion-final-v2) + SHA-512 payloadHash' },
        { label: 'Wire Framing Overhead', value: 'Compact binary HP frame (~117 B/hop linear)' },
        { label: 'Receipt Verification', value: 'Reverse-routed DeliveryConfirmation bound to recipientDID' },
      ],
    },
    tcp4: {
      nodes: [
        { x: 48, y: 76, label: 'Peer A', sub: 'TcpMeshPeer', role: 'origin' },
        { x: 170, y: 48, label: 'Peer B', sub: 'Ed25519 Auth', role: 'relay' },
        { x: 292, y: 102, label: 'Peer C', sub: 'Hop 2 Frame', role: 'relay' },
        { x: 412, y: 76, label: 'Peer D', sub: 'Verified ACK', role: 'target' },
      ],
      forwardEdges: [
        [0, 1],
        [1, 2],
        [2, 3],
      ],
      reverseEdges: [
        [3, 2],
        [2, 1],
        [1, 0],
      ],
      caption: '4-Node Live Node.js TCP Mesh  |  Mutual Challenge-Response Auth',
      specs: [
        { label: 'Link Security', value: 'Ed25519 challenge-response + handshake timeout & maxConnections' },
        { label: 'Multi-Hop Discovery', value: 'Signed maxTtl <= 7 · hop-by-hop reverse PathDiscoveryResponse' },
        { label: 'Concurrency Safety', value: 'Synchronous framing + serialized async frameQueue' },
        { label: 'End-to-End Proof', value: 'Verified live 3-node & 4-node localhost TCP ACK round-trip' },
      ],
    },
    dtn: {
      nodes: [
        { x: 58, y: 80, label: 'Offline A', sub: 'MessageStore', role: 'origin' },
        { x: 230, y: 54, label: 'Carrier M', sub: 'Epidemic Ferry', role: 'relay' },
        { x: 402, y: 80, label: 'Target Z', sub: 'Healed Partition', role: 'target' },
      ],
      forwardEdges: [
        [0, 1],
        [1, 2],
      ],
      reverseEdges: [],
      caption: 'Store-and-Forward DTN Queue  |  Policy-Gated Epidemic Carry-Forward',
      specs: [
        { label: 'Store-and-Forward Bounds', value: '100 msgs FIFO · 64 KB max frame · 24h TTL · 30s-10m backoff' },
        { label: 'Epidemic Admission Gate', value: 'PoW isPeerAllowed + LoadManager + TTL <= 10 enforcement' },
        { label: 'Large Payload Transfer', value: 'sendLarge() <= 48 KB chunks · max 1,024 · fullSha256 check' },
        { label: 'Partition Recovery', value: 'Retains queued frames on failed handoff; retries automatically' },
      ],
    },
  };

  const meshSvg = document.getElementById('meshTopologySvg');
  const telemetrySpecs = document.getElementById('telemetrySpecs');
  const modeBtns = Array.from(document.querySelectorAll('[data-mesh-mode]'));

  function renderMeshMode(modeKey) {
    const mode = MESH_MODES[modeKey];
    if (!mode || !meshSvg || !telemetrySpecs) return;

    const svgParts = [];

    // Subtle grid backdrop inside diagram
    svgParts.push(
      '<defs>' +
        '<radialGradient id="nodeGlow" cx="50%" cy="50%" r="50%">' +
        '<stop offset="0%" stop-color="#38bdf8" stop-opacity="0.32" />' +
        '<stop offset="100%" stop-color="#38bdf8" stop-opacity="0" />' +
        '</radialGradient>' +
      '</defs>'
    );

    // Forward encrypted edges
    mode.forwardEdges.forEach(([fromIdx, toIdx]) => {
      const a = mode.nodes[fromIdx];
      const b = mode.nodes[toIdx];
      svgParts.push(
        `<line x1="${a.x}" y1="${a.y - 4}" x2="${b.x}" y2="${b.y - 4}" class="mesh-link-active" />`
      );
    });

    // Reverse ACK edges
    mode.reverseEdges.forEach(([fromIdx, toIdx]) => {
      const a = mode.nodes[fromIdx];
      const b = mode.nodes[toIdx];
      svgParts.push(
        `<line x1="${a.x}" y1="${a.y + 8}" x2="${b.x}" y2="${b.y + 8}" class="mesh-link-ack" />`
      );
    });

    // Nodes
    mode.nodes.forEach((n) => {
      const stroke = n.role === 'target' ? '#2dd4bf' : n.role === 'origin' ? '#60a5fa' : '#94a3b8';
      const fill = n.role === 'target' ? '#115e59' : n.role === 'origin' ? '#1e3a8a' : '#1e293b';
      svgParts.push(
        `<g>` +
          `<circle cx="${n.x}" cy="${n.y}" r="28" fill="url(#nodeGlow)" />` +
          `<circle cx="${n.x}" cy="${n.y}" r="18" fill="${fill}" stroke="${stroke}" stroke-width="2" />` +
          `<circle cx="${n.x}" cy="${n.y}" r="4.5" fill="${stroke}" />` +
          `<text x="${n.x}" y="${n.y + 34}" text-anchor="middle" fill="#f8fafc" font-family="Plus Jakarta Sans, Inter, sans-serif" font-size="11.5" font-weight="700">${n.label}</text>` +
          `<text x="${n.x}" y="${n.y + 49}" text-anchor="middle" fill="#94a3b8" font-family="JetBrains Mono, monospace" font-size="9.5">${n.sub}</text>` +
        `</g>`
      );
    });

    // Legend bar at bottom of SVG
    svgParts.push(
      `<text x="230" y="166" text-anchor="middle" fill="#94a3b8" font-family="JetBrains Mono, monospace" font-size="9.5">${mode.caption}</text>`
    );

    meshSvg.innerHTML = svgParts.join('');

    telemetrySpecs.innerHTML = mode.specs
      .map(
        (s) =>
          `<div class="spec-cell"><span class="spec-label">${s.label}</span><span class="spec-value">${s.value}</span></div>`
      )
      .join('');

    modeBtns.forEach((btn) => {
      const active = btn.getAttribute('data-mesh-mode') === modeKey;
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-selected', String(active));
    });
  }

  modeBtns.forEach((btn) => {
    btn.addEventListener('click', () => renderMeshMode(btn.getAttribute('data-mesh-mode')));
  });
  renderMeshMode('onion3');

  /* ========================================================================
     4. Interactive 10-Layer Protocol Stack Explorer
     ======================================================================== */
  const STACK_LAYERS = [
    {
      id: 'primitives',
      tag: 'CORE',
      title: 'Core Cryptographic Primitives',
      protocolId: 'W3C DID 1.0 / VC / VP / CRDT',
      summary:
        'Foundational zero-server trust layer providing self-sovereign identity, Signal-style Double Ratchet encryption, group epoch rotation, offline CRDT sync, AAD-bound local custody, Shamir social recovery, and tamper-evident audit logging.',
      modules: [
        'identity.ts',
        'socialRecovery.ts',
        'encryption.ts',
        'ratchet.ts',
        'groupEncryption.ts',
        'crdtSync.ts',
        'crdtExtensions.ts',
        'encryptedStorage.ts',
        'storageBackends.ts',
        'auditLog.ts',
        'credentials.ts',
      ],
      params: [
        { k: 'Identity & Signatures', v: 'Ed25519 (did:key) + RFC 7748 X25519' },
        { k: 'Session Forward Secrecy', v: 'HMAC-SHA256 Double Ratchet + DH PCS' },
        { k: 'At-Rest Encryption', v: 'PBKDF2-SHA256 + AES-256-GCM (Key AAD)' },
        { k: 'Revocation & Recovery', v: 'Composite (issuer, id) + GF(256) VSS' },
      ],
      bullets: [
        'Rejects degenerate and low-order X25519 public keys in a single scalar multiplication.',
        'Binds full canonical RatchetPacket headers into per-message AEAD keys to defeat MitM key substitution.',
        'Pure Lamport clock + ASCII DID tie-breaking with sound N-replica version-vector delta sync.',
        'Concurrency-serialized 0o600 FileStorageBackend, tx.oncomplete IndexedDB, and hash-chained audit logs.',
      ],
    },
    {
      id: 'relay',
      tag: 'RELAY',
      title: 'Relay Contribution Layer',
      protocolId: '/playdate/relay/1.0.0',
      summary:
        'Policy, reservation, discovery, and failover layer solving NAT traversal via user-contributed relays—without PlayDateTech operating central infrastructure.',
      modules: [
        'capabilityDetection.ts',
        'relayServer.ts',
        'relayDiscovery.ts',
        'relayContribution.ts',
        'bootstrapRelay.ts',
      ],
      params: [
        { k: 'Default Quotas', v: '50 conns · 25 reservations · 120s · 32 KB' },
        { k: 'Discovery Caching', v: 'Signed RelayAnnouncements · 5m local cache' },
        { k: 'Latency Integrity', v: 'Mandatory local probe (ignores self-report)' },
        { k: 'Failover Strategy', v: 'Automatic rotation via BootstrapRelayManager' },
      ],
      bullets: [
        'Automatically selects server or client mode via battery charging status, STUN/AutoNAT reachability, and opt-out policy.',
        'Enforces active PoW-backed reservations inside acceptConnection() when requireSignedReservations is enabled.',
        'Rejects negative transfer byte counts and verifies Ed25519-signed relay announcements.',
        'Pure-TypeScript policy boundary designed to attach to a concrete libp2p, WebRTC, or TLS relay transport.',
      ],
    },
    {
      id: 'layer1',
      tag: 'L1',
      title: 'Multi-Hop Mesh Relay, Pub/Sub & Caps',
      protocolId: '/playdate/mesh/1.0.0 · /pubsub/1.0.0 · /caps/1.0.0',
      summary:
        'Authenticated multi-layer onion routing, fixed-bucket traffic padding, reverse-routed path discovery, large-payload chunking, signed delivery receipts, epidemic ferrying, topic Pub/Sub, and SemVer capability negotiation.',
      modules: [
        'onionEncryption.ts',
        'padding.ts',
        'chunking.ts',
        'pathDiscovery.ts',
        'hopRouter.ts',
        'messageStore.ts',
        'meshNode.ts',
        'pubsub.ts',
        'capabilities.ts',
      ],
      params: [
        { k: 'Onion Overhead & Buckets', v: '~117 B/hop · [256..49152] B padding' },
        { k: 'Path Discovery & Replay', v: 'Signed maxTtl <= 7 · 60s dedupe window' },
        { k: 'Chunking & Queue Limits', v: '<= 48 KB chunks · 100-msg FIFO · 24h TTL' },
        { k: 'Delivery Receipts', v: 'Reverse-routed Ed25519 signed ACKs' },
      ],
      bullets: [
        'Ed25519-signs innermost onion layers (pdt-onion-final-v2) bound to recipient DID, messageId, reversePath, and payloadHash.',
        'Seals outer hop envelopes (senderId/recipientId: "onion-sealed", hopPath: []) with fresh per-hop messageIds.',
        'Verifies DeliveryConfirmation recipientDID against tracked sent messages to eliminate forged intermediate ACKs.',
        'Gates epidemic carry-forward with peer PoW admission, LoadManager quotas, and bounded TTL <= 10.',
      ],
    },
    {
      id: 'layer2',
      tag: 'L2',
      title: 'Distributed .playdate Naming',
      protocolId: '/playdate/naming/1.0.0',
      summary:
        'Self-certifying human-readable .playdate namespace operating over DHT and gossip without ICANN, registrars, or centralized DNS roots.',
      modules: ['nameRegistry.ts', 'nameResolver.ts', 'gossipDht.ts'],
      params: [
        { k: 'Namespace Policy', v: 'Validated labels · anti-squatting resolution' },
        { k: 'Ownership Transfer', v: 'Owner-signed transferName() with verifiable chain' },
        { k: 'Revocation Persistence', v: 'Tombstone TTL >= remaining registration TTL' },
        { k: 'Gossip Batch Merge', v: 'Newest-first ordering defeats backdate hijacks' },
      ],
      bullets: [
        'Deterministic locale-independent ASCII DID tie-breaking guarantees identical resolution across partitions.',
        'Early revocation tombstones persist across full remaining registration lifetimes so old records cannot resurrect.',
        'Supports bypassCache lookups and snapshot export/import for offline restart durability.',
      ],
    },
    {
      id: 'layer3',
      tag: 'L3',
      title: 'Topology Management',
      protocolId: '/playdate/topology/1.0.0',
      summary:
        'Signed neighbor-table maintenance, bounded shortest-path discovery, stale-peer eviction, and topology graph snapshot persistence.',
      modules: ['topologyManager.ts', 'neighborAnnouncer.ts'],
      params: [
        { k: 'Path Query Safety', v: 'Bounded BFS (maxPaths = 64)' },
        { k: 'Node Aging Lifecycle', v: '10m unreachable · 60m eviction' },
        { k: 'Replay Protection', v: 'Fresh monotonic announcement timestamps' },
        { k: 'Eviction Hygiene', v: 'Scrubs inbound edges to remove ghost nodes' },
      ],
      bullets: [
        'Replaces unbounded recursive DFS with bounded BFS to prevent CPU exhaustion on dense mesh topologies.',
        'Rejects replayed or stale neighbor announcements and maintains clean weighted adjacency graphs.',
      ],
    },
    {
      id: 'layer4',
      tag: 'L4',
      title: 'Congestion Control & Adaptive Routing',
      protocolId: '/playdate/congestion/1.0.0',
      summary:
        'Per-device forwarding rate, bandwidth, and queue governance coupled with signed backpressure signaling and load/trust-aware path selection.',
      modules: ['loadManager.ts', 'adaptiveRouter.ts'],
      params: [
        { k: 'Default Node Limits', v: '10 fwd/s · 100 KB/s · 50 queue depth' },
        { k: 'Backpressure Trigger', v: 'Signed signal emitted at >= 80% load' },
        { k: 'Route Selection Order', v: 'Hop count -> loadLevel -> trustScore' },
        { k: 'Eclipse Check Algorithm', v: 'Exact vertex-split Edmonds-Karp max-flow' },
      ],
      bullets: [
        'Clamps constructor resource ceilings >= 1 and enforces fresh monotonic timestamps on BackpressureSignals.',
        'Selects optimal routes avoiding congested or low-trust relays while mathematically verifying eclipse resistance.',
      ],
    },
    {
      id: 'layer5',
      tag: 'L5',
      title: 'Mesh Security & Sybil Defense',
      protocolId: '/playdate/trust/1.0.0',
      summary:
        'Reputation scoring, permanent exclusion of malicious relays, path-diversity verification, and lightweight Proof-of-Work admission.',
      modules: ['trustScoreManager.ts', 'sybilDefense.ts'],
      params: [
        { k: 'Trust Score Scale', v: '0-100 · thresholds 80 / 40 / 10' },
        { k: 'Route Poisoning Penalty', v: 'Permanent ban flag (non-recoverable)' },
        { k: 'Sybil PoW Default', v: '4 leading hex zeros SHA-256 (difficulty 1..16)' },
        { k: 'Memory Safety', v: 'Bounded scores map (max 10,000 peers)' },
      ],
      bullets: [
        'Permanent poisoned flag guarantees subsequent relay successes can never rehabilitate a route-poisoning attacker.',
        'Lightweight one-time DID registration PoW makes Sybil identity floods computationally expensive with zero ongoing gas.',
      ],
    },
    {
      id: 'layer6',
      tag: 'L6',
      title: 'Voluntary Internet Gateway Protocol',
      protocolId: '/playdate/gateway/1.0.0',
      summary:
        'Bridges isolated mesh islands to the wider internet through policy-gated voluntary gateways with signed offline content caching.',
      modules: ['gatewayManager.ts', 'internetBridge.ts', 'fetchForwarder.ts'],
      params: [
        { k: 'SSRF Defense', v: 'Blocks private, loopback, link-local & metadata IPs' },
        { k: 'Redirect Policy', v: "redirect: 'error' (no allowlist bypass)" },
        { k: 'Streaming Byte Cap', v: 'ReadableStream abort on maxResponseBytes' },
        { k: 'Offline Cache Integrity', v: 'Bounded TTL cache with DID-signed responses' },
      ],
      bullets: [
        'Ranks gateways by verified fresh announcements and available bandwidth.',
        'Enforces strict host allowlists, blocks 3xx SSRF redirects, and caps streaming response memory.',
      ],
    },
    {
      id: 'layer7',
      tag: 'L7',
      title: 'Physical Radios, Local Bus & Live TCP Links',
      protocolId: '/playdate/transport/1.0.0',
      summary:
        'Unified MeshTransport abstraction and automatic priority selector spanning WiFi Direct, Bluetooth 5, WebRTC, LoRa, BroadcastChannel, and live Node.js TCP peers.',
      modules: [
        'transportManager.ts',
        'transportManagerLinkAdapter.ts',
        'wifiDirectTransport.ts',
        'bluetoothTransport.ts',
        'loraTransport.ts',
        'webrtcTransport.ts',
        'broadcastChannelTransport.ts',
        'tcpMeshLink.ts',
      ],
      params: [
        { k: 'Transport Priority', v: 'WiFi Direct (>10 KB) -> BLE -> WebRTC -> LoRa' },
        { k: 'Live TCP Security', v: 'Mutual Ed25519 challenge-response + timeouts' },
        { k: 'Socket Resilience', v: 'maxConnections cap + serialized frameQueue' },
        { k: 'Zero-Hardware Bus', v: 'BroadcastChannelTransport + MemoryBroadcastBus' },
      ],
      bullets: [
        'Runs real cross-process multi-hop onion routing and reverse-routed signed ACKs over Node.js node:net TCP sockets.',
        'Provides clean RadioDriver interfaces for attaching native iOS, Android, or embedded LoRa hardware stacks.',
      ],
    },
    {
      id: 'coordinator',
      tag: 'SDK',
      title: 'Unified PlayDateNode, Vectors & CLI',
      protocolId: '@playdatetech/core (dist/index.js & dist/cli.js)',
      summary:
        'Ergonomic all-in-one coordinator integrating custody, audit logs, PoW admission, naming, mesh routing, VCs, ratchets, encrypted snapshots, cross-language vectors, and terminal CLI.',
      modules: ['playDateNode.ts', 'cli.ts', 'vectors.ts', 'index.ts'],
      params: [
        { k: 'Signed Snapshots', v: 'DID-signed exportSnapshot() / fromSnapshot()' },
        { k: 'Encrypted Snapshots', v: 'Passphrase AES-256-GCM exportEncryptedSnapshot()' },
        { k: 'CLI Secret Hygiene', v: 'Supports @filepath & - (stdin) for all secrets' },
        { k: 'Interop Vectors', v: 'Deterministic v1.2.1 JSON test vector generator' },
      ],
      bullets: [
        'Single PlayDateNode class wires TrustScoreManager, LoadManager, AdaptiveRouter, PoW admission, and transports out of the box.',
        'CLI resolves symlinks cleanly via realpathSync() for npx playdate and global installations.',
      ],
    },
  ];

  const stackLayerList = document.getElementById('stackLayerList');
  const stackDetailPanel = document.getElementById('stackDetailPanel');

  function renderStackDetail(layerId) {
    const layer = STACK_LAYERS.find((l) => l.id === layerId) || STACK_LAYERS[0];
    if (!stackDetailPanel || !layer) return;

    const moduleHtml = layer.modules.map((m) => `<span class="module-chip">${m}</span>`).join('');
    const paramsHtml = layer.params
      .map((p) => `<div class="param-box"><strong>${p.k}</strong><span>${p.v}</span></div>`)
      .join('');
    const bulletsHtml = layer.bullets.map((b) => `<li>${b}</li>`).join('');

    stackDetailPanel.innerHTML =
      `<div class="stack-detail-head">` +
        `<span class="stack-detail-proto-pill">${layer.protocolId}</span>` +
        `<h3>${layer.title}</h3>` +
        `<p>${layer.summary}</p>` +
      `</div>` +
      `<div class="stack-detail-body">` +
        `<p class="detail-subheading">Source Modules</p>` +
        `<div class="module-chips">${moduleHtml}</div>` +
        `<p class="detail-subheading">Protocol Bounds &amp; Specifications</p>` +
        `<div class="detail-params">${paramsHtml}</div>` +
        `<p class="detail-subheading">Verified Security &amp; Engineering Guarantees</p>` +
        `<ul class="detail-list">${bulletsHtml}</ul>` +
      `</div>`;

    Array.from(document.querySelectorAll('.stack-layer-btn')).forEach((btn) => {
      const isSelected = btn.getAttribute('data-layer-id') === layer.id;
      btn.classList.toggle('active', isSelected);
      btn.setAttribute('aria-selected', String(isSelected));
    });
  }

  if (stackLayerList) {
    stackLayerList.innerHTML = STACK_LAYERS.map(
      (layer, idx) =>
        `<button class="stack-layer-btn${idx === 0 ? ' active' : ''}" type="button" role="tab" aria-selected="${idx === 0}" data-layer-id="${layer.id}">` +
          `<span class="stack-btn-left">` +
            `<span class="stack-layer-tag">${layer.tag}</span>` +
            `<span>` +
              `<span class="stack-layer-title">${layer.title}</span>` +
              `<span class="stack-layer-proto">${layer.protocolId}</span>` +
            `</span>` +
          `</span>` +
          `<svg class="stack-chevron" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="9 18 15 12 9 6"></polyline></svg>` +
        `</button>`
    ).join('');

    stackLayerList.addEventListener('click', (e) => {
      const btn = e.target.closest('.stack-layer-btn');
      if (btn) renderStackDetail(btn.getAttribute('data-layer-id'));
    });

    renderStackDetail(STACK_LAYERS[0].id);
  }

  /* ========================================================================
     5. Developer SDK & CLI Workbench Tabs
     ======================================================================== */
  const CODE_SNIPPETS = {
    node: {
      caption: 'Unified PlayDateNode coordinator: custody, PoW admission, .playdate naming, mesh send & encrypted snapshots.',
      raw: `import { PlayDateNode, VirtualMeshNetwork, MemoryNamingDHT } from '@playdatetech/core';

const net = new VirtualMeshNetwork();
const namingDHT = new MemoryNamingDHT();

const alice = new PlayDateNode({ meshNetwork: net, namingDHT });
const bob = new PlayDateNode({ meshNetwork: net, namingDHT });
net.connect(alice.identity.did, bob.identity.did, 8);

await alice.unlockVault();
await alice.mineAdmissionPoW(2);
await bob.registerName('bob.playdate');

// Authenticated onion send with reverse-routed signed ACK
await alice.sendToName('bob.playdate', 'Zero-server operational message');

// Persist state encrypted at rest (PBKDF2-SHA256 + AES-256-GCM)
const encSnap = await alice.exportEncryptedSnapshot('strong-passphrase');
const restored = await PlayDateNode.fromEncryptedSnapshot(
  encSnap,
  'strong-passphrase',
  { meshNetwork: net, namingDHT }
);`,
    },
    ratchet: {
      caption: 'Signal-style Double Ratchet (HMAC-SHA256 + ephemeral X25519 PCS) and epoch-rotated GroupCharter channels.',
      raw: `import {
  createIdentity,
  ForwardSecretSession,
  createGroupCharter,
  rotateGroupCharter,
  encryptGroupMessage,
  decryptGroupMessage,
} from '@playdatetech/core';

const alice = createIdentity();
const bob = createIdentity();

// Bilateral Double Ratchet with header-bound AEAD keys & low-order X25519 checks
const sender = await ForwardSecretSession.create(alice, bob.did);
const receiver = await ForwardSecretSession.create(bob, alice.did);

const packet = await sender.encrypt(new TextEncoder().encode('Burn after reading'));
const plaintext = await receiver.decrypt(packet);

// Group E2E encryption with cryptographic member eviction on epoch rotation
const { charter, groupKey } = createGroupCharter(alice, 'response-team', [bob.did]);
const msg = encryptGroupMessage(charter, groupKey, alice, new TextEncoder().encode('Epoch 1'));
const epoch2 = rotateGroupCharter(charter, alice, []); // Bob excluded from Epoch 2`,
    },
    vc: {
      caption: 'Offline W3C Verifiable Credentials, salted SHA-256 selective disclosure, and composite-keyed revocation.',
      raw: `import {
  createIdentity,
  issueVerifiableCredential,
  verifyVerifiableCredential,
  issueSelectiveCredential,
  deriveDisclosedCredential,
  verifyDisclosedCredential,
  RevocationRegistry,
  createRevocationEntry,
} from '@playdatetech/core';

const issuer = createIdentity();
const holder = createIdentity();
const registry = new RevocationRegistry();

// Issue and verify standard offline W3C VC (claims + proofOptions signed)
const vc = issueVerifiableCredential({
  issuer,
  subjectDID: holder.did,
  types: ['VerifiedClinicianCredential'],
  claims: { role: 'clinician', licenseActive: true },
  expiresInMs: 86_400_000,
});
const result = verifyVerifiableCredential(vc, Date.now(), registry);

// Salted selective disclosure: prove ageOver18 without exposing nationalId
const sdvc = await issueSelectiveCredential({
  issuer,
  subjectDID: holder.did,
  claims: { ageOver18: true, nationalId: 'PRIVATE-991' },
});
const disclosed = deriveDisclosedCredential(sdvc, ['ageOver18']);
const verified = await verifyDisclosedCredential(disclosed, Date.now(), registry);

// Composite-keyed (issuer, credentialId) revocation blocks cross-issuer tampering
registry.revoke(createRevocationEntry(issuer, vc.id, 'credentials rotated'));`,
    },
    mesh: {
      caption: 'Multi-hop authenticated onion routing, >64 KB SHA-256 verified chunking, and live Node.js TCP mesh peers.',
      raw: `import { VirtualMeshNetwork, createIdentity, TcpMeshPeer } from '@playdatetech/core';

// Multi-hop virtual mesh with chunking & verified signed ACKs
const net = new VirtualMeshNetwork();
const A = net.createNode(createIdentity());
const B = net.createNode(createIdentity());
const C = net.createNode(createIdentity());

net.connect(A.identity.did, B.identity.did, 10);
net.connect(B.identity.did, C.identity.did, 15);

A.onAck((ack) => console.log('Verified ACK:', ack.messageId, 'from', ack.recipientDID));
C.onMessage((senderDID, bytes) => console.log('Received', bytes.length, 'bytes from', senderDID));

await A.sendLarge(new Uint8Array(120_000), C.identity.did);

// Live over-the-wire Node.js TCP mesh peer (mutual Ed25519 challenge-response)
const peerA = new TcpMeshPeer(A, { host: '127.0.0.1', port: 0, maxConnections: 64 });
const addr = await peerA.listen();`,
    },
    cli: {
      caption: 'Zero-server Node ESM CLI (dist/cli.js) with @filepath and stdin (-) secret hygiene to keep keys out of shell history.',
      raw: `# Generate a new W3C did:key identity and save locally
npx playdate identity create > issuer.json

# Mine DID admission Proof-of-Work using an existing identity file
npx playdate pow mine 4 @issuer.json > admission.json

# Issue and verify an offline W3C Verifiable Credential via @file / stdin
npx playdate vc issue @issuer.json did:key:z6Mk... @claims.json > vc.json
cat vc.json | npx playdate vc verify -

# Split and reconstruct M-of-N Shamir social recovery shares
npx playdate recovery split @secret.b64 5 3 > shares.json
npx playdate recovery combine @shares.json

# Emit deterministic v1.2.1 interop vectors and run local crypto benchmark
npx playdate vectors
npx playdate benchmark`,
    },
  };

  const workbenchCode = document.getElementById('workbenchCode');
  const workbenchCaptionText = document.getElementById('workbenchCaptionText');
  const codeTabs = Array.from(document.querySelectorAll('[data-code-tab]'));
  const copyCodeBtn = document.getElementById('copyCodeBtn');
  let activeCodeTab = 'node';

  function escapeHtml(str) {
    return str
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;');
  }

  function highlightCode(raw, isShell) {
    const escaped = escapeHtml(raw);
    if (isShell) {
      return escaped
        .replace(/(#[^\n]*)/g, '<span class="tok-cm">$1</span>')
        .replace(/\b(npx|playdate|cat)\b/g, '<span class="tok-kw">$1</span>');
    }
    return escaped
      .replace(/(\/\/[^\n]*)/g, '<span class="tok-cm">$1</span>')
      .replace(/('[^']*')/g, '<span class="tok-str">$1</span>')
      .replace(/\b(import|from|const|await|new)\b/g, '<span class="tok-kw">$1</span>')
      .replace(/\b(\d[\d_]*)\b/g, '<span class="tok-num">$1</span>');
  }

  function renderCodeTab(tabKey) {
    const snippet = CODE_SNIPPETS[tabKey];
    if (!snippet || !workbenchCode || !workbenchCaptionText) return;
    activeCodeTab = tabKey;
    workbenchCode.innerHTML = highlightCode(snippet.raw, tabKey === 'cli');
    workbenchCaptionText.textContent = snippet.caption;

    codeTabs.forEach((t) => {
      const isActive = t.getAttribute('data-code-tab') === tabKey;
      t.classList.toggle('active', isActive);
      t.setAttribute('aria-selected', String(isActive));
    });
  }

  codeTabs.forEach((tab) => {
    tab.addEventListener('click', () => renderCodeTab(tab.getAttribute('data-code-tab')));
  });

  // Footer quick-jump links to specific workbench tabs
  document.querySelectorAll('[data-jump-tab]').forEach((link) => {
    link.addEventListener('click', () => {
      const tab = link.getAttribute('data-jump-tab');
      if (tab) renderCodeTab(tab);
    });
  });

  renderCodeTab('node');

  /* ========================================================================
     6. Copy-to-Clipboard Utilities
     ======================================================================== */
  async function copyText(text, triggerBtn, idleLabel) {
    try {
      await navigator.clipboard.writeText(text);
      triggerBtn.textContent = 'Copied';
      setTimeout(() => {
        triggerBtn.textContent = idleLabel;
      }, 1600);
    } catch {
      triggerBtn.textContent = 'Select & Copy';
      setTimeout(() => {
        triggerBtn.textContent = idleLabel;
      }, 1600);
    }
  }

  document.querySelectorAll('[data-copy-target]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const target = document.getElementById(btn.getAttribute('data-copy-target'));
      if (target) copyText(target.textContent || '', btn, 'Copy');
    });
  });

  if (copyCodeBtn) {
    copyCodeBtn.addEventListener('click', () => {
      const snippet = CODE_SNIPPETS[activeCodeTab];
      if (snippet) copyText(snippet.raw, copyCodeBtn, 'Copy Snippet');
    });
  }
})();
