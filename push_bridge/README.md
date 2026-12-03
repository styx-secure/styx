# Styx Push Bridge

Experimental Node/Web Push companion for Styx Chat, distinct from the legacy Go
`push_bridge_server` scaffold. It listens to Nostr relays for kind-1059 events
addressed to registered public keys and requests an **empty** Web Push wake-up.
It persists a `pubkey → [subscription]` registry in a JSON file and keeps
coalescing and relay-listener state in process memory; it is not stateless.
Empty wake-up payloads do not hide registration, routing or timing metadata and
do not establish a service-readiness or anonymity guarantee.

## Setup

```bash
npm install
npx web-push generate-vapid-keys   # prints a public and a private key
```

## Run

```bash
VAPID_PUBLIC_KEY=... VAPID_PRIVATE_KEY=... VAPID_SUBJECT=mailto:you@example.com \
RELAYS=wss://relay.damus.io,wss://nos.lol \
PORT=8095 REGISTRY_FILE=./registry.json \
npm start
```

Point the app at it with `?bridge=https://your-bridge-host` (or the build-time
`VITE_BRIDGE_URL`). The bridge is optional: without it the app still works, just
without notifications while closed.

## Test

```bash
npm test
```
