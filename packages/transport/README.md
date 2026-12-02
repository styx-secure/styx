# Historical Dart transport

Tor SOCKS5 routing is not implemented. `TorTransportDecorator.connect()` and
`send()` throw `UnsupportedError` without starting Tor or calling the wrapped
transport. The decorator reports unavailable/disconnected and exposes no inner
messages or state events. `disconnect()` remains available for inner cleanup.

`TransportSelector.createFailoverChain(useTor: true)` refuses to create a chain,
with or without a `TorManager`. `SovereignLedger.initialize()` likewise refuses
`LedgerConfig(enableTor: true)` before local initialization or networking. A
running Tor process or an already-connected inner transport does not change this
behavior. Non-Tor selection is unchanged; no automatic direct fallback is added.

These guards do not implement anonymity or qualify this historical stack for
sensitive use. They do not prevent an application from independently using a
raw transport outside this wrapper.
