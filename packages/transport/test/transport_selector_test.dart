import 'package:styx_transport/src/failover/transport_selector.dart';
import 'package:styx_transport/src/tor/tor_manager.dart';
import 'package:test/test.dart';

import 'tor_transport_decorator_test.dart'
    show CountingEngine, CountingTransport;

void main() {
  for (final withManager in [false, true]) {
    test(
      'Tor selection refuses without fallback (manager: $withManager)',
      () async {
        final inner = CountingTransport();
        final engine = CountingEngine();
        final manager = TorManager(engine: engine);
        expect(
          () => TransportSelector().createFailoverChain(
            nostr: inner,
            email: inner,
            useTor: true,
            torManager: withManager ? manager : null,
          ),
          throwsUnsupportedError,
        );
        expect(inner.connects, 0);
        expect(inner.sends, 0);
        expect(engine.starts, 0);
        await manager.dispose();
      },
    );
  }
  test('non-Tor selection still connects its supplied transport', () async {
    final inner = CountingTransport();
    final chain = TransportSelector().createFailoverChain(nostr: inner);
    await chain.connect();
    expect(inner.connects, 1);
    await chain.disconnect();
  });
}
