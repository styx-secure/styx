import 'package:styx_transport/src/failover/transport_failover.dart';
import 'package:styx_transport/src/tor/tor_manager.dart';
import 'package:styx_transport/src/tor/tor_transport_decorator.dart';
import 'package:styx_transport/src/transport_interface.dart';

/// Factory that creates a [TransportFailover] chain based on user preferences.
class TransportSelector {
  /// Creates a failover chain.
  ///
  /// Default hierarchy:
  /// 1. Nostr (3 retries, 5s timeout)
  /// 2. Email (2 retries, 30s timeout) — if provided
  ///
  /// If [useTor] is true, throws [UnsupportedError] before creating a chain:
  /// SOCKS5 routing is not implemented, even when [torManager] is ready.
  TransportFailover createFailoverChain({
    required TransportInterface nostr,
    TransportInterface? email,
    TorManager? torManager,
    bool useTor = false,
  }) {
    if (useTor) {
      throw UnsupportedError(TorTransportDecorator.routingUnavailable);
    }

    final effectiveNostr = nostr;
    final effectiveEmail = email;

    final transports = <TransportPriority>[
      TransportPriority(
        transport: effectiveNostr,
        maxRetries: 3,
        timeout: const Duration(seconds: 5),
      ),
      if (effectiveEmail != null)
        TransportPriority(
          transport: effectiveEmail,
          maxRetries: 2,
          timeout: const Duration(seconds: 30),
        ),
    ];

    return TransportFailover(transports: transports);
  }
}
