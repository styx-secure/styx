import 'dart:async';

import 'package:styx_transport/src/tor/tor_manager.dart';
import 'package:styx_transport/src/transport_interface.dart';
import 'package:styx_transport/src/transport_message.dart';

/// Disabled Tor wrapper: SOCKS5 routing is not implemented.
///
/// Fails closed even when Tor is ready or the inner transport is connected.
/// The manager parameter is retained for source compatibility, not started.
class TorTransportDecorator implements TransportInterface {
  /// Creates a wrapper whose connect/send operations always refuse traffic.
  TorTransportDecorator({
    required TransportInterface inner,
    // Kept for source compatibility; bootstrapping cannot enable SOCKS routing.
    // ignore: avoid_unused_constructor_parameters
    required TorManager torManager,
  }) : _inner = inner;

  /// Explicit reason shared by callers that request unsupported Tor routing.
  static const routingUnavailable = 'Tor SOCKS5 routing is not implemented';

  final TransportInterface _inner;

  @override
  TransportState get currentState => TransportState.disconnected;

  @override
  Stream<TransportState> get stateChanges => const Stream.empty();

  @override
  Stream<TransportMessage> get messages => const Stream.empty();

  @override
  bool get isAvailable => false;

  @override
  Future<void> connect() async => throw UnsupportedError(routingUnavailable);

  @override
  Future<void> disconnect() => _inner.disconnect();

  @override
  Future<void> send(TransportMessage message) async =>
      throw UnsupportedError(routingUnavailable);
}
