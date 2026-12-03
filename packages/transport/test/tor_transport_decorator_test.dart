import 'dart:typed_data';

import 'package:styx_transport/src/tor/tor_manager.dart';
import 'package:styx_transport/src/tor/tor_transport_decorator.dart';
import 'package:styx_transport/src/transport_interface.dart';
import 'package:styx_transport/src/transport_message.dart';
import 'package:test/test.dart';

class CountingEngine implements TorEngine {
  int starts = 0;

  @override
  int get bootstrapProgress => 100;

  @override
  Future<int> start() async {
    starts++;
    return 9050;
  }

  @override
  Future<void> stop() async {}
}

class CountingTransport implements TransportInterface {
  int connects = 0;
  int sends = 0;
  int disconnects = 0;

  @override
  TransportState get currentState => TransportState.connected;

  @override
  bool get isAvailable => true;

  @override
  Stream<TransportMessage> get messages => const Stream.empty();

  @override
  Stream<TransportState> get stateChanges => const Stream.empty();

  @override
  Future<void> connect() async {
    connects++;
  }

  @override
  Future<void> send(TransportMessage message) async {
    sends++;
  }

  @override
  Future<void> disconnect() async {
    disconnects++;
  }
}

void main() {
  test(
    'connect refuses unsupported routing before any bootstrap or connection',
    () async {
      final inner = CountingTransport();
      final engine = CountingEngine();
      final manager = TorManager(engine: engine);
      final transport = TorTransportDecorator(
        inner: inner,
        torManager: manager,
      );
      await expectLater(transport.connect(), throwsUnsupportedError);
      expect(inner.connects, 0);
      expect(engine.starts, 0);
      await manager.dispose();
    },
  );

  test(
    'ready Tor and connected inner cannot send or advertise availability',
    () async {
      final inner = CountingTransport();
      final engine = CountingEngine();
      final manager = TorManager(engine: engine);
      await manager.start();
      final transport = TorTransportDecorator(
        inner: inner,
        torManager: manager,
      );
      await expectLater(
        transport.send(
          TransportMessage(
            id: 'blocked',
            senderPubkey: 'a',
            recipientPubkey: 'b',
            payload: Uint8List(1),
            timestamp: DateTime.utc(2026),
          ),
        ),
        throwsUnsupportedError,
      );
      expect(inner.sends, 0);
      expect(transport.isAvailable, isFalse);
      expect(transport.currentState, TransportState.disconnected);
      expect(await transport.messages.toList(), isEmpty);
      expect(await transport.stateChanges.toList(), isEmpty);
      await expectLater(transport.connect(), throwsUnsupportedError);
      expect(inner.connects, 0);
      expect(engine.starts, 1);
      await transport.disconnect();
      expect(inner.disconnects, 1);
      await manager.dispose();
    },
  );
}
