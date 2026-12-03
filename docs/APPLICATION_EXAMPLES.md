# Esempi di Applicazioni con Styx

Styx contiene componenti Dart/Flutter sperimentali di riferimento per ledger peer-to-peer, con firme Ed25519, hash SHA-256 e vector clock. Questi meccanismi non costituiscono un sistema completo qualificato di autenticazione del peer o integrità applicativa; sono distinti dalla chat MLS JavaScript.

Questo documento conserva 10 schemi illustrativi storici, non applicazioni qualificate o guide di distribuzione. Gli snippet restano invariati: quelli con `enableTor: true` rifiutano l'inizializzazione con `UnsupportedError`, incondizionatamente e anche con un manager Tor pronto. Non esiste instradamento Tor/SOCKS5 o fallback diretto per quell'opzione; i profili push non garantiscono anonimato o occultamento dei pattern. I nomi GDPR nelle API sono etichette: il pruning Dart rimuove logicamente payload, non dimostra conformità legale né cancellazione di repliche, backup o copie dei destinatari. Il pruning JavaScript v1 è disabilitato. Firme e codici visualizzati non attestano da soli identità umana, autenticazione completa o valore probatorio legale.

---

## 1. Messaggistica P2P Privata

**Descrizione:** Schema storico di messaggistica uno-a-uno basato su eventi firmati. La facciata Dart crea eventi locali e non offre un flusso operativo di consegna o sincronizzazione tra peer. Relay e destinatari possono conservare copie secondo le proprie regole; non è qualificato un recapito offline automatico.

**Perché Styx:**
- Il trasporto di riferimento usa relay Nostr: cifratura del contenuto e metadati osservabili non escludono la conservazione di copie da parte dei relay
- Lo schema usa firme Ed25519; non attesta da solo identità del mittente o integrità applicativa completa
- Tor non è disponibile; il profilo `paranoid` non attesta anonimato o occultamento completo dei pattern
- L'outbox di riferimento non attesta consegna, ricezione o recupero dopo riapertura
- Il pruning bilaterale descrive rimozione logica di payload selezionati, non cancellazione di tutte le copie

**Tipi di evento usati:** `message`, `config`

**Esempio di integrazione:**

```dart
import 'dart:convert';
import 'dart:typed_data';
import 'package:styx/styx.dart';

class PrivateMessenger {
  late final SovereignLedger _ledger;

  Future<void> initialize({required PrivacyProfile privacy}) async {
    _ledger = SovereignLedger(
      config: LedgerConfig(
        relayUrls: ['wss://relay.damus.io', 'wss://nos.lol'],
        privacyProfile: privacy,
        // Historical opt-in: true rejects initialization unconditionally.
        enableTor: privacy == PrivacyProfile.paranoid,
        pushBridgeUrl: 'https://push.mymessenger.example',
      ),
      ledgerStore: MyLedgerStore(),
    );
    await _ledger.initialize();
  }

  /// Pairing QR di persona.
  Future<String> generateInviteQr() async {
    final qr = await _ledger.generatePairingQr();
    return qr.toQrPayload();
  }

  Future<bool> acceptInvite(String qrPayload, String alias) async {
    final result = await _ledger.processPairingQr(qrPayload);
    if (result.isValid) {
      await _ledger.confirmPairing(peerAlias: alias);
      return true;
    }
    return false;
  }

  /// Pairing remoto via mnemonic condiviso a voce.
  Future<String> startRemoteInvite({String? mnemonic}) async {
    return await _ledger.startRemotePairing(existingMnemonic: mnemonic);
  }

  Future<String> getVerificationCode() async {
    return await _ledger.getDoubleCheckCode();
  }

  Future<void> confirmRemoteInvite(String alias) async {
    await _ledger.confirmPairing(peerAlias: alias);
  }

  /// Crea un evento di testo locale, non una consegna al peer.
  Future<void> sendText(String text) async {
    await _ledger.sendMessage(
      payload: utf8.encode(jsonEncode({
        'type': 'text',
        'text': text,
        'timestamp': DateTime.now().toIso8601String(),
      })),
    );
  }

  /// Crea un evento locale per hash e metadati, senza consegna del file o al peer.
  Future<void> sendAttachment({
    required String fileHash,
    required String fileName,
    required int sizeBytes,
    String? caption,
  }) async {
    await _ledger.sendMessage(
      payload: utf8.encode(jsonEncode({
        'type': 'attachment',
        'fileHash': fileHash,
        'fileName': fileName,
        'sizeBytes': sizeBytes,
        'caption': caption,
        'timestamp': DateTime.now().toIso8601String(),
      })),
    );
  }

  /// Ascolta una superficie di eventi locale, non cablata automaticamente al trasporto.
  void onMessageReceived(void Function(Map<String, dynamic>) callback) {
    _ledger.eventStream.remoteEvents.listen((event) {
      if (event.eventType == EventType.message && !event.isPruned) {
        callback(jsonDecode(utf8.decode(event.payload!)));
      }
    });
  }

  /// Carica lo storico messaggi.
  Future<List<Map<String, dynamic>>> loadHistory({
    DateTime? from,
    DateTime? to,
  }) async {
    final events = (from != null && to != null)
        ? await _ledger.getHistoryRange(from: from, to: to)
        : await _ledger.getHistory();

    return events
        .where((e) => e.eventType == EventType.message && !e.isPruned)
        .map((e) => {
              'sender': e.senderPublicKey.toString(),
              'isMe': e.senderPublicKey == _ledger.identity!.publicKey,
              ...jsonDecode(utf8.decode(e.payload!)),
            })
        .toList();
  }

  /// Costruisce una richiesta locale, senza consegna, ACK o cancellazione nello store.
  Future<void> deleteMessage(String eventId) async {
    await _ledger.requestPrune(
      targetEventId: eventId,
      reason: PruneReason.userRequest,
    );
  }

  /// Costruisce una richiesta locale; nessuna rimozione nello store o cancellazione completa.
  Future<void> gdprDeleteMessage(String eventId) async {
    await _ledger.requestPrune(
      targetEventId: eventId,
      reason: PruneReason.gdprArticle17,
    );
  }

  /// Cambia profilo privacy.
  Future<void> setPrivacy(PrivacyProfile profile) async {
    await _ledger.setPrivacyProfile(profile);
  }
}
```

**Scenari chiave:**
- **Profilo privacy illustrativo:** Tor non è disponibile; relay e infrastruttura push osservano metadati. Questo schema non è qualificato per comunicazioni sensibili.
- **Messaggi offline:** L'ordinamento deterministico di eventi locali è distinto dalla consegna o riconciliazione tra dispositivi; non attesta assenza di perdite.
- **Richiesta di rimozione:** `requestPrune` costruisce soltanto un evento con l'etichetta `gdprArticle17`, senza append, consegna o modifica dello store. L'esecuzione logica locale è un'operazione separata; nessuna conformità GDPR, verificabilità completa o cancellazione di altre copie è attestata.
- **Cambio telefono:** `blessNewDevice` è una superficie di re-keying di riferimento, non una garanzia completa di migrazione o conservazione della cronologia.

---

## 2. Segnalazioni Anonime su Condizioni Lavorative

**Descrizione:** Schema illustrativo di dialogo tra lavoratore e referente. Il ledger di riferimento descrive firme e concatenamento degli eventi, non un registro incontestabile o un'applicazione qualificata per segnalazioni sensibili. Tor non è disponibile e le push dummy non attestano anonimato.

**Perché Styx:**
- Tor non è disponibile e il profilo `paranoid` non rende anonima l'identità o l'attività di rete
- Lo schema usa firme Ed25519; non attesta da solo identità umana del segnalante o valore probatorio legale
- `sendSOS` crea un evento locale; non attesta recapito, ricezione o un servizio di emergenza
- Il pruning di riferimento rimuove logicamente payload; non garantisce cancellazione di tutti i dati o conformità GDPR
- L'helper mnemonico locale non fornisce pairing remoto completo: scambio dei messaggi del servizio, canale e assegnazione della chiave peer restano a carico del chiamante

**Tipi di evento usati:** `transaction`, `sos`, `message`, `config`

**Esempio di integrazione:**

```dart
import 'dart:convert';
import 'dart:typed_data';
import 'package:styx/styx.dart';

class WhistleblowerApp {
  late final SovereignLedger _ledger;

  Future<void> initialize() async {
    _ledger = SovereignLedger(
      config: LedgerConfig(
        relayUrls: ['wss://relay.damus.io', 'wss://nos.lol'],
        privacyProfile: PrivacyProfile.paranoid,
        // Historical opt-in: Tor routing is unavailable; initialization rejects.
        enableTor: true,
        pushBridgeUrl: 'https://push.workerprotect.example',
      ),
      ledgerStore: MyLedgerStore(),
    );
    await _ledger.initialize();
  }

  /// Pairing remoto: il sindacalista genera un mnemonic e lo comunica
  /// al lavoratore tramite canale sicuro (telefono, di persona).
  Future<String> initiatePairing() async {
    return await _ledger.startRemotePairing();
  }

  Future<void> joinWithMnemonic(String mnemonic) async {
    await _ledger.startRemotePairing(existingMnemonic: mnemonic);
  }

  Future<String> getVerificationCode() async {
    return await _ledger.getDoubleCheckCode();
  }

  Future<void> confirmConnection(String alias) async {
    await _ledger.confirmPairing(peerAlias: alias);
  }

  /// Il lavoratore crea un evento locale per una segnalazione, senza recapito attestato.
  Future<void> submitReport({
    required String category,
    required String description,
    required String severity,
    String? location,
    String? evidenceHash,
  }) async {
    await _ledger.sendTransaction(
      payload: utf8.encode(jsonEncode({
        'type': 'report',
        'category': category, // 'safety', 'unpaid_overtime', 'harassment', ...
        'description': description,
        'severity': severity, // 'low', 'medium', 'high', 'critical'
        'location': location,
        'evidenceHash': evidenceHash,
        'timestamp': DateTime.now().toIso8601String(),
      })),
    );
  }

  /// Crea un evento SOS locale; nessun servizio di emergenza o recapito attestato.
  Future<void> sendUrgentAlert({
    required String description,
    required double lat,
    required double lng,
  }) async {
    await _ledger.sendSOS(
      payload: utf8.encode(jsonEncode({
        'type': 'workplace_danger',
        'description': description,
        'location': {'lat': lat, 'lng': lng},
        'timestamp': DateTime.now().toIso8601String(),
      })),
    );
  }

  /// Il sindacalista/avvocato risponde con un aggiornamento.
  Future<void> sendUpdate({
    required String reportRef,
    required String status,
    required String notes,
  }) async {
    await _ledger.sendMessage(
      payload: utf8.encode(jsonEncode({
        'type': 'case_update',
        'reportRef': reportRef,
        'status': status, // 'received', 'investigating', 'resolved'
        'notes': notes,
        'timestamp': DateTime.now().toIso8601String(),
      })),
    );
  }

  /// Il lavoratore allega prove (solo hash, non il file in sé).
  Future<void> attachEvidence({
    required String reportRef,
    required String fileHash,
    required String fileName,
    required String description,
  }) async {
    await _ledger.sendTransaction(
      payload: utf8.encode(jsonEncode({
        'type': 'evidence',
        'reportRef': reportRef,
        'fileHash': fileHash,
        'fileName': fileName,
        'description': description,
        'timestamp': DateTime.now().toIso8601String(),
      })),
    );
  }

  /// Costruisce una richiesta locale; nessuna rimozione nello store o conformità GDPR.
  Future<void> deleteMyReports() async {
    final events = await _ledger.getHistory();
    final myKey = _ledger.identity!.publicKey.toString();

    for (final event in events) {
      if (event.senderPublicKey.toString() == myKey && !event.isPruned) {
        await _ledger.requestPrune(
          targetEventId: event.eventId,
          reason: PruneReason.gdprArticle17,
        );
      }
    }
  }

  /// Controlli tecnici locali sulla catena di riferimento; nessuna attestazione legale.
  Future<bool> exportForLegalUse() async {
    final error = await _ledger.validateChain();
    return error == null;
    // L'esito riguarda i controlli locali su hash, firme e ordinamento HLC.
    // Non attesta veridicità, identità umana, completezza o ammissibilità legale.
  }
}
```

**Scenari chiave:**
- **Segnalazione di straordinari non pagati:** Firme e timestamp sono dati tecnici; non attestano da soli veridicità o data certa delle segnalazioni.
- **Pericolo immediato:** L'evento SOS locale non attesta invio o ricezione. Lo schema non è un servizio di emergenza e non sostituisce canali di soccorso qualificati.
- **Limite di rete:** Tor non è disponibile; il profilo `paranoid` e le push dummy non attestano anonimato contro osservatori di rete.
- **Caso risolto:** La rimozione logica dei payload selezionati non attesta cancellazione di tutti i dati personali, conformità GDPR o verificabilità completa della catena.

---

## 3. Diario Clinico Paziente-Medico

**Descrizione:** Schema illustrativo di diario clinico tra medico e paziente, con visite, prescrizioni, parametri e sintomi. Il ledger di riferimento non attesta un fascicolo sanitario incontestabile o un'applicazione qualificata per dati clinici.

**Perché Styx:**
- Lo schema non attesta conformità legale o riservatezza completa dei dati clinici
- Le firme delle annotazioni non attestano da sole attribuzione umana o immutabilità applicativa completa
- Il profilo `private` non attesta protezione dei metadati di registrazione, instradamento e temporizzazione delle push
- Il backup Shamir consente al paziente di distribuire l'accesso alla propria identità tra familiari di fiducia
- La policy di riferimento identifica eventi locali scaduti; non effettua cancellazione automatica dei dati clinici

**Tipi di evento usati:** `transaction`, `message`, `config`

**Esempio di integrazione:**

```dart
import 'dart:convert';
import 'dart:typed_data';
import 'package:styx/styx.dart';

class ClinicalDiaryApp {
  late final SovereignLedger _ledger;

  Future<void> initialize() async {
    _ledger = SovereignLedger(
      config: LedgerConfig(
        relayUrls: ['wss://relay.damus.io', 'wss://nos.lol'],
        privacyProfile: PrivacyProfile.private,
        retentionPeriod: Duration(days: 365 * 10),
        retentionTypes: [EventType.message],
      ),
      ledgerStore: MyLedgerStore(),
    );
    await _ledger.initialize();
  }

  /// Il medico registra una visita con diagnosi e prescrizioni.
  Future<void> logVisit({
    required String diagnosis,
    required List<String> prescriptions,
    required Map<String, dynamic> vitals,
    String? notes,
  }) async {
    await _ledger.sendTransaction(
      payload: utf8.encode(jsonEncode({
        'type': 'visit',
        'diagnosis': diagnosis,
        'prescriptions': prescriptions,
        'vitals': vitals,
        'notes': notes,
        'timestamp': DateTime.now().toIso8601String(),
      })),
    );
  }

  /// Il paziente registra un sintomo o effetto collaterale.
  Future<void> logSymptom({
    required String symptom,
    required int severity,
    String? relatedMedication,
    String? notes,
  }) async {
    await _ledger.sendTransaction(
      payload: utf8.encode(jsonEncode({
        'type': 'symptom',
        'symptom': symptom,
        'severity': severity, // 1-10
        'relatedMedication': relatedMedication,
        'notes': notes,
        'timestamp': DateTime.now().toIso8601String(),
      })),
    );
  }

  /// Il paziente conferma l'assunzione di un farmaco.
  Future<void> confirmMedicationTaken({
    required String medication,
    required String dosage,
  }) async {
    await _ledger.sendTransaction(
      payload: utf8.encode(jsonEncode({
        'type': 'medication_taken',
        'medication': medication,
        'dosage': dosage,
        'timestamp': DateTime.now().toIso8601String(),
      })),
    );
  }

  /// Messaggi liberi tra medico e paziente.
  Future<void> sendNote(String text) async {
    await _ledger.sendMessage(
      payload: utf8.encode(jsonEncode({
        'text': text,
        'timestamp': DateTime.now().toIso8601String(),
      })),
    );
  }

  /// Backup dell'identità del paziente distribuito tra familiari.
  Future<List<String>> backupPatientIdentity() async {
    return await _ledger.createIdentityBackup(
      threshold: 2,
      totalShares: 3,
    );
  }

  /// Storico clinico in un intervallo temporale.
  Future<List<Map<String, dynamic>>> getClinicalHistory({
    required DateTime from,
    required DateTime to,
  }) async {
    final events = await _ledger.getHistoryRange(from: from, to: to);
    return events
        .where((e) => e.eventType == EventType.transaction && !e.isPruned)
        .map((e) => {
              'author': e.senderPublicKey.toString(),
              ...jsonDecode(utf8.decode(e.payload!)),
            })
        .toList();
  }

  /// Costruisce una richiesta locale; nessuna rimozione nello store o conformità GDPR.
  Future<void> patientGdprDeletion(String eventId) async {
    await _ledger.requestPrune(
      targetEventId: eventId,
      reason: PruneReason.gdprArticle17,
    );
  }
}
```

**Scenari chiave:**
- **Aderenza terapeutica:** Una conferma firmata è un evento tecnico locale; non attesta assunzione reale dei farmaci, identità umana o completezza del diario.
- **Secondo parere:** `validateChain()` è un'operazione del riferimento, non una garanzia completa di autenticità o inalterabilità del diario clinico.
- **Paziente incapacitato:** Share Shamir valide possono ricostruire la chiave privata, non attestano disponibilità, accesso completo o custodia del diario clinico.
- **Cambio medico:** Un archivio locale distinto non attesta conservazione completa, integrità applicativa o migrazione dei dati tra dispositivi.

---

## 4. Notarizzazione Prove Digitali (Due Testimoni)

**Descrizione:** Schema illustrativo per registrare hash SHA-256 di documenti, foto o altri file. L'hash e il ledger di riferimento non attestano da soli provenienza, esistenza a data certa o valore probatorio legale.

**Perché Styx:**
- La catena hash consente controlli locali di riferimento; non attesta notarizzazione, data certa o completezza applicativa
- La facciata crea eventi locali; non replica automaticamente lo storico né elimina i punti di fallimento
- Le firme Ed25519 non attestano da sole l'identità umana di chi presenta un documento
- Il vector clock fornisce ordinamento causale preciso anche senza server di timestamp centralizzato
- Nessun costo di transazione per registrare localmente l'hash; l'operazione non costituisce notarizzazione o data certa

**Tipi di evento usati:** `transaction`, `message`

**Esempio di integrazione:**

```dart
import 'dart:convert';
import 'dart:typed_data';
import 'package:crypto/crypto.dart';
import 'package:styx/styx.dart';

class DigitalNotaryApp {
  late final SovereignLedger _ledger;

  Future<void> initialize() async {
    _ledger = SovereignLedger(
      config: LedgerConfig(
        relayUrls: ['wss://relay.damus.io', 'wss://nos.lol'],
      ),
      ledgerStore: MyLedgerStore(),
    );
    await _ledger.initialize();
  }

  /// Registra localmente l'hash di un file; nessuna notarizzazione o data certa.
  Future<void> notarizeDocument({
    required Uint8List fileBytes,
    required String fileName,
    required String mimeType,
    String? description,
  }) async {
    final fileHash = sha256.convert(fileBytes).toString();

    await _ledger.sendTransaction(
      payload: utf8.encode(jsonEncode({
        'type': 'notarization',
        'fileHash': fileHash,
        'fileName': fileName,
        'mimeType': mimeType,
        'fileSizeBytes': fileBytes.length,
        'description': description,
        'timestamp': DateTime.now().toIso8601String(),
      })),
    );
  }

  /// Confronta l'hash di un file con un evento locale esistente.
  Future<Map<String, dynamic>?> verifyDocument(Uint8List fileBytes) async {
    final fileHash = sha256.convert(fileBytes).toString();
    final events = await _ledger.getHistory();

    for (final event in events) {
      if (event.eventType != EventType.transaction || event.isPruned) continue;
      final data = jsonDecode(utf8.decode(event.payload!));
      if (data['type'] == 'notarization' && data['fileHash'] == fileHash) {
        return {
          'found': true,
          'notarizedAt': data['timestamp'],
          'notarizedBy': event.senderPublicKey.toString(),
          'eventId': event.eventId,
        };
      }
    }
    return null;
  }

  /// Aggiunge un'annotazione locale a un evento di riferimento.
  Future<void> annotateNotarization({
    required String notarizationEventId,
    required String annotation,
  }) async {
    await _ledger.sendMessage(
      payload: utf8.encode(jsonEncode({
        'type': 'annotation',
        'notarizationRef': notarizationEventId,
        'annotation': annotation,
        'timestamp': DateTime.now().toIso8601String(),
      })),
    );
  }

  /// Esegue i controlli locali della catena; non attesta integrità applicativa completa.
  Future<bool> verifyChainIntegrity() async {
    final error = await _ledger.validateChain();
    return error == null;
  }

  /// Elenca gli eventi locali di riferimento con metadati.
  Future<List<Map<String, dynamic>>> listNotarizations() async {
    final events = await _ledger.getHistory();
    return events
        .where((e) => e.eventType == EventType.transaction && !e.isPruned)
        .map((e) => {
              'eventId': e.eventId,
              'author': e.senderPublicKey.toString(),
              ...jsonDecode(utf8.decode(e.payload!)),
            })
        .where((data) => data['type'] == 'notarization')
        .toList();
  }
}
```

**Scenari chiave:**
- **Proprietà intellettuale:** Hash e timestamp dei bozzetti sono dati tecnici, non prova autonoma di anteriorità.
- **Documentazione immobiliare:** Registrare l'hash di una foto non attesta da solo lo stato reale dell'immobile o la data dello scatto.
- **Verifica indipendente:** `validateChain()` non costituisce una garanzia completa di autenticità, completezza o inalterabilità della storia applicativa.

---

## 5. Custodia Condivisa Figli

**Descrizione:** Schema illustrativo per eventi relativi a custodia condivisa, spese e accordi. Le firme e i controlli locali della catena non attestano identità umana, completezza applicativa o valore probatorio legale.

**Perché Styx:**
- Il ledger firmato non attesta da solo valore probatorio legale degli scambi di custodia
- I messaggi firmati sono dati tecnici, non prova autonoma di fatti avvenuti nel mondo reale
- Il pruning unilaterale di riferimento rimuove logicamente payload selezionati; non attesta conformità GDPR o cancellazione delle altre copie
- Lo schema non attesta protezione completa dei dati familiari; le infrastrutture osservano metadati
- Tor non è disponibile; il profilo `paranoid` non impedisce la correlazione dei metadati osservabili dai relay

**Tipi di evento usati:** `transaction`, `message`, `config`

**Esempio di integrazione:**

```dart
import 'dart:convert';
import 'dart:typed_data';
import 'package:styx/styx.dart';

class CustodyApp {
  late final SovereignLedger _ledger;

  Future<void> initialize() async {
    _ledger = SovereignLedger(
      config: LedgerConfig(
        relayUrls: ['wss://relay.damus.io', 'wss://nos.lol'],
        privacyProfile: PrivacyProfile.paranoid,
        // Historical opt-in: Tor routing is unavailable; initialization rejects.
        enableTor: true,
      ),
      ledgerStore: MyLedgerStore(),
    );
    await _ledger.initialize();
  }

  /// Registra uno scambio di custodia.
  Future<void> logCustodyExchange({
    required String childName,
    required String fromParent,
    required String toParent,
    required String location,
  }) async {
    await _ledger.sendTransaction(
      payload: utf8.encode(jsonEncode({
        'type': 'custody_exchange',
        'child': childName,
        'from': fromParent,
        'to': toParent,
        'location': location,
        'timestamp': DateTime.now().toIso8601String(),
      })),
    );
  }

  /// Registra una spesa per il figlio.
  Future<void> logChildExpense({
    required double amount,
    required String category,
    required String description,
  }) async {
    await _ledger.sendTransaction(
      payload: utf8.encode(jsonEncode({
        'type': 'child_expense',
        'amount': amount,
        'category': category,
        'description': description,
        'currency': 'EUR',
        'timestamp': DateTime.now().toIso8601String(),
      })),
    );
  }

  /// Crea un evento locale di comunicazione, senza consegna o valore formale attestati.
  Future<void> sendFormalMessage(String text) async {
    await _ledger.sendMessage(
      payload: utf8.encode(jsonEncode({
        'text': text,
        'timestamp': DateTime.now().toIso8601String(),
      })),
    );
  }

  /// Calcola il totale delle spese per categoria in un periodo.
  Future<Map<String, double>> expenseSummary({
    required DateTime from,
    required DateTime to,
  }) async {
    final events = await _ledger.getHistoryRange(from: from, to: to);
    final summary = <String, double>{};

    for (final event in events) {
      if (event.eventType != EventType.transaction || event.isPruned) continue;
      final data = jsonDecode(utf8.decode(event.payload!));
      if (data['type'] == 'child_expense') {
        final cat = data['category'] as String;
        summary[cat] = (summary[cat] ?? 0) + (data['amount'] as num).toDouble();
      }
    }
    return summary;
  }

  /// Costruisce una richiesta locale; nessuna rimozione nello store o conformità GDPR.
  Future<void> gdprDelete(String eventId) async {
    await _ledger.requestPrune(
      targetEventId: eventId,
      reason: PruneReason.gdprArticle17,
    );
  }

  /// Controlli locali sulla catena di riferimento; nessuna attestazione legale.
  Future<bool> verifyForLegal() async {
    final error = await _ledger.validateChain();
    return error == null;
    // L'esito riguarda hash, firme rispetto alle chiavi evento e ordinamento HLC.
    // Non attesta identità genitoriale, completezza o integrità applicativa completa.
  }
}
```

**Scenari chiave:**
- **Contestazione:** Un evento firmato è un dato tecnico; non costituisce da solo prova inconfutabile di uno scambio avvenuto nel mondo reale.
- **Limite privacy:** Tor non è disponibile; i profili push non impediscono la correlazione dei metadati osservabili dai relay.
- **Rimozione logica:** Rimuovere il payload non attesta conformità GDPR, verificabilità completa o cancellazione di altre copie.

---

## 6. Contratti Freelancer-Cliente

**Descrizione:** Schema illustrativo per proposte, accettazioni, consegne e conferme di pagamento come eventi firmati. Firme e catena hash non attestano un'integrità applicativa completa o l'immutabilità degli accordi.

**Perché Styx:**
- Firme su eventi locali non attestano un registro bilaterale sincronizzato, identità umana o impegni giuridici
- Il merge di riferimento ordina gli eventi disponibili; non attesta sincronizzazione o convergenza di dispositivi reali
- La policy di riferimento identifica eventi scaduti; esecuzione della rimozione e gestione della documentazione restano separate
- Lo schema non elimina i rischi di esposizione dei dati o dei metadati presso terze parti

**Tipi di evento usati:** `transaction`, `message`, `config`

**Esempio di integrazione:**

```dart
import 'dart:convert';
import 'dart:typed_data';
import 'package:styx/styx.dart';

class FreelanceContractApp {
  late final SovereignLedger _ledger;

  Future<void> initialize() async {
    _ledger = SovereignLedger(
      config: LedgerConfig(
        relayUrls: ['wss://relay.damus.io', 'wss://nos.lol'],
        retentionPeriod: Duration(days: 365 * 5),
        retentionTypes: [EventType.message],
      ),
      ledgerStore: MyLedgerStore(),
    );
    await _ledger.initialize();
  }

  /// Propone un nuovo accordo/milestone.
  Future<void> proposeAgreement({
    required String title,
    required String terms,
    required double amount,
    required DateTime deadline,
  }) async {
    await _ledger.sendTransaction(
      payload: utf8.encode(jsonEncode({
        'type': 'proposal',
        'title': title,
        'terms': terms,
        'amount': amount,
        'currency': 'EUR',
        'deadline': deadline.toIso8601String(),
        'timestamp': DateTime.now().toIso8601String(),
      })),
    );
  }

  /// Accetta un accordo proposto dal peer.
  Future<void> acceptAgreement({required String proposalEventId}) async {
    await _ledger.sendTransaction(
      payload: utf8.encode(jsonEncode({
        'type': 'acceptance',
        'proposalRef': proposalEventId,
        'timestamp': DateTime.now().toIso8601String(),
      })),
    );
  }

  /// Il freelancer segna una milestone come completata, allegando l'hash del deliverable.
  Future<void> completeMilestone({
    required String milestoneId,
    required String deliverableHash,
  }) async {
    await _ledger.sendTransaction(
      payload: utf8.encode(jsonEncode({
        'type': 'milestone_complete',
        'milestoneRef': milestoneId,
        'deliverableHash': deliverableHash,
        'timestamp': DateTime.now().toIso8601String(),
      })),
    );
  }

  /// Il cliente conferma il pagamento.
  Future<void> confirmPayment({
    required String milestoneId,
    required double amount,
    required String paymentRef,
  }) async {
    await _ledger.sendTransaction(
      payload: utf8.encode(jsonEncode({
        'type': 'payment',
        'milestoneRef': milestoneId,
        'amount': amount,
        'paymentRef': paymentRef,
        'timestamp': DateTime.now().toIso8601String(),
      })),
    );
  }

  /// Comunicazioni informali legate al progetto.
  Future<void> sendProjectMessage(String text) async {
    await _ledger.sendMessage(
      payload: utf8.encode(jsonEncode({
        'text': text,
        'timestamp': DateTime.now().toIso8601String(),
      })),
    );
  }

  /// Verifica lo stato di tutti gli accordi.
  Future<List<Map<String, dynamic>>> getAgreementStatus() async {
    final events = await _ledger.getHistory();
    return events
        .where((e) => e.eventType == EventType.transaction && !e.isPruned)
        .map((e) => {
              'eventId': e.eventId,
              'author': e.senderPublicKey.toString(),
              ...jsonDecode(utf8.decode(e.payload!)),
            })
        .toList();
  }
}
```

**Scenari chiave:**
- **Disputa su una milestone:** L'evento con `deliverableHash` non attesta da solo completamento o ricezione del lavoro.
- **Pagamento contestato:** Firme e catena hash non attestano da sole un pagamento reale o l'integrità applicativa completa della cronologia.
- **Scadenza documentale:** Dopo 5 anni, la retention policy identifica le comunicazioni informali scadute per il pruning, mantenendo intatti gli eventi transazionali (proposte, accettazioni, pagamenti).

---

## 7. App di Accountability (Sobrietà, Fitness, Studio)

**Descrizione:** Schema illustrativo per registrare check-in firmati tra due persone. Questi eventi non attestano da soli progressi reali, onestà del contenuto o integrità applicativa completa.

**Perché Styx:**
- I check-in firmati sono dati tecnici; firme e orologi non attestano da soli veridicità o tempo reale dei progressi
- Lo schema non è qualificato per dati personali sensibili né attesta riservatezza completa rispetto a terze parti
- I check-in sono eventi locali; la facciata non fornisce sincronizzazione offline automatica
- `requestPrune` costruisce un evento di richiesta; l'eventuale rimozione logica locale richiede esecuzione esplicita separata e non cancella le altre copie

**Tipi di evento usati:** `transaction`, `message`, `config`

**Esempio di integrazione:**

```dart
import 'dart:convert';
import 'dart:typed_data';
import 'package:styx/styx.dart';

class AccountabilityApp {
  late final SovereignLedger _ledger;

  Future<void> initialize() async {
    _ledger = SovereignLedger(
      config: LedgerConfig(
        relayUrls: ['wss://relay.damus.io', 'wss://nos.lol'],
        privacyProfile: PrivacyProfile.private,
        pushBridgeUrl: 'https://push.accountability.example',
      ),
      ledgerStore: MyLedgerStore(),
    );
    await _ledger.initialize();
  }

  /// Configura l'obiettivo condiviso.
  Future<void> setGoal({
    required String goalType,
    required String description,
    required int targetDays,
  }) async {
    await _ledger.sendConfig(
      payload: utf8.encode(jsonEncode({
        'type': 'goal_setup',
        'goalType': goalType,
        'description': description,
        'targetDays': targetDays,
        'startDate': DateTime.now().toIso8601String(),
      })),
    );
  }

  /// Registra un check-in giornaliero con metriche.
  Future<void> dailyCheckIn({
    required bool success,
    required Map<String, dynamic> metrics,
    String? note,
  }) async {
    await _ledger.sendTransaction(
      payload: utf8.encode(jsonEncode({
        'type': 'daily_checkin',
        'success': success,
        'metrics': metrics, // es. {'weight': 78.5, 'steps': 8200}
        'note': note,
        'timestamp': DateTime.now().toIso8601String(),
      })),
    );
  }

  /// Crea un messaggio locale, senza consegna al partner attestata.
  Future<void> sendEncouragement(String text) async {
    await _ledger.sendMessage(
      payload: utf8.encode(jsonEncode({
        'text': text,
        'timestamp': DateTime.now().toIso8601String(),
      })),
    );
  }

  /// Calcola la streak corrente (giorni consecutivi di successo).
  Future<int> getCurrentStreak() async {
    final events = await _ledger.getHistory();
    int streak = 0;
    final myKey = _ledger.identity!.publicKey.toString();

    for (final event in events.reversed) {
      if (event.eventType != EventType.transaction || event.isPruned) continue;
      if (event.senderPublicKey.toString() != myKey) continue;

      final data = jsonDecode(utf8.decode(event.payload!));
      if (data['type'] != 'daily_checkin') continue;

      if (data['success'] == true) {
        streak++;
      } else {
        break;
      }
    }
    return streak;
  }

  /// Costruisce richieste locali, senza append, consegna o cancellazione nello store.
  Future<void> cleanupAfterGoalReached() async {
    final events = await _ledger.getHistory();
    for (final event in events) {
      if (event.eventType == EventType.transaction && !event.isPruned) {
        await _ledger.requestPrune(
          targetEventId: event.eventId,
          reason: PruneReason.userRequest,
        );
      }
    }
  }
}
```

**Scenari chiave:**
- **Attendibilità del check-in:** Firme Ed25519 e timestamp HLC non attestano da soli veridicità, tempo reale o integrità applicativa completa.
- **Privacy dei dati sensibili:** Il profilo `private` e le push dummy non attestano occultamento dei metadati o dei pattern temporali.
- **Obiettivo raggiunto:** La rimozione logica bilaterale dei payload non attesta cancellazione delle altre copie, verificabilità completa o raggiungimento reale dell'obiettivo.

---

## 8. Dead Man's Switch / Eredità Digitale

**Descrizione:** Schema illustrativo storico per check-in e riferimenti a backup Shamir, non un servizio operativo di eredità digitale. La ricostruzione richiede share valide e disponibili; non sono qualificati accesso futuro, disponibilità, consegna di avvisi o gestione di credenziali sensibili.

**Perché Styx:**
- Il backup Shamir divide la chiave privata tra più eredi con soglia configurabile
- Il ledger firmato di riferimento non attesta un inventario patrimoniale completo, immutabile o qualificato
- Il re-keying costruisce un evento di riferimento; non attesta migrazione operativa o trasferimento formale dell'identità a un erede
- Tor non è disponibile; il profilo `private` non attesta anonimato o protezione completa dei dati patrimoniali
- Nessuna retention policy: i dati patrimoniali devono persistere indefinitamente

**Tipi di evento usati:** `transaction`, `message`, `config`

**Esempio di integrazione:**

```dart
import 'dart:convert';
import 'dart:typed_data';
import 'package:styx/styx.dart';

class DigitalEstateApp {
  late final SovereignLedger _ledger;

  Future<void> initialize() async {
    _ledger = SovereignLedger(
      config: LedgerConfig(
        relayUrls: ['wss://relay.damus.io', 'wss://nos.lol'],
        privacyProfile: PrivacyProfile.private,
        // Historical opt-in: Tor routing is unavailable; initialization rejects.
        enableTor: true,
        // Nessuna retention policy: i dati patrimoniali sono permanenti.
      ),
      ledgerStore: MyLedgerStore(),
    );
    await _ledger.initialize();
  }

  /// Configura l'intervallo del dead man's switch.
  Future<void> configureDeadManSwitch({required int checkInDays}) async {
    await _ledger.sendConfig(
      payload: utf8.encode(jsonEncode({
        'type': 'dead_man_switch_config',
        'checkInIntervalDays': checkInDays,
        'timestamp': DateTime.now().toIso8601String(),
      })),
    );
  }

  /// Il titolare esegue il check-in periodico ("sono ancora qui").
  Future<void> checkIn() async {
    await _ledger.sendTransaction(
      payload: utf8.encode(jsonEncode({
        'type': 'alive_checkin',
        'timestamp': DateTime.now().toIso8601String(),
      })),
    );
  }

  /// Registra un bene nell'inventario patrimoniale.
  Future<void> registerAsset({
    required String assetType,
    required String description,
    required Map<String, dynamic> details,
  }) async {
    await _ledger.sendTransaction(
      payload: utf8.encode(jsonEncode({
        'type': 'asset_registration',
        'assetType': assetType, // 'crypto_wallet', 'bank_account', 'property', ...
        'description': description,
        'details': details,
        'timestamp': DateTime.now().toIso8601String(),
      })),
    );
  }

  /// Registra istruzioni da seguire in caso di incapacità.
  Future<void> recordDirective({
    required String directiveType,
    required String instructions,
  }) async {
    await _ledger.sendMessage(
      payload: utf8.encode(jsonEncode({
        'type': 'directive',
        'directiveType': directiveType, // 'medical', 'financial', 'digital_assets'
        'instructions': instructions,
        'timestamp': DateTime.now().toIso8601String(),
      })),
    );
  }

  /// Prepara il backup Shamir per gli eredi.
  Future<Map<String, String>> prepareInheritanceBackup({
    required List<String> heirNames,
    required int threshold,
  }) async {
    final shares = await _ledger.createIdentityBackup(
      threshold: threshold,
      totalShares: heirNames.length,
    );
    return Map.fromIterables(heirNames, shares);
    // Esempio: {'Figlio Marco': share1, 'Figlia Anna': share2, 'Avv. Rossi': share3}
    // Servono almeno `threshold` share per ricostruire la chiave.
  }

  /// Il fiduciario verifica se il titolare ha mancato il check-in.
  Future<bool> isCheckInOverdue({required int maxDays}) async {
    final events = await _ledger.getHistory();
    final now = DateTime.now();

    for (final event in events.reversed) {
      if (event.eventType != EventType.transaction || event.isPruned) continue;
      final data = jsonDecode(utf8.decode(event.payload!));
      if (data['type'] == 'alive_checkin') {
        final checkinTime = DateTime.parse(data['timestamp'] as String);
        return now.difference(checkinTime).inDays > maxDays;
      }
    }
    return true; // nessun check-in trovato
  }

  /// L'erede ricostruisce l'identità del titolare dalle share Shamir.
  Future<void> restoreFromInheritance(List<String> collectedShares) async {
    final restoredLedger = SovereignLedger(
      config: LedgerConfig(
        relayUrls: ['wss://relay.damus.io', 'wss://nos.lol'],
      ),
      ledgerStore: MyLedgerStore(),
    );
    await restoredLedger.initialize();
    await restoredLedger.restoreIdentity(shares: collectedShares);
  }
}
```

**Scenari chiave:**
- **Decesso del titolare:** Share Shamir valide possono ricostruire soltanto la chiave privata locale, non l'inventario patrimoniale o lo storico. Disponibilità e custodia dei dati richiedono gestione separata; nessun flusso successorio qualificato è attestato.
- **Falso allarme:** Un check-in registra soltanto un evento locale, non una prova di presenza fisica, stato di salute o continuità reale.
- **Cambio fiduciario:** `blessNewDevice` costruisce un evento di riferimento in memoria, senza append, consegna, migrazione dello storico o trasferimento formale di ruolo o gestione.

---

## 9. Tracciamento Consegne Peer-to-Peer

**Descrizione:** Schema illustrativo per checkpoint e conferme firmati tra mittente e corriere. Non è un'applicazione qualificata per consegne di valore, documenti legali o farmaci, né una garanzia completa di catena di custodia.

**Perché Styx:**
- Lo schema registra eventi firmati rispetto a chiavi; non attesta passaggi di mano reali, identità umana o una catena di custodia completa
- Il pairing QR consente di collegare mittente e corriere al momento del ritiro
- La geolocalizzazione nel payload non attesta da sola il percorso reale o la provenienza del dato
- La creazione di eventi locali non attesta consegna o sincronizzazione offline tra peer

**Tipi di evento usati:** `transaction`, `message`, `config`

**Esempio di integrazione:**

```dart
import 'dart:convert';
import 'dart:typed_data';
import 'package:styx/styx.dart';

class DeliveryTrackingApp {
  late final SovereignLedger _ledger;

  Future<void> initialize() async {
    _ledger = SovereignLedger(
      config: LedgerConfig(
        relayUrls: ['wss://relay.damus.io', 'wss://nos.lol'],
        pushBridgeUrl: 'https://push.deliverytrack.example',
        privacyProfile: PrivacyProfile.balanced,
        retentionPeriod: Duration(days: 90),
        retentionTypes: [EventType.message],
      ),
      ledgerStore: MyLedgerStore(),
    );
    await _ledger.initialize();
  }

  /// Pairing QR al momento del ritiro del pacco.
  Future<String> generatePickupQr() async {
    final qr = await _ledger.generatePairingQr();
    return qr.toQrPayload();
  }

  Future<bool> scanPickupQr(String qrPayload) async {
    final result = await _ledger.processPairingQr(qrPayload);
    if (result.isValid) {
      await _ledger.confirmPairing(peerAlias: 'Corriere');
      return true;
    }
    return false;
  }

  /// Registra il ritiro del pacco.
  Future<void> logPickup({
    required String packageId,
    required String description,
    required double lat,
    required double lng,
  }) async {
    await _ledger.sendTransaction(
      payload: utf8.encode(jsonEncode({
        'type': 'pickup',
        'packageId': packageId,
        'description': description,
        'location': {'lat': lat, 'lng': lng},
        'timestamp': DateTime.now().toIso8601String(),
      })),
    );
  }

  /// Registra un checkpoint durante il trasporto.
  Future<void> logCheckpoint({
    required String packageId,
    required double lat,
    required double lng,
    String? note,
  }) async {
    await _ledger.sendTransaction(
      payload: utf8.encode(jsonEncode({
        'type': 'checkpoint',
        'packageId': packageId,
        'location': {'lat': lat, 'lng': lng},
        'note': note,
        'timestamp': DateTime.now().toIso8601String(),
      })),
    );
  }

  /// Conferma la consegna con firma del destinatario.
  Future<void> confirmDelivery({
    required String packageId,
    required double lat,
    required double lng,
    required String recipientNote,
  }) async {
    await _ledger.sendTransaction(
      payload: utf8.encode(jsonEncode({
        'type': 'delivery_confirmed',
        'packageId': packageId,
        'location': {'lat': lat, 'lng': lng},
        'recipientNote': recipientNote,
        'timestamp': DateTime.now().toIso8601String(),
      })),
    );
  }

  /// Segnala un problema con la consegna.
  Future<void> reportIssue({
    required String packageId,
    required String issue,
  }) async {
    await _ledger.sendMessage(
      payload: utf8.encode(jsonEncode({
        'type': 'delivery_issue',
        'packageId': packageId,
        'issue': issue,
        'timestamp': DateTime.now().toIso8601String(),
      })),
    );
  }

  /// Traccia lo stato attuale di un pacco.
  Future<String> getPackageStatus(String packageId) async {
    final events = await _ledger.getHistory();
    String lastStatus = 'unknown';

    for (final event in events) {
      if (event.eventType != EventType.transaction || event.isPruned) continue;
      final data = jsonDecode(utf8.decode(event.payload!));
      if (data['packageId'] == packageId) {
        lastStatus = data['type'] as String;
      }
    }
    return lastStatus;
  }
}
```

**Scenari chiave:**
- **Pacco di valore:** Lo schema usa QR e checkpoint firmati; non attesta un'autenticazione completa o prova incontestabile del percorso reale.
- **Consegna contestata:** L'evento `delivery_confirmed` firmato non attesta da solo una consegna avvenuta nel mondo reale.
- **Zone senza copertura:** La facciata crea eventi locali, senza accodamento outbox o sincronizzazione automatica alla riconnessione.

---

## 10. Caregiver / Assistenza Anziani con SOS

**Descrizione:** Schema illustrativo per visite, farmaci, parametri e segnalazioni tra caregiver e assistito. Il ledger non attesta un registro incontestabile delle cure prestate o un'applicazione qualificata; l'SOS di riferimento non è un servizio di emergenza.

**Perché Styx:**
- `sendSOS` crea un evento locale con i dati forniti, senza garanzia di invio, ricezione remota o assistenza di emergenza
- Firme e timestamp non attestano da soli veridicità, data certa o completezza delle cure registrate
- Il profilo privacy `private` non attesta protezione dei metadati di registrazione, instradamento e temporizzazione delle push
- Il backup Shamir permette all'anziano di distribuire l'accesso alla propria identità tra familiari fidati
- La catena hash non attesta da sola integrità applicativa completa o correttezza clinica del registro

**Tipi di evento usati:** `transaction`, `sos`, `message`, `config`

**Esempio di integrazione:**

```dart
import 'dart:convert';
import 'dart:typed_data';
import 'package:styx/styx.dart';

class CaregiverApp {
  late final SovereignLedger _ledger;

  Future<void> initialize() async {
    _ledger = SovereignLedger(
      config: LedgerConfig(
        relayUrls: ['wss://relay.damus.io', 'wss://nos.lol'],
        privacyProfile: PrivacyProfile.private,
        pushBridgeUrl: 'https://push.caregiver.example',
      ),
      ledgerStore: MyLedgerStore(),
    );
    await _ledger.initialize();
  }

  /// Il caregiver registra la somministrazione di un farmaco.
  Future<void> logMedication({
    required String medication,
    required String dosage,
    String? notes,
  }) async {
    await _ledger.sendTransaction(
      payload: utf8.encode(jsonEncode({
        'type': 'medication',
        'medication': medication,
        'dosage': dosage,
        'notes': notes,
        'timestamp': DateTime.now().toIso8601String(),
      })),
    );
  }

  /// Il caregiver registra i parametri vitali dell'assistito.
  Future<void> logVitals({
    required Map<String, dynamic> vitals,
    String? notes,
  }) async {
    await _ledger.sendTransaction(
      payload: utf8.encode(jsonEncode({
        'type': 'vitals',
        'vitals': vitals, // es. {'pressure': '120/80', 'heartRate': 72, 'temp': 36.5}
        'notes': notes,
        'timestamp': DateTime.now().toIso8601String(),
      })),
    );
  }

  /// Crea un evento SOS locale con posizione; nessuna ricezione remota attestata.
  Future<void> sendEmergency({
    required double lat,
    required double lng,
    required String description,
  }) async {
    await _ledger.sendSOS(
      payload: utf8.encode(jsonEncode({
        'type': 'emergency',
        'location': {'lat': lat, 'lng': lng},
        'description': description,
        'timestamp': DateTime.now().toIso8601String(),
      })),
    );
  }

  /// Superficie illustrativa locale; nessuna ricezione peer degli SOS in tempo reale.
  void onEmergency(void Function(Map<String, dynamic>) callback) {
    _ledger.eventStream.eventsByType(EventType.sos).listen((event) {
      callback(jsonDecode(utf8.decode(event.payload!)));
    });
  }

  /// Crea backup dell'identità dell'anziano distribuito tra familiari.
  Future<List<String>> backupElderlyIdentity() async {
    return await _ledger.createIdentityBackup(
      threshold: 2,
      totalShares: 3,
    );
    // share[0] → figlio/a
    // share[1] → altro familiare
    // share[2] → cassetta di sicurezza
  }

  /// Storico delle cure prestate in un intervallo.
  Future<List<Map<String, dynamic>>> getCareLog({
    required DateTime from,
    required DateTime to,
  }) async {
    final events = await _ledger.getHistoryRange(from: from, to: to);
    return events
        .where((e) => e.eventType == EventType.transaction && !e.isPruned)
        .map((e) => {
              'author': e.senderPublicKey.toString(),
              ...jsonDecode(utf8.decode(e.payload!)),
            })
        .toList();
  }

  /// Controlli tecnici locali della catena; nessuna attestazione di integrità completa.
  Future<bool> verifyCareLog() async {
    final error = await _ledger.validateChain();
    return error == null;
  }
}
```

**Scenari chiave:**
- **Caduta dell'anziano:** Lo schema descrive un evento SOS, non un servizio di emergenza qualificato; le push non attestano riservatezza completa dei dati o dei metadati.
- **Verifica delle cure:** `validateChain()` è un'operazione di riferimento, non una garanzia completa di autenticità, completezza o inalterabilità delle cure registrate.
- **Cambio telefono dell'anziano:** `blessNewDevice` costruisce un evento locale di riferimento; non effettua migrazione operativa, consegna o sincronizzazione dello storico al nuovo dispositivo.
- **Anziano incapacitato:** Share Shamir valide ricostruiscono soltanto la chiave privata locale, non il registro clinico. Disponibilità e custodia del diario richiedono gestione separata; non è un flusso qualificato di emergenza medica.

---

## Riepilogo delle Feature Styx per Caso d'Uso

Le spunte indicano soltanto componenti richiamati dagli schemi storici, non capacità applicative qualificate. La rimozione è logica e non attesta conformità GDPR. Tor è indisponibile in tutti i casi.

| Applicazione | Hash Chain | Firme Ed25519 | SOS | Rimozione logica | Shamir Backup | Tor | Push Privacy | Pairing QR | Pairing Remoto | Retention Policy |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| Messaggistica P2P | ✓ | ✓ | | ✓ | | — | ✓ | ✓ | ✓ | |
| Segnalazioni lavorative | ✓ | ✓ | ✓ | ✓ | | — | ✓ | | ✓ | |
| Diario clinico | ✓ | ✓ | | ✓ | ✓ | | ✓ | ✓ | | ✓ |
| Notarizzazione | ✓ | ✓ | | | | | | ✓ | ✓ | |
| Custodia figli | ✓ | ✓ | | ✓ | | — | ✓ | | ✓ | |
| Contratti freelancer | ✓ | ✓ | | | | | | ✓ | ✓ | ✓ |
| Accountability | ✓ | ✓ | | ✓ | | | ✓ | ✓ | ✓ | |
| Eredità digitale | ✓ | ✓ | | | ✓ | — | ✓ | ✓ | | |
| Consegne P2P | ✓ | ✓ | | | | | ✓ | ✓ | | ✓ |
| Caregiver con SOS | ✓ | ✓ | ✓ | | ✓ | | ✓ | ✓ | | |
