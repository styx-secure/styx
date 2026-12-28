// Configuration-only tests: no relay connection is ever started here.
import { describe, test, expect } from '@jest/globals';
import { createStyxClient, SDK_INTERFACE_VERSION } from '../../src/sdk/index.js';
import { isAllowedRelayUrl, isPublicRelayHost } from '../../src/sdk/relay-url.js';
import * as relayUrls from '../../src/sdk/relay-url.js';

const SEP = ':' + '/' + '/';
const host = ['relay', 'example', 'test'].join('.');
const url = (authority, scheme = 'wss', suffix = '') => [scheme, SEP, authority, suffix].join('');
const config = (overrides = {}) => ({
  interfaceVersion: SDK_INTERFACE_VERSION,
  relays: [`ws${SEP}127.0.0.1:7000`],
  ports: {
    storage: { put() {}, get() {}, update() {}, remove() {}, list() {} },
    session: { seal() {}, open() {} },
    identity: { getPublicKey() {}, sign() {} },
  },
  ...overrides,
});
const code = (value) => createStyxClient(value).code;

test('caller-allowlisted wss configuration is accepted without calling a port', () => {
  const value = config({ publicRelayHosts: [host], relays: [url(host)] });
  let calls = 0;
  for (const port of Object.values(value.ports)) {
    for (const name of Object.keys(port)) port[name] = () => { calls += 1; throw new Error('port called'); };
  }
  expect(createStyxClient(value).ok).toBe(true);
  expect(calls).toBe(0);
});

describe('M3-PUBLIC-RELAYS exact configuration', () => {
  const long253 = ['a'.repeat(63), 'b'.repeat(63), 'c'.repeat(63), 'd'.repeat(61)].join('.');
  const valid = [host, 'a.b', 'xn--bcher-kva.example.test', 'relay.0xzz', `${'a'.repeat(63)}.test`, long253];
  const invalid = ['', 'single', 'Relay.example.test', 'relay..example.test', '.relay.test', 'relay.test.',
    '-a.test', 'a-.test', `${'a'.repeat(64)}.test`, `${long253}d`, 'relay.123', 'relay.0x7f',
    'relay.0x', 'relay.0XAB', '127.0.0.1', '[::1]', 'relay_1.test', 'relay%2e.test', 'relay.test:443',
    'bücher.test', 'relay.test\n', 'relay.test\r', 'relay.test\u2028', 'relay.test\u2029'];

  test.each(valid)('accepts exact ASCII host %s', (name) => {
    expect(isPublicRelayHost(name)).toBe(true);
    expect(createStyxClient(config({ publicRelayHosts: [name], relays: [url(name)] })).ok).toBe(true);
  });
  test.each(invalid)('rejects malformed host %s', (name) => {
    expect(isPublicRelayHost(name)).toBe(false);
    expect(code(config({ publicRelayHosts: [name] }))).toBe('E_SDK_INVALID_CONFIG');
  });
  test('list type, count, distinctness, sparse/accessor entries; absent differs from undefined', () => {
    const names = Array.from({ length: 16 }, (_, i) => `r${i}.example.test`);
    expect(createStyxClient(config({ publicRelayHosts: names })).ok).toBe(true);
    expect(createStyxClient(config()).ok).toBe(true);
    const getter = [host];
    Object.defineProperty(getter, '0', { get() { throw new Error('never read'); } });
    for (const value of [[], [...names, 'last.example.test'], [host, host], host, null, undefined, [1], [host, ,], getter]) {
      expect(code(config({ publicRelayHosts: value }))).toBe('E_SDK_INVALID_CONFIG');
    }
    const ownGetter = config();
    Object.defineProperty(ownGetter, 'publicRelayHosts', { get() { throw new Error('never read'); } });
    expect(code(ownGetter)).toBe('E_SDK_INVALID_CONFIG');
  });
  test.each([url(host), url(host, 'wss', '/'), url(host.toUpperCase(), 'WSS')])('accepts unchanged remote string %s', (value) => {
    expect(isAllowedRelayUrl(value, [host])).toBe(true);
    expect(createStyxClient(config({ publicRelayHosts: [host], relays: [value] })).ok).toBe(true);
    expect(code(config({ relays: [value] }))).toBe('E_SDK_INVALID_CONFIG');
  });
  test.each([
    url(host, 'ws'), url(`${host}:`), url(`${host}:443`), url(`${host}:8443`), url(host, 'wss', '/x'),
    url(host, 'wss', '?x=1'), url(host, 'wss', '#f'), url(`u@${host}`), url('other.example.test'),
    url(`${host}.`), url('10.0.0.1'), url('[2001:db8::1]'), url(host, 'wss', '//'),
    url(host, 'wss', '\n'), url('relay%2eexample.test'), url(host, 'wss', '/?'), url(host, 'wss', '/#'),
  ])('rejects remote string %s', (value) => {
    expect(isAllowedRelayUrl(value, [host])).toBe(false);
    expect(code(config({ publicRelayHosts: [host], relays: [value] }))).toBe('E_SDK_INVALID_CONFIG');
  });
  test('old version is unsupported before malformed fields', () => {
    expect(SDK_INTERFACE_VERSION).toBe('styx-m3-sdk/0.4.0-experimental');
    expect(code(config({ interfaceVersion: 'styx-m3-sdk/0.1.0-experimental', publicRelayHosts: [] })))
      .toBe('E_SDK_UNSUPPORTED_VERSION');
  });
});

test('an old-version inbound event is discarded before session open; admitted URL is unchanged', async () => {
  const original = globalThis.WebSocket;
  const sockets = [];
  let opened = 0;
  const events = [];
  const endpoint = url(host.toUpperCase(), 'WSS', '/');
  class SyntheticSocket {
    static OPEN = 1;
    constructor(address) {
      this.address = address;
      this.readyState = 0;
      sockets.push(this);
      queueMicrotask(() => { this.readyState = 1; this.onopen?.(); });
    }
    send(raw) {
      const frame = JSON.parse(raw);
      if (frame[0] === 'REQ') this.subscription = frame[1];
    }
    close() { this.readyState = 3; this.onclose?.(); }
  }
  globalThis.WebSocket = SyntheticSocket;
  const value = config({ publicRelayHosts: [host], relays: [endpoint], delivery: { perRelayTimeoutMs: 11000 } });
  value.ports.storage.list = () => [];
  value.ports.identity.getPublicKey = () => 'a'.repeat(64);
  value.ports.session.open = () => { opened += 1; return { plaintext: new Uint8Array([1]) }; };
  const created = createStyxClient(value);
  expect(created.ok).toBe(true);
  try {
    await created.value.onEvent((event) => events.push(event));
    expect((await created.value.start()).ok).toBe(true);
    expect(sockets).toHaveLength(1);
    expect(sockets[0].address).toBe(endpoint);
    sockets[0].onmessage({ data: JSON.stringify(['EVENT', sockets[0].subscription, {
      id: '0'.repeat(64), pubkey: 'b'.repeat(64), created_at: 1, kind: 4741,
      tags: [['p', 'a'.repeat(64)], ['v', 'styx-m3-sdk/0.1.0-experimental'], ['n', '0'.repeat(32)]],
      content: 'AQ==', sig: '0'.repeat(128),
    }]) });
    for (let i = 0; i < 40; i += 1) await Promise.resolve();
    expect(events.filter((event) => event.kind === 'INBOUND_DISCARDED'))
      .toEqual([{ kind: 'INBOUND_DISCARDED', code: 'E_SDK_INBOUND_INVALID' }]);
    expect(events.some((event) => event.kind === 'MESSAGE_RECEIVED')).toBe(false);
    expect(opened).toBe(0);
  } finally {
    expect((await created.value.shutdown()).ok).toBe(true);
    expect(sockets.every((socket) => socket.readyState === 3)).toBe(true);
    globalThis.WebSocket = original;
  }
});

// P1 changes DIRECT admission only; it does not start the Tor profile.
describe('P1 DIRECT onion refusal', () => {
  test.each(['a', 'a'.repeat(56), 'sub.a'])('refuses allowlisted onion suffix %s without effects', (label) => {
    const onion = [label, 'onion'].join('.');
    const address = url(onion.toUpperCase(), 'WSS', '/');
    expect(isAllowedRelayUrl(address, [onion])).toBe(false);
    expect(createStyxClient(config({ publicRelayHosts: [onion], relays: [address] })))
      .toEqual({ ok: false, code: 'E_SDK_INVALID_CONFIG' });
  });
});

// Independent fixture: Python hashlib.sha3_256 + RFC 4648 base32 of a
// 32-byte zero public key, its two checksum bytes and version byte 3.
const onionLabel = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaam2dqd';
const onionHost = [onionLabel, 'onion'].join('.');
const torOptions = Object.freeze({ profile: 'TOR_SOCKS5_ONION' });

describe('P1 parameterised URL list', () => {
  test('admits a canonical onion offline and writes its default endpoint port', () => {
    expect(typeof relayUrls.validateRelayUrls).toBe('function');
    const input = Object.freeze([url(onionHost, 'ws', '')]);
    expect(relayUrls.validateRelayUrls(input, torOptions))
      .toEqual({ ok: true, relays: [url(onionHost, 'ws', ':80')] });
    expect(input).toEqual([url(onionHost, 'ws', '')]);
  });

  const invalidLabels = [
    ['checksum first byte', 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaamydqd'],
    ['checksum second byte', 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaam2dyd'],
    ['version with its own valid checksum', 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaifeic'],
    ['short valid encoded payload', 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaacm7say'],
    ['long valid encoded payload', 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaoliam'],
    ['55 characters', onionLabel.slice(1)], ['57 characters', onionLabel + 'a'],
    ['v2 length', 'a'.repeat(16)], ['empty', ''],
    ['base32 zero', '0' + onionLabel.slice(1)], ['base32 one', '1' + onionLabel.slice(1)],
    ['base32 eight', '8' + onionLabel.slice(1)], ['padding', onionLabel + '='],
    ['noncanonical uppercase', onionLabel.toUpperCase()],
    ['Unicode', '\u0430' + onionLabel.slice(1)], ['percent escape', '%61' + onionLabel.slice(1)],
  ];
  test.each(invalidLabels)('rejects onion encoding: %s', (_, label) => {
    expect(relayUrls.validateRelayUrls([url([label, 'onion'].join('.'), 'ws', '')], torOptions))
      .toEqual({ ok: false, reason: 'INVALID_CONFIG' });
  });

  test.each([
    ['uppercase scheme', url(onionHost, 'WS', '')], ['unsupported scheme', url(onionHost, 'https', '')],
    ['missing scheme', onionHost], ['trailing slash', url(onionHost, 'ws', '/')],
    ['path', url(onionHost, 'ws', '/path')], ['query', url(onionHost, 'ws', '?q')],
    ['fragment', url(onionHost, 'ws', '#f')], ['userinfo', url(`user@${onionHost}`, 'ws', '')],
    ['empty userinfo', url(`@${onionHost}`, 'ws', '')],
    ['empty port', url(onionHost, 'ws', ':')], ['zero port', url(onionHost, 'ws', ':0')],
    ['zero-padded port', url(onionHost, 'ws', ':080')], ['too-large port', url(onionHost, 'ws', ':65536')],
    ['signed port', url(onionHost, 'ws', ':+80')], ['decimal port', url(onionHost, 'ws', ':80.0')],
    ['port suffix', url(onionHost, 'ws', ':80x')], ['exponent port', url(onionHost, 'ws', ':8e1')],
    ['non-ASCII port', url(onionHost, 'ws', ':\uff18\uff10')],
    ['uppercase suffix', url([onionLabel, 'ONION'].join('.'), 'ws', '')],
    ['trailing dot', url(onionHost + '.', 'ws', '')], ['subdomain', url('sub.' + onionHost, 'ws', '')],
    ['newline', url(onionHost, 'ws', '\n')], ['backslash', url(onionHost, 'ws', '\\')],
    ['leading space', ' ' + url(onionHost, 'ws', '')], ['null', null], ['number', 7], ['object', {}],
  ])('rejects Tor URL syntax: %s', (_, relay) => {
    expect(relayUrls.validateRelayUrls([relay], torOptions)).toEqual({ ok: false, reason: 'INVALID_CONFIG' });
  });

  test.each(['ws', 'wss'])('canonicalises only the absent port of %s; explicit ports stay decimal', (scheme) => {
    for (const port of [1, 80, 443, 65535]) {
      const relay = url(onionHost, scheme, `:${port}`);
      expect(relayUrls.validateRelayUrls([relay], torOptions)).toEqual({ ok: true, relays: [relay] });
    }
  });

  test.each([['ws', 80], ['wss', 443]])('rejects duplicate endpoint identity for %s default %i', (scheme, port) => {
    for (const relays of [[url(onionHost, scheme, ''), url(onionHost, scheme, `:${port}`)],
      [url(onionHost, scheme, `:${port}`), url(onionHost, scheme, '')]]) {
      expect(relayUrls.validateRelayUrls(relays, torOptions)).toEqual({ ok: false, reason: 'INVALID_CONFIG' });
    }
  });

  test('preserves order and distinguishes scheme and nondefault ports', () => {
    const relays = [url(onionHost, 'ws', ':81'), url(onionHost, 'wss', ''), url(onionHost, 'ws', '')];
    expect(relayUrls.validateRelayUrls(relays, torOptions)).toEqual({ ok: true, relays: [relays[0],
      url(onionHost, 'wss', ':443'), url(onionHost, 'ws', ':80')] });
  });

  const forbidden = [url(host, 'ws', ''), url(host, 'wss', ''), url('127.0.0.1', 'ws', ''),
    url('[::1]', 'ws', ''), url(['203', '0', '113', '1'].join('.'), 'ws', ''),
    url('[' + ['2001', 'db8', '', '1'].join(':') + ']', 'wss', ''), url('localhost', 'ws', '')];
  test.each(forbidden)('classifies a valid forbidden Tor destination without lookup: %s', (relay) => {
    expect(relayUrls.validateRelayUrls([relay], torOptions)).toEqual({ ok: false, reason: 'PROFILE_VIOLATION' });
  });

  test.each([[], undefined, null, [host], 'not a list'])('Tor allowlist presence is forbidden, whatever its value: %p', (value) => {
    expect(relayUrls.validateRelayUrls([url(onionHost, 'ws', '')], { ...torOptions, publicRelayHosts: value }))
      .toEqual({ ok: false, reason: 'PROFILE_VIOLATION' });
  });

  test('malformed URL or duplicate wins over all profile violations in either list order', () => {
    const valid = url(onionHost, 'ws', '');
    const malformed = url(['aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaamydqd', 'onion'].join('.'), 'ws', '');
    for (const relays of [[forbidden[0], malformed], [malformed, forbidden[0]],
      [forbidden[0], valid, url(onionHost, 'ws', ':80')]]) {
      expect(relayUrls.validateRelayUrls(relays, { ...torOptions, publicRelayHosts: [] }))
        .toEqual({ ok: false, reason: 'INVALID_CONFIG' });
    }
  });

  test('DIRECT list defaults preserve accepted strings, order and lexical duplicate rules', () => {
    const regressionHost = ['relay', 'test'].join('.');
    const relays = ['ws://127.0.0.1:8080/a?b', 'ws://[::1]', url(regressionHost.toUpperCase(), 'WSS', '/')];
    const result = relayUrls.validateRelayUrls(Object.freeze(relays), { publicRelayHosts: [host, regressionHost] });
    expect(result).toEqual({ ok: true, relays });
    expect(Object.isFrozen(result)).toBe(true);
    expect(Object.isFrozen(result.relays)).toBe(true);
    expect(relayUrls.validateRelayUrls([relays[0], relays[0]])).toEqual({ ok: false, reason: 'INVALID_CONFIG' });
    expect(relayUrls.validateRelayUrls([url(host), url(host.toUpperCase(), 'WSS', '/')], { publicRelayHosts: [host] }).ok).toBe(true);
    expect(createStyxClient(config({ relays, publicRelayHosts: [host, regressionHost] })).ok).toBe(true);
    expect(relayUrls.validateRelayUrls([url(onionHost)], { publicRelayHosts: [onionHost] }))
      .toEqual({ ok: false, reason: 'INVALID_CONFIG' });
  });

  test.each([null, {}, [], new Array(1), new Array(17).fill('ws://127.0.0.1'), [undefined]])('invalid list is total: %p', (relays) => {
    expect(relayUrls.validateRelayUrls(relays, torOptions)).toEqual({ ok: false, reason: 'INVALID_CONFIG' });
  });

  test('unknown profiles and accessor entries never execute application code', () => {
    const relays = [url(onionHost, 'ws', '')];
    for (const profile of [null, undefined, 'TOR', 'tor_socks5_onion']) {
      expect(relayUrls.validateRelayUrls(relays, { profile })).toEqual({ ok: false, reason: 'INVALID_CONFIG' });
    }
    let calls = 0;
    const input = Object.defineProperty(new Array(1), '0', { get() { calls += 1; throw new Error('not data'); } });
    expect(relayUrls.validateRelayUrls(input, torOptions)).toEqual({ ok: false, reason: 'INVALID_CONFIG' });
    const options = Object.defineProperty({ ...torOptions }, 'publicRelayHosts', { get() { calls += 1; throw new Error('not read'); } });
    expect(relayUrls.validateRelayUrls(relays, options)).toEqual({ ok: false, reason: 'PROFILE_VIOLATION' });
    expect(calls).toBe(0);
  });

  test('admits a second independently computed onion identity', () => {
    const other = ['aaaqeayeaudaocajbifqydiob4ibceqtcqkrmfyydenbwha5dyp3kead', 'onion'].join('.');
    expect(relayUrls.validateRelayUrls([url(other, 'wss', '')], torOptions))
      .toEqual({ ok: true, relays: [url(other, 'wss', ':443')] });
  });
});

describe('P1 correction R1 whole-list duplicate precedence', () => {
  // Literal loopback fixtures retained from the coordinator's Astra supplement.
  test.each([
    ['Astra-1-single', ['ws://127.0.0.1'], 'PROFILE_VIOLATION'],
    ['Astra-1-identical', ['ws://127.0.0.1', 'ws://127.0.0.1'], 'INVALID_CONFIG'],
    ['Astra-1-default-port-forward', ['ws://127.0.0.1', 'ws://127.0.0.1:80'], 'INVALID_CONFIG'],
    ['Astra-1-default-port-reverse', ['ws://127.0.0.1:80', 'ws://127.0.0.1'], 'INVALID_CONFIG'],
  ])('%s', (_, relays, reason) => {
    expect(relayUrls.validateRelayUrls(relays, torOptions)).toEqual({ ok: false, reason });
  });

  // New functional coverage, not a retroactive execution by any reviewer.
  test('Daybreak DNS duplicate is INVALID_CONFIG without lookup', () => {
    const endpoint = url(['relay', 'example', 'test'].join('.'), 'ws');
    expect(relayUrls.validateRelayUrls([endpoint, endpoint], torOptions))
      .toEqual({ ok: false, reason: 'INVALID_CONFIG' });
  });
  test.each(['127.0.0.1', '[::1]', ['relay', 'test'].join('.')])('forbidden %s canonical duplicates win in both orders', (authority) => {
    for (const [scheme, port] of [['ws', 80], ['wss', 443]]) {
      const implicit = url(authority, scheme);
      const explicit = url(authority, scheme, `:${port}`);
      for (const pair of [[implicit, explicit], [explicit, implicit]]) {
        const allowed = url(onionHost, 'ws');
        for (const relays of [[allowed, ...pair], [...pair, allowed], [pair[0], allowed, pair[1]]]) {
          expect(relayUrls.validateRelayUrls(relays, { ...torOptions, publicRelayHosts: undefined }))
            .toEqual({ ok: false, reason: 'INVALID_CONFIG' });
        }
      }
    }
  });
  test('distinct forbidden endpoints remain profile violations, never admitted', () => {
    const endpoints = ['ws://127.0.0.1', 'ws://127.0.0.1:81', 'wss://127.0.0.1'];
    expect(relayUrls.validateRelayUrls(endpoints, torOptions))
      .toEqual({ ok: false, reason: 'PROFILE_VIOLATION' });
  });
});

describe('P1 correction R2 DNS root versus malformed onion', () => {
  test.each([
    ['Astra-2-root-dot', ['relay', 'test', ''].join('.'), 'PROFILE_VIOLATION'],
    ['Astra-2-empty-internal-label-control', ['relay', '', 'test'].join('.'), 'INVALID_CONFIG'],
    ['two trailing dots', ['relay', 'test', '', ''].join('.'), 'INVALID_CONFIG'],
    ['uppercase DNS root', ['RELAY', 'TEST', ''].join('.'), 'PROFILE_VIOLATION'],
    ['Unicode DNS', ['r\u00e9lay', 'test', ''].join('.'), 'INVALID_CONFIG'],
    ['canonical onion with root dot', onionHost + '.', 'INVALID_CONFIG'],
    ['uppercase onion with root dot', onionHost.toUpperCase() + '.', 'INVALID_CONFIG'],
    ['short malformed onion with root dot', ['short', 'onion', ''].join('.'), 'INVALID_CONFIG'],
    ['checksum malformed onion with root dot', ['aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaamydqd', 'onion', ''].join('.'), 'INVALID_CONFIG'],
  ])('%s', (_, authority, reason) => {
    expect(relayUrls.validateRelayUrls([url(authority, 'ws')], torOptions)).toEqual({ ok: false, reason });
  });
  test('DNS root remains forbidden in a mixed list in both orders', () => {
    const dns = url(['relay', 'test', ''].join('.'), 'ws');
    const onion = url(onionHost, 'ws');
    for (const relays of [[dns, onion], [onion, dns]]) {
      expect(relayUrls.validateRelayUrls(relays, torOptions)).toEqual({ ok: false, reason: 'PROFILE_VIOLATION' });
    }
  });
});

describe('P1 correction R3 DIRECT allowlist presence', () => {
  test.each([
    ['Astra-3-present-empty', []],
    ['Astra-3-present-duplicate', [['relay', 'test'].join('.'), ['relay', 'test'].join('.')]],
  ])('%s', (_, publicRelayHosts) => {
    expect(relayUrls.validateRelayUrls(['ws://127.0.0.1'], { publicRelayHosts }))
      .toEqual({ ok: false, reason: 'INVALID_CONFIG' });
  });
  test('Astra-3-absent-control preserves loopback exactly', () => {
    expect(relayUrls.validateRelayUrls(['ws://127.0.0.1'], {}))
      .toEqual({ ok: true, relays: ['ws://127.0.0.1'] });
  });
  test('present DIRECT hosts require one to sixteen distinct own data strings', () => {
    const names = Array.from({ length: 16 }, (_, i) => [`r${i}`, 'test'].join('.'));
    const relays = ['ws://127.0.0.1'];
    for (const publicRelayHosts of [[names[0]], names]) {
      expect(relayUrls.validateRelayUrls(relays, { profile: 'DIRECT', publicRelayHosts })).toEqual({ ok: true, relays });
    }
    let reads = 0;
    const accessor = Object.defineProperty([names[0]], '0', { get() { reads += 1; return names[0]; } });
    for (const publicRelayHosts of [undefined, null, [...names, 'last.test'], [names[0], ,], accessor]) {
      expect(relayUrls.validateRelayUrls(relays, { publicRelayHosts })).toEqual({ ok: false, reason: 'INVALID_CONFIG' });
    }
    expect(reads).toBe(0);
  });
});

// Original I-SDK URL cases are moved here byte-for-byte, including their assertions.
describe('unchanged I-SDK loopback rule', () => {
  test('relay strings accepted', () => {
    const accepted = [
      `ws${SEP}127.0.0.1:7000`, `wss${SEP}127.255.255.254/x?y=1`, `WS${SEP}127.0.0.1`, `ws${SEP}127.0.0.1:080`,
      `ws${SEP}127.0.0.1:`, `ws${SEP}[::1]:1`, `ws${SEP}[0:0:0:0:0:0:0:1]`, `ws${SEP}[::0001]/`,
      `ws${SEP}[::0.0.0.1]`, `wSs${SEP}127.0.0.1/a/b%20c?q=1&r=%2F`, `ws${SEP}127.0.0.1:99999`,
    ];
    for (const url of accepted) {
      expect([url, createStyxClient(config({ relays: [url] })).ok]).toEqual([url, true]);
    }
  });

  test('relay strings rejected (non-loopback hosts are assembled at run time)', () => {
    const ws = (host) => ['ws', SEP, host].join('');
    const rejected = [
      ws('localhost'), ws('128.0.0.1'), ws('10.0.0.1'), ws('127.0.0.01'), ws('127.1'),
      ws('[::ffff:127.0.0.1]'), ws('[v1.x]'), ws('[::1%25lo]'), ws(['u', '@', '127.0.0.1'].join('')),
      ws('127.0.0.1#f'), ws('127.0.0.1/%zz'), ws('127.0.0.1/%2'), ws('127.0.0.1/a b'), ws('127.0.0.1/a\\b'),
      ['http', SEP, '127.0.0.1'].join(''), '', ws(''), ws('[::2]'), ws('[1::1]'), ws('[::1'),
      ws('127.0.0.1:x'), ws('127.0.0.1 '), ['ws', ':', '127.0.0.1'].join(''), ws('256.0.0.1'),
      ws('[::1:2:3:4:5:6:7:8]'), ws('[::1]x'),
    ];
    for (const url of rejected) {
      expect([url, code(config({ relays: [url] }))]).toEqual([url, 'E_SDK_INVALID_CONFIG']);
    }
  });

});
