// Card-owned relay validation; no URL global and no network side effects.
import { sha3_256 } from '@noble/hashes/sha3';
const SCHEME_SEPARATOR = ':' + '/' + '/';
const PCHAR_CLASS = "A-Za-z0-9\\-._~!$&'()*+,;=:@";
const PATH_ABEMPTY = new RegExp(`^(?:/(?:[${PCHAR_CLASS}]|%[0-9A-Fa-f]{2})*)*$`);
const QUERY = new RegExp(`^(?:[${PCHAR_CLASS}/?]|%[0-9A-Fa-f]{2})*$`);
const DEC_OCTET = /^(?:[0-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5])$/;
const H16 = /^[0-9A-Fa-f]{1,4}$/;

/**
 * The four octets of an RFC 3986 `IPv4address`, or `null`.
 *
 * @param {string} text
 * @returns {number[] | null}
 */
function ipv4Octets(text) {
  const parts = text.split('.');
  if (parts.length !== 4) return null;
  for (const part of parts) if (!DEC_OCTET.test(part)) return null;
  return parts.map((part) => Number(part));
}

/**
 * The eight 16-bit groups of an RFC 3986 `IPv6address`, or `null`.
 *
 * @param {string} text
 * @returns {number[] | null}
 */
function ipv6Groups(text) {
  let head = text;
  let tail = [];
  const lastColon = text.lastIndexOf(':');
  if (lastColon < 0) return null;
  const last = text.slice(lastColon + 1);
  if (last.includes('.')) {
    const octets = ipv4Octets(last);
    if (octets === null) return null;
    tail = [octets[0] * 256 + octets[1], octets[2] * 256 + octets[3]];
    head = text.slice(0, lastColon + 1);
    // `x:` before the IPv4 tail loses its separator; `::` keeps it.
    if (!head.endsWith('::')) head = head.slice(0, -1);
  }
  const wanted = 8 - tail.length;
  const halves = head.split('::');
  if (halves.length > 2) return null;
  const groupsOf = (part) => (part === '' ? [] : part.split(':'));
  const before = groupsOf(halves[0]);
  const after = halves.length === 2 ? groupsOf(halves[1]) : [];
  for (const group of [...before, ...after]) if (!H16.test(group)) return null;
  let groups;
  if (halves.length === 2) {
    const elided = wanted - before.length - after.length;
    if (elided < 1) return null;
    groups = [...before, ...new Array(elided).fill('0'), ...after];
  } else {
    if (before.length !== wanted) return null;
    groups = before;
  }
  return [...groups.map((group) => Number.parseInt(group, 16)), ...tail];
}

/**
 * True when `url` is an absolute `ws:` or `wss:` URL, with no userinfo and no
 * fragment, whose host is a loopback IP address literal.
 *
 * @param {unknown} url
 * @returns {boolean}
 */
function isLoopbackRelayUrl(url) {
  if (typeof url !== 'string') return false;
  if (url.includes('#')) return false;
  const separator = url.indexOf(SCHEME_SEPARATOR);
  if (separator < 0) return false;
  const scheme = url.slice(0, separator).toLowerCase();
  if (scheme !== 'ws' && scheme !== 'wss') return false;
  const rest = url.slice(separator + SCHEME_SEPARATOR.length);
  let authorityEnd = rest.length;
  for (const mark of ['/', '?']) {
    const at = rest.indexOf(mark);
    if (at >= 0 && at < authorityEnd) authorityEnd = at;
  }
  const authority = rest.slice(0, authorityEnd);
  let remainder = rest.slice(authorityEnd);
  let query = null;
  const questionMark = remainder.indexOf('?');
  if (questionMark >= 0) {
    query = remainder.slice(questionMark + 1);
    remainder = remainder.slice(0, questionMark);
  }
  if (!PATH_ABEMPTY.test(remainder)) return false;
  if (query !== null && !QUERY.test(query)) return false;
  if (authority.includes('@')) return false;

  let host;
  let port;
  if (authority.startsWith('[')) {
    const close = authority.indexOf(']');
    if (close < 0) return false;
    host = authority.slice(1, close);
    port = authority.slice(close + 1);
    if (port !== '' && !/^:[0-9]*$/.test(port)) return false;
    // An IPvFuture literal and a zone identifier are rejected.
    if (/^[vV]/.test(host) || host.includes('%')) return false;
    const groups = ipv6Groups(host);
    if (groups === null || groups.length !== 8) return false;
    for (let i = 0; i < 7; i += 1) if (groups[i] !== 0) return false;
    return groups[7] === 1;
  }
  const colon = authority.indexOf(':');
  host = colon >= 0 ? authority.slice(0, colon) : authority;
  port = colon >= 0 ? authority.slice(colon) : '';
  if (port !== '' && !/^:[0-9]*$/.test(port)) return false;
  const octets = ipv4Octets(host);
  return octets !== null && octets[0] === 127;
}

/** The exact ASCII host rule of C-SDK section 4.1; no normalisation. */
export function isPublicRelayHost(host) {
  if (typeof host !== 'string' || host.length < 1 || host.length > 253) return false;
  if (/[^a-z0-9.-]/.test(host)) return false;
  const labels = host.split('.');
  if (labels.length < 2) return false;
  for (const label of labels) {
    if (label.length < 1 || label.length > 63) return false;
    if (!/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label)) return false;
  }
  const last = labels[labels.length - 1];
  return !/^[0-9]+$/.test(last) && !/^0x[0-9a-f]*$/.test(last);
}

/** Loopback behaviour is unchanged; remote hosts require caller admission. */
export function isAllowedRelayUrl(url, publicRelayHosts = []) {
  if (isLoopbackRelayUrl(url)) return true;
  if (typeof url !== 'string') return false;
  const separator = url.indexOf(SCHEME_SEPARATOR);
  if (separator < 0 || url.slice(0, separator).toLowerCase() !== 'wss') return false;
  const rest = url.slice(separator + SCHEME_SEPARATOR.length);
  const authority = rest.endsWith('/') ? rest.slice(0, -1) : rest;
  // Host syntax excludes userinfo, ports, path/query/fragment and IP literals.
  if (/[^A-Za-z0-9.-]/.test(authority)) return false;
  const host = authority.toLowerCase();
  // DIRECT never admits a remote onion, even if the caller allowlisted it.
  if (host.endsWith('.onion')) return false;
  return isPublicRelayHost(host) && publicRelayHosts.includes(host);
}

const BASE32 = 'abcdefghijklmnopqrstuvwxyz234567';
const ONION_CHECKSUM_PREFIX = Uint8Array.from('.onion checksum', (char) => char.charCodeAt(0));
const INVALID_URLS = Object.freeze({ ok: false, reason: 'INVALID_CONFIG' });

/** RFC 4648 encoding, with no case folding or padding. */
function encodeBase32(bytes) {
  let value = 0;
  let bits = 0;
  let text = '';
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      text += BASE32[(value >>> bits) & 31];
    }
    value &= (1 << bits) - 1;
  }
  if (bits !== 0) text += BASE32[(value << (5 - bits)) & 31];
  return text;
}

/** Only onion address formatting/checking; the digest is the established library. */
function isOnionV3Label(label) {
  if (!/^[a-z2-7]+$/.test(label)) return false;
  const bytes = [];
  let value = 0;
  let bits = 0;
  for (const char of label) {
    value = (value << 5) | BASE32.indexOf(char);
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((value >>> bits) & 255);
    }
    value &= (1 << bits) - 1;
  }
  if (value !== 0) return false;
  if (label.length !== 56 || bytes.length !== 35) return false;
  const publicKey = bytes.slice(0, -3);
  const version = bytes[bytes.length - 1];
  if (version !== 3) return false;
  const checksum = sha3_256(new Uint8Array([...ONION_CHECKSUM_PREFIX, ...publicKey, version]));
  if (checksum[0] !== bytes[bytes.length - 3] || checksum[1] !== bytes[bytes.length - 2]) return false;
  return encodeBase32(bytes) === label;
}

const FORBIDDEN_URLS = Object.freeze({ ok: false, reason: 'PROFILE_VIOLATION' });

/** A strict authority-only Tor URL. No URL global, decoding or lookup. */
function torEndpoint(relay) {
  if (typeof relay !== 'string' || /[^\x21-\x7e]/.test(relay)) return INVALID_URLS;
  const separator = relay.indexOf(SCHEME_SEPARATOR);
  if (separator < 0) return INVALID_URLS;
  const scheme = relay.slice(0, separator);
  if (scheme !== 'ws' && scheme !== 'wss') return INVALID_URLS;
  const authority = relay.slice(separator + SCHEME_SEPARATOR.length);
  if (/[/?#@\\]/.test(authority)) return INVALID_URLS;
  const match = /^(\[[^\]]+\]|[^:[\]]+)(?::([1-9][0-9]{0,4}))?$/.exec(authority);
  if (match === null) return INVALID_URLS;
  const host = match[1];
  const port = match[2] === undefined ? (scheme === 'ws' ? 80 : 443) : Number(match[2]);
  if (port > 65535) return INVALID_URLS;

  if (host.toLowerCase().endsWith('.onion')) {
    if (!host.endsWith('.onion') || !isOnionV3Label(host.slice(0, -6))) return INVALID_URLS;
    return { ok: true, identity: `${scheme}${SCHEME_SEPARATOR}${host}:${port}` };
  }
  if (host.startsWith('[')) {
    if (ipv6Groups(host.slice(1, -1)) === null) return INVALID_URLS;
  } else if (ipv4Octets(host) === null) {
    // A single DNS root dot is syntactically valid, but never an onion alias.
    const dnsHost = host.endsWith('.') ? host.slice(0, -1) : host;
    if (dnsHost.toLowerCase().endsWith('.onion')) return INVALID_URLS;
    if (dnsHost.length > 253 || /^[0-9.]+$/.test(dnsHost)) return INVALID_URLS;
    const labels = dnsHost.split('.');
    for (const label of labels) {
      if (label.length < 1 || label.length > 63 || !/^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$/.test(label)) {
        return INVALID_URLS;
      }
    }
  }
  return { ...FORBIDDEN_URLS, identity: `${scheme}${SCHEME_SEPARATOR}${host}:${port}` };
}

/** Own data strings only: no array iterator, inherited entries or getters. */
function relayStrings(input, minimum) {
  if (!Array.isArray(input)) return null;
  const length = Reflect.getOwnPropertyDescriptor(input, 'length');
  if (length === undefined || !Object.hasOwn(length, 'value')
    || !Number.isSafeInteger(length.value) || length.value < minimum || length.value > 16) return null;
  const strings = [];
  for (let i = 0; i < length.value; i += 1) {
    const entry = Reflect.getOwnPropertyDescriptor(input, String(i));
    if (entry === undefined || !Object.hasOwn(entry, 'value') || typeof entry.value !== 'string') return null;
    strings.push(entry.value);
  }
  return strings;
}

/**
 * Internal URL-list policy, not a public client/version/transport selector.
 * DIRECT preserves the configured strings; Tor returns canonical identities.
 * Reasons are internal classifications, not new SDK result codes. Malformed
 * entries/duplicates win over profile violations anywhere in the complete list.
 */
export function validateRelayUrls(relays, options = {}) {
  try {
    if (options === null || typeof options !== 'object' || Array.isArray(options)) return INVALID_URLS;
    const keys = Reflect.ownKeys(options);
    if (keys.some((key) => key !== 'profile' && key !== 'publicRelayHosts')) return INVALID_URLS;
    const descriptor = Reflect.getOwnPropertyDescriptor(options, 'profile');
    if (descriptor !== undefined && !Object.hasOwn(descriptor, 'value')) return INVALID_URLS;
    const profile = descriptor === undefined ? 'DIRECT' : descriptor.value;
    if (profile !== 'DIRECT' && profile !== 'TOR_SOCKS5_ONION') return INVALID_URLS;
    const input = relayStrings(relays, 1);
    if (input === null) return INVALID_URLS;
    const hasHosts = keys.includes('publicRelayHosts');
    let hosts = [];
    if (profile === 'DIRECT' && hasHosts) {
      const entry = Reflect.getOwnPropertyDescriptor(options, 'publicRelayHosts');
      if (entry === undefined || !Object.hasOwn(entry, 'value')) return INVALID_URLS;
      hosts = relayStrings(entry.value, 1);
      if (hosts === null || new Set(hosts).size !== hosts.length
        || hosts.some((host) => !isPublicRelayHost(host))) return INVALID_URLS;
    }
    let forbidden = profile === 'TOR_SOCKS5_ONION' && hasHosts;
    const endpoints = [];
    const seen = new Set();
    for (const relay of input) {
      let endpoint = relay;
      if (profile === 'DIRECT') {
        if (!isAllowedRelayUrl(relay, hosts)) return INVALID_URLS;
      } else {
        const result = torEndpoint(relay);
        if (!result.ok) {
          if (result.reason === 'INVALID_CONFIG') return INVALID_URLS;
          forbidden = true;
        }
        endpoint = result.identity;
      }
      if (seen.has(endpoint)) return INVALID_URLS;
      seen.add(endpoint);
      endpoints.push(endpoint);
    }
    return forbidden ? FORBIDDEN_URLS : Object.freeze({ ok: true, relays: Object.freeze(endpoints) });
  } catch {
    return INVALID_URLS;
  }
}
