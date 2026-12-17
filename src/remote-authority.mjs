import { createHash, createPublicKey, randomBytes, verify } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { pickSignal, validSignal } from './attention-signal.mjs';

const ENROLL_TTL = 180000, GRANT_TTL = 30000, REMEMBER_TTL = 30 * 86400000;
const PREFIX = Buffer.from('Notify remote authorization v1\0');
const COOKIE = '__Host-notify-relay';
const secret = () => randomBytes(32).toString('base64url');
const hash = value => createHash('sha256').update(value).digest('hex');
const uuid = value => typeof value === 'string' &&
  /^[a-f\d]{8}(?:-[a-f\d]{4}){3}-[a-f\d]{12}$/.test(value);
const identity = value => typeof value === 'string' && value.length > 0 &&
  value.length <= 256 && !/[\0-\x1f\x7f]/.test(value);

export class RemoteAuthorityError extends Error {
  constructor(status, message) {
    super(message);
    this.name = 'RemoteAuthorityError';
    this.status = status;
  }
}
const fail = (status, message) => { throw new RemoteAuthorityError(status, message); };
function shape(value, required, optional = []) {
  if (!value || typeof value !== 'object' || Array.isArray(value) ||
    !required.every(key => Object.hasOwn(value, key)) ||
    Object.keys(value).some(key => !required.includes(key) && !optional.includes(key)))
    fail(400, 'Invalid authorization request.');
}
function decode(value, min, max = min) {
  if (typeof value !== 'string' || value.length > Math.ceil(max * 4 / 3) ||
    !/^[A-Za-z0-9_-]+$/.test(value)) fail(400, 'Invalid authorization encoding.');
  const bytes = Buffer.from(value, 'base64url');
  if (bytes.length < min || bytes.length > max || bytes.toString('base64url') !== value)
    fail(400, 'Invalid authorization encoding.');
  return bytes;
}
function key(value) {
  const bytes = decode(value, 65);
  if (bytes[0] !== 4) fail(400, 'Invalid device public key.');
  try {
    return createPublicKey({ format: 'jwk', key: { kty: 'EC', crv: 'P-256',
      x: bytes.subarray(1, 33).toString('base64url'), y: bytes.subarray(33).toString('base64url') } });
  } catch { fail(400, 'Invalid device public key.'); }
}
function signed(record, signature) {
  const bytes = decode(signature, 8, 72);
  try {
    if (verify('sha256', Buffer.concat([PREFIX, Buffer.from(record.challenge)]), record.key, bytes)) return;
  } catch { /* Invalid DER is an authentication failure. */ }
  fail(401, 'Device signature rejected.');
}
const sameAccount = (a, b) => a?.issuer === b?.issuer && a?.subject === b?.subject;
const accountCopy = account => account && ({ issuer: account.issuer, subject: account.subject });
const pushToken = value => typeof value === 'string' && /^[A-Za-z0-9_:.-]{16,2048}$/.test(value);

// Enrollment flows and routing are memory-only. A local Mac allowlist
// and end-to-end key verification remain mandatory, including for pending grants.
// Sign PREFIX + UTF8(challenge) with P-256/SHA-256; keys are x963 and signatures
// ASN.1 DER, both canonical base64url. expiresAt is Unix milliseconds. Never put
// credentials in URLs or logs. Account-bound operations may be asynchronous.
// finishGrant(input, req) requires the real account request for phone challenges;
// accounts.authorize must be synchronous, and both begin/finish sessions stay live.
// Remembered phone authority is a separate, fixed-expiry device scope. Its stored
// generation never refreshes an account session or slides during lease renewal.
// Supplying a fenced store makes construction and all operations except close asynchronous.
export function createRemoteAuthority({ origin, accounts, now = () => performance.now(), wallNow = Date.now,
  store, initialState = null }) {
  if (store) return storedAuthority({ origin, accounts, now, wallNow, store });
  let endpoint;
  try { endpoint = new URL(origin); } catch { fail(400, 'Invalid authorization origin.'); }
  if (endpoint.protocol !== 'https:' || endpoint.origin !== origin ||
    typeof accounts?.authorize !== 'function' || typeof now !== 'function' || typeof wallNow !== 'function')
    fail(400, 'Invalid authorization configuration.');

  const bootstraps = new Map(), macs = new Map(), challenges = new Map(), grants = new Map();
  const acknowledgements = new WeakMap();
  if (initialState !== null) {
    try {
      shape(initialState, ['version', 'origin', 'macs']);
      if (initialState.version !== 1 || initialState.origin !== origin ||
        !Array.isArray(initialState.macs) || initialState.macs.length > 64) throw new Error();
      const hashes = new Set();
      for (const mac of initialState.macs) {
        shape(mac, ['macID', 'publicKey', 'credentialHash', 'account', 'devices'], ['attention']);
        if (mac.attention !== undefined) {
          shape(mac.attention, ['lastAt', 'events']);
          if (!Number.isSafeInteger(mac.attention.lastAt) || mac.attention.lastAt < 0 ||
            !Array.isArray(mac.attention.events) || mac.attention.events.length > 8 ||
            !mac.attention.events.every(e => {
              shape(e, ['eventID', 'issuedAt']);
              return uuid(e.eventID) && Number.isSafeInteger(e.issuedAt) && e.issuedAt >= 0;
            })) throw new Error();
        }
        shape(mac.account, ['issuer', 'subject']);
        if (!uuid(mac.macID) || macs.has(mac.macID) || typeof mac.credentialHash !== 'string' ||
          !/^[a-f0-9]{64}$/.test(mac.credentialHash) ||
          hashes.has(mac.credentialHash) || mac.account.issuer !== origin || !identity(mac.account.subject) ||
          !Array.isArray(mac.devices) || mac.devices.length > 8) throw new Error();
        hashes.add(mac.credentialHash);
        const devices = new Map();
        for (const device of mac.devices) {
          shape(device, ['deviceID', 'publicKey', 'name'], ['pushToken', 'remembered', 'pushGeneration']);
          if (device.pushGeneration !== undefined) decode(device.pushGeneration, 32);
          if (device.remembered !== undefined) {
            const r = device.remembered;
            shape(r, ['version', 'account', 'macID', 'macPublicKey', 'deviceID', 'publicKey',
              'generation', 'issuedAt', 'expiresAt', 'state']);
            shape(r.account, ['issuer', 'subject']);
            decode(r.generation, 32);
            if (r.version !== 1 || !sameAccount(r.account, mac.account) ||
              r.macID !== mac.macID || r.macPublicKey !== mac.publicKey ||
              r.deviceID !== device.deviceID || r.publicKey !== device.publicKey ||
              !Number.isSafeInteger(r.issuedAt) || r.issuedAt < 0 ||
              !Number.isSafeInteger(r.expiresAt) || r.expiresAt <= r.issuedAt ||
              r.expiresAt - r.issuedAt > REMEMBER_TTL || !['active', 'revoked'].includes(r.state))
              throw new Error();
          }
          if (device.pushToken !== undefined && !pushToken(device.pushToken)) throw new Error();
          if (!uuid(device.deviceID) || devices.has(device.deviceID) || !identity(device.name) ||
            device.name.length > 128 || device.name.trim() !== device.name) throw new Error();
          devices.set(device.deviceID, { ...structuredClone(device), key: key(device.publicKey),
            approved: true, account: accountCopy(mac.account) });
        }
        macs.set(mac.macID, { ...mac, account: accountCopy(mac.account), key: key(mac.publicKey),
          devices, pending: null });
      }
    } catch { throw new Error('Invalid remote trust storage. Inspect it before starting the service.'); }
  }
  const subscriptions = new Map();
  const pendingAttention = new Map();
  let closed = false, fault = false, mono = -Infinity, wall = -Infinity, timer, active = 0;

  function unwatch(record) {
    for (const remove of record.unwatch ?? []) remove();
    record.unwatch = [];
  }
  function watch(record, signal, revoked) {
    if (signal.aborted) { revoked(); return; }
    let entry = subscriptions.get(signal);
    if (!entry) {
      entry = { callbacks: new Set() };
      entry.abort = () => {
        for (const callback of [...entry.callbacks]) callback();
      };
      subscriptions.set(signal, entry);
      signal.addEventListener('abort', entry.abort, { once: true });
    }
    entry.callbacks.add(revoked);
    (record.unwatch ??= []).push(() => {
      entry.callbacks.delete(revoked);
      if (!entry.callbacks.size) {
        signal.removeEventListener('abort', entry.abort);
        subscriptions.delete(signal);
      }
    });
  }
  function dropChallenge(record) {
    challenges.delete(record.id);
    unwatch(record);
  }
  function dropGrant(record) {
    grants.delete(record.credential);
    unwatch(record);
    record.controller.abort();
  }
  function dropDevice(mac, device) {
    if (mac.rememberProposal?.device === device) dropRememberProposal(mac);
    if (mac.pending === device) mac.pending = null;
    if (mac.devices.get(device.deviceID) === device) mac.devices.delete(device.deviceID);
    unwatch(device);
    for (const record of challenges.values()) if (record.device === device) dropChallenge(record);
    for (const record of grants.values()) if (record.device === device) dropGrant(record);
  }
  function clear() {
    clearTimeout(timer);
    timer = undefined;
    for (const record of challenges.values()) dropChallenge(record);
    for (const record of grants.values()) dropGrant(record);
    for (const mac of macs.values()) {
      if (mac.pending) unwatch(mac.pending);
      if (mac.rememberProposal) unwatch(mac.rememberProposal);
    }
    bootstraps.clear();
    macs.clear();
    pendingAttention.clear();
  }
  function close() { closed = true; clear(); }
  function time() {
    if (closed || fault) fail(503, 'Remote authorization unavailable.');
    let nextMono, nextWall;
    try { nextMono = now(); nextWall = wallNow(); } catch { nextMono = NaN; }
    if (!Number.isFinite(nextMono) || nextMono < 0 || nextMono < mono ||
      nextMono > Number.MAX_SAFE_INTEGER - ENROLL_TTL ||
      !Number.isSafeInteger(nextWall) || nextWall < 0 || nextWall < wall ||
      nextWall > Number.MAX_SAFE_INTEGER - REMEMBER_TTL) {
      fault = true;
      clear();
      fail(503, 'Remote authorization clock is invalid.');
    }
    mono = nextMono;
    wall = nextWall;
  }
  function current(mac, device) {
    return macs.get(mac.macID) === mac &&
      (mac.devices.get(device.deviceID) === device ||
        (mac.pending === device && mono < device.deadline && !device.proof.signal.aborted));
  }
  function valid(record) {
    return mono < record.deadline && (record.scope === 'remembered'
      ? rememberedCurrent(record)
      : !record.proof.signal.aborted) &&
      !record.finishProof?.signal.aborted &&
      current(record.mac, record.device) &&
      sameAccount(record.proof, record.mac.account ?? record.device.account);
  }
  function rememberedCurrent(record) {
    // Signout cancellation follows the same generation if Mac approval wins the race.
    if (record.proposal) return (record.mac.rememberProposal === record.proposal && valid(record.proposal)) ||
      (record.purpose === 'remember-revoke' && record.device.remembered?.generation === record.proposal.generation &&
        wall < record.device.remembered.expiresAt);
    return record.device.remembered === record.remembered && wall < record.remembered.expiresAt &&
      (record.remembered.state === 'active' || record.purpose === 'remember-revoke' ||
        (record.purpose === 'remember-push' && record.token === null));
  }
  function prune() {
    for (const [id, record] of bootstraps) if (mono >= record.deadline) bootstraps.delete(id);
    for (const mac of macs.values()) {
      if (mac.rememberProposal && !valid(mac.rememberProposal)) dropRememberProposal(mac);
      if (mac.pending && (mono >= mac.pending.deadline || mac.pending.proof.signal.aborted))
        dropDevice(mac, mac.pending);
      if (!mac.account && mono >= mac.deadline) macs.delete(mac.macID);
    }
    for (const record of challenges.values()) if (!valid(record)) dropChallenge(record);
    for (const record of grants.values()) if (!valid(record)) dropGrant(record);
    for (const [id, record] of pendingAttention) if (wall - record.event.issuedAt >= 120000) pendingAttention.delete(id);
  }
  function schedule() {
    // Abort callbacks only remove deadlines; they must not re-arm from stale mono.
    clearTimeout(timer);
    timer = undefined;
    if (closed || fault) return;
    let deadline = Infinity;
    for (const record of bootstraps.values()) deadline = Math.min(deadline, record.deadline);
    for (const mac of macs.values()) {
      if (!mac.account) deadline = Math.min(deadline, mac.deadline);
      if (mac.pending) deadline = Math.min(deadline, mac.pending.deadline);
      if (mac.rememberProposal) deadline = Math.min(deadline, mac.rememberProposal.deadline);
    }
    for (const record of challenges.values()) deadline = Math.min(deadline, record.deadline);
    for (const record of grants.values()) deadline = Math.min(deadline, record.deadline);
    if (deadline === Infinity) return;
    timer = setTimeout(() => {
      try { check(); } catch { /* A clock fault has already revoked all authority. */ }
    }, Math.max(1, deadline - mono));
    timer.unref();
  }
  function check() { time(); prune(); schedule(); }
  function host(credential) {
    decode(credential, 32);
    const credentialHash = hash(credential);
    const mac = [...macs.values()].find(record => record.credentialHash === credentialHash);
    if (!mac) fail(401, 'Mac authorization required.');
    return mac;
  }
  function target(mac, deviceID) {
    if (!uuid(deviceID)) fail(400, 'Invalid device identifier.');
    const device = mac.devices.get(deviceID) ??
      (mac.pending?.deviceID === deviceID ? mac.pending : null);
    if (!device || !current(mac, device)) fail(401, 'Device enrollment required.');
    return device;
  }
  function challenge(purpose, fields) {
    const scoped = purpose.startsWith('remember-');
    const operation = purpose === 'remember-mac-grant' ? 'grant' : purpose.slice('remember-'.length);
    return JSON.stringify({ purpose, origin,
      ...(scoped ? { scope: 'remembered', operation } : {}), ...fields, challenge: secret() });
  }
  function flow(purpose, fields, publicKey, ttl) {
    return { id: secret(), purpose, challenge: challenge(purpose, {
      ...fields, ...(purpose.startsWith('remember-') ? { challengeExpiresAt: Math.floor(wall + ttl) } : {})
    }),
      key: publicKey, deadline: mono + ttl, expiresAt: Math.floor(wall + ttl) };
  }
  function guardResult(value, guard) {
    acknowledgements.set(value, guard);
    return value;
  }
  function checkResult(value) {
    check();
    if (acknowledgements.has(value) && !acknowledgements.get(value)())
      fail(401, 'Authorization changed before acknowledgement.');
  }
  function publicFlow(record) {
    return guardResult({ id: record.id, challenge: record.challenge, expiresAt: record.expiresAt },
      () => record.mac ? challenges.get(record.id) === record && valid(record)
        : bootstraps.get(record.id) === record && mono < record.deadline);
  }
  function checkedProof(result) {
    if (!identity(result?.issuer) || !identity(result?.subject) ||
      !(result?.signal instanceof AbortSignal) || result.signal.aborted)
      fail(401, 'Account authorization required.');
    return Object.freeze({ issuer: result.issuer, subject: result.subject, signal: result.signal });
  }
  async function proof(req, requireFresh) {
    const result = await accounts.authorize(req, { requireFresh });
    check();
    return checkedProof(result);
  }
  async function accountOperation(operation) {
    check();
    if (active >= 128) fail(429, 'Remote authorization capacity reached.');
    active++;
    try { return await operation(); } finally { active--; }
  }

  function beginMac(input) {
    check();
    shape(input, ['macID', 'publicKey']);
    const { macID, publicKey } = input;
    if (!uuid(macID)) fail(400, 'Invalid Mac identifier.');
    const publicKeyObject = key(publicKey);
    if (macs.has(macID) || [...bootstraps.values()].some(record => record.macID === macID))
      fail(409, 'Mac enrollment already exists.');
    if (bootstraps.size >= 128 || macs.size >= 64) fail(429, 'Mac enrollment capacity reached.');
    const record = { ...flow('bootstrap', { macID }, publicKeyObject, ENROLL_TTL), macID, publicKey };
    bootstraps.set(record.id, record);
    schedule();
    return publicFlow(record);
  }
  function registerMac(input) {
    check();
    shape(input, ['id', 'signature']);
    decode(input.id, 32);
    const record = bootstraps.get(input.id);
    if (!record) fail(401, 'Mac challenge unavailable.');
    bootstraps.delete(input.id);
    signed(record, input.signature);
    if (macs.size >= 64) fail(429, 'Mac enrollment capacity reached.');
    const credential = secret();
    const mac = { macID: record.macID, publicKey: record.publicKey, key: record.key,
      credentialHash: hash(credential), setupID: secret(), deadline: mono + ENROLL_TTL,
      expiresAt: wall + ENROLL_TTL, account: null, pending: null, devices: new Map() };
    macs.set(mac.macID, mac);
    schedule();
    return { macID: mac.macID, credential, setupID: mac.setupID, expiresAt: mac.expiresAt };
  }
  async function requestPair(req, input) {
    return accountOperation(async () => {
      shape(input, ['setupID', 'deviceID', 'publicKey', 'name']);
      const { setupID, deviceID, publicKey, name } = input;
      decode(setupID, 32);
      if (!uuid(deviceID) || typeof name !== 'string' || !name.trim() ||
        name.length > 128 || /[\0-\x1f\x7f]/.test(name)) fail(400, 'Invalid device enrollment.');
      const publicKeyObject = key(publicKey), accountProof = await proof(req, true);
      const mac = [...macs.values()].find(record => record.setupID === setupID);
      if (!mac || (mac.setupDeadline !== undefined && mono >= mac.setupDeadline))
        fail(401, 'Mac enrollment unavailable.');
      if (mac.account && !sameAccount(mac.account, accountProof)) fail(403, 'Account does not own this Mac.');
      if (mac.pending || mac.devices.has(deviceID)) fail(409, 'Device enrollment already exists.');
      if (mac.devices.size >= 8 || [...macs.values()].filter(record => record.pending).length >= 128)
        fail(429, 'Device enrollment capacity reached.');
      const ttl = Math.min(ENROLL_TTL, mac.account ? ENROLL_TTL : mac.deadline - mono);
      const device = { id: secret(), deviceID, publicKey, key: publicKeyObject, name: name.trim(),
        account: accountCopy(accountProof), proof: accountProof, approved: false,
        deadline: mono + ttl, expiresAt: Math.floor(wall + ttl) };
      mac.pending = device;
      watch(device, accountProof.signal, () => dropDevice(mac, device));
      schedule();
      return { id: device.id, macID: mac.macID, macPublicKey: mac.publicKey,
        account: accountCopy(device.account), expiresAt: device.expiresAt };
    });
  }
  function macStatus(credential) {
    check();
    const mac = host(credential), pending = mac.pending;
    return { macID: mac.macID, account: accountCopy(mac.account),
      rememberPending: mac.rememberProposal?.confirmed ? rememberPending(mac.rememberProposal) : null,
      pending: pending ? { id: pending.id, name: pending.name, deviceID: pending.deviceID,
        publicKey: pending.publicKey, account: accountCopy(pending.account), expiresAt: pending.expiresAt } : null,
      devices: [...mac.devices.values()].map(({ deviceID, publicKey, name, remembered }) =>
        ({ deviceID, publicKey, name, ...(remembered ? { remembered: rememberPublic(remembered) } : {}) })) };
  }
  function phoneRequest(req) {
    if (req?.headers?.origin !== origin || req.headers.authorization !== undefined ||
      Object.keys(req.headers).some(name => name.startsWith('sec-fetch-')))
      fail(403, 'Native phone authorization required.');
  }
  function rememberFields(mac, device, generation) {
    return { version: 1, account: accountCopy(mac.account), macID: mac.macID,
      macPublicKey: mac.publicKey, deviceID: device.deviceID, publicKey: device.publicKey, generation };
  }
  function rememberPublic(record) {
    return { generation: record.generation, authorizationExpiresAt: record.expiresAt,
      state: wall >= record.expiresAt ? 'expired' : record.state };
  }
  function rememberPending(record) {
    return { id: record.id, generation: record.generation, deviceID: record.device.deviceID,
      publicKey: record.device.publicKey, name: record.device.name, account: accountCopy(record.mac.account),
      macID: record.mac.macID, macPublicKey: record.mac.publicKey,
      expiresAt: record.expiresAt, authorizationExpiresAt: record.authorizationExpiresAt };
  }
  function dropRememberProposal(mac) {
    const record = mac.rememberProposal;
    if (!record) return;
    mac.rememberProposal = null;
    dropChallenge(record);
  }
  async function ownedDevice(req, input, fresh) {
    const accountProof = await proof(req, fresh), mac = macs.get(input.macID);
    if (!mac || !sameAccount(mac.account, accountProof)) fail(401, 'Device authorization unavailable.');
    const device = target(mac, input.deviceID);
    if (!device.approved) fail(401, 'Device authorization unavailable.');
    return { mac, device, accountProof };
  }
  async function beginRemember(req, input) {
    return accountOperation(async () => {
      phoneRequest(req);
      shape(input, ['macID', 'deviceID', 'optIn']);
      if (!uuid(input.macID) || !uuid(input.deviceID) || input.optIn !== true)
        fail(400, 'Explicit phone opt-in required.');
      const { mac, device, accountProof } = await ownedDevice(req, input, true);
      check();
      checkedProof(accountProof);
      if (!current(mac, device)) fail(401, 'Device authorization unavailable.');
      if (mac.rememberProposal) fail(409, 'Remember decision already pending.');
      rememberCapacity(device);
      const generation = secret(), authorizationExpiresAt = wall + REMEMBER_TTL;
      const record = { ...flow('remember-enable', {
        ...rememberFields(mac, device, generation), optIn: true, authorizationExpiresAt
      }, device.key, ENROLL_TTL), mac, device, proof: accountProof,
      generation, authorizationExpiresAt, issuedAt: wall, confirmed: false };
      mac.rememberProposal = record;
      challenges.set(record.id, record);
      watch(record, accountProof.signal, () => dropRememberProposal(mac));
      schedule();
      return guardResult({ ...publicFlow(record), generation, authorizationExpiresAt },
        () => challenges.get(record.id) === record && valid(record));
    });
  }
  async function finishRemember(req, input) {
    return accountOperation(async () => {
      phoneRequest(req);
      shape(input, ['id', 'signature']);
      decode(input.id, 32);
      const record = challenges.get(input.id);
      if (record?.purpose !== 'remember-enable') fail(401, 'Remember challenge unavailable.');
      const finishProof = await proof(req, true);
      check();
      checkedProof(finishProof);
      if (!sameAccount(finishProof, record.proof)) fail(401, 'Remember challenge unavailable.');
      if (challenges.get(input.id) !== record || record.mac.rememberProposal !== record || !valid(record))
        fail(401, 'Remember challenge unavailable.');
      dropChallenge(record);
      try { signed(record, input.signature); }
      catch (error) { dropRememberProposal(record.mac); throw error; }
      record.finishProof = finishProof;
      record.confirmed = true;
      watch(record, record.proof.signal, () => dropRememberProposal(record.mac));
      watch(record, finishProof.signal, () => dropRememberProposal(record.mac));
      schedule();
      return guardResult(rememberPending(record), () => record.mac.rememberProposal === record && valid(record));
    });
  }
  async function rememberStatus(req, input) {
    return accountOperation(async () => {
      phoneRequest(req);
      shape(input, ['macID', 'deviceID']);
      if (!uuid(input.macID) || !uuid(input.deviceID)) fail(400, 'Invalid device identifier.');
      const { mac, device, accountProof } = await ownedDevice(req, input, false);
      check();
      checkedProof(accountProof);
      if (!current(mac, device)) fail(401, 'Device authorization unavailable.');
      const pending = mac.rememberProposal?.device === device ? mac.rememberProposal : null;
      const value = { macID: mac.macID, deviceID: device.deviceID,
        committed: device.remembered ? rememberPublic(device.remembered) : null,
        push: { enabled: Boolean(device.pushToken), registrationGeneration: device.pushGeneration ?? null },
        pending: pending ? {
          ...rememberPending(pending), awaitingMac: pending.confirmed
        } : null };
      return guardResult(value, () => !accountProof.signal.aborted && current(mac, device) &&
        (!pending || (mac.rememberProposal === pending && valid(pending))) &&
        (!device.remembered || rememberPublic(device.remembered).state === value.committed?.state));
    });
  }
  function decideRemember(credential, input) {
    check();
    shape(input, ['id', 'allow']);
    decode(input.id, 32);
    if (typeof input.allow !== 'boolean') fail(400, 'Invalid remember decision.');
    const mac = host(credential), record = mac.rememberProposal;
    if (!record?.confirmed || record.id !== input.id || !valid(record))
      fail(401, 'Remember decision unavailable.');
    dropRememberProposal(mac);
    if (input.allow) {
      record.device.remembered = { ...rememberFields(mac, record.device, record.generation),
        issuedAt: record.issuedAt, expiresAt: record.authorizationExpiresAt, state: 'active' };
      prune();
    }
    schedule();
    return guardResult({ id: record.id, generation: record.generation, approved: input.allow,
      authorizationExpiresAt: record.authorizationExpiresAt },
    () => !input.allow || (valid(record) && record.device.remembered?.generation === record.generation &&
      wall < record.authorizationExpiresAt));
  }
  function rememberedTarget(req, input, { allowRevoked = false, allowProposal = false } = {}) {
    phoneRequest(req);
    if (!uuid(input.macID) || !uuid(input.deviceID)) fail(400, 'Invalid device identifier.');
    decode(input.generation, 32);
    const mac = macs.get(input.macID), device = mac?.devices.get(input.deviceID);
    const proof = { ...accountCopy(mac?.account), signal: new AbortController().signal };
    if (allowProposal && mac?.rememberProposal && mac.rememberProposal.device === device &&
      mac.rememberProposal.generation === input.generation && valid(mac.rememberProposal))
      return { mac, device, proposal: mac.rememberProposal, scope: 'remembered', proof };
    const remembered = device?.remembered;
    if (!remembered || remembered.generation !== input.generation ||
      (!allowRevoked && remembered.state !== 'active') || wall >= remembered.expiresAt)
      fail(401, 'Device authorization unavailable.');
    return { mac, device, remembered, scope: 'remembered',
      proof };
  }
  function rememberCapacity(device) {
    if (challenges.size >= 128 || [...challenges.values()].filter(r => r.device === device).length >= 8)
      fail(429, 'Authorization capacity reached.');
  }
  function beginRememberedGrant(req, input) {
    check();
    shape(input, ['macID', 'deviceID', 'generation']);
    const fields = rememberedTarget(req, input);
    rememberCapacity(fields.device);
    if (grants.size >= 256) fail(429, 'Routing grant capacity reached.');
    const record = { ...fields, ...flow('remember-grant', {
      ...rememberFields(fields.mac, fields.device, input.generation), role: 'phone',
      authorizationExpiresAt: fields.remembered.expiresAt
    }, fields.device.key, Math.min(GRANT_TTL, fields.remembered.expiresAt - wall)), role: 'phone' };
    challenges.set(record.id, record);
    schedule();
    return publicFlow(record);
  }
  function finishRememberedGrant(req, input) {
    const record = finishRemembered(req, input, 'remember-grant');
    record.device.phoneAuthority = record.remembered.generation;
    return issueGrant(record);
  }
  function finishRemembered(req, input, purpose) {
    check();
    phoneRequest(req);
    shape(input, ['id', 'signature']);
    decode(input.id, 32);
    const record = challenges.get(input.id);
    if (record?.purpose !== purpose) fail(401, 'Remember challenge unavailable.');
    dropChallenge(record);
    signed(record, input.signature);
    if (!valid(record)) fail(401, 'Remember authorization expired.');
    return record;
  }
  function beginRememberedRevoke(req, input) {
    check();
    shape(input, ['macID', 'deviceID', 'generation']);
    const fields = rememberedTarget(req, input, { allowRevoked: true, allowProposal: true });
    rememberCapacity(fields.device);
    const ttl = Math.min(GRANT_TTL, fields.proposal
      ? fields.proposal.deadline - mono : fields.remembered.expiresAt - wall);
    const record = { ...fields, ...flow('remember-revoke',
      { ...rememberFields(fields.mac, fields.device, input.generation),
        authorizationExpiresAt: fields.proposal?.authorizationExpiresAt ?? fields.remembered.expiresAt
      }, fields.device.key, ttl) };
    challenges.set(record.id, record);
    schedule();
    return publicFlow(record);
  }
  function finishRememberedRevoke(req, input) {
    const record = finishRemembered(req, input, 'remember-revoke');
    const generation = record.proposal?.generation ?? record.remembered.generation;
    const cancelledPending = Boolean(record.proposal && record.mac.rememberProposal === record.proposal);
    if (cancelledPending) dropRememberProposal(record.mac);
    // Keep the revoked generation for guarded push removal, never new registration.
    else record.device.remembered.state = 'revoked';
    prune();
    schedule();
    return { generation, revoked: true, cancelledPending };
  }
  function registrationGuard(value) {
    if (value !== null) decode(value, 32);
  }
  function checkRegistration(device, generation) {
    if ((device.pushGeneration ?? null) !== generation) fail(409, 'Push registration changed.');
  }
  function beginRememberedPush(req, input) {
    check();
    shape(input, ['macID', 'deviceID', 'generation', 'token', 'registrationGeneration']);
    if (!(input.token === null || pushToken(input.token))) fail(400, 'Invalid push registration.');
    registrationGuard(input.registrationGeneration);
    const fields = rememberedTarget(req, input, { allowRevoked: input.token === null });
    rememberCapacity(fields.device);
    checkRegistration(fields.device, input.registrationGeneration);
    const record = { ...fields, ...flow('remember-push', {
      ...rememberFields(fields.mac, fields.device, input.generation),
      token: input.token, registrationGeneration: input.registrationGeneration,
      authorizationExpiresAt: fields.remembered.expiresAt
    }, fields.device.key, Math.min(GRANT_TTL, fields.remembered.expiresAt - wall)),
    token: input.token, registrationGeneration: input.registrationGeneration, guarded: true };
    challenges.set(record.id, record);
    schedule();
    return publicFlow(record);
  }
  function finishRememberedPush(req, input) {
    return applyPush(finishRemembered(req, input, 'remember-push'));
  }
  function invite(credential) {
    check();
    const mac = host(credential);
    if (mac.pending) fail(409, 'Finish or reject the pending phone first.');
    const ttl = mac.account ? ENROLL_TTL : mac.deadline - mono;
    mac.setupID = secret();
    mac.setupDeadline = mono + ttl;
    return { setupID: mac.setupID, expiresAt: Math.floor(wall + ttl) };
  }
  function decidePair(credential, input) {
    check();
    shape(input, ['id', 'allow']);
    decode(input.id, 32);
    if (typeof input.allow !== 'boolean') fail(400, 'Invalid enrollment decision.');
    const mac = host(credential), device = mac.pending;
    if (!device || device.id !== input.id) fail(401, 'Device enrollment unavailable.');
    if (input.allow) {
      unwatch(device);
      device.approved = true;
      mac.account ??= accountCopy(device.account);
      mac.devices.set(device.deviceID, device);
      mac.pending = null;
    } else dropDevice(mac, device);
    schedule();
    return { id: device.id, deviceID: device.deviceID, approved: input.allow };
  }
  async function beginGrant(req, input) {
    return accountOperation(async () => {
      shape(input, ['role', 'deviceID'], ['macID', 'credential']);
      const { role, deviceID, macID, credential } = input;
      if (!['mac', 'phone'].includes(role)) fail(400, 'Invalid routing role.');
      let mac, accountProof;
      if (role === 'mac') {
        if (!credential) fail(401, 'Mac authorization required.');
        mac = host(credential);
        if (macID !== undefined && macID !== mac.macID) fail(403, 'Mac identity mismatch.');
      } else {
        if (credential !== undefined) fail(400, 'Invalid phone authorization.');
        if (!uuid(macID)) fail(400, 'Invalid Mac identifier.');
        accountProof = await proof(req, false);
        mac = macs.get(macID);
        if (!mac) fail(401, 'Mac enrollment unavailable.');
      }
      const device = target(mac, deviceID);
      const remembered = role === 'mac' && device.remembered?.state === 'active' &&
        wall < device.remembered.expiresAt &&
        (device.phoneAuthority === device.remembered.generation || !device.proof || device.proof.signal.aborted)
        ? device.remembered : undefined;
      if (remembered) rememberCapacity(device);
      if (remembered) accountProof = { ...accountCopy(mac.account), signal: new AbortController().signal };
      accountProof ??= device.proof;
      if (!accountProof || accountProof.signal.aborted) fail(401, 'Account authorization required.');
      if (!sameAccount(accountProof, mac.account ?? device.account)) fail(403, 'Account does not own this device.');
      if (challenges.size >= 128 || grants.size >= 256) fail(429, 'Routing grant capacity reached.');
      if (role === 'phone' && device.approved) { device.proof = accountProof; device.phoneAuthority = undefined; }
      const ttl = Math.min(GRANT_TTL, device.approved ? GRANT_TTL : device.deadline - mono,
        remembered ? remembered.expiresAt - wall : Infinity);
      const record = { ...flow(remembered ? 'remember-mac-grant' : 'grant', { role, macID: mac.macID, deviceID,
        ...(remembered ? { ...rememberFields(mac, device, remembered.generation),
          authorizationExpiresAt: remembered.expiresAt } : {}) },
        role === 'mac' ? mac.key : device.key, ttl), role, mac, device, proof: accountProof,
        ...(remembered ? { scope: 'remembered', remembered } : {}) };
      challenges.set(record.id, record);
      watch(record, accountProof.signal, () => dropChallenge(record));
      schedule();
      return publicFlow(record);
    });
  }
  function finishGrant(input, req) {
    check();
    shape(input, ['id', 'signature']);
    decode(input.id, 32);
    const record = challenges.get(input.id);
    if (!['grant', 'remember-mac-grant'].includes(record?.purpose)) fail(401, 'Routing challenge unavailable.');
    let finishProof;
    if (record.role === 'phone') {
      if (req?.headers?.origin !== origin) fail(403, 'Authorization origin rejected.');
      finishProof = checkedProof(accounts.authorize(req, { requireFresh: false }));
      check();
      if (!sameAccount(finishProof, record.proof)) fail(403, 'Account does not own this challenge.');
    }
    dropChallenge(record);
    signed(record, input.signature);
    if (!valid(record)) fail(401, 'Routing authorization expired.');
    return issueGrant(record, finishProof);
  }
  function issueGrant(record, finishProof) {
    if (grants.size >= 256) fail(429, 'Routing grant capacity reached.');
    const ttl = Math.min(GRANT_TTL, record.device.approved ? GRANT_TTL : record.device.deadline - mono,
      record.remembered ? record.remembered.expiresAt - wall : Infinity);
    const grant = { ...record, finishProof, unwatch: [], credential: secret(), deadline: mono + ttl,
      expiresAt: Math.floor(wall + ttl), controller: new AbortController(), connected: false };
    grant.renewalChallenge = nextRenewal(grant);
    grants.set(grant.credential, grant);
    watchGrant(grant);
    schedule();
    return guardResult({ credential: grant.credential, ...publicLease(grant) },
      () => grants.get(grant.credential) === grant && valid(grant));
  }
  function nextRenewal(grant) {
    return challenge(grant.scope === 'remembered' ? 'remember-renew' : 'renew', { role: grant.role, macID: grant.mac.macID,
      deviceID: grant.device.deviceID, connectionID: grant.id,
      ...(grant.scope === 'remembered' ? {
        ...rememberFields(grant.mac, grant.device, grant.remembered.generation),
        authorizationExpiresAt: grant.remembered.expiresAt, challengeExpiresAt: grant.expiresAt
      } : {}) });
  }
  function publicLease(grant) {
    check();
    const validForMs = Math.floor(grant.deadline - mono);
    if (validForMs <= 0 || !valid(grant)) fail(401, 'Routing authorization expired.');
    return guardResult({ expiresAt: grant.expiresAt, validForMs, role: grant.role, scope: grant.scope ?? 'account',
      macID: grant.mac.macID, deviceID: grant.device.deviceID, approved: grant.device.approved,
      ...(grant.scope === 'remembered' ? { scope: 'remembered', generation: grant.remembered.generation,
        authorizationExpiresAt: grant.remembered.expiresAt,
        ...(grant.role === 'phone' ? { push: { enabled: Boolean(grant.device.pushToken),
          registrationGeneration: grant.device.pushGeneration ?? null } } : {}) } : {}),
      renewal: { id: grant.id, challenge: grant.renewalChallenge } },
    () => grants.get(grant.credential) === grant && valid(grant));
  }
  function watchGrant(grant) {
    watch(grant, grant.proof.signal, () => dropGrant(grant));
    if (grant.finishProof && grant.finishProof.signal !== grant.proof.signal)
      watch(grant, grant.finishProof.signal, () => dropGrant(grant));
    if (grant.relaySignal) watch(grant, grant.relaySignal, () => dropGrant(grant));
  }
  async function renewGrant(req, input, credential) {
    return accountOperation(async () => {
      shape(input, ['id', 'signature']);
      decode(input.id, 32);
      const grant = [...grants.values()].find(value => value.id === input.id);
      if (!grant?.connected || !valid(grant)) fail(401, 'Connected routing authorization required.');
      let accountProof;
      if (grant.scope === 'remembered') {
        if (grant.role === 'phone') {
          phoneRequest(req);
          if (credential !== undefined) fail(403, 'Authorization origin rejected.');
        } else if (req?.headers?.origin !== undefined || host(credential) !== grant.mac) {
          fail(403, 'Mac authorization rejected.');
        }
        accountProof = grant.proof;
      } else if (grant.role === 'phone') {
        if (req?.headers?.origin !== origin || credential !== undefined)
          fail(403, 'Authorization origin rejected.');
        accountProof = await proof(req, false);
      } else {
        if (req?.headers?.origin !== undefined || host(credential) !== grant.mac)
          fail(403, 'Mac authorization rejected.');
        accountProof = checkedProof(grant.device.proof);
      }
      if (grants.get(grant.credential) !== grant || !valid(grant))
        fail(401, 'Routing authorization expired.');
      if (!sameAccount(accountProof, grant.proof))
        fail(403, 'Account does not own this connection.');
      const renewalChallenge = grant.renewalChallenge;
      if (grant.scope === 'remembered') grant.renewalChallenge = undefined;
      try { signed({ key: grant.key, challenge: renewalChallenge }, input.signature); }
      catch (error) {
        if (grant.scope === 'remembered') dropGrant(grant);
        throw error;
      }
      check();
      if (grants.get(grant.credential) !== grant || !valid(grant))
        fail(401, 'Routing authorization expired.');
      const ttl = Math.min(GRANT_TTL, grant.device.approved ? GRANT_TTL : grant.device.deadline - mono,
        grant.remembered ? grant.remembered.expiresAt - wall : Infinity);
      unwatch(grant);
      if (grant.role === 'phone' && grant.scope !== 'remembered') grant.device.proof = accountProof;
      grant.proof = accountProof;
      grant.finishProof = undefined;
      grant.deadline = mono + ttl;
      grant.expiresAt = Math.floor(wall + ttl);
      grant.renewalChallenge = nextRenewal(grant);
      watchGrant(grant);
      schedule();
      return publicLease(grant);
    });
  }
  function authorizeRelay(req, { signal } = {}) {
    check();
    const headers = req?.headers;
    if (!headers || (signal !== undefined && !(signal instanceof AbortSignal)))
      fail(400, 'Invalid relay request.');
    for (const name of ['origin', 'authorization', 'cookie']) {
      if (headers[name] !== undefined && typeof headers[name] !== 'string')
        fail(400, 'Invalid relay credentials.');
      const raw = req.rawHeaders ?? [];
      if (!Array.isArray(raw) || raw.filter((value, i) => i % 2 === 0 &&
        typeof value === 'string' && value.toLowerCase() === name).length > 1)
        fail(400, 'Duplicate relay credentials.');
    }
    let credential, role;
    if (headers.origin === undefined) {
      role = 'mac';
      if (headers.cookie !== undefined) fail(400, 'Invalid Mac relay credentials.');
      const match = /^Bearer ([A-Za-z0-9_-]{43})$/.exec(headers.authorization ?? '');
      if (!match) fail(headers.authorization === undefined ? 401 : 400, 'Mac relay credential required.');
      credential = match[1];
    } else {
      role = 'phone';
      if (headers.origin !== origin) fail(403, 'Relay origin rejected.');
      if (headers.authorization !== undefined) fail(400, 'Invalid phone relay credentials.');
      const cookie = headers.cookie ?? '';
      if (cookie.length > 4096) fail(400, 'Invalid relay cookies.');
      for (const part of cookie.split(';')) {
        const index = part.indexOf('=');
        const name = (index < 0 ? part : part.slice(0, index)).trim();
        if (name !== COOKIE) continue;
        if (credential !== undefined || index < 0) fail(400, 'Invalid relay cookies.');
        credential = part.slice(index + 1).trim();
      }
      if (credential === undefined) fail(401, 'Phone relay credential required.');
    }
    decode(credential, 32);
    const grant = grants.get(credential);
    if (!grant || !valid(grant)) fail(401, 'Relay authorization unavailable.');
    if (grant.role !== role) fail(403, 'Relay role rejected.');
    if (signal?.aborted) fail(401, 'Relay connection unavailable.');
    // One connection per lease bounds cancellation listeners and prevents reuse.
    if (grant.connected) fail(409, 'Relay credential already in use.');
    grant.connected = true;
    grant.relaySignal = signal;
    if (signal) watch(grant, signal, () => dropGrant(grant));
    return Object.freeze({ issuer: grant.proof.issuer, subject: grant.proof.subject,
      macID: grant.mac.macID, deviceID: grant.device.deviceID, role: grant.role,
      get expiresAt() { return grant.expiresAt; }, signal: grant.controller.signal });
  }
  function revokeDevice(credential, input) {
    check();
    shape(input, ['deviceID']);
    const mac = host(credential), device = target(mac, input.deviceID);
    dropDevice(mac, device);
    schedule();
    return { deviceID: device.deviceID, revoked: true };
  }
  async function beginPush(req, input) {
    return accountOperation(async () => {
      shape(input, ['macID', 'deviceID', 'token'], ['registrationGeneration']);
      const guarded = Object.hasOwn(input, 'registrationGeneration');
      if (guarded) registrationGuard(input.registrationGeneration);
      if (!uuid(input.macID) || !(input.token === null || pushToken(input.token)))
        fail(400, 'Invalid push registration.');
      if (req?.headers?.origin !== origin) fail(403, 'Authorization origin rejected.');
      const accountProof = await proof(req, false), mac = macs.get(input.macID);
      if (!mac) fail(401, 'Mac enrollment unavailable.');
      if (!sameAccount(mac.account, accountProof)) fail(403, 'Approved device and owner required.');
      if (input.token === null && uuid(input.deviceID) && !mac.devices.has(input.deviceID) &&
        mac.pending?.deviceID !== input.deviceID)
        return { enabled: false, absent: true, macID: mac.macID, deviceID: input.deviceID };
      const device = target(mac, input.deviceID);
      if (!device.approved || !sameAccount(mac.account, accountProof))
        fail(403, 'Approved device and owner required.');
      if (guarded) checkRegistration(device, input.registrationGeneration);
      if (challenges.size >= 128) fail(429, 'Authorization capacity reached.');
      const record = { ...flow('push', { macID: mac.macID, deviceID: device.deviceID,
        token: input.token, ...(guarded ? { version: 1, scope: 'account', account: accountCopy(mac.account),
          operation: 'push', challengeExpiresAt: wall + GRANT_TTL,
          macPublicKey: mac.publicKey, publicKey: device.publicKey,
          registrationGeneration: input.registrationGeneration } : {})
      }, device.key, GRANT_TTL), mac, device,
      token: input.token, proof: accountProof, guarded, registrationGeneration: input.registrationGeneration };
      challenges.set(record.id, record);
      watch(record, accountProof.signal, () => dropChallenge(record));
      schedule();
      return publicFlow(record);
    });
  }
  function finishPush(req, input) {
    check();
    shape(input, ['id', 'signature']);
    decode(input.id, 32);
    if (req?.headers?.origin !== origin) fail(403, 'Authorization origin rejected.');
    const record = challenges.get(input.id);
    if (record?.purpose !== 'push') fail(401, 'Push challenge unavailable.');
    const finishProof = checkedProof(accounts.authorize(req, { requireFresh: false }));
    check();
    if (!sameAccount(finishProof, record.proof)) fail(403, 'Account does not own this challenge.');
    dropChallenge(record);
    signed(record, input.signature);
    if (!valid(record) || !record.device.approved) fail(401, 'Push authorization expired.');
    return applyPush(record);
  }
  function applyPush(record) {
    if (record.guarded) checkRegistration(record.device, record.registrationGeneration);
    if (record.token === null) delete record.device.pushToken;
    else record.device.pushToken = record.token;
    record.device.pushGeneration = secret();
    // Older outstanding token changes must not overwrite this explicit decision.
    for (const other of challenges.values())
      if (['push', 'remember-push'].includes(other.purpose) && other.device === record.device) dropChallenge(other);
    const generation = record.device.pushGeneration;
    return guardResult({ enabled: record.token !== null,
      ...(record.guarded ? { registrationGeneration: generation } : {}) },
    () => valid(record) && record.device.pushGeneration === generation);
  }
  function attentionEvent(input) {
    shape(input, ['eventID', 'issuedAt'], ['category', 'persona']);
    const { eventID, issuedAt, ...signal } = input;
    if (!uuid(eventID) || !Number.isSafeInteger(issuedAt) ||
      issuedAt > wall + 5000 || wall - issuedAt >= 120000 || !validSignal(signal))
      fail(400, 'Invalid attention event.');
  }
  function reserveAttention(credential, input) {
    check();
    attentionEvent(input);
    const mac = host(credential);
    const previous = mac.attention;
    if (previous && (wall - previous.lastAt < 30000 ||
      previous.events.some(e => e.eventID === input.eventID))) return { accepted: false };
    const devices = [...mac.devices.values()].filter(d => d.pushToken);
    if (!devices.length) return { accepted: false };
    mac.attention = { lastAt: wall, events: [
      ...(previous?.events ?? []).filter(e => wall - e.issuedAt < 120000),
      { eventID: input.eventID, issuedAt: input.issuedAt }
    ].slice(-8) };
    pendingAttention.set(input.eventID, { mac, event: { ...input },
      devices: devices.map(device => ({ device, token: device.pushToken })) });
    return { accepted: true };
  }
  function dispatchAttention(credential, input, send) {
    check();
    attentionEvent(input);
    const mac = host(credential), pending = pendingAttention.get(input.eventID);
    if (!pending || pending.mac !== mac || pending.event.issuedAt !== input.issuedAt) return [];
    pendingAttention.delete(input.eventID);
    const data = { type: 'attention', version: '1', eventID: input.eventID, issuedAt: String(input.issuedAt),
      ...pickSignal(pending.event) };
    return pending.devices.filter(({ device, token }) =>
      mac.devices.get(device.deviceID) === device && device.pushToken === token)
      .map(({ token }) => send(token, data));
  }
  function snapshot() {
    return { version: 1, origin, macs: [...macs.values()].filter(mac => mac.account).map(mac => ({
      macID: mac.macID, publicKey: mac.publicKey, credentialHash: mac.credentialHash,
      account: accountCopy(mac.account),
      ...(mac.attention ? { attention: structuredClone(mac.attention) } : {}),
      devices: [...mac.devices.values()].map(({ deviceID, publicKey, name, pushToken, remembered, pushGeneration }) =>
        ({ deviceID, publicKey, name, ...(pushToken ? { pushToken } : {}),
          ...(pushGeneration ? { pushGeneration } : {}),
          ...(remembered ? { remembered: structuredClone(remembered) } : {}) }))
    })) };
  }
  time();
  for (const mac of macs.values()) for (const device of mac.devices.values()) {
    if (device.remembered?.issuedAt > wall) {
      close();
      throw new Error('Invalid remote trust storage. Inspect it before starting the service.');
    }
  }
  return Object.freeze({ beginMac, registerMac, requestPair, macStatus, invite, decidePair,
    beginRemember, finishRemember, rememberStatus, decideRemember, beginRememberedGrant, finishRememberedGrant,
    beginRememberedPush, finishRememberedPush, beginRememberedRevoke, finishRememberedRevoke,
    beginGrant, finishGrant, renewGrant, authorizeRelay, revokeDevice, beginPush, finishPush,
    reserveAttention, dispatchAttention, close, snapshot, checkResult });
}

async function storedAuthority({ store, ...options }) {
  if (typeof store.read !== 'function' || typeof store.write !== 'function' || typeof store.check !== 'function')
    throw new Error('Remote trust requires a fenced store.');
  let initialState;
  try { initialState = await store.read(); }
  catch { throw new Error('Remote trust storage unavailable.'); }
  const authority = createRemoteAuthority({ ...options, initialState });
  let serial = Promise.resolve(), closed = false, queued = 0;
  const close = () => { closed = true; authority.close(); };
  const result = { close };
  for (const [name, operation] of Object.entries(authority)) {
    if (['close', 'snapshot', 'checkResult'].includes(name)) continue;
    result[name] = (...args) => {
      if (closed) return Promise.reject(new RemoteAuthorityError(503, 'Remote authorization unavailable.'));
      if (queued >= 128) return Promise.reject(new RemoteAuthorityError(429, 'Remote authorization capacity reached.'));
      queued++;
      const pending = serial.then(async () => {
        if (closed) fail(503, 'Remote authorization unavailable.');
        if (name === 'dispatchAttention') {
          try { await store.check(); } catch { close(); fail(503, 'Remote trust storage unavailable.'); }
          if (closed) fail(503, 'Remote authorization unavailable.');
          return operation(...args);
        }
        const before = JSON.stringify(authority.snapshot());
        const value = await operation(...args);
        const next = authority.snapshot();
        try {
          // A mutation commits under the same fence; read-only authorization checks
          // freshness after async proof work, immediately before acknowledging it.
          if (JSON.stringify(next) !== before) await store.write(next);
          else if (name === 'macStatus' && store.checkStatus) await store.checkStatus();
          else await store.check();
        } catch {
          close();
          fail(503, 'Remote trust storage unavailable.');
        }
        if (closed) fail(503, 'Remote authorization unavailable.');
        authority.checkResult(value);
        return value;
      });
      serial = pending.then(() => undefined, () => undefined);
      return pending.finally(() => { queued--; });
    };
  }
  return Object.freeze(result);
}
