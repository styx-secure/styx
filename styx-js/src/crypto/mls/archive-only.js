// Identity-based, monotonic revocation. Storage and capability properties never
// participate in authority decisions; linking can only propagate containment.
const contained = new WeakSet();
const sources = new WeakMap();

export class RecoveryRequiredError extends Error {
  constructor() {
    super('Persisted MLS state is archive-only; separately qualified recovery is required');
    this.name = 'RecoveryRequiredError';
    this.code = 'RECOVERY_REQUIRED';
  }
}

export function markArchiveOnly(capability) {
  contained.add(capability);
  return capability;
}

export function isArchiveOnly(capability) {
  const seen = new Set();
  const pending = [capability];
  while (pending.length) {
    const current = pending.pop();
    if (seen.has(current)) continue;
    seen.add(current);
    if (contained.has(current)) {
      if (capability !== null && (typeof capability === 'object' || typeof capability === 'function')) {
        contained.add(capability);
      }
      return true;
    }
    const linked = sources.get(current);
    if (linked) for (const source of linked) pending.push(source);
  }
  return false;
}

export function assertEmissionAllowed(capability) {
  if (isArchiveOnly(capability)) throw new RecoveryRequiredError();
}

export function linkContainment(wrapper, source) {
  let linked = sources.get(wrapper);
  if (!linked) {
    linked = new Set();
    sources.set(wrapper, linked);
  }
  linked.add(source);
  if (isArchiveOnly(source)) markArchiveOnly(wrapper);
  return wrapper;
}
