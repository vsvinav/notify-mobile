// The only vocabulary that may ride on an internet alert besides its event id.
// Fixed words, never request text: the phone turns them into a title.
export const CATEGORIES = Object.freeze(['approval', 'urgent', 'digest', 'info']);
export const RANK = Object.freeze({ approval: 3, urgent: 2, digest: 1, info: 0 });
const PERSONA = /^[a-z-]{1,32}$/;
const KEYS = ['category', 'persona'];

export function validSignal(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  if (Object.keys(value).some(key => !KEYS.includes(key))) return false;
  if (value.category !== undefined && !CATEGORIES.includes(value.category)) return false;
  if (value.persona !== undefined && !(typeof value.persona === 'string' && PERSONA.test(value.persona))) return false;
  return true;
}

export function pickSignal(value) {
  const signal = {};
  if (value && typeof value === 'object') {
    if (CATEGORIES.includes(value.category)) signal.category = value.category;
    if (typeof value.persona === 'string' && PERSONA.test(value.persona)) signal.persona = value.persona;
  }
  return signal;
}

export function strongerSignal(current, next) {
  const rank = s => s.category === undefined ? -1 : RANK[s.category];
  return rank(next) > rank(current) ? pickSignal(next) : pickSignal(current);
}
