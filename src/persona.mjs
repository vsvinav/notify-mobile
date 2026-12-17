// A persona slug such as "ops-bot" is shown as "Ops Bot". Same rule on the Mac and the phone.
export function personaName(slug) {
  if (typeof slug !== 'string' || !/^[a-z-]{1,32}$/.test(slug)) return '';
  return slug.split('-').filter(Boolean).map(word => word[0].toUpperCase() + word.slice(1)).join(' ');
}
