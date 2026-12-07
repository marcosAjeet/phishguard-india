const SCHEME_URL_RE = /^(?:https?|ftp):\/\/\S+$/i;

const IPV4_OCTET = '(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)';
const IPV4_URL_RE = new RegExp(
  `^(?:${IPV4_OCTET}\\.){3}${IPV4_OCTET}(?::\\d{1,5})?(?:[/?#]\\S*)?$`
);

const LOCALHOST_URL_RE = /^localhost(?::\d{1,5})?(?:[/?#]\S*)?$/i;

const HOSTNAME_URL_RE =
  /^(?:[a-zA-Z0-9-]+\.)+(?:[a-zA-Z]{2,63}|xn--[a-zA-Z0-9-]{2,})(?::\d{1,5})?(?:[/?#]\S*)?$/i;

const AT_HOST_RE = new RegExp(
  `^(?:localhost|(?:${IPV4_OCTET}\\.){3}${IPV4_OCTET}|(?:[a-zA-Z0-9-]+\\.)+(?:[a-zA-Z]{2,63}|xn--[a-zA-Z0-9-]{2,}))(?::\\d{1,5})?(?:[/?#]\\S*)?$`,
  'i'
);

const DOMAIN_USERINFO_SUFFIX_RE =
  /^[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:(?:bank|gov|co|org|net|ac|edu|nic|com)\.[a-z]{2}|com|org|net|edu|gov|bank|top|xyz|sbi|info|biz|online|site|shop|app|cloud|club|store|tech|live|icu|vip|link|click|finance|pay|xn--[a-z0-9-]{2,})$/i;

/**
 * Classifies omnibar input into `'url'` or `'message'` in Auto mode.
 * Single-token hostnames/IPs/Punycode/URLs -> `'url'`.
 * Multi-word text (even starting with a URL) or normal words / plain emails -> `'message'`.
 */
export function classifyOmnibarInput(raw: string): 'url' | 'message' {
  const trimmed = raw.trim();
  if (!trimmed) return 'url';
  if (/\s/.test(trimmed)) return 'message';

  if (SCHEME_URL_RE.test(trimmed)) return 'url';
  if (IPV4_URL_RE.test(trimmed)) return 'url';
  if (LOCALHOST_URL_RE.test(trimmed)) return 'url';
  if (HOSTNAME_URL_RE.test(trimmed)) return 'url';

  if (trimmed.includes('@')) {
    const atIdx = trimmed.indexOf('@');
    const userPart = trimmed.slice(0, atIdx);
    const rest = trimmed.slice(atIdx + 1);
    if (!userPart || !AT_HOST_RE.test(rest)) return 'message';
    if (
      userPart.includes(':') ||
      /[:/?#]/.test(rest) ||
      DOMAIN_USERINFO_SUFFIX_RE.test(userPart)
    ) {
      return 'url';
    }
    return 'message';
  }

  return 'message';
}
