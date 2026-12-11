import net from 'node:net';
import { loadHtml } from './html.js';
import {
    safeFetch, normalizeTargetDomain, trimTrailing, SsrfError, MAX_RESPONSE_BYTES,
    isBlockedHostname,
} from './ssrf.js';
import { checkDomainDnsAuth, enrichEmailsWithDns } from './dns_auth.js';
import {
    detectTechStack, detectAtsPlatforms, mergeTechDetections, extractTagManagerIds, detectViaTagContainers,
} from './tech_stack.js';
import {
    ROW_STATUS, detectJunkPage, applyBillingGate, organizationalDomain, repairGluedEmail, isPlaceholderEmail,
    thirdPartyEmailReason, dropGluedDuplicates, isFaxContext, stripTrunkZero, isChallengeVendorSocial,
} from './quality.js';

const HTML_CONTENT_TYPES = ['text/html', 'application/xhtml+xml'];

// Output bounds: hostile pages must not produce unbounded DNS fan-out or oversized dataset items.
const MAX_EMAILS_PER_DOMAIN = 100;
const MAX_SITEMAP_URLS = 50;
const MAX_URL_LENGTH = 2_048;
const MAX_TITLE_LENGTH = 500;
const MAX_DESCRIPTION_LENGTH = 2_000;

const INVALID_EMAIL_TLDS_AND_EXTENSIONS = new Set([
    'png', 'jpg', 'jpeg', 'gif', 'svg', 'webp', 'ico', 'avif', 'bmp', 'tif', 'tiff',
    'css', 'js', 'mjs', 'cjs', 'jsx', 'ts', 'tsx', 'map',
    'woff', 'woff2', 'ttf', 'otf', 'eot',
    'mp4', 'mp3', 'webm', 'ogg', 'wav', 'mov', 'avi',
    'pdf', 'zip', 'gz', 'tar', 'rar', '7z',
    'json', 'xml', 'yaml', 'yml', 'toml', 'csv',
    'html', 'htm', 'php', 'asp', 'aspx', 'jsp',
]);

const NOISE_EMAIL_DOMAINS = new Set([
    'example.com', 'example.org', 'example.net', 'example.edu',
    'test.com', 'localhost', 'invalid', 'domain.com', 'yourdomain.com',
    'yourcompany.com', 'company.com', 'email.com', 'mysite.com', 'website.com',
    'sentry.io', 'sentry.wixpress.com', 'sentry-next.wixpress.com', 'wixpress.com',
    'w3.org', 'schema.org', 'gravatar.com', 'openxmlformats.org',
    'cloudflare.com', 'google-analytics.com',
]);

const NON_HTML_PATH_EXT_RE = /\.(?:pdf|jpe?g|png|gif|svg|webp|ico|avif|zip|gz|tar|rar|7z|mp4|mp3|webm|mov|avi|xml|json|rss|atom|css|js|mjs|woff2?|ttf|eot|docx?|xlsx?|pptx?|csv|dmg|exe|apk)$/i;

const BLOCKED_PATH_SEGMENT_RE = /\/(?:blog|blogs|news|newsroom|articles?|posts?|stories|story|podcasts?|webinars?|tags?|categor(?:y|ies)|topics?|authors?|archives?|pages?|feed|rss|atom|wp-json|wp-content|wp-includes|api|graphql|log-?in|sign-?in|sign-?up|register|auth|oauth|sso|cart|checkout|basket|search|cdn-cgi|changelog|releases?|release-notes|docs|documentation|guides?|tutorials?|templates|integrations|marketplace|case-studies|customers)(?:\/|$)/i;

const DATE_ARCHIVE_PATH_RE = /\/20[0-3]\d\/(?:0[1-9]|1[0-2])(?:\/|$)/;

const BLOCKED_QUERY_KEYS = new Set([
    'page', 'paged', 'p', 'offset', 'cursor', 's', 'q', 'search', 'query', 'sort', 'order', 'filter',
]);

const TRACKING_QUERY_KEYS = new Set([
    'utm_source', 'utm_medium', 'utm_campaign', 'utm_term', 'utm_content', 'utm_id',
    'fbclid', 'gclid', 'msclkid', 'mc_cid', 'mc_eid', 'ref', 'source',
]);

const HIGH_SIGNAL_PATH_RULES = [
    { score: 100, pattern: /(?:^|\/)(?:contact|contact-us|contactus|kontakt|contacto|contactez-nous|contatti|get-in-touch|reach-us|talk-to-us)$/i },
    { score: 92, pattern: /(?:^|\/)(?:impressum|imprint|aviso-legal|mentions-legales|legal-notice|colophon)$/i },
    { score: 85, pattern: /(?:^|\/)(?:about|about-us|aboutus|company|who-we-are|uber-uns|ueber-uns|sobre-nosotros|a-propos|chi-siamo)$/i },
    { score: 78, pattern: /(?:^|\/)(?:team|our-team|leadership|people|founders|management)$/i },
    { score: 70, pattern: /(?:^|\/)(?:legal|privacy|privacy-policy|datenschutz|politica-de-privacidad|terms|terms-of-service|security|trust)$/i },
    { score: 60, pattern: /(?:^|\/)(?:support|help|press|media|sales|enterprise|partners|careers)$/i },
];

const HIGH_SIGNAL_ANCHOR_RE = /\b(?:contact(?:\s+us)?|kontakt|contacto|impressum|imprint|aviso\s+legal|mentions\s+l[eé]gales|about(?:\s+us)?|company|team|leadership|legal|privacy|datenschutz|security|press|sales)\b/i;

const TARGET_AI_BOTS = [
    'GPTBot',
    'ClaudeBot',
    'PerplexityBot',
    'OAI-SearchBot',
    'ChatGPT-User',
    'anthropic-ai',
    'Google-Extended',
    'CCBot',
];

/**
 * Decode Cloudflare's hex XOR-obfuscated email (`data-cfemail`).
 * @param {string} hex
 * @returns {string | null}
 */
export function decodeCfEmail(hex) {
    if (typeof hex !== 'string' || hex.length < 4 || hex.length % 2 !== 0 || !/^[0-9a-f]+$/i.test(hex)) {
        return null;
    }
    const key = parseInt(hex.slice(0, 2), 16);
    let out = '';
    for (let i = 2; i < hex.length; i += 2) {
        out += String.fromCharCode(parseInt(hex.slice(i, i + 2), 16) ^ key);
    }
    return out;
}

/**
 * Deobfuscate common human-obfuscated email representations in visible text:
 * - `hello [at] company [dot] com`
 * - `hello (at) company (dot) com`
 * - `hello {at} company {dot} com`
 * - `hello [at] company.com`
 * - `hello AT company DOT com`
 * @param {string} text
 * @returns {string}
 */
export function deobfuscateEmailText(text) {
    if (!text || typeof text !== 'string') return '';
    let result = text;

    // Bracketed/parenthesized [at], (at), {at} followed by domain labels joined by
    // either literal `.` (no surrounding whitespace) or obfuscated `[dot]`/`(dot)`/`{dot}`
    result = result.replace(
        /([a-zA-Z0-9._%+-]{1,64})[ \t]*(?:\[[ \t]*at[ \t]*\]|\([ \t]*at[ \t]*\)|\{[ \t]*at[ \t]*\}|&#64;)[ \t]*([a-zA-Z0-9-]+(?:(?:[ \t]*(?:\[[ \t]*dot[ \t]*\]|\([ \t]*dot[ \t]*\)|\{[ \t]*dot[ \t]*\})[ \t]*|\.)[a-zA-Z0-9-]+)+)/gi,
        (_, local, domainPart) => {
            const cleanDomain = domainPart.replace(/[ \t]*(?:\[[ \t]*dot[ \t]*\]|\([ \t]*dot[ \t]*\)|\{[ \t]*dot[ \t]*\})[ \t]*/gi, '.');
            return `${local}@${cleanDomain}`;
        },
    );

    // Strictly uppercase AT / DOT surrounded by horizontal spaces: `sales AT acme DOT io`
    result = result.replace(
        /([a-zA-Z0-9._%+-]{1,64})[ \t]+AT[ \t]+([a-zA-Z0-9-]+(?:[ \t]+DOT[ \t]+[a-zA-Z0-9-]+)+)/g,
        (_, local, domainPart) => {
            const cleanDomain = domainPart.replace(/[ \t]+DOT[ \t]+/g, '.');
            return `${local}@${cleanDomain}`;
        },
    );

    // Remaining `user@domain [dot] com` / `user@domain (dot) com`
    result = result.replace(
        /([a-zA-Z0-9._%+-]{1,64}@[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*)[ \t]*(?:\[[ \t]*dot[ \t]*\]|\([ \t]*dot[ \t]*\)|\{[ \t]*dot[ \t]*\})[ \t]*([a-zA-Z0-9-]+(?:(?:[ \t]*(?:\[[ \t]*dot[ \t]*\]|\([ \t]*dot[ \t]*\)|\{[ \t]*dot[ \t]*\})[ \t]*|\.)[a-zA-Z0-9-]+)*)/gi,
        (_, prefix, suffix) => {
            const cleanSuffix = suffix.replace(/[ \t]*(?:\[[ \t]*dot[ \t]*\]|\([ \t]*dot[ \t]*\)|\{[ \t]*dot[ \t]*\})[ \t]*/gi, '.');
            return `${prefix}.${cleanSuffix}`;
        },
    );

    return result;
}

/**
 * Validate whether an extracted email looks like a real B2B contact email
 * (filters out asset filenames, Sentry hashes, placeholder domains, malformed addresses).
 * @param {string} rawEmail
 * @returns {boolean}
 */
export function isValidBusinessEmail(rawEmail) {
    if (typeof rawEmail !== 'string') return false;
    const email = rawEmail.trim().toLowerCase();
    if (email.length < 6 || email.length > 254) return false;

    const atParts = email.split('@');
    if (atParts.length !== 2) return false;
    const [local, domain] = atParts;

    if (!local || local.length > 64 || !domain || domain.length > 253) return false;
    if (local.startsWith('.') || local.endsWith('.') || local.includes('..')) return false;
    if (domain.startsWith('.') || domain.endsWith('.') || domain.includes('..')) return false;
    if (!/^[a-z0-9._%+-]+$/.test(local)) return false;
    if (!/^[a-z0-9.-]+$/.test(domain)) return false;

    const labels = domain.split('.');
    if (labels.length < 2) return false;
    if (labels.some((lbl) => !lbl || lbl.length > 63 || lbl.startsWith('-') || lbl.endsWith('-'))) {
        return false;
    }

    const tld = labels[labels.length - 1];
    if (!/^[a-z]{2,24}$/.test(tld)) return false;
    if (INVALID_EMAIL_TLDS_AND_EXTENSIONS.has(tld)) return false;

    // Filter out placeholder and scraper-noise domains
    if (NOISE_EMAIL_DOMAINS.has(domain)) return false;
    const apex = labels.slice(-2).join('.');
    if (NOISE_EMAIL_DOMAINS.has(apex)) return false;

    // Template placeholders (`nachname@firma.de`, `john.doe@company.com`)
    if (isPlaceholderEmail(email)) return false;

    // Filter out image retina patterns (e.g. logo@2x.png) or package versions (react@18.2.0)
    if (/^\d+x\./.test(domain)) return false;

    // Filter out long hex tokens (Sentry DSNs, tracking hashes, UUIDs)
    if (/^[0-9a-f]{24,}$/.test(local)) return false;
    if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(local)) return false;

    return true;
}

/**
 * Extract valid, deduplicated email addresses from plain text (including deobfuscation).
 * @param {string} text
 * @returns {string[]}
 */
export function extractEmailsFromText(text) {
    if (!text || typeof text !== 'string') return [];
    const normalized = deobfuscateEmailText(text);
    const found = new Set();
    // The lookbehind prevents truncated matches such as `rgen@acme.de` out of `jürgen@acme.de`
    const regex = /(?<![\p{Script=Latin}\p{N}._%+-])[a-zA-Z0-9._%+-]{1,64}@[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+/gu;
    let match;
    while ((match = regex.exec(normalized)) !== null) {
        // Neighbouring text glued onto the address (`a@b.com.customers`, `a@b.comopens`, `555-0577info@b.com`)
        // is cut back to a real public suffix; an address without one is dropped
        const candidate = repairGluedEmail(match[0].replace(/\.+$/, '').toLowerCase());
        if (candidate && isValidBusinessEmail(candidate)) {
            found.add(candidate);
        }
    }
    return dropGluedDuplicates([...found]);
}

/**
 * Parse all JSON-LD blocks on a page safely.
 * @param {import('cheerio').CheerioAPI} $
 * @returns {any[]}
 */
function parseJsonLdBlocks($) {
    const objects = [];
    $('script[type="application/ld+json"]').each((_, el) => {
        const raw = $(el).text();
        if (!raw || raw.length > 200_000) return;
        try {
            const parsed = JSON.parse(raw);
            objects.push(parsed);
        } catch {
            // Ignore malformed JSON-LD
        }
    });
    return objects;
}

/**
 * Recursively harvest string values for matching keys from JSON-LD payloads.
 * @param {any} node
 * @param {{ emails: string[], phones: string[], sameAs: string[] }} out
 * @param {number} [depth]
 */
function walkJsonLd(node, out, depth = 0) {
    if (!node || depth > 8) return;
    if (Array.isArray(node)) {
        for (const item of node) walkJsonLd(item, out, depth + 1);
        return;
    }
    if (typeof node !== 'object') return;

    if (typeof node.email === 'string') {
        out.emails.push(node.email.replace(/^mailto:/i, '').trim());
    }
    if (typeof node.telephone === 'string') {
        out.phones.push(node.telephone.trim());
    }
    if (typeof node.sameAs === 'string') {
        out.sameAs.push(node.sameAs.trim());
    } else if (Array.isArray(node.sameAs)) {
        for (const u of node.sameAs) {
            if (typeof u === 'string') out.sameAs.push(u.trim());
        }
    }

    for (const val of Object.values(node)) {
        if (val && typeof val === 'object') {
            walkJsonLd(val, out, depth + 1);
        }
    }
}

/**
 * Normalize and validate a candidate phone number string.
 * @param {string} raw
 * @returns {string | null}
 */
export function normalizePhone(raw) {
    if (typeof raw !== 'string') return null;
    // `+49 (0)30 ...`: the national trunk `(0)` is never dialled from abroad and never part of E.164
    const cleaned = stripTrunkZero(raw.replace(/^tel:/i, '').trim().replace(/\s+/g, ' ')).trim();
    if (!cleaned || cleaned.length > 32) return null;
    // Reject dates (YYYY-MM-DD, DD.MM.YYYY) and version numbers
    if (/^\d{4}[-/.]\d{1,2}[-/.]\d{1,2}$/.test(cleaned)) return null;
    if (/^\d{1,2}[-/.]\d{1,2}[-/.]\d{2,4}$/.test(cleaned)) return null;
    if (/^\d+\.\d+\.\d+$/.test(cleaned)) return null;

    const digits = cleaned.replace(/\D/g, '');
    if (digits.length < 8 || digits.length > 15) return null;
    // Reject trivial repeated digits like 0000000000 or 12345678
    if (/^(\d)\1{7,}$/.test(digits)) return null;
    if (digits === '12345678' || digits === '123456789' || digits === '1234567890') return null;

    return cleaned.startsWith('+') ? `+${digits}` : cleaned.replace(/[^\d+()\s.-]/g, '').trim();
}

/**
 * Deduplicate the same line written in national and international format
 * (`030 1234567` and `+49301234567`): the international (E.164) form is kept.
 * @param {string[]} phones
 * @returns {string[]}
 */
export function dedupePhones(phones) {
    const intl = phones.filter((p) => p.startsWith('+')).map((p) => p.replace(/\D/g, ''));
    return phones.filter((p) => {
        if (p.startsWith('+')) return true;
        const national = p.replace(/\D/g, '').replace(/^0+/, '');
        if (national.length < 7) return true;
        return !intl.some((d) => d.length > national.length && d.length - national.length <= 3 && d.endsWith(national));
    });
}

/**
 * Extract phones from tel: links, JSON-LD, and international phone patterns in visible text.
 * @param {import('cheerio').CheerioAPI} $
 * @param {string} visibleText
 * @param {string[]} jsonLdPhones
 * @returns {string[]}
 */
export function extractPhones($, visibleText, jsonLdPhones = []) {
    const phones = new Map(); // digits key -> formatted value

    const addPhone = (raw) => {
        const normalized = normalizePhone(raw);
        if (!normalized) return;
        const digits = normalized.replace(/\D/g, '');
        if (!phones.has(digits)) {
            phones.set(digits, normalized);
        }
    };

    // Fax lines published as `tel:` links (`<a href="tel:...">Fax ...</a>`) are not phones
    const isFaxAnchor = (el) => /^\s*(?:fax|telefax|t[ée]l[ée]copie|факс)\b/i.test($(el).text())
        || /(?:fax|telefax|t[ée]l[ée]copie|факс)\s*[:.]?\s*$/i.test(String($(el).prev().text() || '').slice(-30))
        || /\bfax\b/i.test(String($(el).attr('aria-label') || $(el).attr('title') || ''));

    $('a[href^="tel:" i]').each((_, el) => {
        const href = $(el).attr('href');
        if (href && !isFaxAnchor(el)) {
            try {
                addPhone(decodeURIComponent(href));
            } catch {
                addPhone(href);
            }
        }
    });

    for (const p of jsonLdPhones) addPhone(p);

    // High-precision international phone numbers in visible text (must start with +country code).
    // The whole number is captured (no group cap, so `+33 (0)1 85 14 62 50` is never truncated), the
    // `(0)` trunk is removed, and numbers labelled as fax lines are skipped.
    if (visibleText) {
        const intlRegex = /(?:^|[\s,:;(/|])(\+[1-9]\d{0,2}(?:[\s.\-/]{0,3}(?:\(\s?\d{1,4}\s?\)|\d{1,5})){1,8})(?![\d])/g;
        let match;
        while ((match = intlRegex.exec(visibleText)) !== null) {
            const start = match.index + match[0].indexOf(match[1]);
            if (isFaxContext(visibleText.slice(Math.max(0, start - 40), start))) continue;
            addPhone(match[1]);
        }
    }

    return dedupePhones([...phones.values()]).slice(0, 10);
}

/**
 * Classify and canonicalize a URL into one of the supported B2B social networks.
 * Returns `{ network, url }` or `null`.
 * @param {string} rawHref
 * @param {string} baseUrl
 * @returns {{ network: 'linkedin' | 'twitter' | 'github' | 'instagram' | 'youtube' | 'facebook', url: string } | null}
 */
export function parseSocialLink(rawHref, baseUrl) {
    if (!rawHref || typeof rawHref !== 'string' || rawHref.length > MAX_URL_LENGTH) return null;
    let parsed;
    try {
        parsed = new URL(rawHref.trim(), baseUrl);
    } catch {
        return null;
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;

    const host = parsed.hostname.toLowerCase().replace(/^www\./, '');
    const path = trimTrailing(parsed.pathname, '/');
    if (!path || path === '/') return null;

    if (host === 'linkedin.com' || host.endsWith('.linkedin.com')) {
        if (/^\/(?:company|in|school|showcase)\/[a-zA-Z0-9._%-]+$/i.test(path)) {
            return { network: 'linkedin', url: `https://www.linkedin.com${path}` };
        }
        return null;
    }

    if (host === 'x.com' || host === 'twitter.com') {
        const segments = path.split('/').filter(Boolean);
        const first = (segments[0] || '').toLowerCase();
        const blocked = new Set([
            'intent', 'share', 'home', 'search', 'hashtag', 'i', 'explore',
            'notifications', 'messages', 'settings', 'compose', 'login', 'signup', 'tos', 'privacy',
        ]);
        if (segments.length === 1 && !blocked.has(first) && /^[a-z0-9_]{1,30}$/i.test(first)) {
            return { network: 'twitter', url: `https://x.com/${segments[0]}` };
        }
        return null;
    }

    if (host === 'github.com') {
        const segments = path.split('/').filter(Boolean);
        const first = (segments[0] || '').toLowerCase();
        const blocked = new Set([
            'features', 'pricing', 'enterprise', 'login', 'signup', 'join', 'about',
            'site', 'security', 'explore', 'marketplace', 'sponsors', 'topics', 'collections',
            'orgs', 'settings', 'notifications', 'pulls', 'issues', 'new', 'apps',
        ]);
        if (segments.length >= 1 && segments.length <= 2 && !blocked.has(first) && /^[a-z0-9-]+$/i.test(first)) {
            // Prefer organization/profile URL
            return { network: 'github', url: `https://github.com/${segments[0]}` };
        }
        return null;
    }

    if (host === 'instagram.com') {
        const segments = path.split('/').filter(Boolean);
        const first = (segments[0] || '').toLowerCase();
        const blocked = new Set(['p', 'reel', 'reels', 'explore', 'accounts', 'stories', 'direct', 'legal', 'about']);
        if (segments.length === 1 && !blocked.has(first) && /^[a-z0-9._]{1,40}$/i.test(first)) {
            return { network: 'instagram', url: `https://www.instagram.com/${segments[0]}` };
        }
        return null;
    }

    if (host === 'youtube.com' || host === 'm.youtube.com') {
        if (/^\/(?:@[a-zA-Z0-9._-]+|channel\/[a-zA-Z0-9_-]+|c\/[a-zA-Z0-9._-]+|user\/[a-zA-Z0-9._-]+)$/.test(path)) {
            return { network: 'youtube', url: `https://www.youtube.com${path}` };
        }
        return null;
    }

    if (host === 'facebook.com' || host === 'fb.com' || host === 'm.facebook.com') {
        const segments = path.split('/').filter(Boolean);
        const first = (segments[0] || '').toLowerCase();
        const blocked = new Set([
            'sharer', 'sharer.php', 'share', 'share.php', 'dialog', 'plugins', 'tr',
            'login', 'reg', 'recover', 'help', 'policies', 'privacy', 'terms', 'hashtag', 'events', 'watch',
        ]);
        if (segments.length === 1 && !blocked.has(first) && /^[a-z0-9._-]{2,60}$/i.test(first)) {
            return { network: 'facebook', url: `https://www.facebook.com/${segments[0]}` };
        }
        return null;
    }

    return null;
}

/**
 * Strip leading `www.` from a hostname.
 * @param {string} host
 */
function stripWww(host) {
    return host.toLowerCase().replace(/^www\./, '');
}

/**
 * Normalize a same-site candidate URL by removing hash and tracking query parameters.
 * @param {URL} urlObj
 * @returns {string}
 */
function canonicalizeInternalUrl(urlObj) {
    const cleaned = new URL(urlObj.href);
    cleaned.hash = '';
    for (const key of [...cleaned.searchParams.keys()]) {
        if (TRACKING_QUERY_KEYS.has(key.toLowerCase())) {
            cleaned.searchParams.delete(key);
        }
    }
    // Remove trailing slash except on root
    if (cleaned.pathname.length > 1 && cleaned.pathname.endsWith('/')) {
        cleaned.pathname = cleaned.pathname.slice(0, -1);
    }
    return cleaned.href;
}

/**
 * High-intent page kinds detected from same-site links (never fetched, never crawled).
 * The last path segment (after an optional locale prefix and at most one parent segment,
 * e.g. `/en/pricing`, `/company/careers`) must match exactly.
 */
const INTENT_PAGE_RULES = {
    pricing: /^pricing$/,
    careers: /^(?:careers|career|join-us|work-with-us)$/,
    jobs: /^jobs$/,
    security: /^security$/,
    trust: /^(?:trust|trust-center|trustcenter)$/,
};

const INTENT_KINDS = Object.keys(INTENT_PAGE_RULES);

/**
 * Extract same-site high-intent page URLs (`/pricing`, `/careers`, `/jobs`, `/security`, `/trust`)
 * from a page's anchors. Cross-site / subdomain / non-http(s) / credentialed / private-host links are
 * rejected, so the result is safe to report; nothing here triggers a request.
 *
 * @param {import('cheerio').CheerioAPI} $
 * @param {string} pageUrl
 * @returns {{ pricing: string | null, careers: string | null, jobs: string | null, security: string | null, trust: string | null }}
 */
export function extractIntentLinks($, pageUrl) {
    const found = { pricing: null, careers: null, jobs: null, security: null, trust: null };
    let base;
    try {
        base = new URL(pageUrl);
    } catch {
        return found;
    }
    const baseHost = stripWww(base.host);
    let scanned = 0;

    $('a[href]').each((_, el) => {
        if (INTENT_KINDS.every((k) => found[k])) return false;
        if (++scanned > 5_000) return false;

        const rawHref = $(el).attr('href');
        if (!rawHref || rawHref.length > MAX_URL_LENGTH) return;
        const trimmed = rawHref.trim();
        if (!trimmed || trimmed.startsWith('#') || /^(?:mailto:|tel:|javascript:|data:)/i.test(trimmed)) return;

        let target;
        try {
            target = new URL(trimmed, base);
        } catch {
            return;
        }
        if (target.protocol !== 'http:' && target.protocol !== 'https:') return;
        if (target.username || target.password) return;
        // Strictly same-site: identical host (and port) modulo `www.` — never subdomains or other origins
        if (stripWww(target.host) !== baseHost) return;
        const hostname = target.hostname.toLowerCase().replace(/^\[|\]$/g, '');
        if (isBlockedHostname(hostname) || net.isIP(hostname) !== 0 || hostname.includes(':')) return;

        const pathLower = trimTrailing(target.pathname.toLowerCase(), '/');
        if (!pathLower || NON_HTML_PATH_EXT_RE.test(pathLower)) return;
        let segments = pathLower.split('/').filter(Boolean);
        if (segments.length > 3) return;
        if (segments.length >= 2 && /^[a-z]{2}(?:-[a-z]{2})?$/.test(segments[0])) segments = segments.slice(1);
        if (segments.length > 2) return;
        const last = segments[segments.length - 1];

        for (const kind of INTENT_KINDS) {
            if (!found[kind] && INTENT_PAGE_RULES[kind].test(last)) {
                found[kind] = canonicalizeInternalUrl(target);
            }
        }
    });
    return found;
}

/**
 * Build the buying-intent / hiring summary from per-page intent links and ATS detections.
 * @param {Array<ReturnType<typeof extractIntentLinks>>} intentLists first entry wins per kind
 * @param {string[][]} atsLists
 */
export function summarizeBuyingIntent(intentLists, atsLists) {
    const intentPages = { pricing: null, careers: null, jobs: null, security: null, trust: null };
    for (const list of intentLists) {
        for (const kind of INTENT_KINDS) {
            if (!intentPages[kind] && list?.[kind]) intentPages[kind] = list[kind];
        }
    }
    const atsPlatforms = [...new Set(atsLists.flat())].sort((a, b) => a.localeCompare(b));
    return {
        intentPages,
        pricingUrl: intentPages.pricing,
        careersUrl: intentPages.careers,
        jobsUrl: intentPages.jobs,
        securityTrustUrl: intentPages.security ?? intentPages.trust,
        hasPricingPage: intentPages.pricing !== null,
        isHiring: Boolean(intentPages.careers || intentPages.jobs || atsPlatforms.length > 0),
        hasTrustCenter: Boolean(intentPages.security || intentPages.trust),
        atsPlatforms,
    };
}

const EMPTY_BUYING_INTENT = () => summarizeBuyingIntent([], []);

/**
 * Failure/placeholder record shape shared by crawler failures and the pipeline's unexpected-error path.
 * Failed records are never billed.
 */
export function buildFailureRecord({
    input, domain, errorCode, error, httpStatus = null, finalUrl = null, enrichedAt = new Date().toISOString(),
}) {
    return {
        input: String(input ?? ''),
        domain: domain || String(input ?? '').trim(),
        finalUrl,
        status: 'failed',
        errorCode,
        httpStatus,
        title: null,
        description: null,
        language: null,
        emailList: [],
        emails: [],
        phones: [],
        socialLinks: {
            linkedin: null,
            twitter: null,
            github: null,
            instagram: null,
            youtube: null,
            facebook: null,
        },
        emailProvider: null,
        hasSpf: null,
        dmarcPolicy: null,
        hasDkim: null,
        dkimSelectorsFound: [],
        hasBimi: null,
        hasMtaSts: null,
        dnsAuth: null,
        techStack: [],
        techStackByCategory: {},
        ...EMPTY_BUYING_INTENT(),
        hasLlmsTxt: null,
        aiReadiness: null,
        pagesCrawled: [],
        pagesCrawledCount: 0,
        enrichedAt,
        error,
    };
}

/**
 * Select up to `maxExtraPages` highest-signal internal contact/about/team/imprint/legal URLs
 * strictly within the same site, never wandering into blogs, pagination, or assets.
 *
 * @param {import('cheerio').CheerioAPI} $
 * @param {string} finalHomepageUrl
 * @param {number} maxExtraPages
 * @returns {string[]}
 */
export function selectHighSignalLinks($, finalHomepageUrl, maxExtraPages) {
    if (maxExtraPages <= 0) return [];
    let homeUrl;
    try {
        homeUrl = new URL(finalHomepageUrl);
    } catch {
        return [];
    }

    const homeHost = stripWww(homeUrl.hostname);
    const homeCanonical = canonicalizeInternalUrl(homeUrl);

    /** @type {Map<string, number>} */
    const scored = new Map();

    $('a[href]').each((_, el) => {
        const rawHref = $(el).attr('href');
        if (!rawHref || rawHref.length > MAX_URL_LENGTH) return;
        const trimmed = rawHref.trim();
        if (!trimmed || trimmed.startsWith('#') || /^(?:mailto:|tel:|javascript:|data:)/i.test(trimmed)) {
            return;
        }

        let target;
        try {
            target = new URL(trimmed, homeUrl);
        } catch {
            return;
        }

        if (target.protocol !== 'http:' && target.protocol !== 'https:') return;

        // Strictly same-site (exact hostname or www. variant only — never docs./blog. subdomains)
        if (stripWww(target.hostname) !== homeHost) return;

        const canonical = canonicalizeInternalUrl(target);
        if (canonical === homeCanonical) return;

        const pathLower = trimTrailing(target.pathname.toLowerCase(), '/') || '/';
        if (pathLower === '/') return;
        if (NON_HTML_PATH_EXT_RE.test(pathLower)) return;
        if (BLOCKED_PATH_SEGMENT_RE.test(pathLower)) return;
        if (DATE_ARCHIVE_PATH_RE.test(pathLower)) return;

        // Exclude pagination / search query parameters
        for (const key of target.searchParams.keys()) {
            if (BLOCKED_QUERY_KEYS.has(key.toLowerCase())) return;
        }

        const segments = pathLower.split('/').filter(Boolean);
        // Never follow deep URLs (> 3 segments)
        if (segments.length > 3) return;

        // Strip optional 2-letter locale prefix (e.g. /en/contact, /de/impressum) for pattern matching
        const pathForMatching = segments.length >= 2 && /^[a-z]{2}(?:-[a-z]{2})?$/.test(segments[0])
            ? `/${segments.slice(1).join('/')}`
            : pathLower;

        let score = 0;
        for (const rule of HIGH_SIGNAL_PATH_RULES) {
            if (rule.pattern.test(pathForMatching)) {
                score = Math.max(score, rule.score);
            }
        }

        const anchorText = $(el).text().replace(/\s+/g, ' ').trim();
        if (anchorText && anchorText.length <= 60 && HIGH_SIGNAL_ANCHOR_RE.test(anchorText)) {
            if (score > 0) {
                score += 10;
            } else if (segments.length <= 2) {
                // Short URL with strong contact/imprint/about anchor text (e.g. localized path)
                score = 55;
            }
        }

        if (score <= 0) return;

        // Prefer shorter, cleaner paths without query params
        score -= (segments.length - 1) * 3;
        if (target.search) score -= 5;

        const existing = scored.get(canonical) ?? -Infinity;
        if (score > existing) {
            scored.set(canonical, score);
        }
    });

    return [...scored.entries()]
        .sort((a, b) => (b[1] - a[1]) || (a[0].length - b[0].length))
        .slice(0, maxExtraPages)
        .map(([url]) => url);
}

/**
 * Extract clean visible text with spaces between elements so adjacent HTML tags
 * never fuse words into email local-parts (e.g. `<span>Email</span><span>a@b.com</span>`).
 * @param {string} html
 * @returns {string}
 */
function extractVisibleText(html) {
    if (!html) return '';
    // Whitespace at element boundaries: adjacent tags and block / line-break tags never glue text
    // together (`privacy@acme.com<br>Customers` must not become `privacy@acme.com.customers`)
    const spacedHtml = html
        .replace(/></g, '> <')
        .replace(/<(\/?)(br|p|div|li|ul|ol|td|th|tr|table|h[1-6]|section|article|header|footer|nav|aside|address|dd|dt|dl|label|button|option|blockquote|figcaption|small)\b/gi, ' <$1$2')
        .replace(/<\/(p|div|li|td|th|h[1-6]|section|article|header|footer|address|dd|dt|label|button)>/gi, '</$1> ');
    const $text = loadHtml(spacedHtml);
    $text('script, style, noscript, svg, template, iframe').remove();
    // htmlparser2 does not synthesize a missing <body>, so fall back to the whole document
    const body = $text('body');
    return (body.length ? body : $text.root()).text().replace(/\s+/g, ' ').trim();
}

/**
 * Prefer company/showcase LinkedIn URLs over personal /in/ profiles.
 * @param {string} network
 * @param {string | null} existing
 * @param {string | null} candidate
 */
function shouldReplaceSocialLink(network, existing, candidate) {
    if (!candidate) return false;
    if (!existing) return true;
    if (network === 'linkedin') {
        const existingIsCompany = existing.includes('/company/') || existing.includes('/showcase/');
        const candidateIsCompany = candidate.includes('/company/') || candidate.includes('/showcase/');
        return !existingIsCompany && candidateIsCompany;
    }
    return false;
}

/**
 * Parse contacts, metadata, social links, and tech stack from a single fetched HTML page.
 * @param {{
 *   html: string,
 *   headers: Record<string, string>,
 *   url: string,
 *   detectTech: boolean,
 * }} params
 */
function parseHtmlPage({ html, headers, url, detectTech }) {
    const $ = loadHtml(html);

    const title = ($('title').first().text() || $('meta[property="og:title"]').attr('content') || '')
        .replace(/\s+/g, ' ')
        .trim()
        .slice(0, MAX_TITLE_LENGTH) || null;

    const description = (
        $('meta[name="description" i]').attr('content')
        || $('meta[property="og:description"]').attr('content')
        || ''
    ).replace(/\s+/g, ' ').trim().slice(0, MAX_DESCRIPTION_LENGTH) || null;

    const language = (
        $('html').attr('lang')
        || headers['content-language']?.split(',')[0]
        || ''
    ).trim().toLowerCase().slice(0, 35) || null;

    const techDetections = detectTech ? detectTechStack({ html, headers, $ }) : [];
    const atsPlatforms = detectAtsPlatforms({ html, $ });
    const intentLinks = extractIntentLinks($, url);

    // Harvest JSON-LD signals
    const jsonLdBlocks = parseJsonLdBlocks($);
    const jsonLd = { emails: [], phones: [], sameAs: [] };
    for (const block of jsonLdBlocks) walkJsonLd(block, jsonLd);

    // Harvest emails from mailto:, Cloudflare data-cfemail, JSON-LD, and visible text
    const emails = new Set();

    $('a[href^="mailto:" i]').each((_, el) => {
        const href = $(el).attr('href') || '';
        const rawPart = href.replace(/^mailto:/i, '').split('?')[0];
        let decoded = rawPart;
        try {
            decoded = decodeURIComponent(rawPart);
        } catch {
            // keep rawPart
        }
        for (const piece of decoded.split(/[,;]/)) {
            const candidate = piece.trim().toLowerCase();
            if (isValidBusinessEmail(candidate)) {
                emails.add(candidate);
            }
        }
    });

    // Decode Cloudflare email protection elements
    $('[data-cfemail]').each((_, el) => {
        const hex = $(el).attr('data-cfemail');
        const decoded = hex ? decodeCfEmail(hex) : null;
        if (decoded && isValidBusinessEmail(decoded)) {
            emails.add(decoded.toLowerCase());
        }
    });
    $('a[href*="/cdn-cgi/l/email-protection#"]').each((_, el) => {
        const href = $(el).attr('href') || '';
        const hex = href.split('#')[1];
        const decoded = hex ? decodeCfEmail(hex) : null;
        if (decoded && isValidBusinessEmail(decoded)) {
            emails.add(decoded.toLowerCase());
        }
    });

    for (const e of jsonLd.emails) {
        const candidate = e.trim().toLowerCase();
        if (isValidBusinessEmail(candidate)) emails.add(candidate);
    }

    const visibleText = extractVisibleText(html);
    for (const e of extractEmailsFromText(visibleText)) {
        emails.add(e);
    }

    // Phones
    const phones = extractPhones($, visibleText, jsonLd.phones);

    // Social links from anchors + JSON-LD sameAs
    /** @type {Record<string, string | null>} */
    const socialLinks = {
        linkedin: null,
        twitter: null,
        github: null,
        instagram: null,
        youtube: null,
        facebook: null,
    };

    let pageOrgDomain = null;
    try {
        pageOrgDomain = organizationalDomain(new URL(url).hostname);
    } catch {
        pageOrgDomain = null;
    }
    const considerSocial = (href) => {
        const parsed = parseSocialLink(href, url);
        if (parsed && isChallengeVendorSocial(parsed.url, pageOrgDomain)) return;
        if (parsed && shouldReplaceSocialLink(parsed.network, socialLinks[parsed.network], parsed.url)) {
            socialLinks[parsed.network] = parsed.url;
        }
    };

    $('a[href]').each((_, el) => {
        const href = $(el).attr('href');
        if (href) considerSocial(href);
    });
    for (const sameAsUrl of jsonLd.sameAs) {
        considerSocial(sameAsUrl);
    }

    let internalLinkCount = 0;
    try {
        const pageHost = stripWww(new URL(url).hostname);
        $('a[href]').each((_, el) => {
            if (internalLinkCount >= 50) return false;
            try {
                const target = new URL(String($(el).attr('href') || '').trim(), url);
                if (stripWww(target.hostname) === pageHost && (target.pathname.length > 1 || target.search)) internalLinkCount += 1;
            } catch {
                // ignore malformed hrefs
            }
            return undefined;
        });
    } catch {
        // invalid page URL
    }

    return {
        $,
        title,
        description,
        language,
        emails: dropGluedDuplicates([...emails]),
        phones,
        socialLinks,
        techDetections,
        atsPlatforms,
        intentLinks,
        visibleText,
        internalLinkCount,
        tagManagerIds: detectTech ? extractTagManagerIds(html) : [],
    };
}

/**
 * Parse robots.txt for Sitemap directives and AI crawler directives
 * (GPTBot, ClaudeBot, PerplexityBot, OAI-SearchBot, Google-Extended, etc.).
 * @param {string} robotsText
 */
export function parseRobotsTxt(robotsText) {
    const sitemapUrls = [];
    const sitemapSeen = new Set();

    /** @type {Map<string, { allow: string[], disallow: string[] }>} */
    const agentRules = new Map();
    // Only the AI bots we report on are tracked: storing every agent × rule pair is O(n*m) memory.
    const trackedAgents = new Set(TARGET_AI_BOTS.map((bot) => bot.toLowerCase()));
    const currentAgents = new Set();
    let groupHasAgent = false;
    let seenRuleInGroup = false;
    const resetGroup = () => {
        currentAgents.clear();
        groupHasAgent = false;
        seenRuleInGroup = false;
    };

    const lines = String(robotsText || '').split(/\r?\n/);
    for (const rawLine of lines) {
        // indexOf, not /#.*$/: that regex is quadratic when the line holds a bare \r or U+2028
        const hashIdx = rawLine.indexOf('#');
        const line = (hashIdx === -1 ? rawLine : rawLine.slice(0, hashIdx)).trim();
        if (!line) {
            resetGroup();
            continue;
        }
        const colonIdx = line.indexOf(':');
        if (colonIdx === -1) continue;
        const directive = line.slice(0, colonIdx).trim().toLowerCase();
        const value = line.slice(colonIdx + 1).trim();

        if (directive === 'sitemap') {
            if (
                sitemapUrls.length < MAX_SITEMAP_URLS
                && value.length <= MAX_URL_LENGTH
                && /^https?:\/\//i.test(value)
                && !sitemapSeen.has(value)
            ) {
                sitemapSeen.add(value);
                sitemapUrls.push(value);
            }
            continue;
        }

        if (directive === 'user-agent') {
            if (seenRuleInGroup) resetGroup();
            const agent = value.toLowerCase();
            if (agent) groupHasAgent = true;
            if (trackedAgents.has(agent)) {
                currentAgents.add(agent);
                if (!agentRules.has(agent)) {
                    agentRules.set(agent, { allow: [], disallow: [] });
                }
            }
            continue;
        }

        if ((directive === 'allow' || directive === 'disallow') && groupHasAgent) {
            seenRuleInGroup = true;
            for (const agent of currentAgents) {
                const entry = agentRules.get(agent);
                if (entry) entry[directive].push(value);
            }
        }
    }

    const evaluateBotStatus = (botName) => {
        const rule = agentRules.get(botName.toLowerCase());
        if (!rule) return 'unspecified';
        const hasRootDisallow = rule.disallow.some((p) => p === '/');
        const hasRootAllow = rule.allow.some((p) => p === '/');
        const hasAnyNonEmptyDisallow = rule.disallow.some((p) => p.length > 0);

        if (hasRootDisallow && !hasRootAllow) return 'disallowed';
        if (hasRootAllow && !hasRootDisallow) return 'allowed';
        if (!hasAnyNonEmptyDisallow) return 'allowed';
        return 'partial';
    };

    const mentionedAiBots = [];
    /** @type {Record<string, string>} */
    const aiCrawlers = {};

    for (const bot of TARGET_AI_BOTS) {
        const status = evaluateBotStatus(bot);
        if (status !== 'unspecified') {
            mentionedAiBots.push(bot);
            aiCrawlers[bot] = status;
        } else if (bot === 'GPTBot' || bot === 'ClaudeBot' || bot === 'PerplexityBot') {
            aiCrawlers[bot] = 'unspecified';
        }
    }

    return {
        sitemapUrls,
        mentionedAiBots,
        aiCrawlers,
    };
}

/**
 * Determine whether a fetched body looks like an HTML fallback page (common SPA 200 catch-all).
 * @param {string} body
 * @param {Record<string, string>} headers
 */
function looksLikeHtml(body, headers) {
    const ct = (headers['content-type'] || '').toLowerCase();
    if (ct.includes('text/html') || ct.includes('application/xhtml')) return true;
    const head = String(body || '').trimStart().slice(0, 200).toLowerCase();
    return head.startsWith('<!doctype html') || head.startsWith('<html') || head.startsWith('<head') || head.startsWith('<body');
}

/**
 * Check AI/GEO readiness signals (`/llms.txt`, `/robots.txt`, and `sitemap.xml`) for a domain origin.
 * @param {string} origin
 * @param {{ fetchFn?: typeof safeFetch, timeoutMs?: number }} [options]
 */
export async function checkAiReadiness(origin, options = {}) {
    const fetchFn = options.fetchFn ?? safeFetch;
    const probeTimeout = Math.min(options.timeoutMs ?? 12_000, 6_000);

    const llmsUrl = `${origin}/llms.txt`;
    const robotsUrl = `${origin}/robots.txt`;
    const defaultSitemapUrl = `${origin}/sitemap.xml`;

    const [llmsRes, robotsRes] = await Promise.all([
        fetchFn(llmsUrl, { timeoutMs: probeTimeout, maxBytes: 512 * 1024 }).catch(() => null),
        fetchFn(robotsUrl, { timeoutMs: probeTimeout, maxBytes: 512 * 1024 }).catch(() => null),
    ]);

    const hasLlmsTxt = Boolean(
        llmsRes
        && llmsRes.status >= 200
        && llmsRes.status < 300
        && llmsRes.body.trim().length > 0
        && !looksLikeHtml(llmsRes.body, llmsRes.headers),
    );

    const hasRobotsTxt = Boolean(
        robotsRes
        && robotsRes.status >= 200
        && robotsRes.status < 300
        && !looksLikeHtml(robotsRes.body, robotsRes.headers),
    );

    const parsedRobots = hasRobotsTxt
        ? parseRobotsTxt(robotsRes.body)
        : {
            sitemapUrls: [],
            mentionedAiBots: [],
            aiCrawlers: {
                GPTBot: 'unspecified',
                ClaudeBot: 'unspecified',
                PerplexityBot: 'unspecified',
            },
        };

    const sitemapUrls = [...parsedRobots.sitemapUrls];

    // If robots.txt did not declare a Sitemap, probe /sitemap.xml with a lightweight HEAD check
    if (sitemapUrls.length === 0) {
        const sitemapRes = await fetchFn(defaultSitemapUrl, {
            method: 'HEAD',
            timeoutMs: Math.min(probeTimeout, 4_000),
            maxBytes: 64 * 1024,
        }).catch(() => null);

        if (sitemapRes && sitemapRes.status >= 200 && sitemapRes.status < 300) {
            const ct = (sitemapRes.headers['content-type'] || '').toLowerCase();
            if (!ct || ct.includes('xml') || ct.includes('text/plain') || ct.includes('gzip')) {
                sitemapUrls.push(sitemapRes.url || defaultSitemapUrl);
            }
        }
    }

    return {
        hasLlmsTxt,
        llmsTxtUrl: hasLlmsTxt ? (llmsRes.url || llmsUrl) : null,
        llmsTxtLength: hasLlmsTxt ? llmsRes.body.length : null,
        hasRobotsTxt,
        hasSitemap: sitemapUrls.length > 0,
        sitemapUrls,
        aiCrawlers: parsedRobots.aiCrawlers,
        mentionedAiBots: parsedRobots.mentionedAiBots,
    };
}

/**
 * Enrich a single B2B domain:
 * 1) Validate & normalize domain (SSRF-safe)
 * 2) Fetch homepage + up to (maxPagesPerDomain - 1) high-signal contact/about/team/imprint/legal pages
 * 3) Detect 90+ B2B technologies, hiring ATS platforms and same-site pricing/careers/security intent pages
 * 4) Check live MX/SPF/DMARC/DKIM/BIMI/MTA-STS & email provider + classify discovered emails
 * 5) Check AI/GEO readiness (llms.txt, robots.txt, sitemap.xml)
 *
 * @param {string} rawInput
 * @param {{
 *   maxPagesPerDomain?: number,
 *   verifyDnsAuth?: boolean,
 *   detectTechStack?: boolean,
 *   checkAiReadiness?: boolean,
 *   requestTimeoutMs?: number,
 *   dnsCache?: ReturnType<import('./dns_auth.js').createDnsCache>,
 *   fetchFn?: typeof safeFetch,
 *   dnsResolver?: { resolveMx: (d: string) => Promise<any[]>, resolveTxt: (d: string) => Promise<any[]>, resolveCname?: (d: string) => Promise<string[]> },
 * }} [options]
 */
export async function crawlDomain(rawInput, options = {}) {
    const maxPages = Math.max(1, Math.min(8, Number(options.maxPagesPerDomain ?? 5)));
    const verifyDns = options.verifyDnsAuth !== false;
    const detectTech = options.detectTechStack !== false;
    const checkAi = options.checkAiReadiness !== false;
    const timeoutMs = Math.max(3_000, Math.min(30_000, Number(options.requestTimeoutMs ?? 12_000)));
    const fetchFn = options.fetchFn ?? safeFetch;
    const enrichedAt = new Date().toISOString();

    const makeFailure = (domain, errorCode, errorMessage, httpStatus = null, finalUrl = null) => buildFailureRecord({
        input: rawInput,
        domain,
        errorCode,
        error: errorMessage,
        httpStatus,
        finalUrl,
        enrichedAt,
    });

    let normalized;
    try {
        normalized = normalizeTargetDomain(rawInput);
    } catch (err) {
        const code = err instanceof SsrfError ? err.code : 'INVALID_DOMAIN';
        return makeFailure('', code, err.message);
    }

    const { domain, startUrl, hadExplicitScheme } = normalized;

    // Kick off live DNS MX/SPF/DMARC lookup in parallel with homepage fetch
    const dnsAuthPromise = verifyDns
        ? checkDomainDnsAuth(domain, {
            cache: options.dnsCache,
            resolver: options.dnsResolver,
        })
        : Promise.resolve(null);

    // Fetch homepage with HTTPS-first, falling back to HTTP only for bare domains on non-SSRF transport errors
    let homeRes;
    try {
        homeRes = await fetchFn(startUrl, {
            timeoutMs,
            maxBytes: MAX_RESPONSE_BYTES,
            allowedContentTypes: HTML_CONTENT_TYPES,
        });
    } catch (err) {
        if (err instanceof SsrfError && (
            err.code === 'SSRF_BLOCKED'
            || err.code === 'SSRF_BLOCKED_HOST'
            || err.code === 'SSRF_BLOCKED_IP'
            || err.code === 'INVALID_PROTOCOL'
            || err.code === 'INVALID_URL'
            || err.code === 'DNS_ERROR'
            || err.code === 'DNS_TIMEOUT'
        )) {
            await dnsAuthPromise.catch(() => null);
            return makeFailure(domain, err.code, err.message);
        }

        if (!hadExplicitScheme && startUrl.startsWith('https://')) {
            try {
                const httpFallbackUrl = `http://${startUrl.slice('https://'.length)}`;
                homeRes = await fetchFn(httpFallbackUrl, {
                    timeoutMs,
                    maxBytes: MAX_RESPONSE_BYTES,
                    allowedContentTypes: HTML_CONTENT_TYPES,
                });
            } catch (fallbackErr) {
                await dnsAuthPromise.catch(() => null);
                const code = fallbackErr instanceof SsrfError ? fallbackErr.code : 'NETWORK_ERROR';
                return makeFailure(domain, code, fallbackErr.message);
            }
        } else {
            await dnsAuthPromise.catch(() => null);
            const code = err instanceof SsrfError ? err.code : 'NETWORK_ERROR';
            return makeFailure(domain, code, err.message);
        }
    }

    if (homeRes.skippedByContentType) {
        await dnsAuthPromise.catch(() => null);
        return makeFailure(domain, 'NON_HTML_RESPONSE', 'Homepage returned non-HTML content type', homeRes.status, homeRes.url);
    }

    // A deep link that no longer exists (CRM columns often hold old page URLs): fall back to the site root
    if ((homeRes.status === 404 || homeRes.status === 410) && !homeRes.skippedByContentType) {
        let rootUrl = null;
        try {
            const u = new URL(startUrl);
            if (u.pathname.length > 1 || u.search) rootUrl = `${u.origin}/`;
        } catch {
            rootUrl = null;
        }
        if (rootUrl) {
            try {
                const rootRes = await fetchFn(rootUrl, { timeoutMs, maxBytes: MAX_RESPONSE_BYTES, allowedContentTypes: HTML_CONTENT_TYPES });
                if (!rootRes.skippedByContentType && rootRes.status >= 200 && rootRes.status < 300) homeRes = rootRes;
            } catch {
                // keep the original 404
            }
        }
    }

    // Only a 2xx page is a successful (billable) enrichment; redirects were already followed
    if (homeRes.status < 200 || homeRes.status >= 300) {
        await dnsAuthPromise.catch(() => null);
        return makeFailure(
            domain,
            `HTTP_${homeRes.status}`,
            `Homepage returned HTTP ${homeRes.status}`,
            homeRes.status,
            homeRes.url,
        );
    }

    if (!String(homeRes.body || '').trim()) {
        await dnsAuthPromise.catch(() => null);
        return makeFailure(domain, 'EMPTY_RESPONSE', 'Homepage returned an empty body', homeRes.status, homeRes.url);
    }

    const finalUrl = homeRes.url;
    const origin = new URL(finalUrl).origin;
    const pagesCrawled = [finalUrl];

    const homeParsed = parseHtmlPage({
        html: homeRes.body,
        headers: homeRes.headers,
        url: finalUrl,
        detectTech,
    });

    // Customer-value gate: a bot challenge, a parked domain or a hosting placeholder is not the
    // company's site. Its contacts belong to the host (or are unreadable), so none are returned and
    // the row is never billed. Live DNS for the domain is still accurate and included free.
    const junk = detectJunkPage({
        html: homeRes.body,
        title: homeParsed.title,
        visibleText: homeParsed.visibleText,
        finalUrl,
        inputDomain: domain,
        internalLinkCount: homeParsed.internalLinkCount,
    });
    if (junk) {
        const dnsAuthJunk = await dnsAuthPromise.catch(() => null);
        return {
            ...makeFailure(domain, junk.errorCode, junk.reason, homeRes.status, finalUrl),
            status: junk.status,
            title: homeParsed.title,
            language: homeParsed.language,
            ...dnsFields(dnsAuthJunk),
            pagesCrawled: [finalUrl],
            pagesCrawledCount: 1,
        };
    }

    // Pick up to (maxPages - 1) high-signal internal links (contact/imprint/about/team/legal);
    // when the homepage links to none (JS menus), try the conventional contact / imprint paths
    let extraLinks = selectHighSignalLinks(homeParsed.$, finalUrl, maxPages - 1);
    if (extraLinks.length === 0 && maxPages > 1) {
        extraLinks = fallbackContactUrls(finalUrl, homeParsed.language).slice(0, Math.min(2, maxPages - 1));
    }

    // GA4, Meta Pixel, Clarity, LinkedIn Insight... injected through Google Tag Manager
    const tagContainersPromise = detectTech && homeParsed.tagManagerIds.length > 0
        ? detectViaTagContainers(homeParsed.tagManagerIds, { fetchFn, timeoutMs, cache: options.tagContainerCache })
            .catch(() => ({ detections: [], containers: [] }))
        : Promise.resolve({ detections: [], containers: [] });

    // Start AI/GEO readiness probe in parallel with extra page fetches
    const aiReadinessPromise = checkAi
        ? checkAiReadiness(origin, { fetchFn, timeoutMs })
        : Promise.resolve(null);

    // Crawl extra high-signal pages with small per-domain concurrency (3)
    const extraPageResults = [];
    const queue = [...extraLinks];
    const homeHost = stripWww(new URL(finalUrl).hostname);
    const perDomainWorkers = Array.from({ length: Math.min(3, queue.length) }, async () => {
        while (queue.length > 0) {
            const targetUrl = queue.shift();
            if (!targetUrl) break;
            try {
                const res = await fetchFn(targetUrl, {
                    timeoutMs,
                    maxBytes: MAX_RESPONSE_BYTES,
                    allowedContentTypes: HTML_CONTENT_TYPES,
                });
                let sameSite = false;
                try {
                    sameSite = stripWww(new URL(res.url).hostname) === homeHost;
                } catch {
                    sameSite = false;
                }
                if (sameSite && !res.skippedByContentType && res.status >= 200 && res.status < 300 && res.body) {
                    const parsed = parseHtmlPage({
                        html: res.body,
                        headers: res.headers,
                        url: res.url,
                        detectTech,
                    });
                    // A bot challenge served on a secondary page holds the vendor's links, not the
                    // company's contacts: skip it entirely
                    const pageJunk = detectJunkPage({
                        html: res.body,
                        title: parsed.title,
                        visibleText: parsed.visibleText,
                        finalUrl: res.url,
                        inputDomain: domain,
                        internalLinkCount: parsed.internalLinkCount,
                    });
                    if (pageJunk?.status !== ROW_STATUS.BLOCKED_CHALLENGE) {
                        extraPageResults.push({ url: res.url, parsed });
                    }
                }
            } catch {
                // Non-fatal: secondary page failed or timed out; continue with collected data
            }
        }
    });

    const [dnsAuth, aiReadiness, tagContainers] = await Promise.all([
        dnsAuthPromise,
        aiReadinessPromise,
        tagContainersPromise,
        Promise.all(perDomainWorkers),
    ]);

    // Merge results across homepage + extra high-signal pages
    /** @type {Map<string, string>} first source page per email */
    const emailSourceMap = new Map();
    /** @type {Map<string, string[]>} every page an email was seen on */
    const emailPages = new Map();
    const noteEmail = (email, pageUrl) => {
        if (!emailSourceMap.has(email)) emailSourceMap.set(email, pageUrl);
        const pages = emailPages.get(email) ?? [];
        if (!pages.includes(pageUrl)) pages.push(pageUrl);
        emailPages.set(email, pages);
    };
    for (const email of homeParsed.emails) noteEmail(email, finalUrl);

    const phoneMap = new Map(); // digits -> formatted
    for (const p of homeParsed.phones) {
        const key = p.replace(/\D/g, '');
        if (!phoneMap.has(key)) phoneMap.set(key, p);
    }

    const socialLinks = { ...homeParsed.socialLinks };
    const techLists = [homeParsed.techDetections];
    const intentLists = [homeParsed.intentLinks];
    const atsLists = [homeParsed.atsPlatforms];

    for (const extra of extraPageResults) {
        if (!pagesCrawled.includes(extra.url)) {
            pagesCrawled.push(extra.url);
        }
        for (const email of extra.parsed.emails) noteEmail(email, extra.url);
        for (const p of extra.parsed.phones) {
            const key = p.replace(/\D/g, '');
            if (!phoneMap.has(key)) phoneMap.set(key, p);
        }
        for (const [network, link] of Object.entries(extra.parsed.socialLinks)) {
            if (shouldReplaceSocialLink(network, socialLinks[network], link)) {
                socialLinks[network] = link;
            }
        }
        techLists.push(extra.parsed.techDetections);
        intentLists.push(extra.parsed.intentLinks);
        atsLists.push(extra.parsed.atsPlatforms);
    }

    // Addresses of vendors, processors and regulators (privacy-policy boilerplate) are not the lead's
    const siteOrgDomain = organizationalDomain(domain) ?? domain;
    // A bot-challenge vendor's profile (Anubis footer -> github.com/TecharoHQ) is never the lead's
    for (const [network, link] of Object.entries(socialLinks)) {
        if (isChallengeVendorSocial(link, siteOrgDomain)) socialLinks[network] = null;
    }
    const keptEmails = dropGluedDuplicates([...emailSourceMap.keys()])
        .filter((email) => !thirdPartyEmailReason(email, { siteOrgDomain, sourceUrls: emailPages.get(email) ?? [] }));
    const rawEmailEntries = keptEmails.slice(0, MAX_EMAILS_PER_DOMAIN).map((email) => ({
        email,
        sourceUrl: emailSourceMap.get(email) ?? null,
    }));
    techLists.push(tagContainers?.detections ?? []);

    const enrichedEmails = (await enrichEmailsWithDns(rawEmailEntries, {
        verifyDnsAuth: verifyDns,
        cache: options.dnsCache,
        resolver: options.dnsResolver,
    })).map((entry) => ({
        ...entry,
        // Off-site addresses (a parent group, a free mailbox, an agency) are kept but flagged
        isOnSiteDomain: (organizationalDomain(entry.domain) ?? entry.domain) === siteOrgDomain,
    }));

    const { techStack, techStackByCategory } = detectTech
        ? mergeTechDetections(techLists)
        : { techStack: [], techStackByCategory: {} };

    const record = {
        input: String(rawInput),
        domain,
        finalUrl,
        status: ROW_STATUS.ENRICHED,
        errorCode: null,
        httpStatus: homeRes.status,
        title: homeParsed.title,
        description: homeParsed.description,
        language: homeParsed.language,
        emailList: enrichedEmails.map((e) => e.email),
        emails: enrichedEmails,
        phones: dedupePhones([...phoneMap.values()]),
        socialLinks,
        ...dnsFields(dnsAuth),
        techStack,
        techStackByCategory,
        ...summarizeBuyingIntent(intentLists, atsLists),
        hasLlmsTxt: aiReadiness ? aiReadiness.hasLlmsTxt : null,
        aiReadiness,
        pagesCrawled,
        pagesCrawledCount: pagesCrawled.length,
        enrichedAt,
        error: null,
    };

    // No email, phone or social profile: delivered free as `no_contact_data`, never billed
    return applyBillingGate(record).record;
}

/**
 * Top-level DNS / deliverability fields of a row (null-safe).
 * @param {any} dnsAuth
 */
function dnsFields(dnsAuth) {
    return {
        emailProvider: dnsAuth ? dnsAuth.emailProvider : null,
        hasSpf: dnsAuth ? dnsAuth.hasSpf : null,
        dmarcPolicy: dnsAuth ? dnsAuth.dmarcPolicy : null,
        hasDkim: dnsAuth ? dnsAuth.hasDkim : null,
        dkimSelectorsFound: dnsAuth ? dnsAuth.dkimSelectorsFound : [],
        hasBimi: dnsAuth ? dnsAuth.hasBimi : null,
        hasMtaSts: dnsAuth ? dnsAuth.hasMtaSts : null,
        dnsAuth: dnsAuth ?? null,
    };
}

const FALLBACK_CONTACT_PATHS = {
    de: ['/kontakt', '/impressum'],
    fr: ['/contact', '/mentions-legales'],
    es: ['/contacto', '/aviso-legal'],
    it: ['/contatti', '/contact'],
    nl: ['/contact', '/over-ons'],
    pl: ['/kontakt', '/o-nas'],
    ru: ['/contacts', '/kontakty'],
    default: ['/contact', '/contact-us'],
};

/**
 * Conventional same-site contact / imprint URLs to try when the homepage links to none.
 * @param {string} finalUrl
 * @param {string | null} language
 * @returns {string[]}
 */
export function fallbackContactUrls(finalUrl, language) {
    let origin;
    try {
        origin = new URL(finalUrl).origin;
    } catch {
        return [];
    }
    const lang = String(language || '').slice(0, 2);
    const paths = FALLBACK_CONTACT_PATHS[lang] ?? FALLBACK_CONTACT_PATHS.default;
    return paths.map((p) => `${origin}${p}`);
}
