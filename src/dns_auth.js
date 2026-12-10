import dns from 'node:dns/promises';
import { trimTrailing } from './ssrf.js';
import { organizationalDomain } from './quality.js';

export const DEFAULT_DNS_TIMEOUT_MS = 3_000;
const MAX_CACHE_ENTRIES = 5_000;

/**
 * Email provider detection rules matched against MX exchange hostnames (lowercased).
 * Ordered by specificity so enterprise security gateways (Mimecast/Proofpoint/Barracuda)
 * and major B2B suites are cleanly identified.
 */
const EMAIL_PROVIDER_RULES = [
    { provider: 'Google Workspace', patterns: [/\.google\.com$/, /\.googlemail\.com$/, /^aspmx\.l\.google\.com$/, /^smtp\.google\.com$/] },
    { provider: 'Microsoft 365', patterns: [/\.mail\.protection\.outlook\.com$/, /\.olc\.protection\.outlook\.com$/, /\.outlook\.com$/, /\.hotmail\.com$/] },
    { provider: 'Proton Mail', patterns: [/\.protonmail\.ch$/, /^mail\.protonmail\.ch$/, /^mailsec\.protonmail\.ch$/, /\.proton\.me$/] },
    { provider: 'Zoho Mail', patterns: [/\.zoho\.com$/, /\.zoho\.eu$/, /\.zoho\.in$/, /\.zoho\.com\.au$/, /\.zohomail\.com$/] },
    { provider: 'Fastmail', patterns: [/\.messagingengine\.com$/, /\.fastmail\.com$/] },
    { provider: 'Mimecast', patterns: [/\.mimecast\.com$/, /\.mimecast-offshore\.com$/, /\.mimecast\.co\.za$/, /\.mimecast\.com\.au$/] },
    { provider: 'Proofpoint', patterns: [/\.pphosted\.com$/, /\.ppe-hosted\.com$/, /\.proofpoint\.com$/] },
    { provider: 'Cloudflare Email Routing', patterns: [/\.mx\.cloudflare\.net$/, /\.cloudflare\.net$/] },
    { provider: 'Amazon WorkMail / SES', patterns: [/\.awsapps\.com$/, /^inbound-smtp\.[a-z0-9-]+\.amazonaws\.com$/] },
    { provider: 'Barracuda', patterns: [/\.barracudanetworks\.com$/] },
    { provider: 'Cisco Secure Email', patterns: [/\.iphmx\.com$/] },
    { provider: 'iCloud Mail', patterns: [/\.mail\.icloud\.com$/] },
    { provider: 'Rackspace Email', patterns: [/\.emailsrvr\.com$/] },
    { provider: 'GoDaddy', patterns: [/\.secureserver\.net$/] },
    { provider: 'IONOS', patterns: [/\.ionos\.(com|de|co\.uk|fr|es)$/, /\.perfora\.net$/, /\.kundenserver\.de$/] },
    { provider: 'OVH', patterns: [/\.ovh\.net$/, /\.mail\.ovh\.net$/] },
    { provider: 'Namecheap PrivateEmail', patterns: [/\.privateemail\.com$/, /\.registrar-servers\.com$/] },
    { provider: 'Titan Email', patterns: [/\.titan\.email$/] },
    { provider: 'Mailgun', patterns: [/\.mailgun\.org$/] },
    { provider: 'Migadu', patterns: [/\.migadu\.com$/] },
    { provider: 'ImprovMX', patterns: [/\.improvmx\.com$/] },
    { provider: 'ForwardEmail', patterns: [/\.forwardemail\.net$/] },
    { provider: 'HEY', patterns: [/\.app\.hey\.com$/, /\.hey\.com$/] },
    { provider: 'Yandex 360', patterns: [/^mx\.yandex\.(net|ru)$/, /\.yandex\.net$/] },
    { provider: 'Trend Micro Email Security', patterns: [/\.trendmicro\.(eu|com|co\.jp)$/, /\.tmes\.trendmicro\./] },
    { provider: 'Sophos Email', patterns: [/\.sophos\.com$/] },
    { provider: 'Hornetsecurity', patterns: [/\.hornetsecurity\.com$/] },
    { provider: 'Trellix / FireEye Email Security', patterns: [/\.fireeyecloud\.com$/] },
    { provider: 'Proofpoint Essentials', patterns: [/\.gpphosted\.com$/] },
    { provider: 'Symantec Email Security.cloud', patterns: [/\.messagelabs\.com$/] },
    { provider: 'Forcepoint Email Security', patterns: [/\.mailcontrol\.com$/] },
    { provider: 'SpamExperts / N-able', patterns: [/\.spamexperts\.(com|net|eu)$/, /\.antispamcloud\.com$/] },
    { provider: 'Libraesva', patterns: [/\.libraesva\.com$/] },
    { provider: 'T-Online / Telekom', patterns: [/\.t-online\.de$/] },
    { provider: 'Tencent / QQ Mail', patterns: [/\.qq\.com$/] },
    { provider: 'Mail.ru for Business', patterns: [/\.mail\.ru$/] },
    { provider: 'Strato', patterns: [/\.rzone\.de$/] },
    { provider: 'united-domains', patterns: [/\.united-domains\.de$/] },
    { provider: 'Hostinger', patterns: [/\.hostinger\.com$/] },
    { provider: 'Yahoo', patterns: [/\.yahoodns\.net$/] },
];

/**
 * Common B2B role-based email local parts.
 */
export const ROLE_LOCAL_PARTS = new Set([
    'abuse', 'account', 'accounting', 'accounts', 'admin', 'administration', 'ads',
    'affiliate', 'affiliates', 'agency', 'all', 'billing', 'board', 'bonjour', 'booking',
    'bookings', 'brand', 'business', 'care', 'career', 'careers', 'ceo', 'cfo', 'ciao',
    'client', 'clients', 'cloud', 'community', 'compliance', 'concierge', 'connect',
    'consulting', 'contact', 'contacto', 'contactus', 'content', 'corporate', 'cs',
    'customer', 'customercare', 'customerservice', 'customersupport', 'data', 'datenschutz',
    'deals', 'delivery', 'demo', 'demos', 'design', 'dev', 'developer', 'developers',
    'devops', 'digital', 'directors', 'dispatch', 'do-not-reply', 'donotreply', 'dpo',
    'editor', 'editorial', 'education', 'email', 'engineering', 'enquiries', 'enquiry',
    'enterprise', 'events', 'exec', 'executive', 'feedback', 'finance', 'founder', 'founders',
    'gdpr', 'general', 'growth', 'hallo', 'hello', 'help', 'helpdesk', 'hey', 'hi', 'hiring',
    'hola', 'hostmaster', 'hr', 'humanresources', 'inbox', 'info', 'information', 'inquiries',
    'inquiry', 'ir', 'investor', 'investor-relations', 'investors', 'it', 'jobs', 'join',
    'kontakt', 'legal', 'mail', 'mailer', 'management', 'marketing', 'media', 'membership',
    'news', 'newsletter', 'no-reply', 'noc', 'noreply', 'office', 'onboarding', 'operations',
    'ops', 'order', 'orders', 'partner', 'partners', 'partnership', 'partnerships', 'pay',
    'payments', 'payroll', 'people', 'post', 'postmaster', 'pr', 'press', 'privacy', 'procurement',
    'product', 'projects', 'publicrelations', 'purchasing', 'questions', 'quote', 'quotes',
    'reach', 'reception', 'recruiting', 'recruitment', 'relations', 'reply', 'requests',
    'reservations', 'revenue', 'root', 'sale', 'sales', 'security', 'service', 'services',
    'shipping', 'shop', 'social', 'solutions', 'sponsor', 'sponsorship', 'staff', 'start',
    'store', 'studio', 'subscribe', 'success', 'support', 'sysadmin', 'system', 'talent',
    'tax', 'team', 'tech', 'technical', 'tickets', 'trade', 'training', 'trust', 'unsubscribe',
    'vendor', 'vendors', 'web', 'webmaster', 'welcome', 'wholesale', 'work', 'www',
]);

/**
 * Curated list of disposable / temporary email domains.
 */
export const DISPOSABLE_DOMAINS = new Set([
    '10minutemail.com', '10minutemail.net', '10minutemail.org', '20minutemail.com',
    '33mail.com', 'anonbox.net', 'binkmail.com', 'bobmail.info', 'burnermail.io',
    'chacuo.net', 'crazymailing.com', 'discard.email', 'disposableemailaddresses.com',
    'dispostable.com', 'dodgeit.com', 'dodgit.com', 'dropmail.me', 'e4ward.com',
    'emailfake.com', 'emailondeck.com', 'fakeinbox.com', 'fakemailgenerator.com',
    'filzmail.com', 'garbagemail.org', 'getairmail.com', 'getnada.com', 'grr.la',
    'guerrillamail.biz', 'guerrillamail.com', 'guerrillamail.de', 'guerrillamail.info',
    'guerrillamail.net', 'guerrillamail.org', 'guerrillamailblock.com', 'harakirimail.com',
    'inboxkitten.com', 'incognitomail.com', 'jetable.org', 'kasmail.com', 'koszmail.pl',
    'kurzepost.de', 'lroid.com', 'mailcatch.com', 'maildrop.cc', 'mailexpire.com',
    'mailforspam.com', 'mailin8r.com', 'mailinator.com', 'mailinator.net', 'mailinator.org',
    'mailinator2.com', 'mailismagic.com', 'mailmetrash.com', 'mailmoat.com', 'mailnesia.com',
    'mailnull.com', 'mailshell.com', 'mailsiphon.com', 'mailtemp.info', 'mailzilla.com',
    'meltmail.com', 'mintemail.com', 'moakt.com', 'mohmal.com', 'mt2015.com', 'mytemp.email',
    'nada.email', 'nobulk.com', 'noclickemail.com', 'nomail.xl.cx', 'nospam.ze.tc',
    'nowmymail.com', 'objectmail.com', 'obobbo.com', 'oneoffemail.com', 'pokemail.net',
    'pookmail.com', 'quickinbox.com', 'rcpt.at', 'safe-mail.net', 'selfdestructingmail.com',
    'sendspamhere.com', 'sharklasers.com', 'shiftmail.com', 'skeefmail.com', 'slopsbox.com',
    'smellfear.com', 'snakemail.com', 'sneakemail.com', 'sofort-mail.de', 'sogetthis.com',
    'spam4.me', 'spambox.us', 'spamcero.com', 'spamex.com', 'spamfree24.org', 'spamgourmet.com',
    'spamherelots.com', 'spamhole.com', 'spaml.com', 'spammotel.com', 'spamobox.com',
    'temp-mail.io', 'temp-mail.org', 'tempail.com', 'tempinbox.com', 'tempmail.com',
    'tempmail.net', 'tempmailo.com', 'tempr.email', 'throwaway.email', 'tmpmail.net',
    'tmpmail.org', 'tradermail.info', 'trash-mail.com', 'trashmail.com', 'trashmail.de',
    'trashmail.net', 'trashmail.org', 'trashymail.com', 'wegwerfmail.de', 'wegwerfmail.net',
    'wegwerfmail.org', 'yopmail.com', 'yopmail.fr', 'yopmail.net', 'zehnminuten.de',
]);

// DNS error codes that authoritatively mean "no such record" (anything else is a failed lookup)
const NO_RECORD_CODES = new Set(['ENOTFOUND', 'ENODATA']);

/**
 * Run a DNS query with a strict timeout, always clearing the timer.
 * Returns the records, `[]` when the record authoritatively does not exist, or `null` when the
 * lookup failed (timeout, SERVFAIL, refused…) so we never report an unknown result as "missing".
 * @param {() => Promise<any[]>} query
 * @param {number} timeoutMs
 * @returns {Promise<any[] | null>}
 */
async function lookupRecords(query, timeoutMs) {
    let timer;
    try {
        const timeout = new Promise((resolve) => {
            // Deliberately ref'd: the timer is always cleared in `finally`, and it must keep the event
            // loop alive so a never-settling resolver still resolves to `null` after `timeoutMs`
            timer = setTimeout(() => resolve(null), timeoutMs);
        });
        const lookup = (async () => query())()
            .catch((err) => (NO_RECORD_CODES.has(err?.code) ? [] : null));
        return await Promise.race([lookup, timeout]);
    } finally {
        clearTimeout(timer);
    }
}

/**
 * Normalize raw MX records, dropping RFC 7505 Null MX entries (exchange === "" or ".").
 * @param {any[] | null} rawMx `null` means the lookup failed
 */
function summarizeMx(rawMx) {
    if (rawMx === null) return { hasMx: null, emailProvider: null, mxRecords: [] };
    const mxRecords = (Array.isArray(rawMx) ? rawMx : [])
        .map((r) => ({
            exchange: trimTrailing(String(r?.exchange || '').trim().toLowerCase(), '.'),
            priority: Number(r?.priority ?? 0),
        }))
        .filter((r) => r.exchange.length > 0)
        .sort((x, y) => x.priority - y.priority);
    return { hasMx: mxRecords.length > 0, emailProvider: detectEmailProvider(mxRecords), mxRecords };
}

/**
 * Identify the email provider from a list of sorted MX records.
 * @param {Array<{ exchange: string, priority: number }>} mxRecords
 * @returns {string}
 */
export function detectEmailProvider(mxRecords) {
    if (!Array.isArray(mxRecords) || mxRecords.length === 0) {
        return 'none';
    }
    const valid = mxRecords
        .map((r) => ({
            exchange: String(r?.exchange || '').trim().toLowerCase().replace(/\.+$/, ''),
            priority: Number(r?.priority ?? 0),
        }))
        .filter((r) => r.exchange.length > 0)
        .sort((a, b) => a.priority - b.priority);

    if (valid.length === 0) return 'none';

    for (const rec of valid) {
        for (const rule of EMAIL_PROVIDER_RULES) {
            if (rule.patterns.some((re) => re.test(rec.exchange))) {
                return rule.provider;
            }
        }
    }

    return 'self_hosted_or_custom';
}

/**
 * Parse TXT records (string[][] from dns.resolveTxt or string[]) for SPF data.
 * @param {Array<string | string[]>} rawTxtRecords
 * @returns {{
 *   hasSpf: boolean,
 *   spfRecord: string | null,
 *   spfQualifier: string | null,
 *   spfIncludes: string[],
 * }}
 */
export function parseSpfRecords(rawTxtRecords) {
    if (!Array.isArray(rawTxtRecords) || rawTxtRecords.length === 0) {
        return { hasSpf: false, spfRecord: null, spfQualifier: null, spfIncludes: [] };
    }

    const flattened = rawTxtRecords
        .map((entry) => (Array.isArray(entry) ? entry.join('') : String(entry ?? '')).trim())
        .filter(Boolean);

    const spfRecord = flattened.find((txt) => /^v=spf1(?:\s|$)/i.test(txt)) ?? null;
    if (!spfRecord) {
        return { hasSpf: false, spfRecord: null, spfQualifier: null, spfIncludes: [] };
    }

    const spfIncludes = [];
    const includeRegex = /\binclude:([^\s]+)/gi;
    let match;
    while ((match = includeRegex.exec(spfRecord)) !== null) {
        const target = trimTrailing(match[1].toLowerCase(), '.');
        if (target && !spfIncludes.includes(target)) {
            spfIncludes.push(target);
        }
    }

    let spfQualifier = null;
    const allMatch = spfRecord.match(/(?:^|\s)([-~?+])?all(?:\s|$)/i);
    if (allMatch) {
        spfQualifier = `${allMatch[1] || '+'}all`;
    } else if (/\bredirect=[^\s]+/i.test(spfRecord)) {
        spfQualifier = 'redirect';
    }

    return {
        hasSpf: true,
        spfRecord,
        spfQualifier,
        spfIncludes,
    };
}

/**
 * Parse TXT records from `_dmarc.<domain>` for DMARC policy and metadata.
 * @param {Array<string | string[]>} rawTxtRecords
 * @returns {{
 *   hasDmarc: boolean,
 *   dmarcPolicy: 'reject' | 'quarantine' | 'none' | null,
 *   dmarcSubdomainPolicy: 'reject' | 'quarantine' | 'none' | null,
 *   dmarcPct: number | null,
 *   hasRua: boolean,
 *   dmarcRecord: string | null,
 * }}
 */
export function parseDmarcRecords(rawTxtRecords) {
    if (!Array.isArray(rawTxtRecords) || rawTxtRecords.length === 0) {
        return {
            hasDmarc: false,
            dmarcPolicy: null,
            dmarcSubdomainPolicy: null,
            dmarcPct: null,
            hasRua: false,
            dmarcRecord: null,
        };
    }

    const flattened = rawTxtRecords
        .map((entry) => (Array.isArray(entry) ? entry.join('') : String(entry ?? '')).trim())
        .filter(Boolean);

    const dmarcRecord = flattened.find((txt) => /^v=DMARC1(?:\s*;|$)/i.test(txt)) ?? null;
    if (!dmarcRecord) {
        return {
            hasDmarc: false,
            dmarcPolicy: null,
            dmarcSubdomainPolicy: null,
            dmarcPct: null,
            hasRua: false,
            dmarcRecord: null,
        };
    }

    const tags = new Map();
    for (const part of dmarcRecord.split(';')) {
        const eqIdx = part.indexOf('=');
        if (eqIdx === -1) continue;
        const key = part.slice(0, eqIdx).trim().toLowerCase();
        const val = part.slice(eqIdx + 1).trim();
        if (key) tags.set(key, val);
    }

    const normalizePolicy = (val) => {
        if (!val) return null;
        const lower = val.toLowerCase();
        if (lower === 'reject' || lower === 'quarantine' || lower === 'none') {
            return lower;
        }
        return null;
    };

    const pctRaw = tags.get('pct');
    const pctNum = pctRaw !== undefined && /^\d+$/.test(pctRaw) ? Number(pctRaw) : null;

    return {
        hasDmarc: true,
        dmarcPolicy: normalizePolicy(tags.get('p')),
        dmarcSubdomainPolicy: normalizePolicy(tags.get('sp')),
        dmarcPct: pctNum !== null && pctNum >= 0 && pctNum <= 100 ? pctNum : null,
        hasRua: Boolean(tags.get('rua')),
        dmarcRecord,
    };
}

/**
 * Check if an email domain (or its parent domain) is a known disposable mail provider.
 * @param {string} domain
 * @returns {boolean}
 */
export function isDisposableEmailDomain(domain) {
    if (!domain || typeof domain !== 'string') return false;
    const clean = domain.trim().toLowerCase().replace(/\.+$/, '');
    if (DISPOSABLE_DOMAINS.has(clean)) return true;
    const parts = clean.split('.');
    if (parts.length > 2) {
        const apex = parts.slice(-2).join('.');
        if (DISPOSABLE_DOMAINS.has(apex)) return true;
    }
    return false;
}

/**
 * Check if an email address is a generic role/department address (e.g. info@, sales@, support@).
 * @param {string} email
 * @returns {boolean}
 */
export function isRoleEmail(email) {
    if (!email || typeof email !== 'string') return false;
    const atIdx = email.indexOf('@');
    if (atIdx <= 0) return false;
    let local = email.slice(0, atIdx).trim().toLowerCase();
    // Strip +subaddressing tag (e.g. sales+inbound@acme.com -> sales)
    const plusIdx = local.indexOf('+');
    if (plusIdx > 0) {
        local = local.slice(0, plusIdx);
    }
    if (ROLE_LOCAL_PARTS.has(local)) return true;
    // Also check stripped separators (e.g. customer.service, no_reply)
    const compacted = local.replace(/[._-]/g, '');
    return ROLE_LOCAL_PARTS.has(compacted);
}

/** Common DKIM selectors probed for `<selector>._domainkey.<domain>`. */
export const COMMON_DKIM_SELECTORS = Object.freeze(['google', 'selector1', 'selector2', 's1', 'hs1', 'k1']);

/**
 * A selector no real signer uses: when it resolves, the zone answers every `*._domainkey` name
 * (wildcard), so the common-selector hits prove nothing (6/115 `hasDkim: true` rows in the benchmark).
 */
export const DKIM_WILDCARD_PROBE_SELECTOR = 'vg-nonexistent-7q3x9';

// Extra deliverability lookups (BIMI, MTA-STS, DKIM) run with bounded concurrency
const MAX_EXTRA_DNS_CONCURRENCY = 6;
const MAX_TXT_RECORD_LENGTH = 4_096;
const MAX_BIMI_URL_LENGTH = 2_048;

/**
 * Flatten raw TXT records (string[][] from dns.resolveTxt or string[]) into bounded strings.
 * @param {Array<string | string[]>} rawTxtRecords
 * @returns {string[]}
 */
function flattenTxt(rawTxtRecords) {
    if (!Array.isArray(rawTxtRecords)) return [];
    return rawTxtRecords
        .map((entry) => (Array.isArray(entry) ? entry.join('') : String(entry ?? '')).trim())
        .filter((txt) => txt.length > 0 && txt.length <= MAX_TXT_RECORD_LENGTH);
}

/**
 * Split a `tag=value; tag=value` record into a lowercase-keyed map (first occurrence wins).
 * @param {string} record
 * @returns {Map<string, string>}
 */
function parseTagValueRecord(record) {
    const tags = new Map();
    for (const part of record.split(';')) {
        const eqIdx = part.indexOf('=');
        if (eqIdx === -1) continue;
        const key = part.slice(0, eqIdx).trim().toLowerCase();
        const val = part.slice(eqIdx + 1).trim();
        if (key && !tags.has(key)) tags.set(key, val);
    }
    return tags;
}

/**
 * Accept only well-formed https URLs (BIMI logo/VMC locations); these are reported, never fetched.
 * @param {string | undefined} raw
 * @returns {string | null}
 */
function sanitizeHttpsUrl(raw) {
    if (!raw || raw.length > MAX_BIMI_URL_LENGTH) return null;
    try {
        const url = new URL(raw);
        if (url.protocol !== 'https:' || url.username || url.password) return null;
        return url.href;
    } catch {
        return null;
    }
}

/**
 * Parse TXT records from `default._bimi.<domain>` (BIMI).
 * @param {Array<string | string[]>} rawTxtRecords
 * @returns {{ hasBimi: boolean, bimiRecord: string | null, bimiLogoUrl: string | null, bimiHasVmc: boolean, bimiVmcUrl: string | null }}
 */
export function parseBimiRecords(rawTxtRecords) {
    const none = { hasBimi: false, bimiRecord: null, bimiLogoUrl: null, bimiHasVmc: false, bimiVmcUrl: null };
    const record = flattenTxt(rawTxtRecords).find((txt) => /^v=BIMI1(?:\s*;|\s*$)/i.test(txt));
    if (!record) return none;
    const tags = parseTagValueRecord(record);
    const vmcUrl = sanitizeHttpsUrl(tags.get('a'));
    return {
        hasBimi: true,
        bimiRecord: record,
        bimiLogoUrl: sanitizeHttpsUrl(tags.get('l')),
        bimiHasVmc: vmcUrl !== null,
        bimiVmcUrl: vmcUrl,
    };
}

/**
 * Parse TXT records from `_mta-sts.<domain>` (MTA-STS).
 * @param {Array<string | string[]>} rawTxtRecords
 * @returns {{ hasMtaSts: boolean, mtaStsId: string | null, mtaStsRecord: string | null }}
 */
export function parseMtaStsRecords(rawTxtRecords) {
    const none = { hasMtaSts: false, mtaStsId: null, mtaStsRecord: null };
    const record = flattenTxt(rawTxtRecords).find((txt) => /^v=STSv1(?:\s*;|\s*$)/i.test(txt));
    if (!record) return none;
    const id = parseTagValueRecord(record).get('id');
    return {
        hasMtaSts: true,
        mtaStsId: id && /^[A-Za-z0-9]{1,32}$/.test(id) ? id : null,
        mtaStsRecord: record,
    };
}

/**
 * Whether TXT records at `<selector>._domainkey.<domain>` hold a live DKIM public key.
 * A revoked key (`p=` empty) is not counted as found.
 * @param {Array<string | string[]>} rawTxtRecords
 * @returns {boolean}
 */
export function hasDkimKeyRecord(rawTxtRecords) {
    return flattenTxt(rawTxtRecords).some((txt) => {
        const tags = parseTagValueRecord(txt);
        const version = tags.get('v');
        if (version !== undefined && version.toUpperCase() !== 'DKIM1') return false;
        return (tags.get('p') ?? '').length > 0;
    });
}

/**
 * Run async tasks with a fixed concurrency cap, preserving result order.
 * @template T
 * @param {Array<() => Promise<T>>} tasks
 * @param {number} limit
 * @returns {Promise<T[]>}
 */
async function runBounded(tasks, limit) {
    const results = new Array(tasks.length);
    let next = 0;
    const worker = async () => {
        while (next < tasks.length) {
            const idx = next++;
            results[idx] = await tasks[idx]();
        }
    };
    await Promise.all(Array.from({ length: Math.min(limit, tasks.length) }, worker));
    return results;
}

/**
 * Probe one DKIM selector via TXT, then CNAME (Microsoft 365 / HubSpot style delegation).
 * @returns {Promise<boolean | null>} `true` found, `false` authoritatively missing, `null` lookup failed
 */
async function probeDkimSelector(resolver, domain, selector, timeoutMs) {
    const name = `${selector}._domainkey.${domain}`;
    const txt = await lookupRecords(() => resolver.resolveTxt(name), timeoutMs);
    if (txt !== null && hasDkimKeyRecord(txt)) return true;

    if (typeof resolver.resolveCname !== 'function') return txt === null ? null : false;
    const cname = await lookupRecords(() => resolver.resolveCname(name), timeoutMs);
    if (cname !== null && Array.isArray(cname) && cname.some((c) => String(c ?? '').trim().length > 0)) {
        return true;
    }
    return txt === null && cname === null ? null : false;
}

/**
 * Live BIMI, MTA-STS and common-DKIM-selector checks with strict per-query timeouts and bounded
 * concurrency. Lookup failures (timeout, SERVFAIL, refused...) yield `null`, never an exception.
 *
 * @param {string} domain
 * @param {{ resolveTxt: (d: string) => Promise<any[]>, resolveCname?: (d: string) => Promise<string[]> }} resolver
 * @param {number} timeoutMs
 */
async function checkDeliverabilityRecords(domain, resolver, timeoutMs) {
    const tasks = [
        () => lookupRecords(() => resolver.resolveTxt(`default._bimi.${domain}`), timeoutMs),
        () => lookupRecords(() => resolver.resolveTxt(`_mta-sts.${domain}`), timeoutMs),
        ...COMMON_DKIM_SELECTORS.map((selector) => () => probeDkimSelector(resolver, domain, selector, timeoutMs)),
        () => probeDkimSelector(resolver, domain, DKIM_WILDCARD_PROBE_SELECTOR, timeoutMs),
    ];
    const results = await runBounded(tasks, MAX_EXTRA_DNS_CONCURRENCY);
    const [rawBimi, rawMtaSts, ...probes] = results;
    const dkimWildcard = probes.pop() === true;
    return { rawBimi, rawMtaSts, dkimProbes: probes, dkimWildcard };
}

/**
 * Summarize deliverability probe results (null-on-error semantics).
 */
function summarizeDeliverability({ rawBimi, rawMtaSts, dkimProbes, dkimWildcard = false }) {
    const bimi = rawBimi === null
        ? { hasBimi: null, bimiRecord: null, bimiLogoUrl: null, bimiHasVmc: null, bimiVmcUrl: null }
        : parseBimiRecords(rawBimi);
    const mtaSts = rawMtaSts === null
        ? { hasMtaSts: null, mtaStsId: null, mtaStsRecord: null }
        : parseMtaStsRecords(rawMtaSts);

    const dkimSelectorsFound = dkimWildcard ? [] : COMMON_DKIM_SELECTORS.filter((_, i) => dkimProbes[i] === true);
    let hasDkim;
    // A wildcard zone answers any selector: presence of DKIM cannot be told from the probe
    if (dkimWildcard) hasDkim = null;
    else if (dkimSelectorsFound.length > 0) hasDkim = true;
    else if (dkimProbes.length > 0 && dkimProbes.every((r) => r === null)) hasDkim = null;
    else hasDkim = false;

    return { ...bimi, ...mtaSts, hasDkim, dkimSelectorsFound, dkimWildcard };
}

const EMPTY_DELIVERABILITY = Object.freeze({
    hasBimi: false,
    bimiRecord: null,
    bimiLogoUrl: null,
    bimiHasVmc: false,
    bimiVmcUrl: null,
    hasMtaSts: false,
    mtaStsId: null,
    mtaStsRecord: null,
    hasDkim: false,
    dkimSelectorsFound: [],
    dkimWildcard: false,
});

/**
 * Create a bounded in-memory DNS cache (stores in-flight promises to deduplicate concurrent lookups).
 */
export function createDnsCache() {
    /** @type {Map<string, Promise<any>>} */
    const map = new Map();
    return {
        get: (key) => map.get(key),
        set: (key, promise) => {
            if (map.size >= MAX_CACHE_ENTRIES) {
                const oldest = map.keys().next().value;
                if (oldest !== undefined) map.delete(oldest);
            }
            map.set(key, promise);
        },
        size: () => map.size,
        clear: () => map.clear(),
    };
}

const defaultResolver = {
    resolveMx: (domain) => dns.resolveMx(domain),
    resolveTxt: (domain) => dns.resolveTxt(domain),
    resolveCname: (domain) => dns.resolveCname(domain),
};

/**
 * Perform live MX, SPF, DMARC, BIMI, MTA-STS and common-DKIM-selector checks for a domain with
 * caching and a 3s timeout per query. Failed lookups report `null`, never throw.
 *
 * @param {string} rawDomain
 * @param {{
 *   resolver?: {
 *     resolveMx: (d: string) => Promise<any[]>,
 *     resolveTxt: (d: string) => Promise<any[]>,
 *     resolveCname?: (d: string) => Promise<string[]>,
 *   },
 *   timeoutMs?: number,
 *   cache?: ReturnType<typeof createDnsCache>,
 * }} [options]
 */
async function checkSingleDomainDnsAuth(rawDomain, options = {}) {
    const domain = String(rawDomain || '').trim().toLowerCase().replace(/^www\./, '').replace(/\.+$/, '');
    const resolver = options.resolver ?? defaultResolver;
    const timeoutMs = options.timeoutMs ?? DEFAULT_DNS_TIMEOUT_MS;
    const cache = options.cache;

    if (!domain || !domain.includes('.')) {
        return {
            domain,
            hasMx: false,
            emailProvider: 'none',
            mxRecords: [],
            hasSpf: false,
            spfQualifier: null,
            spfIncludes: [],
            spfRecord: null,
            hasDmarc: false,
            dmarcPolicy: null,
            dmarcSubdomainPolicy: null,
            dmarcPct: null,
            hasRua: false,
            dmarcRecord: null,
            ...EMPTY_DELIVERABILITY,
            dkimSelectorsFound: [],
        };
    }

    const cacheKey = `auth:${domain}`;
    if (cache) {
        const cached = cache.get(cacheKey);
        if (cached) return await cached;
    }

    const work = (async () => {
        const [rawMx, rawTxt, rawDmarcTxt, deliverabilityRaw] = await Promise.all([
            lookupRecords(() => resolver.resolveMx(domain), timeoutMs),
            lookupRecords(() => resolver.resolveTxt(domain), timeoutMs),
            lookupRecords(() => resolver.resolveTxt(`_dmarc.${domain}`), timeoutMs),
            checkDeliverabilityRecords(domain, resolver, timeoutMs),
        ]);

        const spf = parseSpfRecords(rawTxt ?? []);
        if (rawTxt === null) spf.hasSpf = null;
        const dmarc = parseDmarcRecords(rawDmarcTxt ?? []);
        if (rawDmarcTxt === null) dmarc.hasDmarc = null;

        return {
            domain,
            ...summarizeMx(rawMx),
            ...spf,
            ...dmarc,
            ...summarizeDeliverability(deliverabilityRaw),
        };
    })();

    if (cache) {
        cache.set(cacheKey, work);
    }

    return await work;
}

/**
 * Lightweight MX-only check (cached) for email domains different from the primary domain.
 * @param {string} rawDomain
 * @param {{
 *   resolver?: { resolveMx: (d: string) => Promise<any[]> },
 *   timeoutMs?: number,
 *   cache?: ReturnType<typeof createDnsCache>,
 * }} [options]
 */
export async function checkEmailDomainMx(rawDomain, options = {}) {
    const domain = String(rawDomain || '').trim().toLowerCase().replace(/\.+$/, '');
    const resolver = options.resolver ?? defaultResolver;
    const timeoutMs = options.timeoutMs ?? DEFAULT_DNS_TIMEOUT_MS;
    const cache = options.cache;

    if (!domain || !domain.includes('.')) {
        return { hasMx: false, emailProvider: 'none', mxRecords: [] };
    }

    // Reuse full auth cache if this domain was already checked via checkDomainDnsAuth
    if (cache) {
        const fullCached = cache.get(`auth:${domain}`);
        if (fullCached) {
            const auth = await fullCached;
            return {
                hasMx: auth.hasMx,
                emailProvider: auth.emailProvider,
                mxRecords: auth.mxRecords,
            };
        }
        const mxCached = cache.get(`mx:${domain}`);
        if (mxCached) return await mxCached;
    }

    const work = (async () => {
        return summarizeMx(await lookupRecords(() => resolver.resolveMx(domain), timeoutMs));
    })();

    if (cache) {
        cache.set(`mx:${domain}`, work);
    }

    return await work;
}

/**
 * Classify a single email address given its MX check result (or without DNS check).
 *
 * @param {string} email
 * @param {{ hasMx: boolean, emailProvider: string } | null} mxResult
 * @param {string | null} [sourceUrl]
 */
export function classifyEmail(email, mxResult, sourceUrl = null) {
    const normalized = String(email || '').trim().toLowerCase();
    const atIdx = normalized.lastIndexOf('@');
    const domain = atIdx > 0 ? normalized.slice(atIdx + 1) : '';
    const disposable = isDisposableEmailDomain(domain);
    const role = isRoleEmail(normalized);

    let status;
    if (disposable) {
        status = 'disposable';
    } else if (mxResult === null || mxResult.hasMx === null) {
        status = 'unchecked';
    } else {
        status = mxResult.hasMx ? 'valid_mx' : 'no_mx';
    }

    return {
        email: normalized,
        domain,
        status,
        isRole: role,
        isDisposable: disposable,
        emailProvider: mxResult ? mxResult.emailProvider : null,
        sourceUrl,
    };
}

/**
 * Enrich a list of extracted `{ email, sourceUrl }` records with live MX verification and classification.
 *
 * @param {Array<{ email: string, sourceUrl: string | null }>} emails
 * @param {{
 *   verifyDnsAuth?: boolean,
 *   resolver?: { resolveMx: (d: string) => Promise<any[]> },
 *   timeoutMs?: number,
 *   cache?: ReturnType<typeof createDnsCache>,
 * }} [options]
 */
export async function enrichEmailsWithDns(emails, options = {}) {
    if (!Array.isArray(emails) || emails.length === 0) return [];
    const verifyDnsAuth = options.verifyDnsAuth !== false;

    if (!verifyDnsAuth) {
        return emails.map((entry) => classifyEmail(entry.email, null, entry.sourceUrl ?? null));
    }

    const uniqueEmailDomains = new Set();
    for (const entry of emails) {
        const atIdx = entry.email.lastIndexOf('@');
        if (atIdx > 0) {
            const d = entry.email.slice(atIdx + 1).toLowerCase();
            if (!isDisposableEmailDomain(d)) {
                uniqueEmailDomains.add(d);
            }
        }
    }

    const domainResults = new Map();
    await Promise.all(
        [...uniqueEmailDomains].map(async (d) => {
            const res = await checkEmailDomainMx(d, options);
            domainResults.set(d, res);
        }),
    );

    return emails.map((entry) => {
        const atIdx = entry.email.lastIndexOf('@');
        const d = atIdx > 0 ? entry.email.slice(atIdx + 1).toLowerCase() : '';
        const mxRes = domainResults.get(d) ?? { hasMx: false, emailProvider: 'none' };
        return classifyEmail(entry.email, mxRes, entry.sourceUrl ?? null);
    });
}

/**
 * Live MX, SPF, DMARC, BIMI, MTA-STS and common-DKIM-selector checks for a domain, with
 * organisational-domain fallback for subdomain inputs (2026-12-09 field benchmark: 13 of 14
 * subdomain rows reported missing MX / SPF / DMARC that the organisation has, e.g.
 * `tickets.formula1.com` without DMARC while `formula1.com` is `p=reject`).
 *
 * - The queried host's own records always win.
 * - DMARC falls back as in RFC 7489 §6.6.3: no `_dmarc.<host>` record -> the organisational
 *   domain's record applies, with its `sp=` subdomain policy when present.
 * - MX / SPF / DKIM / BIMI / MTA-STS: when the host has none, the organisational domain's are
 *   reported, because that is where the company's mailboxes live.
 * - `dnsAuth.recordsSource` says, per record family, which domain the value came from, and
 *   `dnsAuth.queriedDomain` / `dnsAuth.organizationalDomain` name both, so nothing is hidden.
 *
 * @param {string} rawDomain
 * @param {Parameters<typeof checkSingleDomainDnsAuth>[1]} [options]
 */
export async function checkDomainDnsAuth(rawDomain, options = {}) {
    const own = await checkSingleDomainDnsAuth(rawDomain, options);
    const host = own.domain;
    const org = host && host.includes('.') ? organizationalDomain(host) : null;
    const source = (s) => ({ mx: s, spf: s, dmarc: s, dkim: s, bimi: s, mtaSts: s });
    if (!org || org === host) {
        return { ...own, queriedDomain: host, organizationalDomain: org ?? host, recordsSource: source('domain') };
    }

    const parent = await checkSingleDomainDnsAuth(org, options);
    const merged = { ...own, queriedDomain: host, organizationalDomain: org };
    const recordsSource = source('domain');
    // `false` = authoritatively missing on the host; `null` (lookup failed) also takes the parent's answer
    const missing = (v) => v === false || v === null;

    if (missing(own.hasMx) && parent.hasMx) {
        Object.assign(merged, { hasMx: parent.hasMx, emailProvider: parent.emailProvider, mxRecords: parent.mxRecords });
        recordsSource.mx = 'organizational_domain';
    }
    if (missing(own.hasSpf) && parent.hasSpf) {
        Object.assign(merged, {
            hasSpf: parent.hasSpf, spfRecord: parent.spfRecord, spfQualifier: parent.spfQualifier, spfIncludes: parent.spfIncludes,
        });
        recordsSource.spf = 'organizational_domain';
    }
    if (missing(own.hasDmarc) && parent.hasDmarc) {
        Object.assign(merged, {
            hasDmarc: true,
            dmarcPolicy: parent.dmarcSubdomainPolicy ?? parent.dmarcPolicy,
            dmarcSubdomainPolicy: parent.dmarcSubdomainPolicy,
            dmarcPct: parent.dmarcPct,
            hasRua: parent.hasRua,
            dmarcRecord: parent.dmarcRecord,
        });
        recordsSource.dmarc = 'organizational_domain';
    }
    if (missing(own.hasDkim) && (parent.hasDkim || parent.dkimWildcard)) {
        Object.assign(merged, { hasDkim: parent.hasDkim, dkimSelectorsFound: parent.dkimSelectorsFound, dkimWildcard: parent.dkimWildcard });
        recordsSource.dkim = 'organizational_domain';
    }
    if (missing(own.hasBimi) && parent.hasBimi) {
        Object.assign(merged, {
            hasBimi: true, bimiRecord: parent.bimiRecord, bimiLogoUrl: parent.bimiLogoUrl, bimiHasVmc: parent.bimiHasVmc, bimiVmcUrl: parent.bimiVmcUrl,
        });
        recordsSource.bimi = 'organizational_domain';
    }
    if (missing(own.hasMtaSts) && parent.hasMtaSts) {
        Object.assign(merged, { hasMtaSts: true, mtaStsId: parent.mtaStsId, mtaStsRecord: parent.mtaStsRecord });
        recordsSource.mtaSts = 'organizational_domain';
    }
    merged.recordsSource = recordsSource;
    merged.subdomainOwnRecords = { hasMx: own.hasMx, hasSpf: own.hasSpf, hasDmarc: own.hasDmarc, hasDkim: own.hasDkim };
    return merged;
}
