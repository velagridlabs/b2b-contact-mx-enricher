import { parse as parseDomain } from 'tldts';

/**
 * Customer-value quality gate (2026-12-09 field benchmark, fix #3/#4/#6/#7):
 * - recognises bot-challenge, parked-domain and placeholder/maintenance pages so they are never
 *   billed and never return the hosting company's contacts as the lead's;
 * - defines what a billable ("enriched") row is: at least one email, phone or social profile;
 * - organisational-domain resolution (public suffix list) for subdomain DNS fallback and
 *   third-party email detection;
 * - email TLD validation / glued-text repair and phone cleanup helpers.
 */

/** Row statuses. Only `enriched` is ever billed. */
export const ROW_STATUS = Object.freeze({
    ENRICHED: 'enriched',
    FAILED: 'failed',
    BLOCKED_CHALLENGE: 'blocked_challenge',
    PARKED_DOMAIN: 'parked_domain',
    PLACEHOLDER_PAGE: 'placeholder_page',
    NO_CONTACT_DATA: 'no_contact_data',
});

export const BILLABLE_STATUS = ROW_STATUS.ENRICHED;

const MAX_SCAN_CHARS = 200_000;

// ---------------------------------------------------------------------------------------------
// Organisational domain (public suffix list)
// ---------------------------------------------------------------------------------------------

/**
 * Registrable ("organisational") domain of a host per the public suffix list, e.g.
 * `tickets.formula1.com` -> `formula1.com`, `jp.ricoh.com` -> `ricoh.com`, `calmac.co.uk` -> `calmac.co.uk`.
 * Private suffixes (hosting platforms such as `github.io`) are honoured so a customer site on a
 * platform never inherits the platform's records. Returns `null` for IPs and unknown suffixes.
 * @param {string} host
 * @returns {string | null}
 */
export function organizationalDomain(host) {
    if (typeof host !== 'string' || !host) return null;
    const clean = host.trim().toLowerCase().replace(/\.+$/, '');
    if (!clean || clean.length > 253) return null;
    const parsed = parseDomain(clean, { allowPrivateDomains: true });
    if (/^(?:[a-z0-9-]+\.)*[a-z0-9-]+\.test$/.test(clean)) return clean.split('.').slice(-2).join('.');
    if (parsed.isIp || !parsed.domain) return null;
    if (!parsed.isIcann && !parsed.isPrivate) return null;
    return parsed.domain;
}

/**
 * Whether the last label(s) of a host form a real ICANN or private public suffix (`.com`, `.co.uk`).
 * `nobeltec.com.customers` and `rakuten.comopens` are not.
 * @param {string} host
 */
export function hasKnownPublicSuffix(host) {
    if (typeof host !== 'string' || !host.includes('.')) return false;
    // RFC 6761 reserved `.test` (fixtures only; never a real address, never billed on its own)
    if (/^[a-z0-9-]+(?:\.[a-z0-9-]+)*\.test$/i.test(host)) return true;
    const parsed = parseDomain(host.toLowerCase(), { allowPrivateDomains: true });
    return Boolean(parsed.domain && (parsed.isIcann || parsed.isPrivate));
}

// ---------------------------------------------------------------------------------------------
// Email cleanup
// ---------------------------------------------------------------------------------------------

/** Placeholder local parts used in templates and privacy policies (`nachname@firma.de`). */
const PLACEHOLDER_LOCAL_PARTS = new Set([
    'nachname', 'vorname', 'vorname.nachname', 'v.nachname', 'max.mustermann', 'mustermann',
    'firstname', 'lastname', 'firstname.lastname', 'first.last', 'firstlast', 'name.surname',
    'john.doe', 'jane.doe', 'johndoe', 'janedoe', 'john', 'yourname', 'your.name', 'your-name',
    'youremail', 'your.email', 'your-email', 'youraddress', 'name', 'username', 'user', 'email',
    'prenom.nom', 'nom', 'prenom', 'nombre', 'nombre.apellido', 'nome.cognome', 'imie.nazwisko',
    'xxx', 'xyz', 'someone', 'somebody', 'test',
]);

/** Placeholder email domains used in templates (`firma.de`, `beispiel.de`). */
export const PLACEHOLDER_EMAIL_DOMAINS = new Set([
    'firma.de', 'beispiel.de', 'muster.de', 'mustermann.de', 'musterfirma.de', 'example.de',
    'domain.de', 'ihredomain.de', 'deinedomain.de', 'ihre-domain.de', 'unternehmen.de',
    'votredomaine.fr', 'exemple.fr', 'exemple.com', 'ejemplo.com', 'esempio.it', 'dominio.com',
    'yoursite.com', 'yourwebsite.com', 'sitename.com', 'yourbusiness.com', 'acme.com',
    'company.co', 'domain.co.uk', 'example.co.uk', 'email.example',
]);

/**
 * Third-party domains whose addresses show up in privacy policies and footers but never belong
 * to the lead (vendors, platforms, regulators). Matched on the organisational domain.
 */
export const THIRD_PARTY_EMAIL_DOMAINS = new Set([
    'google.com', 'apple.com', 'microsoft.com', 'facebook.com', 'meta.com', 'fb.com', 'amazon.com',
    'linkedin.com', 'twitter.com', 'x.com', 'instagram.com', 'youtube.com', 'tiktok.com', 'paypal.com',
    'stripe.com', 'hubspot.com', 'mailchimp.com', 'intercom.io', 'zendesk.com', 'wix.com', 'shopify.com',
    'squarespace.com', 'wordpress.com', 'automattic.com', 'godaddy.com', 'cloudflare.com', 'adobe.com',
    'wiley.com', 'sopro.io', 'trustpilot.com', 'onetrust.com', 'cookiebot.com', 'usercentrics.com',
    'ico.org.uk', 'cnil.fr', 'edpb.europa.eu', 'edps.europa.eu', 'bfdi.bund.de', 'aepd.es',
    'garanteprivacy.it', 'autoriteitpersoonsgegevens.nl', 'dataprotection.ie', 'gegevensbeschermingsautoriteit.be',
    'datenschutz-berlin.de', 'lda.bayern.de', 'ldi.nrw.de', 'datenschutz.hessen.de', 'baden-wuerttemberg.datenschutz.de',
    'ftc.gov', 'ec.europa.eu', 'timeweb.ru', 'lws.fr', 'ionos.com', 'ionos.de', 'strato.de', 'ovh.com',
    'ovhcloud.com', 'hostinger.com', 'namecheap.com', 'reg.ru', 'nic.ru', 'sedo.com', 'dan.com',
]);

/** Pages whose off-domain addresses are almost always vendors, processors or regulators. */
const POLICY_PAGE_PATH_RE = /\/(?:privacy|privacy-policy|privacy-notice|privacypolicy|datenschutz|datenschutzerklaerung|datenschutzerklarung|politica-de-privacidad|privacidad|politique-de-confidentialite|confidentialite|informativa-privacy|privacybeleid|privacyverklaring|cookie|cookies|cookie-policy|cookiebeleid|terms|terms-of-service|terms-and-conditions|tos|agb|legal|gdpr|dsgvo)(?:[/.?#-]|$)/i;

/**
 * Whether a page URL is a privacy / cookie / terms page.
 * @param {string | null | undefined} url
 */
export function isPolicyPageUrl(url) {
    if (!url) return false;
    try {
        return POLICY_PAGE_PATH_RE.test(new URL(url).pathname);
    } catch {
        return false;
    }
}

/** Common free mailbox providers: a lead's own address may legitimately live there. */
const FREE_MAIL_DOMAINS = new Set([
    'gmail.com', 'googlemail.com', 'outlook.com', 'hotmail.com', 'live.com', 'msn.com', 'yahoo.com',
    'icloud.com', 'me.com', 'aol.com', 'gmx.de', 'gmx.net', 'gmx.at', 'gmx.ch', 'web.de', 't-online.de',
    'freenet.de', 'orange.fr', 'wanadoo.fr', 'free.fr', 'laposte.net', 'sfr.fr', 'libero.it', 'virgilio.it',
    'tiscali.it', 'alice.it', 'yandex.ru', 'ya.ru', 'mail.ru', 'bk.ru', 'inbox.ru', 'list.ru', 'rambler.ru',
    'seznam.cz', 'wp.pl', 'o2.pl', 'onet.pl', 'interia.pl', 'proton.me', 'protonmail.com', 'zoho.com',
    'naver.com', 'qq.com', '163.com', '126.com', 'bigpond.com', 'xtra.co.nz', 'btinternet.com', 'sky.com',
    'telenet.be', 'skynet.be', 'ziggo.nl', 'kpnmail.nl', 'bluewin.ch', 'hispeed.ch', 'abv.bg', 'terra.com.br',
    'uol.com.br', 'bol.com.br',
]);

/**
 * Whether an email domain is a free mailbox provider.
 * @param {string} domain
 */
export function isFreeMailDomain(domain) {
    return FREE_MAIL_DOMAINS.has(String(domain || '').toLowerCase());
}

/** Common TLDs that text gets glued onto (`.comopens`); short ambiguous ccTLDs are not repaired. */
const GLUED_TLD_RE = /^(com|net|org|info|biz|edu|gov|de|fr|nl|ru|it|es|ch|at|be|eu|pl|se|dk|fi|cz|pt|ro|hu|gr|bg|jp|cn|br|au|nz|ca|us|uk)([a-z]{3,})$/;

/**
 * Repair or reject an email candidate taken from visible text:
 * - neighbouring text glued after the TLD (`privacy@nobeltec.com.customers` -> `privacy@nobeltec.com`,
 *   `ra-press@mail.rakuten.comopens` -> `ra-press@mail.rakuten.com`);
 * - a phone number glued before the local part (`est770-516-0577info-us@ankarsrum.com` -> `info-us@ankarsrum.com`).
 * Returns the repaired address, or `null` when the domain has no real public suffix.
 * @param {string} rawEmail lowercase candidate
 * @returns {string | null}
 */
export function repairGluedEmail(rawEmail) {
    if (typeof rawEmail !== 'string') return null;
    const at = rawEmail.lastIndexOf('@');
    if (at <= 0) return null;
    let local = rawEmail.slice(0, at);
    let domain = rawEmail.slice(at + 1).replace(/\.+$/, '');

    // A North-American / international phone number glued before the local part
    const phonePrefix = local.match(/^.{0,12}?\+?\d{1,4}[-.\s]?\(?\d{2,4}\)?[-.\s]?\d{3,4}[-.\s]?\d{3,4}(?=[a-z])/);
    if (phonePrefix && /\d{7,}/.test(phonePrefix[0].replace(/\D/g, ''))) {
        local = local.slice(phonePrefix[0].length);
    }
    if (!local) return null;

    if (hasKnownPublicSuffix(domain) && organizationalDomain(domain)) return `${local}@${domain}`;

    const labels = domain.split('.');
    if (labels.length < 2) return null;
    // Glued with a dot: drop trailing labels until a real suffix remains (`com.customers` -> `com`)
    for (let drop = 1; drop < labels.length - 1; drop += 1) {
        const candidate = labels.slice(0, labels.length - drop).join('.');
        if (hasKnownPublicSuffix(candidate) && organizationalDomain(candidate)) return `${local}@${candidate}`;
    }
    // Glued without a dot: a common TLD followed by a lowercase word (`comopens` -> `com`)
    const last = labels[labels.length - 1];
    const head = labels.slice(0, -1).join('.');
    const glued = last.match(GLUED_TLD_RE);
    if (glued) {
        const candidate = `${head}.${glued[1]}`;
        if (hasKnownPublicSuffix(candidate) && organizationalDomain(candidate)) return `${local}@${candidate}`;
    }
    return null;
}

/**
 * Whether an address is a template placeholder (`nachname@firma.de`, `john.doe@...`).
 * @param {string} email
 */
export function isPlaceholderEmail(email) {
    const at = String(email || '').lastIndexOf('@');
    if (at <= 0) return false;
    const local = email.slice(0, at).toLowerCase();
    const domain = email.slice(at + 1).toLowerCase();
    if (PLACEHOLDER_EMAIL_DOMAINS.has(domain)) return true;
    return PLACEHOLDER_LOCAL_PARTS.has(local) && !isFreeMailDomain(domain) && domain.split('.').length <= 3
        && /^(?:firma|company|domain|example|beispiel|muster|yourcompany|yourdomain|empresa|societe|azienda)\./.test(domain);
}

/**
 * Decide whether an extracted address belongs to someone other than the lead.
 * `third_party_vendor`: a known platform / vendor / regulator domain anywhere on the site.
 * `third_party_policy_page`: an off-site domain seen only on privacy / cookie / terms pages.
 * @param {string} email
 * @param {{ siteOrgDomain: string | null, sourceUrls: string[] }} context
 * @returns {null | 'third_party_vendor' | 'third_party_policy_page'}
 */
export function thirdPartyEmailReason(email, { siteOrgDomain, sourceUrls }) {
    const at = String(email || '').lastIndexOf('@');
    if (at <= 0) return null;
    const emailDomain = email.slice(at + 1).toLowerCase();
    const emailOrg = organizationalDomain(emailDomain) ?? emailDomain;
    if (siteOrgDomain && emailOrg === siteOrgDomain) return null;
    if (THIRD_PARTY_EMAIL_DOMAINS.has(emailOrg) || THIRD_PARTY_EMAIL_DOMAINS.has(emailDomain)) return 'third_party_vendor';
    if (isFreeMailDomain(emailDomain)) return null;
    if (sourceUrls.length > 0 && sourceUrls.every((u) => isPolicyPageUrl(u))) return 'third_party_policy_page';
    return null;
}

/**
 * Drop addresses that are a glued superstring of another address found on the same site
 * (`windowcustomerrelations@calmac.co.uk` when `customerrelations@calmac.co.uk` is also present).
 * @param {string[]} emails
 * @returns {string[]}
 */
export function dropGluedDuplicates(emails) {
    const list = [...new Set(emails)];
    return list.filter((a) => !list.some((b) => b !== a && b.length < a.length && (a.endsWith(b) || a.startsWith(b))
        && (a.endsWith(b) ? /[a-z0-9]$/.test(a.slice(0, a.length - b.length)) : true)));
}

// ---------------------------------------------------------------------------------------------
// Phone cleanup
// ---------------------------------------------------------------------------------------------

const FAX_LABEL_RE = /(?:fax|telefax|t[ée]l[ée]copie|факс|faks|φαξ)\s*(?:no\.?|nr\.?|number|:|\.|-)?\s*$/i;
const PHONE_LABEL_RE = /(?:tel|tél|phone|telefon|telefono|teléfono|téléphone|fon|mobile|mobil|cell|call|hotline|тел|телефон|t|p|m)\s*(?:no\.?|nr\.?|:|\.|-)?\s*$/i;

/**
 * Whether the visible text right before a number labels it as a fax line
 * (`Tel: +49 30 1 | Fax: +49 30 2` -> the second one).
 * @param {string} before up to ~40 chars of text immediately preceding the number
 */
export function isFaxContext(before) {
    const window = String(before || '').slice(-40).replace(/[\s|/·•–—,;]+$/u, ' ');
    const trimmed = window.trimEnd();
    if (FAX_LABEL_RE.test(trimmed)) return true;
    // `Fax +49 ...`, `F: +49 ...` (a lone F label), unless a phone label is closer
    if (/(?:^|[\s(|])f\s*[:.]\s*$/i.test(trimmed)) return true;
    if (PHONE_LABEL_RE.test(trimmed)) return false;
    return false;
}

/**
 * Remove the national trunk prefix written as `(0)` in international numbers:
 * `+49 (0)30 1234567` -> `+49 30 1234567` (E.164 never contains it).
 * @param {string} raw
 */
export function stripTrunkZero(raw) {
    return String(raw || '').replace(/^(\+\d{1,3})[\s.-]*\(\s*0\s*\)[\s.-]*/, '$1 ');
}

// ---------------------------------------------------------------------------------------------
// Junk page detection
// ---------------------------------------------------------------------------------------------

/** Vendor-specific bot-challenge interstitial markers (never present on a normal page). */
const CHALLENGE_HTML_MARKERS = [
    // Interstitial only: `/cdn-cgi/challenge-platform/scripts/jsd/main.js` is injected on normal pages too
    { vendor: 'Cloudflare', re: /\/cdn-cgi\/challenge-platform\/(?:h\/[bg]\/)?orchestrate\/(?:chl_page|managed|jsch|captcha)\b/i },
    { vendor: 'Cloudflare', re: /window\._cf_chl_opt\b|\bcf_chl_opt\b|id=["']challenge-form["']|cf-browser-verification|cf-challenge-running/i },
    { vendor: 'Servicepipe', re: /servicepipe\.tech\/(?:loaders|static\/checkjs)|<js-challenge-loader\b/i },
    { vendor: 'DataDome', re: /geo\.captcha-delivery\.com|ct\.captcha-delivery\.com\/c\.js|\bdd=\{['"]rt['"]/i },
    { vendor: 'Imperva', re: /_Incapsula_Resource|Incapsula incident ID|incident_id=\d+/i },
    { vendor: 'PerimeterX', re: /id=["']px-captcha["']|\/captcha\/captcha\.js\?a=c&u=|window\._pxAppId[\s\S]{0,400}px-captcha/i },
    { vendor: 'Akamai', re: /\/_sec\/cp_challenge\/|sec-if-cpt-container|errors\.edgesuite\.net\/[^"'\s]{0,80}|Reference&#32;&#35;\d+\.[0-9a-f]+/i },
    { vendor: 'F5', re: /\/TSPD\/[0-9a-f]{20,}|window\["bobcmn"\]|TSPD_101/i },
    { vendor: 'AWS WAF', re: /awsWafCookieDomainList|token\.awswaf\.com\/[^"'\s]{0,200}challenge\.js|gokuProps\s*=/i },
    { vendor: 'Kasada', re: /\bKPSDK\.(?:configure|scriptStart)\b|ips\.js\?[^"'\s]{0,80}x-kpsdk/i },
    { vendor: 'DDoS-Guard', re: /ddos-guard\.net\/[^"'\s]{0,80}(?:check|js-challenge)|__ddg1_|DDoS-Guard<\/title>/i },
    { vendor: 'Sucuri', re: /Sucuri WebSite Firewall - (?:Access Denied|CloudProxy)|sucuri_cloudproxy_js/i },
    { vendor: 'Variti', re: /variti\.(?:net|com)\/[^"'\s]{0,80}(?:challenge|captcha)|vtc_challenge/i },
    { vendor: 'Qrator', re: /qrator[^"'\s]{0,40}\/(?:challenge|captcha)|__qrator/i },
    // Anubis (TecharoHQ) proof-of-work interstitial: its JSON challenge script, version tag, static
    // assets and auth cookie name only exist in the challenge markup, never in article text.
    { vendor: 'Anubis', re: /<script\b[^>]{0,120}\bid=["']anubis_(?:challenge|version|base_prefix|public_url)["']|\/\.within\.website\/x\/(?:cmd\/anubis|xess)\/|techaro\.lol-anubis-auth|\bx-anubis-[a-z-]{2,30}/i },
    { vendor: 'Yandex SmartCaptcha', re: /\/showcaptcha\?|smartcaptcha\.yandexcloud\.net[\s\S]{0,300}checkbox-captcha/i },
];

/** Exact challenge / block page titles. */
const CHALLENGE_TITLE_RE = /^(?:just a moment\.{0,3}|attention required!?(?: \| cloudflare)?|client challenge|access denied|access to this page has been denied\.?|pardon our interruption\.?|are you a robot\??|are you a human\??|human verification|verify you are human|security check(?:point)?|one more step|please wait\.{0,3}|checking your browser.{0,40}|ddos-guard|bot verification|making sure you['’]re not a bot!?|captcha|request blocked|forbidden|403 forbidden|robot check|вы не робот\??|проверка браузера|подтвердите, что вы не робот|je bent bijna op de pagina die je zoekt.{0,40}|un instant\.{0,3}|einen moment.{0,10}|un momento.{0,10})$/i;

/** Human-verification phrases (multilingual). Only trusted on thin pages. */
const CHALLENGE_TEXT_RE = /(?<![a-z0-9])(?:verify (?:that )?you are (?:a )?human|verify you are not a robot|confirm you are (?:a )?human|are you a robot|i(?:'| a)?m not a robot|not a robot|checking (?:if the site connection is secure|your browser before accessing)|enable javascript and cookies to continue|please complete the security check|press (?:&|and) hold|human verification|making sure you['’]re not a bot|protected by anubis from techaro|unusual traffic from your (?:computer|network)|request unsuccessful\. incapsula|access denied[\s\S]{0,120}you don't have permission to access|ddos protection by|verifi[eë]ren dat onze bezoekers echte mensen zijn|bitte best[aä]tigen sie,? dass sie kein (?:roboter|bot) sind|v[ée]rifi(?:ons|er) que vous (?:n['’]êtes pas un robot|êtes humain)|confirma que eres humano|no soy un robot|conferma di non essere un robot)(?![a-z0-9])|вы не робот|подтвердите, что вы не робот|проверка браузера|нам нужно убедиться,? что вы не робот/i;

/** Domain-parking providers seen in final URLs, scripts or links. */
const PARKING_URL_RE = /(?:^|\/\/|\.)(?:sedoparking\.com|parkingcrew\.net|bodis\.com|above\.com|parklogic\.com|dsultra\.com|dan\.com|afternic\.com|hugedomains\.com|undeveloped\.com|domainmarket\.com|buydomains\.com|sedo\.com\/search|parked\.com|parkingpage\.namecheap\.com|domainnamesales\.com|uniregistry\.com\/market|squadhelp\.com|atom\.com\/name)(?:[/:?#]|$)/i;
const PARKING_HTML_RE = /google\.com\/adsense\/domains\/caf\.js|window\.park\s*=|img\.sedoparking\.com|parkingcrew\.net\/[a-z0-9_/-]{0,80}\.js|\bbodis\.com\/[a-z0-9_/-]{0,40}|data-adtest=|class=["'][^"']{0,60}\bparked-domain\b/i;

/** Parked / for-sale phrases (multilingual). */
const PARKED_TEXT_RE = /(?<![a-z0-9])(?:this domain (?:is|has been|may be) (?:parked|for sale|registered (?:at|with|by))|domain (?:is )?parked|parked (?:free|domain|by)|this (?:web ?page|website) is parked|buy this domain|the domain [a-z0-9.-]{3,80} (?:is|may be) for sale|domain (?:name )?(?:is )?for sale|make an offer on this domain|inquire about this domain|diese domain (?:ist|steht|wurde|kann)[\s\S]{0,40}(?:verkauf|geparkt|registriert|erworben)|domain geparkt|ce (?:nom de )?domaine (?:est|a été)[\s\S]{0,30}(?:à vendre|parqu[ée]|r[ée]serv[ée])|dominio (?:est[aá]|è) (?:aparcado|parcheggiato|in vendita|en venta)|domein (?:is )?(?:te koop|geparkeerd)|domena (?:jest )?(?:na sprzedaż|zaparkowana))(?![a-z0-9])|домен припаркован|домен продается|домен продаётся|этот домен (?:припаркован|продается|продаётся|зарегистрирован)/i;

/** Hosting-company default / "your domain is ready" pages. */
const HOST_PLACEHOLDER_TEXT_RE = /(?<![a-z0-9])(?:votre (?:nom de )?domaine [a-z0-9.-]{3,80} a bien été (?:créé|enregistré|activé)|votre site (?:est|sera) bientôt en ligne|your (?:new )?(?:domain|website|site) (?:has been|is) (?:successfully )?(?:registered|set up|created|activated|ready)|future home of (?:something|a)|this (?:domain|site) (?:is )?(?:hosted|registered) (?:by|with|at) [a-z0-9 .-]{2,40}|welcome to nginx!?|apache2? (?:ubuntu|debian|centos|http server) default page|test page for (?:the )?(?:apache|nginx)|it works!|iis windows server|web server['’]s default page|default web site page|plesk[\s\S]{0,60}default page|cpanel[\s\S]{0,40}(?:default|coming soon)|account suspended|this account has been suspended|site not configured|no website (?:is )?configured at this address|ihre domain (?:wurde|ist) (?:erfolgreich )?(?:registriert|eingerichtet)|hier entsteht (?:eine neue|in kürze)|dominio registrado|il dominio [a-z0-9.-]{3,80} è stato registrato)(?![a-z0-9])|домен (?:успешно )?зарегистрирован|сайт (?:находится )?в разработке/i;

/** Coming-soon / under-construction / maintenance phrases (multilingual). */
const COMING_SOON_TEXT_RE = /(?<![a-z0-9])(?:coming soon|launching soon|under construction|site (?:is )?under construction|website (?:is )?(?:coming soon|under construction)|en construction|bient[oô]t disponible|prochainement|im aufbau|seite (?:ist )?in (?:k[uü]rze|arbeit)|demn[aä]chst online|in costruzione|prossimamente|en construcci[oó]n|pr[oó]ximamente|binnenkort (?:online|beschikbaar)|in aanbouw|w budowie|wkr[oó]tce)(?![a-z0-9])|скоро открытие|сайт в разработке/i;
const MAINTENANCE_TEXT_RE = /(?<![a-z0-9])(?:under maintenance|down for maintenance|scheduled maintenance|maintenance mode|(?:currently|temporarily) (?:undergoing|down for|in) maintenance|we['’]ll be back (?:soon|shortly)|site is temporarily unavailable|en maintenance|en cours de maintenance|wartungsarbeiten|wartungsmodus|in wartung|en mantenimiento|in manutenzione|onderhoudswerkzaamheden|in onderhoud|w trakcie konserwacji|prace konserwacyjne)(?![a-z0-9])|технические работы|ведутся работы|на обслуживании/i;

/**
 * @typedef {{ status: string, errorCode: string, reason: string }} JunkVerdict
 */

/**
 * Classify a fetched homepage as a bot challenge, a parked domain or a placeholder/maintenance
 * page. Returns `null` for a real site. Conservative: text phrases are only trusted on thin pages
 * (or in the title), vendor interstitial markers only when the page has little readable text.
 *
 * @param {{
 *   html: string,
 *   title?: string | null,
 *   visibleText?: string,
 *   finalUrl?: string | null,
 *   inputDomain?: string | null,
 *   internalLinkCount?: number,
 * }} page
 * @returns {JunkVerdict | null}
 */
export function detectJunkPage({ html, title = null, visibleText = '', finalUrl = null, inputDomain = null, internalLinkCount = 0 }) {
    const source = String(html || '').slice(0, MAX_SCAN_CHARS);
    const text = String(visibleText || '').slice(0, MAX_SCAN_CHARS);
    const titleText = String(title || '').replace(/\s+/g, ' ').trim();
    const textLen = text.length;
    const thin = textLen < 1_500;
    const veryThin = textLen < 400;

    // 1) Bot challenges / WAF interstitials
    const marker = CHALLENGE_HTML_MARKERS.find((m) => m.re.test(source));
    if (marker && textLen < 3_000) {
        return {
            status: 'blocked_challenge',
            errorCode: 'BLOCKED_CHALLENGE',
            reason: `Homepage is a ${marker.vendor} bot-protection challenge, not the company site. Nothing was bypassed; not billed.`,
        };
    }
    if (titleText && CHALLENGE_TITLE_RE.test(titleText) && textLen < 4_000) {
        return {
            status: 'blocked_challenge',
            errorCode: 'BLOCKED_CHALLENGE',
            reason: `Homepage is a bot-protection / verification page ("${titleText.slice(0, 80)}"). Nothing was bypassed; not billed.`,
        };
    }
    if ((thin || internalLinkCount <= 3) && textLen < 2_500 && CHALLENGE_TEXT_RE.test(`${titleText} ${text}`)) {
        return {
            status: 'blocked_challenge',
            errorCode: 'BLOCKED_CHALLENGE',
            reason: 'Homepage asks to verify that the visitor is human. Nothing was bypassed; not billed.',
        };
    }
    if (veryThin && !titleText && /\bcaptcha\b/i.test(source) && internalLinkCount <= 1) {
        return {
            status: 'blocked_challenge',
            errorCode: 'BLOCKED_CHALLENGE',
            reason: 'Homepage is an empty CAPTCHA interstitial. Nothing was bypassed; not billed.',
        };
    }

    // 2) Parked / for-sale domains
    const inputOrg = inputDomain ? organizationalDomain(inputDomain) : null;
    let finalHost = '';
    let finalPathQuery = '';
    try {
        const u = new URL(finalUrl);
        finalHost = u.hostname.toLowerCase();
        finalPathQuery = `${u.pathname}${u.search}`.toLowerCase();
    } catch {
        // no final URL
    }
    const finalOrg = finalHost ? organizationalDomain(finalHost) : null;
    const crossSite = Boolean(inputOrg && finalOrg && inputOrg !== finalOrg);
    if (finalUrl && PARKING_URL_RE.test(finalUrl)) {
        return { status: 'parked_domain', errorCode: 'PARKED_DOMAIN', reason: `Domain redirects to a domain-parking / marketplace page (${finalHost}); not billed.` };
    }
    if (crossSite && (/\/(?:parking|parked|park)(?:[/.?]|$)/.test(finalPathQuery)
        || (inputDomain && finalPathQuery.includes(String(inputDomain).toLowerCase()) && /[?&](?:ref|domain|d|site)=/.test(finalPathQuery)))) {
        return { status: 'parked_domain', errorCode: 'PARKED_DOMAIN', reason: `Domain redirects to the hosting company's parking page (${finalHost}); not billed.` };
    }
    if (PARKING_HTML_RE.test(source) && textLen < 5_000) {
        return { status: 'parked_domain', errorCode: 'PARKED_DOMAIN', reason: 'Homepage is a domain-parking page; not billed.' };
    }
    if (PARKED_TEXT_RE.test(titleText) || (textLen < 5_000 && PARKED_TEXT_RE.test(text.slice(0, 3_000)))) {
        return { status: 'parked_domain', errorCode: 'PARKED_DOMAIN', reason: 'Homepage says the domain is parked or for sale; not billed.' };
    }

    // 3) Hosting-company placeholder, coming-soon, maintenance and default server pages
    if (HOST_PLACEHOLDER_TEXT_RE.test(titleText) || (textLen < 4_000 && HOST_PLACEHOLDER_TEXT_RE.test(text.slice(0, 2_000)))) {
        return { status: 'placeholder_page', errorCode: 'PLACEHOLDER_PAGE', reason: 'Homepage is a hosting-company placeholder or default server page, not the company site; not billed.' };
    }
    if ((titleText && MAINTENANCE_TEXT_RE.test(titleText) && textLen < 4_000) || (thin && MAINTENANCE_TEXT_RE.test(text))) {
        return { status: 'placeholder_page', errorCode: 'MAINTENANCE_PAGE', reason: 'Homepage is a maintenance page; not billed.' };
    }
    if ((titleText && COMING_SOON_TEXT_RE.test(titleText) && textLen < 2_500) || (veryThin && COMING_SOON_TEXT_RE.test(text))) {
        return { status: 'placeholder_page', errorCode: 'PLACEHOLDER_PAGE', reason: 'Homepage is a coming-soon / under-construction placeholder; not billed.' };
    }
    return null;
}

/**
 * Social profiles of bot-challenge vendors. A challenge page links to its vendor (the Anubis
 * footer links to `github.com/TecharoHQ`); that profile is never the lead's, unless the lead is
 * the vendor itself (matched on the organisational domain).
 */
const CHALLENGE_VENDOR_SOCIALS = [
    { re: /^https:\/\/(?:www\.)?github\.com\/TecharoHQ$/i, owners: ['techaro.lol'] },
];

/**
 * Whether a canonical social URL belongs to a bot-challenge vendor rather than the lead.
 * @param {string | null | undefined} url
 * @param {string | null} siteOrgDomain
 */
export function isChallengeVendorSocial(url, siteOrgDomain = null) {
    if (typeof url !== 'string' || !url) return false;
    const hit = CHALLENGE_VENDOR_SOCIALS.find((v) => v.re.test(url));
    return Boolean(hit && !(siteOrgDomain && hit.owners.includes(siteOrgDomain)));
}

// ---------------------------------------------------------------------------------------------
// Billing gate
// ---------------------------------------------------------------------------------------------

/**
 * Whether a row holds contact data a customer can act on: at least one email, phone or social profile.
 * @param {any} record
 */
export function hasContactData(record) {
    if (!record || typeof record !== 'object') return false;
    const emails = Array.isArray(record.emailList) && record.emailList.length > 0
        ? record.emailList
        : (Array.isArray(record.emails) ? record.emails : []);
    if (emails.some((e) => (typeof e === 'string' ? e : e?.email))) return true;
    if (Array.isArray(record.phones) && record.phones.some((p) => typeof p === 'string' && p.trim())) return true;
    const social = record.socialLinks && typeof record.socialLinks === 'object' ? Object.values(record.socialLinks) : [];
    return social.some((v) => typeof v === 'string' && v.length > 0);
}

export const NO_CONTACT_REASON = 'The site was reached, but no email, phone or social profile was found on the inspected pages. DNS, tech-stack and intent data are included free; not billed.';

/**
 * Final customer-value gate before any charge: only `enriched` rows with contact data are billable.
 * An `enriched` row without contacts is relabelled `no_contact_data` (delivered free).
 * @template T
 * @param {T & { status?: string }} record
 * @returns {{ record: T, billable: boolean }}
 */
export function applyBillingGate(record) {
    if (!record || record.status !== BILLABLE_STATUS) return { record, billable: false };
    if (hasContactData(record)) return { record, billable: true };
    return {
        record: { ...record, status: ROW_STATUS.NO_CONTACT_DATA, errorCode: 'NO_CONTACT_DATA', error: NO_CONTACT_REASON },
        billable: false,
    };
}
