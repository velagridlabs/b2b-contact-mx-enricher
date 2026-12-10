import test from 'node:test';
import assert from 'node:assert/strict';
import { Readable } from 'node:stream';
import { EventEmitter } from 'node:events';
import https from 'node:https';
import zlib from 'node:zlib';
import * as cheerio from 'cheerio';

import {
    isBlockedIp,
    isBlockedHostname,
    normalizeTargetDomain,
    validateAndResolveUrl,
    readBoundedResponse,
    safeFetch,
    SsrfError,
    MAX_RESPONSE_BYTES,
} from '../src/ssrf.js';

import {
    detectEmailProvider,
    parseSpfRecords,
    parseDmarcRecords,
    isDisposableEmailDomain,
    isRoleEmail,
    classifyEmail,
    checkDomainDnsAuth,
    createDnsCache,
    parseBimiRecords,
    parseMtaStsRecords,
    hasDkimKeyRecord,
    COMMON_DKIM_SELECTORS,
} from '../src/dns_auth.js';

import {
    TECH_SIGNATURES,
    detectTechStack,
    detectAtsPlatforms,
    mergeTechDetections,
} from '../src/tech_stack.js';

import {
    decodeCfEmail,
    deobfuscateEmailText,
    isValidBusinessEmail,
    extractEmailsFromText,
    selectHighSignalLinks,
    parseSocialLink,
    parseRobotsTxt,
    normalizePhone,
    crawlDomain,
    extractIntentLinks,
    buildFailureRecord,
} from '../src/crawler.js';

import {
    CHARGE_EVENT_NAME,
    parseActorInput,
    parseDomainsText,
    deduplicateInputs,
    runEnrichmentPipeline,
    MAX_DOMAINS_TEXT_CHARS,
    MAX_DOMAINS_TEXT_DOMAINS,
} from '../src/main.js';

// ============================================================================
// 1. SSRF PROTECTION TESTS
// ============================================================================
test('SSRF: blocks all private, loopback, link-local, CGNAT, metadata, and reserved IPv4/IPv6 ranges', () => {
    const blockedIps = [
        // IPv4 loopback
        '127.0.0.1',
        '127.0.1.1',
        '127.255.255.254',
        // IPv4 RFC 1918
        '10.0.0.1',
        '10.255.255.255',
        '172.16.0.1',
        '172.24.10.5',
        '172.31.255.255',
        '192.168.0.1',
        '192.168.255.254',
        // IPv4 link-local & cloud metadata
        '169.254.0.1',
        '169.254.169.254',
        '169.254.170.2',
        // IPv4 CGNAT
        '100.64.0.1',
        '100.100.100.200',
        '100.127.255.254',
        // IPv4 "this" network, multicast, reserved
        '0.0.0.0',
        '0.1.2.3',
        '224.0.0.1',
        '240.0.0.1',
        '255.255.255.255',
        // IPv6 loopback & unspecified
        '::1',
        '::',
        '[::1]',
        // IPv6 ULA (fc00::/7)
        'fc00::1',
        'fd00::1',
        'fdff:ffff::1',
        // IPv6 Link-Local (fe80::/10) + zone ID
        'fe80::1',
        'febf::abcd',
        'fe80::1%eth0',
        // IPv4-mapped IPv6 (::ffff:0:0/96)
        '::ffff:127.0.0.1',
        '::ffff:169.254.169.254',
        '::ffff:10.0.0.1',
        '::ffff:7f00:1',
        '::ffff:8.8.8.8',
        // NAT64 & 6to4
        '64:ff9b::10.0.0.1',
        '2002:7f00:0001::1',
        // Invalid inputs fail closed
        '',
        'not-an-ip',
    ];

    for (const ip of blockedIps) {
        assert.equal(isBlockedIp(ip), true, `Expected IP "${ip}" to be blocked`);
    }

    const allowedPublicIps = [
        '1.1.1.1',
        '8.8.8.8',
        '93.184.216.34',
        '172.15.255.255',
        '172.32.0.1',
        '100.63.255.255',
        '100.128.0.1',
        '192.167.1.1',
        '2606:4700:4700::1111',
        '2001:4860:4860::8888',
    ];

    for (const ip of allowedPublicIps) {
        assert.equal(isBlockedIp(ip), false, `Expected public IP "${ip}" to be allowed`);
    }
});

test('SSRF: blocks dangerous hostnames, non-http(s) protocols, credentials, and obfuscated loopback literals', () => {
    assert.equal(isBlockedHostname('localhost'), true);
    assert.equal(isBlockedHostname('LOCALHOST.'), true);
    assert.equal(isBlockedHostname('api.localhost'), true);
    assert.equal(isBlockedHostname('printer.local'), true);
    assert.equal(isBlockedHostname('metadata.google.internal'), true);
    assert.equal(isBlockedHostname('stripe.com'), false);

    const badInputs = [
        'file:///etc/passwd',
        'ftp://stripe.com/file',
        'gopher://127.0.0.1:6379/_INFO',
        'javascript:alert(1)',
        'data:text/html,<h1>hi</h1>',
        'https://user:pass@stripe.com',
        'http://127.0.0.1',
        'http://169.254.169.254/latest/meta-data/',
        'http://[::1]/',
        'http://[::ffff:127.0.0.1]/',
        'http://2130706433/',     // decimal 127.0.0.1
        'http://0x7f000001/',     // hex 127.0.0.1
        'http://0177.0.0.1/',     // octal 127.0.0.1
        'http://localhost:8080/',
        'http://metadata.google.internal/',
        '   ',
    ];

    for (const bad of badInputs) {
        assert.throws(
            () => normalizeTargetDomain(bad),
            (err) => err instanceof SsrfError,
            `Expected "${bad}" to throw SsrfError`,
        );
    }

    const ok = normalizeTargetDomain('  https://WWW.Stripe.com/pricing?a=1 ');
    assert.equal(ok.domain, 'stripe.com');
    assert.equal(ok.startUrl, 'https://www.stripe.com/pricing?a=1');
    assert.equal(ok.hadExplicitScheme, true);

    const bare = normalizeTargetDomain('linear.app');
    assert.equal(bare.domain, 'linear.app');
    assert.equal(bare.startUrl, 'https://linear.app/');
    assert.equal(bare.hadExplicitScheme, false);
});

test('SSRF: validateAndResolveUrl rejects if ANY resolved A or AAAA record is private', async () => {
    // Mixed public IPv4 + private IPv6 loopback -> MUST REJECT
    await assert.rejects(
        () => validateAndResolveUrl('https://dualstack-evil.example/', {
            dnsLookup: async () => [
                { address: '93.184.216.34', family: 4 },
                { address: '::1', family: 6 },
            ],
        }),
        (err) => err instanceof SsrfError && err.code === 'SSRF_BLOCKED_IP',
    );

    // Cloud metadata IPv4 -> MUST REJECT
    await assert.rejects(
        () => validateAndResolveUrl('https://rebind-meta.example/', {
            dnsLookup: async () => [{ address: '169.254.169.254', family: 4 }],
        }),
        (err) => err instanceof SsrfError && err.code === 'SSRF_BLOCKED_IP',
    );

    // Public A + public AAAA -> pins IPv4
    const resolved = await validateAndResolveUrl('https://good-saas.example/', {
        dnsLookup: async () => [
            { address: '2606:4700:4700::1111', family: 6 },
            { address: '93.184.216.34', family: 4 },
        ],
    });
    assert.equal(resolved.pinnedAddress.address, '93.184.216.34');
    assert.equal(resolved.pinnedAddress.family, 4);
});

test('SSRF: safeFetch blocks non-http(s) and private targets immediately before network I/O', async () => {
    await assert.rejects(
        () => safeFetch('file:///etc/hosts'),
        (err) => err instanceof SsrfError && err.code === 'INVALID_PROTOCOL',
    );
    await assert.rejects(
        () => safeFetch('http://169.254.169.254/latest/meta-data/'),
        (err) => err instanceof SsrfError && err.code === 'SSRF_BLOCKED_IP',
    );
    await assert.rejects(
        () => safeFetch('http://[::ffff:127.0.0.1]/admin'),
        (err) => err instanceof SsrfError && err.code === 'SSRF_BLOCKED_IP',
    );
});

test('SSRF: readBoundedResponse strictly caps 2 MB responses and defends against gzip bombs', async () => {
    assert.equal(MAX_RESPONSE_BYTES, 2 * 1024 * 1024);

    // 1. Plain stream > limit gets cleanly truncated at exact cap
    const rawLimit = 1024;
    const bigPlain = Buffer.alloc(4096, 'A');
    const plainRes = Object.assign(Readable.from([bigPlain.subarray(0, 600), bigPlain.subarray(600)]), {
        headers: {},
    });
    const plainOut = await readBoundedResponse(plainRes, null, { maxBytes: rawLimit });
    assert.equal(plainOut.truncated, true);
    assert.equal(plainOut.buffer.length, rawLimit);

    // 2. Gzip bomb: tiny compressed payload (~4 KB) expanding to 5 MB gets strictly capped at 2 MB!
    const uncompressed5Mb = Buffer.alloc(5 * 1024 * 1024, 'B');
    const compressed = zlib.gzipSync(uncompressed5Mb);
    assert.ok(compressed.length < 100_000, 'Gzip bomb input should be small on wire');

    const bombRes = Object.assign(Readable.from([compressed]), {
        headers: { 'content-encoding': 'gzip' },
    });
    const bombOut = await readBoundedResponse(bombRes, null, { maxBytes: MAX_RESPONSE_BYTES });
    assert.equal(bombOut.truncated, true);
    assert.equal(bombOut.buffer.length, MAX_RESPONSE_BYTES);

    // 3. Strict mode rejects with RESPONSE_TOO_LARGE
    const strictRes = Object.assign(Readable.from([compressed]), {
        headers: { 'content-encoding': 'gzip' },
    });
    await assert.rejects(
        () => readBoundedResponse(strictRes, null, { maxBytes: 1024, strictSizeLimit: true }),
        (err) => err instanceof SsrfError && err.code === 'RESPONSE_TOO_LARGE',
    );
});

// ============================================================================
// 2. EMAIL DEOBFUSCATION, FILTERING & SOCIAL/PHONE EXTRACTION TESTS
// ============================================================================
test('Emails: deobfuscation handles [at]/(at)/{at}/[dot]/AT DOT and Cloudflare data-cfemail', () => {
    const sample = `
        Contact us at hello [at] velagrid [dot] io or sales (at) velagrid.io.
        UK office: team {at} uk [dot] velagrid (dot) co [dot] uk.
        Media: press AT velagrid DOT com.
        Normal prose: look at our dot com expansion at noon.
    `;
    const extracted = extractEmailsFromText(sample);
    assert.deepEqual(
        extracted.sort(),
        [
            'hello@velagrid.io',
            'press@velagrid.com',
            'sales@velagrid.io',
            'team@uk.velagrid.co.uk',
        ],
    );

    // Verify Cloudflare XOR decoding (key 0x2a XOR "hi@acme.io")
    const key = 0x2a;
    const plain = 'hi@acme.io';
    const cfHex = key.toString(16).padStart(2, '0')
        + [...plain].map((c) => (c.charCodeAt(0) ^ key).toString(16).padStart(2, '0')).join('');
    assert.equal(decodeCfEmail(cfHex), 'hi@acme.io');

    assert.equal(deobfuscateEmailText('look at this dot com'), 'look at this dot com');
});

test('Emails: filters out asset filenames, retina icons, placeholder domains, and tracking hashes', () => {
    const invalid = [
        'icon@2x.png',
        'hero@3x.webp',
        'logo@2x.svg',
        'bundle@1.0.js',
        'font@v2.woff2',
        'user@example.com',
        'name@yourdomain.com',
        'hello@sentry-next.wixpress.com',
        'a1b2c3d4e5f60718293a4b5c6d7e8f90@ingest.sentry.io',
        '123e4567-e89b-12d3-a456-426614174000@tracking.acme.io',
        '.leading@acme.io',
        'two..dots@acme.io',
        'no-tld@localhost',
    ];
    for (const email of invalid) {
        assert.equal(isValidBusinessEmail(email), false, `Expected "${email}" to be filtered out`);
    }

    const valid = [
        'founders@velagrid.io',
        'maria.garcia@acme-corp.co.uk',
        'sales+enterprise@linear.app',
        'dpo@apify.com',
    ];
    for (const email of valid) {
        assert.equal(isValidBusinessEmail(email), true, `Expected "${email}" to be accepted`);
    }
});

test('Phones & Socials: normalizes real phones and canonicalizes B2B social URLs', () => {
    assert.equal(normalizePhone('+1 (415) 555-0199'), '+14155550199');
    assert.equal(normalizePhone('2026-12-08'), null);
    assert.equal(normalizePhone('0000000000'), null);
    assert.equal(normalizePhone('1.2.3'), null);

    assert.deepEqual(
        parseSocialLink('https://linkedin.com/company/apify/?trk=nav', 'https://apify.com'),
        { network: 'linkedin', url: 'https://www.linkedin.com/company/apify' },
    );
    assert.equal(parseSocialLink('https://www.linkedin.com/sharing/share-offsite/?url=x', 'https://apify.com'), null);
    assert.deepEqual(
        parseSocialLink('https://twitter.com/linear/', 'https://linear.app'),
        { network: 'twitter', url: 'https://x.com/linear' },
    );
    assert.equal(parseSocialLink('https://twitter.com/intent/tweet?text=hi', 'https://linear.app'), null);
    assert.deepEqual(
        parseSocialLink('https://github.com/plausible/analytics', 'https://plausible.io'),
        { network: 'github', url: 'https://github.com/plausible' },
    );
    assert.deepEqual(
        parseSocialLink('https://youtube.com/@apify', 'https://apify.com'),
        { network: 'youtube', url: 'https://www.youtube.com/@apify' },
    );
});

// ============================================================================
// 3. DNS AUTH: MX / EMAIL PROVIDER / SPF / DMARC / CLASSIFICATION TESTS
// ============================================================================
test('DNS Auth: detects major B2B email providers and RFC 7505 null MX', () => {
    assert.equal(detectEmailProvider([{ exchange: 'aspmx.l.google.com', priority: 1 }]), 'Google Workspace');
    assert.equal(detectEmailProvider([{ exchange: 'acme-com.mail.protection.outlook.com', priority: 0 }]), 'Microsoft 365');
    assert.equal(detectEmailProvider([{ exchange: 'mail.protonmail.ch', priority: 10 }]), 'Proton Mail');
    assert.equal(detectEmailProvider([{ exchange: 'mx.zoho.eu', priority: 10 }]), 'Zoho Mail');
    assert.equal(detectEmailProvider([{ exchange: 'in1-smtp.messagingengine.com', priority: 10 }]), 'Fastmail');
    assert.equal(detectEmailProvider([{ exchange: 'eu-smtp-inbound-1.mimecast.com', priority: 10 }]), 'Mimecast');
    assert.equal(detectEmailProvider([{ exchange: 'mxa-00123401.gslb.pphosted.com', priority: 10 }]), 'Proofpoint');
    assert.equal(detectEmailProvider([{ exchange: 'route1.mx.cloudflare.net', priority: 15 }]), 'Cloudflare Email Routing');
    assert.equal(detectEmailProvider([{ exchange: 'work-mx.app.hey.com', priority: 10 }]), 'HEY');
    assert.equal(detectEmailProvider([{ exchange: 'mail.custom-corp.de', priority: 10 }]), 'self_hosted_or_custom');
    assert.equal(detectEmailProvider([{ exchange: '.', priority: 0 }]), 'none');
    assert.equal(detectEmailProvider([]), 'none');
});

test('DNS Auth: parses chunked SPF and DMARC TXT records accurately', () => {
    const spf = parseSpfRecords([
        ['google-site-verification=abc123'],
        ['v=spf1 include:_spf.google.com ', 'include:sendgrid.net -all'],
    ]);
    assert.equal(spf.hasSpf, true);
    assert.equal(spf.spfQualifier, '-all');
    assert.deepEqual(spf.spfIncludes, ['_spf.google.com', 'sendgrid.net']);

    const dmarcReject = parseDmarcRecords([
        ['v=DMARC1; p=reject; sp=quarantine; pct=100; rua=mailto:dmarc@acme.io'],
    ]);
    assert.equal(dmarcReject.hasDmarc, true);
    assert.equal(dmarcReject.dmarcPolicy, 'reject');
    assert.equal(dmarcReject.dmarcSubdomainPolicy, 'quarantine');
    assert.equal(dmarcReject.dmarcPct, 100);
    assert.equal(dmarcReject.hasRua, true);

    const dmarcNone = parseDmarcRecords([['v=DMARC1; p=none']]);
    assert.equal(dmarcNone.hasDmarc, true);
    assert.equal(dmarcNone.dmarcPolicy, 'none');
    assert.equal(dmarcNone.hasRua, false);
});

test('DNS Auth: classifies emails (valid_mx, no_mx, disposable, isRole) and caches DNS lookups', async () => {
    assert.equal(isDisposableEmailDomain('mailinator.com'), true);
    assert.equal(isDisposableEmailDomain('sub.guerrillamail.com'), true);
    assert.equal(isDisposableEmailDomain('stripe.com'), false);

    assert.equal(isRoleEmail('sales@acme.io'), true);
    assert.equal(isRoleEmail('support+vip@acme.io'), true);
    assert.equal(isRoleEmail('info@acme.io'), true);
    assert.equal(isRoleEmail('maria.garcia@acme.io'), false);

    const c1 = classifyEmail('sales@acme.io', { hasMx: true, emailProvider: 'Google Workspace' }, 'https://acme.io/contact');
    assert.equal(c1.status, 'valid_mx');
    assert.equal(c1.isRole, true);
    assert.equal(c1.isDisposable, false);

    const c2 = classifyEmail('ceo@dead-domain.io', { hasMx: false, emailProvider: 'none' });
    assert.equal(c2.status, 'no_mx');
    assert.equal(c2.isRole, true);

    const c3 = classifyEmail('alice@mailinator.com', { hasMx: true, emailProvider: 'self_hosted_or_custom' });
    assert.equal(c3.status, 'disposable');
    assert.equal(c3.isDisposable, true);
    assert.equal(c3.isRole, false);

    // Cache deduplication test
    let mxCalls = 0;
    const mockResolver = {
        resolveMx: async () => {
            mxCalls += 1;
            return [{ exchange: 'aspmx.l.google.com', priority: 1 }];
        },
        resolveTxt: async (d) => (d.startsWith('_dmarc.')
            ? [['v=DMARC1; p=reject; rua=mailto:dmarc@acme.io']]
            : [['v=spf1 include:_spf.google.com ~all']]),
    };

    const cache = createDnsCache();
    const [r1, r2] = await Promise.all([
        checkDomainDnsAuth('acme.io', { resolver: mockResolver, cache }),
        checkDomainDnsAuth('www.acme.io', { resolver: mockResolver, cache }),
    ]);
    assert.equal(mxCalls, 1, 'Expected DNS cache to deduplicate concurrent/repeat lookups');
    assert.equal(r1.emailProvider, 'Google Workspace');
    assert.equal(r1.hasSpf, true);
    assert.equal(r1.dmarcPolicy, 'reject');
    assert.deepEqual(r1, r2);
});

// ============================================================================
// 4. TECH STACK DETECTOR TESTS (65+ SIGNATURES)
// ============================================================================
test('Tech Stack: ships 65+ signatures and accurately detects B2B stack without prose false positives', () => {
    assert.ok(TECH_SIGNATURES.length >= 65, `Expected >=65 signatures, got ${TECH_SIGNATURES.length}`);

    const sampleHtml = `
        <!doctype html>
        <html lang="en">
        <head>
            <meta name="generator" content="Webflow" />
            <script src="https://js.hs-scripts.com/12345.js"></script>
            <script src="https://widget.intercom.io/widget/abc"></script>
            <script src="https://www.googletagmanager.com/gtag/js?id=G-ABC123456"></script>
            <script src="https://us.i.posthog.com/static/array.js"></script>
            <script defer data-domain="acme.io" src="https://plausible.io/js/script.js"></script>
            <script src="https://js.stripe.com/v3/"></script>
            <script src="https://cdn.auth0.com/js/auth0/9.19/auth0.min.js"></script>
            <script id="__NEXT_DATA__" type="application/json">{}</script>
        </head>
        <body>Hello world</body>
        </html>
    `;
    const sampleHeaders = {
        'cf-ray': '8a1234567890-MAD',
        'x-vercel-id': 'fra1::abcd1234',
    };

    const detected = detectTechStack({ html: sampleHtml, headers: sampleHeaders });
    const { techStack, techStackByCategory } = mergeTechDetections([detected]);

    for (const expected of [
        'HubSpot',
        'Intercom',
        'Google Analytics 4',
        'PostHog',
        'Plausible',
        'Stripe',
        'Auth0',
        'Next.js',
        'Webflow',
        'Cloudflare',
        'Vercel',
    ]) {
        assert.ok(techStack.includes(expected), `Expected techStack to include "${expected}"`);
    }
    assert.ok(techStackByCategory.payments.includes('Stripe'));
    assert.ok(techStackByCategory.infrastructure.includes('Cloudflare'));

    // Plain marketing copy mentioning tech names should NOT trigger false positives
    const plainProseHtml = '<html><body>We integrate with Stripe, HubSpot, Salesforce, Intercom, PostHog, and Vercel!</body></html>';
    const proseDetected = detectTechStack({ html: plainProseHtml, headers: {} });
    assert.deepEqual(proseDetected, []);
});

// ============================================================================
// 5. HIGH-SIGNAL CONTACT URL SELECTOR & ROBOTS.TXT PARSER TESTS
// ============================================================================
test('Crawler: selects high-signal contact/imprint/about/team/legal pages and ignores blogs/pagination/external', () => {
    const html = `
        <html><body>
            <a href="/blog/2026/05/announcing-v2">Blog Post</a>
            <a href="/blog?page=2">Next Blog Page</a>
            <a href="/news/press-release">News</a>
            <a href="/docs/getting-started">Docs</a>
            <a href="/pricing">Pricing</a>
            <a href="/login">Login</a>
            <a href="/brochure.pdf">PDF</a>
            <a href="https://blog.acme.io/contact">Subdomain Contact</a>
            <a href="https://otherdomain.com/contact">External Contact</a>
            <a href="/contact?utm_source=nav">Contact Us</a>
            <a href="/de/impressum">Impressum</a>
            <a href="/about-us">About Us</a>
            <a href="/team">Our Team</a>
            <a href="/privacy-policy">Privacy Policy</a>
            <a href="/legal/terms">Terms</a>
        </body></html>
    `;
    const $ = cheerio.load(html);
    const selected = selectHighSignalLinks($, 'https://acme.io/', 4);

    assert.equal(selected.length, 4);
    assert.equal(selected[0], 'https://acme.io/contact');
    assert.equal(selected[1], 'https://acme.io/de/impressum');
    assert.equal(selected[2], 'https://acme.io/about-us');
    assert.equal(selected[3], 'https://acme.io/team');

    // Ensure no blog, pagination, pdf, or off-site links were selected
    for (const url of selected) {
        assert.ok(url.startsWith('https://acme.io/'));
        assert.ok(!url.includes('/blog'));
        assert.ok(!url.includes('utm_source'));
    }
});

test('AI Readiness: parseRobotsTxt extracts Sitemap URLs and AI bot directives cleanly', () => {
    const robots = `
        # Example robots.txt
        User-agent: *
        Allow: /

        User-agent: GPTBot
        Disallow: /

        User-agent: ClaudeBot
        Allow: /

        User-agent: PerplexityBot
        Disallow: /private/

        Sitemap: https://acme.io/sitemap.xml
        Sitemap: https://acme.io/sitemap-pages.xml
    `;
    const parsed = parseRobotsTxt(robots);
    assert.deepEqual(parsed.sitemapUrls, [
        'https://acme.io/sitemap.xml',
        'https://acme.io/sitemap-pages.xml',
    ]);
    assert.equal(parsed.aiCrawlers.GPTBot, 'disallowed');
    assert.equal(parsed.aiCrawlers.ClaudeBot, 'allowed');
    assert.equal(parsed.aiCrawlers.PerplexityBot, 'partial');
    assert.deepEqual(parsed.mentionedAiBots, ['GPTBot', 'ClaudeBot', 'PerplexityBot']);
});

// ============================================================================
// 6. PAY-PER-EVENT BILLING & DEDUPLICATION TESTS
// ============================================================================
test('Main Pipeline: deduplicates domains, skips billing on failed/SSRF domains, and obeys eventChargeLimitReached', async () => {
    const parsed = parseActorInput({
        domains: [
            'stripe.com',
            'https://www.stripe.com/',
            'http://127.0.0.1',
            'linear.app',
            'apify.com',
            'plausible.io',
        ],
        maxPagesPerDomain: 99,
        maxConcurrency: 1, // deterministic ordering for limit test
    });
    assert.equal(parsed.maxPagesPerDomain, 8);

    const { items, duplicateCount } = deduplicateInputs(parsed.domains);
    assert.equal(duplicateCount, 1);
    assert.equal(items.length, 5);

    const chargedEvents = [];
    const pushedItems = [];
    let budgetRemaining = 2; // Allow charging at most 2 enriched domains

    const summary = await runEnrichmentPipeline({
        input: parsed,
        isPayPerEvent: true,
        getRemainingChargeable: () => budgetRemaining,
        enrichFn: async (raw) => {
            if (raw.includes('127.0.0.1')) {
                return { input: raw, domain: raw, status: 'failed', errorCode: 'SSRF_BLOCKED_IP', error: 'Blocked' };
            }
            return {
                input: raw,
                domain: raw.replace(/^https?:\/\/(www\.)?/, '').replace(/\/.*$/, ''),
                status: 'enriched',
                pagesCrawledCount: 3,
                emailList: ['hello@example.test'],
                emailProvider: 'Google Workspace',
                techStack: ['Cloudflare'],
            };
        },
        chargeFn: async ({ eventName, count }) => {
            assert.equal(eventName, CHARGE_EVENT_NAME);
            assert.equal(count, 1);
            chargedEvents.push({ eventName, count });
            budgetRemaining -= count;
            return {
                chargedCount: count,
                eventChargeLimitReached: budgetRemaining <= 0,
            };
        },
        pushDataFn: async (item) => {
            pushedItems.push(item);
        },
    });

    // stripe.com (enriched -> charged #1), 127.0.0.1 (failed -> NOT charged!), linear.app (enriched -> charged #2 -> limit reached!)
    // apify.com & plausible.io MUST NOT be processed or charged!
    assert.equal(chargedEvents.length, 2);
    assert.equal(summary.chargedCount, 2);
    assert.equal(summary.enrichedCount, 2);
    assert.equal(summary.failedCount, 1);
    assert.equal(summary.duplicatesRemoved, 1);
    assert.equal(summary.chargeLimitReached, true);
    assert.equal(summary.skippedDueToBudget, 2);
    assert.equal(pushedItems.length, 3);
    assert.equal(pushedItems.filter((i) => i.status === 'enriched').length, 2);
    assert.equal(pushedItems.filter((i) => i.status === 'failed').length, 1);
});

test('SSRF: safeFetch validates EVERY redirect hop against private IPs, protocols, and max 5 hops', async () => {
    const publicDns = async (host) => {
        if (host === 'internal.rebind.test') {
            return [{ address: '10.0.0.42', family: 4 }];
        }
        return [{ address: '93.184.216.34', family: 4 }];
    };

    // 1. Redirect to AWS/GCP cloud metadata IP -> BLOCKED
    await assert.rejects(
        () => safeFetch('https://public-start.test/', {
            dnsLookup: publicDns,
            _requestFn: async () => ({
                status: 302,
                headers: { location: 'http://169.254.169.254/latest/meta-data/' },
                body: '',
                byteLength: 0,
                truncated: false,
                skippedByContentType: false,
            }),
        }),
        (err) => err instanceof SsrfError && err.code === 'SSRF_BLOCKED_IP',
    );

    // 2. Redirect to domain whose DNS resolves to 10.0.0.42 -> BLOCKED
    await assert.rejects(
        () => safeFetch('https://public-start.test/', {
            dnsLookup: publicDns,
            _requestFn: async () => ({
                status: 301,
                headers: { location: 'https://internal.rebind.test/secret' },
                body: '',
                byteLength: 0,
                truncated: false,
                skippedByContentType: false,
            }),
        }),
        (err) => err instanceof SsrfError && err.code === 'SSRF_BLOCKED_IP',
    );

    // 3. Redirect to file:// protocol -> BLOCKED
    await assert.rejects(
        () => safeFetch('https://public-start.test/', {
            dnsLookup: publicDns,
            _requestFn: async () => ({
                status: 302,
                headers: { location: 'file:///etc/passwd' },
                body: '',
                byteLength: 0,
                truncated: false,
                skippedByContentType: false,
            }),
        }),
        (err) => err instanceof SsrfError && err.code === 'INVALID_PROTOCOL',
    );

    // 4. Redirect loop > 5 hops -> BLOCKED
    let hopCount = 0;
    await assert.rejects(
        () => safeFetch('https://loop.test/0', {
            dnsLookup: publicDns,
            maxRedirects: 5,
            _requestFn: async () => {
                hopCount += 1;
                return {
                    status: 302,
                    headers: { location: `https://loop.test/${hopCount}` },
                    body: '',
                    byteLength: 0,
                    truncated: false,
                    skippedByContentType: false,
                };
            },
        }),
        (err) => err instanceof SsrfError && err.code === 'TOO_MANY_REDIRECTS',
    );
    assert.equal(hopCount, 6);
});

test('Crawler: end-to-end crawlDomain extracts contacts without tag fusion, rejects HTML llms.txt fallback, and merges tech/DNS', async () => {
    const pages = {
        'https://velagrid.test/': {
            status: 200,
            headers: { 'content-type': 'text/html; charset=utf-8', 'cf-ray': '12345-MAD' },
            body: `
                <!doctype html>
                <html lang="en">
                <head>
                    <title>VelaGrid Labs — B2B Enrichment</title>
                    <meta name="description" content="Enterprise data enrichment" />
                    <script src="https://js.stripe.com/v3/"></script>
                </head>
                <body>
                    <nav>
                        <a href="/contact">Contact</a>
                        <a href="/blog/post-1">Blog</a>
                    </nav>
                    <div><span>Email</span><span>hello@velagrid.test</span></div>
                    <a href="https://www.linkedin.com/in/founder-name">Founder</a>
                    <a href="https://www.linkedin.com/company/velagrid">LinkedIn</a>
                    <a href="https://github.com/velagrid">GitHub</a>
                </body>
                </html>
            `,
        },
        'https://velagrid.test/contact': {
            status: 200,
            headers: { 'content-type': 'text/html; charset=utf-8' },
            body: `
                <html><body>
                    <a href="mailto:sales@velagrid.test?subject=Demo">Sales</a>
                    <p>Support: maria.garcia [at] velagrid [dot] test</p>
                    <a href="tel:+34 960 123 456">Call us</a>
                    <script src="https://widget.intercom.io/widget/xyz"></script>
                </body></html>
            `,
        },
        // SPA returning HTML 200 for /llms.txt -> must be rejected as hasLlmsTxt: false!
        'https://velagrid.test/llms.txt': {
            status: 200,
            headers: { 'content-type': 'text/html' },
            body: '<!doctype html><html><body>Not found SPA</body></html>',
        },
        'https://velagrid.test/robots.txt': {
            status: 200,
            headers: { 'content-type': 'text/plain' },
            body: 'User-agent: GPTBot\nAllow: /\nSitemap: https://velagrid.test/sitemap.xml\n',
        },
    };

    const result = await crawlDomain('velagrid.test', {
        maxPagesPerDomain: 5,
        dnsCache: createDnsCache(),
        fetchFn: async (url) => {
            const p = pages[url];
            if (!p) {
                return { url, status: 404, headers: {}, body: '', byteLength: 0, truncated: false, redirectCount: 0, skippedByContentType: false };
            }
            return { url, status: p.status, headers: p.headers, body: p.body, byteLength: p.body.length, truncated: false, redirectCount: 0, skippedByContentType: false };
        },
        dnsResolver: {
            resolveMx: async () => [{ exchange: 'aspmx.l.google.com', priority: 1 }],
            resolveTxt: async (d) => (d.startsWith('_dmarc.')
                ? [['v=DMARC1; p=quarantine; rua=mailto:dmarc@velagrid.test']]
                : [['v=spf1 include:_spf.google.com -all']]),
        },
    });

    assert.equal(result.status, 'enriched');
    assert.equal(result.pagesCrawledCount, 2);
    assert.deepEqual(
        result.emailList.sort(),
        ['hello@velagrid.test', 'maria.garcia@velagrid.test', 'sales@velagrid.test'],
    );
    // Adjacent HTML tags did NOT fuse into emailhello@velagrid.test!
    assert.ok(!result.emailList.includes('emailhello@velagrid.test'));
    assert.equal(result.emails.find((e) => e.email === 'maria.garcia@velagrid.test')?.isRole, false);
    assert.equal(result.emails.find((e) => e.email === 'sales@velagrid.test')?.isRole, true);
    assert.equal(result.emails.find((e) => e.email === 'sales@velagrid.test')?.status, 'valid_mx');
    assert.deepEqual(result.phones, ['+34960123456']);
    assert.equal(result.socialLinks.linkedin, 'https://www.linkedin.com/company/velagrid');
    assert.equal(result.socialLinks.github, 'https://github.com/velagrid');
    assert.equal(result.emailProvider, 'Google Workspace');
    assert.equal(result.hasSpf, true);
    assert.equal(result.dmarcPolicy, 'quarantine');
    assert.deepEqual(result.techStack, ['Cloudflare', 'Intercom', 'Stripe']);
    assert.equal(result.hasLlmsTxt, false);
    assert.equal(result.aiReadiness.hasSitemap, true);
    assert.equal(result.aiReadiness.aiCrawlers.GPTBot, 'allowed');
});

// ============================================================================
// 7. SECURITY & BILLING AUDIT REGRESSIONS
// ============================================================================
const within = async (ms, label, fn) => {
    const started = Date.now();
    await fn();
    const elapsed = Date.now() - started;
    assert.ok(elapsed < ms, `${label} took ${elapsed}ms (budget ${ms}ms)`);
};

const htmlResponse = (url, body, extra = {}) => ({
    url, status: 200, headers: { 'content-type': 'text/html' }, body, skippedByContentType: false, ...extra,
});

const enrichedStub = (raw) => ({
    input: raw, domain: raw, status: 'enriched', pagesCrawledCount: 1, emailList: [`info@${raw}`], emailProvider: null, techStack: [],
});

test('ReDoS: hostile slashes, robots.txt and tech-signature inputs finish in linear time', async () => {
    await within(1_000, 'social link slashes', () => {
        parseSocialLink(`https://x.com/${'/'.repeat(300_000)}a`, 'https://a.io');
        const $ = cheerio.load(`<a href="/${'/'.repeat(300_000)}a">Contact</a>`);
        selectHighSignalLinks($, 'https://a.io/', 4);
    });
    await within(1_000, 'robots.txt bare CR and agents × rules', () => {
        parseRobotsTxt(`${'#'.repeat(300_000)}\rx`);
        parseRobotsTxt('user-agent: gptbot\n'.repeat(20_000) + 'allow: /\n'.repeat(20_000));
    });
    for (const unit of ['<script data-domain="a" ', 'googletagmanager.com/gtag/js?']) {
        const body = unit.repeat(Math.floor(MAX_RESPONSE_BYTES / unit.length));
        await within(3_000, `tech html ${unit}`, () => detectTechStack({ html: body }));
        await within(3_000, `tech src ${unit}`, () => detectTechStack({
            html: `<script src="${body.replaceAll('"', '')}"></script>`,
        }));
    }
    // Replaced regex signatures still detect through DOM selectors
    const names = detectTechStack({
        html: '<script defer data-domain="a.io" src="/js/script.js"></script><script id="__NEXT_DATA__">{}</script>',
    }).map((t) => t.name);
    assert.ok(names.includes('Plausible') && names.includes('Next.js'));
});

test('DoS: deeply nested / mis-nested HTML is bounded instead of blocking the event loop', async () => {
    const hostile = '<b>'.repeat(30_000) + '<p>'.repeat(30_000) + '</span>'.repeat(200_000);
    await within(15_000, 'nested HTML', async () => {
        // Either outcome is fine (a deep tree may be rejected), as long as it returns promptly
        await crawlDomain('acme.io', {
            verifyDnsAuth: false,
            checkAiReadiness: false,
            maxPagesPerDomain: 1,
            fetchFn: async (url) => htmlResponse(url, hostile),
        }).catch(() => null);
    });
});

test('SSRF: non-global IPv6 and Azure platform IP are blocked; host:port input is accepted', () => {
    for (const ip of ['5f00::1', '3fff::1', '2001:2::1', '2001:20::1', '::ffff:0:7f00:1', '4000::1', '168.63.129.16']) {
        assert.equal(isBlockedIp(ip), true, ip);
    }
    assert.equal(normalizeTargetDomain('stripe.com:443/pricing').domain, 'stripe.com');
    assert.equal(normalizeTargetDomain('stripe.com:8443').startUrl, 'https://stripe.com:8443/');
    assert.equal(normalizeTargetDomain('www.com').domain, 'www.com');
    assert.equal(normalizeTargetDomain('münchen.de').domain, 'xn--mnchen-3ya.de');
    assert.throws(() => normalizeTargetDomain('javascript:1'), SsrfError);
    assert.throws(() => normalizeTargetDomain('localhost:80'), SsrfError);
});

test('SSRF: pinned requests keep the real SNI/Host, and redirect bodies never hold the socket open', async (t) => {
    const calls = [];
    let destroyed = 0;
    t.mock.method(https, 'request', (opts, onResponse) => {
        calls.push(opts);
        const req = new EventEmitter();
        req.destroy = () => { destroyed += 1; };
        req.end = () => {
            // A redirect whose body never ends
            const res = Object.assign(new Readable({ read() {} }), {
                statusCode: calls.length === 1 ? 302 : 204,
                headers: calls.length === 1 ? { location: '/next' } : {},
            });
            res.once('close', () => { destroyed += 1; });
            onResponse(res);
        };
        return req;
    });

    await safeFetch('https://pinned.example.org./', {
        method: 'HEAD',
        dnsLookup: async () => [{ address: '93.184.216.34', family: 4 }],
    });
    await new Promise((resolve) => { setImmediate(resolve); });

    assert.equal(calls.length, 2);
    assert.equal(calls[0].servername, 'pinned.example.org');
    assert.equal(calls[0].hostname, 'pinned.example.org');
    assert.equal(calls[0].agent, false);
    calls[0].lookup('pinned.example.org', {}, (err, address) => assert.equal(address, '93.184.216.34'));
    assert.equal(destroyed, 4, 'both req and res must be destroyed on each hop');
});

test('Billing: never charges more than the budget with maxConcurrency > 1 (real SDK-style atomic charge)', async () => {
    let remaining = 3;
    let charges = 0;
    const pushed = [];
    const summary = await runEnrichmentPipeline({
        input: parseActorInput({ domains: Array.from({ length: 30 }, (_, i) => `d${i}.io`), maxConcurrency: 20 }),
        isPayPerEvent: true,
        getRemainingChargeable: () => remaining,
        enrichFn: async (raw) => {
            await new Promise((resolve) => { setTimeout(resolve, Math.random() * 5); });
            return enrichedStub(raw);
        },
        // Like ChargingManager.charge: counter updates synchronously, API call resolves later
        chargeFn: async () => {
            charges += 1;
            remaining -= 1;
            await new Promise((resolve) => { setTimeout(resolve, 5); });
            return { chargedCount: 1, eventChargeLimitReached: remaining <= 0 };
        },
        pushDataFn: async (item) => { pushed.push(item); },
    });
    assert.equal(charges, 3);
    assert.equal(pushed.length, 3);
    assert.equal(summary.chargeLimitReached, true);
});

test('Billing: a restarted run does not re-charge domains recorded in persisted state', async () => {
    const state = { done: {} };
    let charges = 0;
    const run = (domains) => runEnrichmentPipeline({
        input: parseActorInput({ domains }),
        state,
        enrichFn: async (raw) => enrichedStub(raw),
        chargeFn: async () => { charges += 1; return { chargedCount: 1, eventChargeLimitReached: false }; },
        pushDataFn: async () => {},
    });
    await run(['a.io', 'b.io']);
    await run(['https://www.a.io/', 'b.io', 'c.io']);
    assert.equal(charges, 3);
});

test('Billing: a platform error lets in-flight domains be delivered, then fails the run', async () => {
    const pushed = [];
    let failed = false;
    await assert.rejects(() => runEnrichmentPipeline({
        input: parseActorInput({ domains: ['bad.io', 'slow.io', 'never.io'], maxConcurrency: 2 }),
        enrichFn: async (raw) => {
            if (raw === 'slow.io') await new Promise((resolve) => { setTimeout(resolve, 20); });
            return enrichedStub(raw);
        },
        chargeFn: async () => {
            if (!failed) {
                failed = true;
                throw new Error('charge API down');
            }
            return { chargedCount: 1, eventChargeLimitReached: false };
        },
        pushDataFn: async (item) => { pushed.push(item.domain); },
    }), /charge API down/);
    // bad.io may have been billed before the charge call failed, so it is still delivered
    assert.deepEqual(pushed, ['bad.io', 'slow.io']);
});

test('Billing: a transient pushData failure is retried so a billed domain is not lost', async () => {
    const pushed = [];
    let calls = 0;
    const summary = await runEnrichmentPipeline({
        input: parseActorInput({ domains: ['a.io'] }),
        isPayPerEvent: true,
        getRemainingChargeable: () => 10,
        enrichFn: async (raw) => enrichedStub(raw),
        chargeFn: async () => ({ chargedCount: 1, eventChargeLimitReached: false }),
        pushDataFn: async (item) => {
            calls += 1;
            if (calls === 1) throw new Error('timeout of 30000ms exceeded');
            pushed.push(item.domain);
        },
    });
    assert.equal(calls, 2);
    assert.deepEqual(pushed, ['a.io']);
    assert.equal(summary.chargedCount, 1);
});

test('Billing: empty and non-2xx homepages are failures, never billable', async () => {
    for (const [status, body] of [[200, '   '], [204, ''], [300, '<html>x</html>'], [302, '']]) {
        const result = await crawlDomain('acme.io', {
            verifyDnsAuth: false,
            checkAiReadiness: false,
            fetchFn: async (url) => htmlResponse(url, body, { status }),
        });
        assert.equal(result.status, 'failed', `HTTP ${status}`);
    }
});

test('DNS Auth: failed lookups report unknown (null), authoritative NXDOMAIN/NODATA reports missing', async () => {
    const failing = (code) => async () => { throw Object.assign(new Error(code), { code }); };
    const unknown = await checkDomainDnsAuth('acme.io', {
        resolver: { resolveMx: failing('ESERVFAIL'), resolveTxt: () => new Promise(() => {}) },
        timeoutMs: 20,
    });
    assert.deepEqual(
        [unknown.hasMx, unknown.emailProvider, unknown.hasSpf, unknown.hasDmarc],
        [null, null, null, null],
    );
    assert.equal(classifyEmail('a@acme.io', unknown).status, 'unchecked');

    const missing = await checkDomainDnsAuth('acme.io', {
        resolver: { resolveMx: failing('ENODATA'), resolveTxt: failing('ENOTFOUND') },
    });
    assert.deepEqual(
        [missing.hasMx, missing.emailProvider, missing.hasSpf, missing.hasDmarc],
        [false, 'none', false, false],
    );
});

test('Extraction: bounded email output, no truncated non-ASCII addresses, body-less HTML still parsed', async () => {
    assert.deepEqual(extractEmailsFromText('jürgen@acme.de'), []);
    assert.deepEqual(extractEmailsFromText('邮箱hello@acme.cn'), ['hello@acme.cn']);

    const body = `<div>${Array.from({ length: 500 }, (_, i) => `<p>user${i}@acme.io</p>`).join('')}</div>`;
    const result = await crawlDomain('acme.io', {
        verifyDnsAuth: false,
        checkAiReadiness: false,
        maxPagesPerDomain: 1,
        fetchFn: async (url) => htmlResponse(url, body),
    });
    assert.equal(result.status, 'enriched');
    assert.equal(result.emailList.length, 100);
});


// ============================================================================
// 8. T-013: DELIVERABILITY (BIMI / MTA-STS / DKIM), BUYING INTENT, ATS, domainsText
// ============================================================================
const dnsErr = (code) => Object.assign(new Error(code), { code });

/** Build a resolver from a name -> records map; unknown names are NXDOMAIN. */
const mapResolver = ({ txt = {}, cname = {}, mx = [{ exchange: 'aspmx.l.google.com', priority: 1 }] } = {}) => ({
    resolveMx: async () => mx,
    resolveTxt: async (name) => {
        const v = txt[name];
        if (v instanceof Error) throw v;
        if (typeof v === 'function') return v();
        if (v === undefined) throw dnsErr('ENOTFOUND');
        return v;
    },
    resolveCname: async (name) => {
        const v = cname[name];
        if (v instanceof Error) throw v;
        if (v === undefined) throw dnsErr('ENODATA');
        return v;
    },
});

test('Deliverability: parses BIMI (logo + VMC), MTA-STS and DKIM key records strictly', () => {
    const bimi = parseBimiRecords([['v=BIMI1; l=https://acme.io/logo.svg; a=https://acme.io/vmc.pem']]);
    assert.deepEqual(bimi, {
        hasBimi: true,
        bimiRecord: 'v=BIMI1; l=https://acme.io/logo.svg; a=https://acme.io/vmc.pem',
        bimiLogoUrl: 'https://acme.io/logo.svg',
        bimiHasVmc: true,
        bimiVmcUrl: 'https://acme.io/vmc.pem',
    });
    // Logo only (no authority evidence); non-https and junk URLs are never reported
    const noVmc = parseBimiRecords(['v=bimi1; l=https://acme.io/l.svg; a=']);
    assert.equal(noVmc.hasBimi, true);
    assert.equal(noVmc.bimiHasVmc, false);
    assert.equal(parseBimiRecords(['v=BIMI1; l=http://acme.io/l.svg; a=javascript:alert(1)']).bimiLogoUrl, null);
    assert.equal(parseBimiRecords(['v=BIMI1; l=javascript:alert(1)']).bimiLogoUrl, null);
    assert.equal(parseBimiRecords(['v=spf1 -all']).hasBimi, false);
    assert.equal(parseBimiRecords([]).hasBimi, false);

    assert.deepEqual(parseMtaStsRecords([['v=STSv1; id=20240101T000000']]), {
        hasMtaSts: true, mtaStsId: '20240101T000000', mtaStsRecord: 'v=STSv1; id=20240101T000000',
    });
    assert.equal(parseMtaStsRecords(['v=STSv1; id=bad id!']).mtaStsId, null);
    assert.equal(parseMtaStsRecords(['v=DMARC1; p=none']).hasMtaSts, false);

    assert.equal(hasDkimKeyRecord([['v=DKIM1; k=rsa; p=MIGfMA0GCSq', 'GSIb3DQEB']]), true);
    assert.equal(hasDkimKeyRecord(['k=rsa; p=ABCDEF']), true);
    assert.equal(hasDkimKeyRecord(['v=DKIM1; p=']), false, 'revoked key');
    assert.equal(hasDkimKeyRecord(['v=spf1 include:_spf.google.com -all']), false);
    assert.equal(hasDkimKeyRecord([]), false);
});

test('Deliverability: live BIMI, MTA-STS and DKIM selectors are found (TXT and CNAME) and reported', async () => {
    const queried = [];
    const base = mapResolver({
        txt: {
            'acme.io': [['v=spf1 include:_spf.google.com -all']],
            '_dmarc.acme.io': [['v=DMARC1; p=reject; rua=mailto:d@acme.io']],
            'default._bimi.acme.io': [['v=BIMI1; l=https://acme.io/logo.svg; a=https://acme.io/vmc.pem']],
            '_mta-sts.acme.io': [['v=STSv1; id=abc123']],
            'google._domainkey.acme.io': [['v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4']],
            'k1._domainkey.acme.io': [['k=rsa; p=ZZZ']],
        },
        cname: {
            'selector1._domainkey.acme.io': ['selector1-acme-io._domainkey.acme.onmicrosoft.com'],
        },
    });
    const resolver = {
        ...base,
        resolveTxt: async (n) => { queried.push(n); return base.resolveTxt(n); },
    };
    const res = await checkDomainDnsAuth('www.acme.io', { resolver });

    // Backward-compatible fields are untouched
    assert.equal(res.hasSpf, true);
    assert.equal(res.spfQualifier, '-all');
    assert.equal(res.dmarcPolicy, 'reject');
    assert.equal(res.hasMx, true);
    assert.equal(res.emailProvider, 'Google Workspace');

    assert.equal(res.hasBimi, true);
    assert.equal(res.bimiLogoUrl, 'https://acme.io/logo.svg');
    assert.equal(res.bimiHasVmc, true);
    assert.equal(res.hasMtaSts, true);
    assert.equal(res.mtaStsId, 'abc123');
    assert.equal(res.hasDkim, true);
    assert.deepEqual(res.dkimSelectorsFound, ['google', 'selector1', 'k1']);

    assert.ok(queried.includes('default._bimi.acme.io'));
    assert.ok(queried.includes('_mta-sts.acme.io'));
    for (const sel of ['google', 'selector1', 'selector2', 's1', 'hs1', 'k1']) {
        assert.ok(queried.includes(`${sel}._domainkey.acme.io`), `queried ${sel}`);
    }
    assert.deepEqual([...COMMON_DKIM_SELECTORS], ['google', 'selector1', 'selector2', 's1', 'hs1', 'k1']);
});

test('Deliverability: NXDOMAIN / NODATA reports missing (false), not unknown', async () => {
    const res = await checkDomainDnsAuth('acme.io', { resolver: mapResolver({ txt: {} }) });
    assert.equal(res.hasBimi, false);
    assert.equal(res.bimiHasVmc, false);
    assert.equal(res.hasMtaSts, false);
    assert.equal(res.hasDkim, false);
    assert.deepEqual(res.dkimSelectorsFound, []);
    assert.equal(res.hasSpf, false);
});

test('Deliverability: timeouts and SERVFAIL are null-on-error and never fail the domain', async () => {
    const hang = () => new Promise(() => {});
    const dkimNames = COMMON_DKIM_SELECTORS.map((sel) => `${sel}._domainkey.acme.io`);

    // Everything extra errors (mixed timeout + SERVFAIL); core records still resolve
    const txt = {
        'acme.io': [['v=spf1 -all']],
        '_dmarc.acme.io': [['v=DMARC1; p=none']],
        'default._bimi.acme.io': hang,
        '_mta-sts.acme.io': dnsErr('ESERVFAIL'),
    };
    dkimNames.forEach((n, i) => { txt[n] = i % 2 ? hang : dnsErr('ESERVFAIL'); });
    const cname = Object.fromEntries(dkimNames.map((n) => [n, dnsErr('ESERVFAIL')]));

    const started = Date.now();
    const res = await checkDomainDnsAuth('acme.io', { resolver: mapResolver({ txt, cname }), timeoutMs: 30 });
    assert.ok(Date.now() - started < 1_500, 'strict per-query timeouts bound the total time');

    assert.equal(res.hasBimi, null);
    assert.equal(res.bimiHasVmc, null);
    assert.equal(res.bimiLogoUrl, null);
    assert.equal(res.hasMtaSts, null);
    assert.equal(res.hasDkim, null, 'all DKIM queries errored -> unknown');
    assert.deepEqual(res.dkimSelectorsFound, []);
    // The domain itself is not failed: core fields intact
    assert.equal(res.hasMx, true);
    assert.equal(res.hasSpf, true);
    assert.equal(res.dmarcPolicy, 'none');

    // A resolver that throws synchronously / without resolveCname is also tolerated
    const sync = await checkDomainDnsAuth('acme.io', {
        resolver: {
            resolveMx: async () => [],
            resolveTxt: () => { throw new Error('boom'); },
        },
    });
    assert.equal(sync.hasDkim, null);
    assert.equal(sync.hasBimi, null);
    assert.equal(sync.hasMtaSts, null);
});

test('Deliverability: hasDkim is false on mixed missing/errored, true when any selector is found', async () => {
    const dkimNames = COMMON_DKIM_SELECTORS.map((sel) => `${sel}._domainkey.acme.io`);
    const mixed = Object.fromEntries(dkimNames.map((n, i) => [n, i === 0 ? dnsErr('ESERVFAIL') : dnsErr('ENOTFOUND')]));
    const none = await checkDomainDnsAuth('acme.io', {
        resolver: mapResolver({ txt: mixed, cname: { [dkimNames[0]]: dnsErr('ESERVFAIL') } }),
    });
    assert.equal(none.hasDkim, false);

    const found = await checkDomainDnsAuth('acme.io', {
        resolver: mapResolver({
            txt: { ...Object.fromEntries(dkimNames.map((n) => [n, dnsErr('ESERVFAIL')])), 's1._domainkey.acme.io': [['v=DKIM1; p=KEY']] },
            cname: Object.fromEntries(dkimNames.map((n) => [n, dnsErr('ESERVFAIL')])),
        }),
    });
    assert.equal(found.hasDkim, true);
    assert.deepEqual(found.dkimSelectorsFound, ['s1']);
});

test('Deliverability: extra DNS queries use bounded concurrency and are cached per domain', async () => {
    let inFlight = 0;
    let maxInFlight = 0;
    let calls = 0;
    const slow = async () => {
        calls += 1;
        inFlight += 1;
        maxInFlight = Math.max(maxInFlight, inFlight);
        await new Promise((r) => setTimeout(r, 5));
        inFlight -= 1;
        throw dnsErr('ENOTFOUND');
    };
    const resolver = { resolveMx: async () => [], resolveTxt: slow, resolveCname: slow };
    const cache = createDnsCache();
    await checkDomainDnsAuth('acme.io', { resolver, cache });
    // 2 core TXT + at most 6 deliverability probes in flight (plus null MX): never one-per-selector fan-out
    assert.ok(maxInFlight <= 8, `max in flight ${maxInFlight}`);
    const callsAfterFirst = calls;
    assert.ok(callsAfterFirst >= 2 + 2 + COMMON_DKIM_SELECTORS.length);
    await checkDomainDnsAuth('acme.io', { resolver, cache });
    assert.equal(calls, callsAfterFirst, 'second lookup served from cache');
});

const ATS_SAMPLES = {
    Greenhouse: [
        '<a href="https://boards.greenhouse.io/acme">Jobs</a>',
        '<iframe src="https://job-boards.greenhouse.io/embed/job_board?for=acme"></iframe>',
        '<script>window.grnhse_app = {};</script>',
    ],
    Lever: [
        '<a href="https://jobs.lever.co/acme">Open roles</a>',
        '<script src="https://api.lever.co/v0/postings/acme"></script>',
    ],
    Ashby: [
        '<a href="https://jobs.ashbyhq.com/acme">Careers</a>',
        '<script>window.ashby_embed = true;</script>',
    ],
    Workable: [
        '<a href="https://apply.workable.com/acme/">Careers</a>',
        '<a href="https://acme.workable.com/j/ABC123DEF4">Engineer</a>',
    ],
    BambooHR: [
        '<a href="https://acme.bamboohr.com/careers">Careers</a>',
        '<a href="https://acme.bamboohr.com/jobs/view.php?id=7">Role</a>',
    ],
};

test('ATS: detects Greenhouse, Lever, Ashby, Workable and BambooHR from links, scripts and embeds', () => {
    for (const [platform, samples] of Object.entries(ATS_SAMPLES)) {
        for (const body of samples) {
            const html = `<html><body>${body}</body></html>`;
            assert.deepEqual(detectAtsPlatforms({ html }), [platform], `${platform}: ${body}`);
            const tech = mergeTechDetections([detectTechStack({ html })]);
            assert.ok(tech.techStack.includes(platform));
            assert.deepEqual(tech.techStackByCategory.hiring_ats, [platform]);
        }
    }
    const multi = `<a href="https://jobs.lever.co/a">x</a><a href="https://boards.greenhouse.io/a">y</a>`;
    assert.deepEqual(detectAtsPlatforms({ html: multi }), ['Greenhouse', 'Lever']);
});

test('ATS: prose mentions and look-alike hosts are not detected', () => {
    const prose = '<p>We hire via boards.greenhouse.io, jobs.lever.co, jobs.ashbyhq.com, apply.workable.com and bamboohr.com/careers</p>';
    assert.deepEqual(detectAtsPlatforms({ html: prose }), []);
    const lookalike = '<a href="https://boards.greenhouse.io.evil.example/x">x</a><a href="https://notlever.co/a">y</a>'
        + '<a href="https://evil.example/bamboohr.com/other">z</a>';
    assert.deepEqual(detectAtsPlatforms({ html: lookalike }), []);
});

test('Buying intent: extracts same-site /pricing /careers /jobs /security /trust and rejects cross-site links', () => {
    const html = `<html><body>
        <a href="/pricing">Pricing</a>
        <a href="https://www.acme.io/en/careers?utm_source=x#top">Careers</a>
        <a href="/company/jobs/">Jobs</a>
        <a href="/security">Security</a>
        <a href="/trust-center">Trust</a>
        <a href="https://evil.example/pricing">Fake pricing</a>
        <a href="https://docs.acme.io/security">Docs sub-domain</a>
        <a href="http://user:pw@acme.io/jobs">Credentialed</a>
        <a href="javascript:alert(1)">x</a>
        <a href="/blog/pricing">Blog</a>
    </body></html>`;
    const $ = cheerio.load(html);
    const links = extractIntentLinks($, 'https://acme.io/');
    assert.deepEqual(links, {
        pricing: 'https://acme.io/pricing',
        careers: 'https://www.acme.io/en/careers',
        jobs: 'https://acme.io/company/jobs',
        security: 'https://acme.io/security',
        trust: 'https://acme.io/trust-center',
    });

    const onlyForeign = cheerio.load(`<a href="https://evil.example/pricing">p</a><a href="//evil.example/careers">c</a>
        <a href="https://169.254.169.254/jobs">m</a><a href="https://acme.io.evil.example/trust">t</a>`);
    assert.deepEqual(extractIntentLinks(onlyForeign, 'https://acme.io/'), {
        pricing: null, careers: null, jobs: null, security: null, trust: null,
    });

    // A blocked/private page host never yields intent links, even for its own paths
    const internal = cheerio.load('<a href="/pricing">p</a>');
    assert.equal(extractIntentLinks(internal, 'http://localhost/').pricing, null);
    assert.equal(extractIntentLinks(internal, 'http://10.0.0.5/').pricing, null);
    assert.equal(extractIntentLinks(internal, 'not a url').pricing, null);
});

test('Buying intent: crawlDomain surfaces intent pages, ATS and hiring flags without cross-site requests', async () => {
    const requested = [];
    const home = `<!doctype html><html><head><title>Acme</title></head><body>
        <a href="/pricing">Pricing</a>
        <a href="/careers">Careers</a>
        <a href="https://evil.example/jobs">Evil jobs</a>
        <a href="https://boards.greenhouse.io/acme">Open roles</a>
        <a href="/security">Security</a>
        <a href="mailto:hello@acme.io">hello@acme.io</a>
    </body></html>`;
    const fetchFn = async (url) => {
        requested.push(url);
        if (url === 'https://acme.io/') return htmlResponse(url, home);
        if (url === 'https://acme.io/careers') {
            return htmlResponse(url, '<html><body><a href="https://jobs.lever.co/acme">Roles</a></body></html>');
        }
        return { url, status: 404, headers: {}, body: '', skippedByContentType: false };
    };

    for (const detectTechStackFlag of [true, false]) {
        requested.length = 0;
        const result = await crawlDomain('acme.io', {
            verifyDnsAuth: false, checkAiReadiness: false, detectTechStack: detectTechStackFlag, maxPagesPerDomain: 4, fetchFn,
        });
        assert.equal(result.status, 'enriched');
        assert.equal(result.pricingUrl, 'https://acme.io/pricing');
        assert.equal(result.careersUrl, 'https://acme.io/careers');
        assert.equal(result.jobsUrl, null);
        assert.equal(result.securityTrustUrl, 'https://acme.io/security');
        assert.equal(result.intentPages.pricing, 'https://acme.io/pricing');
        assert.equal(result.hasPricingPage, true);
        assert.equal(result.isHiring, true);
        assert.equal(result.hasTrustCenter, true);
        assert.deepEqual(result.atsPlatforms, ['Greenhouse', 'Lever']);
        assert.equal(result.techStack.includes('Greenhouse'), detectTechStackFlag);
        assert.ok(requested.every((u) => new URL(u).origin === 'https://acme.io'), `same-origin only: ${requested}`);
    }

    // No signals: all flags off, summary fields still present
    const bare = await crawlDomain('bare.io', {
        verifyDnsAuth: false, checkAiReadiness: false, maxPagesPerDomain: 1,
        fetchFn: async (url) => htmlResponse(url, '<html><body>Hello</body></html>'),
    });
    assert.deepEqual(
        [bare.hasPricingPage, bare.isHiring, bare.hasTrustCenter, bare.pricingUrl, bare.careersUrl, bare.securityTrustUrl],
        [false, false, false, null, null, null],
    );
    assert.deepEqual(bare.atsPlatforms, []);
});

test('Deliverability: crawlDomain exposes top-level DKIM / BIMI / MTA-STS summary and failed rows carry null fields', async () => {
    const result = await crawlDomain('acme.io', {
        checkAiReadiness: false,
        maxPagesPerDomain: 1,
        fetchFn: async (url) => htmlResponse(url, '<html><body>hi</body></html>'),
        dnsResolver: mapResolver({
            txt: {
                'default._bimi.acme.io': [['v=BIMI1; l=https://acme.io/l.svg']],
                '_mta-sts.acme.io': [['v=STSv1; id=1']],
                's1._domainkey.acme.io': [['v=DKIM1; p=K']],
            },
        }),
    });
    assert.equal(result.hasBimi, true);
    assert.equal(result.hasMtaSts, true);
    assert.equal(result.hasDkim, true);
    assert.deepEqual(result.dkimSelectorsFound, ['s1']);
    assert.equal(result.dnsAuth.bimiLogoUrl, 'https://acme.io/l.svg');

    const off = await crawlDomain('acme.io', {
        verifyDnsAuth: false,
        checkAiReadiness: false,
        maxPagesPerDomain: 1,
        fetchFn: async (url) => htmlResponse(url, '<html><body>hi</body></html>'),
    });
    assert.deepEqual([off.hasDkim, off.hasBimi, off.hasMtaSts, off.dkimSelectorsFound], [null, null, null, []]);

    const failed = await crawlDomain('http://127.0.0.1', {});
    assert.equal(failed.status, 'failed');
    assert.deepEqual(
        [failed.hasDkim, failed.hasBimi, failed.hasMtaSts, failed.isHiring, failed.hasPricingPage, failed.atsPlatforms],
        [null, null, null, false, false, []],
    );
    assert.deepEqual(Object.keys(failed).sort(), Object.keys(buildFailureRecord({ input: 'x', domain: 'x', errorCode: 'E', error: 'e' })).sort());
});

test('domainsText: parses newline / CSV / semicolon / whitespace / mixed URLs, dedupes case-insensitively in order', () => {
    const text = `Stripe.com
        linear.app, https://www.Apify.com/about ; plausible.io\tSTRIPE.COM
        "https://linear.app/pricing",  (notion.so)  apify.com.
        <vercel.com>`;
    const parsed = parseDomainsText(text);
    assert.deepEqual(parsed.domains, [
        'Stripe.com', 'linear.app', 'https://www.Apify.com/about', 'plausible.io', 'notion.so', 'vercel.com',
    ]);
    assert.equal(parsed.duplicatesRemoved, 3);
    assert.equal(parsed.rejectedCount, 0);
    assert.equal(parsed.truncated, false);

    for (const empty of [undefined, null, '', '   \n , ;', 42, {}]) {
        assert.deepEqual(parseDomainsText(empty).domains, []);
    }
});

test('domainsText: merges with domains[] without duplicates; domains-only and text-only runs work', () => {
    const domainsOnly = parseActorInput({ domains: [' stripe.com ', 'linear.app'] });
    assert.deepEqual(domainsOnly.domains, ['stripe.com', 'linear.app']);
    assert.equal(domainsOnly.domainsText.accepted, 0);

    const textOnly = parseActorInput({ domainsText: 'stripe.com\nlinear.app,apify.com' });
    assert.deepEqual(textOnly.domains, ['stripe.com', 'linear.app', 'apify.com']);
    assert.equal(textOnly.domainsText.accepted, 3);

    const combined = parseActorInput({
        domains: ['stripe.com', 'https://www.linear.app/'],
        domainsText: 'LINEAR.app; apify.com\nStripe.com',
        maxConcurrency: 3,
    });
    assert.deepEqual(combined.domains, ['stripe.com', 'https://www.linear.app/', 'LINEAR.app', 'apify.com', 'Stripe.com']);
    assert.equal(combined.maxConcurrency, 3);
    const { items, duplicateCount } = deduplicateInputs(combined.domains);
    assert.deepEqual(items, ['stripe.com', 'https://www.linear.app/', 'apify.com']);
    assert.equal(duplicateCount, 2);

    // Non-string domainsText is ignored and does not break the run
    assert.deepEqual(parseActorInput({ domains: ['a.io'], domainsText: ['b.io'] }).domains, ['a.io']);
});

test('domainsText: rejects private / loopback / link-local / metadata / invalid entries cleanly', () => {
    const hostile = [
        'localhost', '127.0.0.1', 'http://127.0.0.1:8080/admin', '10.0.0.1', '192.168.1.1', '172.16.5.4',
        '169.254.169.254', 'http://169.254.169.254/latest/meta-data', '100.64.0.1', '0.0.0.0',
        '[::1]', 'http://[fd00::1]/', 'metadata.google.internal', 'service.internal', 'printer.local',
        'file:///etc/passwd', 'ftp://example.org', 'javascript:alert(1)', 'http://user:pw@evil.example/',
        'nodots', 'a..b', '-bad-.com',
    ];
    const good = 'good.example, ok.io';
    const parsed = parseDomainsText(`${hostile.join('\n')}\n${good}`);
    assert.deepEqual(parsed.domains, ['good.example', 'ok.io']);
    assert.ok(parsed.rejectedCount >= hostile.length - 2, `rejected ${parsed.rejectedCount}`);
    assert.ok(parsed.rejected.length <= 50, 'reported rejections are bounded');
    assert.ok(parsed.rejected.every((r) => typeof r.reason === 'string' && r.entry.length <= 120));
    assert.ok(!parsed.domains.some((d) => /127|169|localhost|internal|local$/.test(d)));
});

test('domainsText: oversized input is bounded and hostile tokens finish in linear time', async () => {
    // Oversized text is truncated at the character cap
    const huge = `${'a'.repeat(100)}.io\n`.repeat(Math.ceil((MAX_DOMAINS_TEXT_CHARS + 10_000) / 104));
    const truncated = parseDomainsText(huge);
    assert.equal(truncated.truncated, true);
    assert.ok(truncated.domains.length <= 1, 'identical entries dedupe');

    // More distinct entries than the cap: bounded, flagged truncated
    const many = Array.from({ length: MAX_DOMAINS_TEXT_DOMAINS + 500 }, (_, i) => `h${i}.io`).join(',');
    const manyParsed = parseDomainsText(many.slice(0, MAX_DOMAINS_TEXT_CHARS));
    assert.ok(manyParsed.domains.length <= MAX_DOMAINS_TEXT_DOMAINS);
    assert.equal(manyParsed.truncated, true);

    // A single enormous token is rejected; hostile punctuation runs stay linear
    await within(1_000, 'domainsText hostile tokens', () => {
        const giant = parseDomainsText(`${'.'.repeat(400_000)}a ${'('.repeat(400_000)}`);
        assert.deepEqual(giant.domains, []);
        assert.ok(giant.rejectedCount >= 1);
        parseDomainsText(`${'a.'.repeat(200_000)}`);
        parseDomainsText(`${'"'.repeat(1_500)}x.io${')'.repeat(1_500)}`);
        parseDomainsText(' ,;\n'.repeat(120_000));
    });
});

test('Billing: domainsText runs charge only enriched domains; rejected/invalid/failed entries are $0', async () => {
    const parsed = parseActorInput({
        domains: ['stripe.com', 'no-such-host.invalid'],
        domainsText: 'linear.app; localhost\n169.254.169.254, https://www.stripe.com/\nboom.io',
        maxConcurrency: 1,
    });
    assert.equal(parsed.domainsText.rejectedCount, 2);

    const enrichedCalls = [];
    const charges = [];
    const pushed = [];
    const summary = await runEnrichmentPipeline({
        input: parsed,
        isPayPerEvent: true,
        getRemainingChargeable: () => 100,
        enrichFn: async (raw) => {
            enrichedCalls.push(raw);
            if (raw.includes('invalid')) return { input: raw, domain: raw, status: 'failed', errorCode: 'DNS_ERROR', error: 'nx' };
            if (raw === 'boom.io') throw new Error('unexpected');
            return enrichedStub(raw);
        },
        chargeFn: async ({ eventName, count }) => {
            assert.equal(eventName, 'domain-enriched');
            charges.push(count);
            return { chargedCount: count, eventChargeLimitReached: false };
        },
        pushDataFn: async (item) => { pushed.push(item); },
    });

    assert.deepEqual(enrichedCalls, ['stripe.com', 'no-such-host.invalid', 'linear.app', 'boom.io']);
    assert.equal(charges.length, 2);
    assert.equal(summary.chargedCount, 2);
    assert.equal(summary.enrichedCount, 2);
    assert.equal(summary.failedCount, 2);
    assert.equal(summary.duplicatesRemoved, 1);
    assert.equal(summary.domainsText.rejectedCount, 2);
    assert.equal(summary.domainsText.accepted, 3);
    assert.equal(pushed.filter((p) => p.status === 'failed').length, 2);
    const unexpected = pushed.find((p) => p.errorCode === 'UNEXPECTED_ERROR');
    assert.equal(unexpected.hasDkim, null);
    assert.deepEqual(unexpected.atsPlatforms, []);
    assert.equal(CHARGE_EVENT_NAME, 'domain-enriched');
});

test('ReDoS: hostile ATS / intent-link inputs finish in linear time', async () => {
    await within(1_500, 'ATS and intent hostile hrefs', () => {
        const evil = `https://${'a.'.repeat(1_000)}bamboohr.com/`;
        const slashes = `https://acme.io/${'/'.repeat(100_000)}pricing`;
        const html = `<a href="${evil}x">1</a><a href="${slashes}">2</a><a href="//${'-'.repeat(2_000)}workable.com/j">3</a>`
            + Array.from({ length: 6_000 }, (_, i) => `<a href="/p${i}">${i}</a>`).join('');
        detectAtsPlatforms({ html });
        extractIntentLinks(cheerio.load(html), 'https://acme.io/');
    });
});
