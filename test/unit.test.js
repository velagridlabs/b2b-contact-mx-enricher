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
} from '../src/dns_auth.js';

import {
    TECH_SIGNATURES,
    detectTechStack,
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
} from '../src/crawler.js';

import {
    CHARGE_EVENT_NAME,
    parseActorInput,
    deduplicateInputs,
    runEnrichmentPipeline,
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
    input: raw, domain: raw, status: 'enriched', pagesCrawledCount: 1, emailList: [], emailProvider: null, techStack: [],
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
    assert.deepEqual(pushed, ['slow.io']);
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
