import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import * as cheerio from 'cheerio';
import { log } from 'apify';

import {
    CHARGE_EVENT_NAME, DEFAULT_MAX_CONCURRENCY, STATE_KEY, SUMMARY_KEY, executeRun, parseActorInput, runEnrichmentPipeline,
} from '../src/main.js';
import {
    crawlDomain, extractEmailsFromText, extractPhones, normalizePhone, dedupePhones, fallbackContactUrls,
} from '../src/crawler.js';
import { checkDomainDnsAuth, createDnsCache, DKIM_WILDCARD_PROBE_SELECTOR } from '../src/dns_auth.js';
import {
    detectTechStack, extractTagManagerIds, scanTagManagerContainer, createTagContainerCache, tagContainerUrl,
} from '../src/tech_stack.js';
import {
    ROW_STATUS, applyBillingGate, detectJunkPage, hasContactData, organizationalDomain, repairGluedEmail,
    isPlaceholderEmail, thirdPartyEmailReason, isFaxContext, stripTrunkZero, isChallengeVendorSocial,
} from '../src/quality.js';

log.setLevel(log.LEVELS.OFF);

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, '..');
const fixture = (name) => fs.readFileSync(path.join(here, 'fixtures', 'benchmark', name), 'utf8');

/** Same visible-text reduction the crawler applies, for calling detectJunkPage directly. */
function pageOf(html, finalUrl, inputDomain) {
    const $ = cheerio.load(html);
    const title = $('title').first().text().replace(/\s+/g, ' ').trim() || null;
    const $t = cheerio.load(html.replace(/></g, '> <'));
    $t('script, style, noscript, svg, template, iframe').remove();
    const visibleText = ($t('body').length ? $t('body') : $t.root()).text().replace(/\s+/g, ' ').trim();
    let internalLinkCount = 0;
    $('a[href]').each((_, el) => {
        try {
            const u = new URL($(el).attr('href'), finalUrl);
            if (u.hostname.replace(/^www\./, '') === new URL(finalUrl).hostname.replace(/^www\./, '') && u.pathname.length > 1) internalLinkCount += 1;
        } catch { /* ignore */ }
    });
    return { html, title, visibleText, finalUrl, inputDomain, internalLinkCount };
}

const htmlResponse = (url, body, extra = {}) => ({
    url, status: 200, headers: { 'content-type': 'text/html' }, body, skippedByContentType: false, ...extra,
});

/** In-memory resolver: `zones[name] = { mx, txt, cname }`; anything else is NXDOMAIN. */
function fakeResolver(zones) {
    const nx = () => Object.assign(new Error('nx'), { code: 'ENOTFOUND' });
    const get = (name, kind) => {
        const z = zones[name];
        if (!z || z[kind] === undefined) throw nx();
        return z[kind];
    };
    return {
        resolveMx: async (d) => get(d, 'mx'),
        resolveTxt: async (d) => get(d, 'txt'),
        resolveCname: async (d) => get(d, 'cname'),
    };
}

const REAL_SITE = `<!doctype html><html lang="en"><head><title>Acme Logistics — Freight forwarding since 1987</title>
<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async></script></head><body>
<nav><a href="/services">Services</a><a href="/about">About</a><a href="/contact">Contact</a><a href="/careers">Careers</a></nav>
<h1>Freight forwarding across Europe</h1>
<p>${'We move containers, pallets and project cargo between 40 countries with our own fleet and partners. '.repeat(20)}</p>
<p>New warehouse in Rotterdam coming soon. Our customer portal is under construction for a refresh.</p>
<form><div class="cf-turnstile" data-sitekey="0x4AAAA"></div><button>Request a quote</button></form>
<footer>Acme Logistics BV · <a href="mailto:sales@acme-logistics.nl">sales@acme-logistics.nl</a></footer>
</body></html>`;

// =============================================================================================
// 1. Junk page detection on the benchmark's billed junk rows
// =============================================================================================
describe('Junk pages from the 2026-12-09 benchmark are recognised', () => {
    it('Servicepipe anti-bot interstitials (cdek.ru, prodoctorov.ru) -> blocked_challenge', () => {
        for (const [file, domain] of [['cdek_servicepipe.html', 'cdek.ru'], ['prodoctorov_servicepipe.html', 'prodoctorov.ru']]) {
            const verdict = detectJunkPage(pageOf(fixture(file), `https://${domain}/`, domain));
            assert.equal(verdict?.status, 'blocked_challenge', domain);
            assert.equal(verdict.errorCode, 'BLOCKED_CHALLENGE');
            assert.match(verdict.reason, /Servicepipe/);
        }
    });

    it('funda.nl "verify you are human" page -> blocked_challenge', () => {
        const verdict = detectJunkPage(pageOf(fixture('funda_verification.html'), 'https://www.funda.nl/', 'funda.nl'));
        assert.equal(verdict?.status, 'blocked_challenge');
    });

    it('houzz.com "Client Challenge" page -> blocked_challenge', () => {
        const html = `<!DOCTYPE html><html lang="en-US"><head><title>Client Challenge</title>
            <script src="/TSPD/08a1b2c3d4e5f60718293a4b5c6d7e8f9a0b?type=7"></script></head>
            <body><noscript>JavaScript is disabled in your browser.</noscript><p>Please enable JavaScript to proceed.</p>
            <p>A required part of this site couldn’t load.</p></body></html>`;
        const verdict = detectJunkPage(pageOf(html, 'https://www.houzz.com/professionals/x', 'houzz.com'));
        assert.equal(verdict?.status, 'blocked_challenge');
    });

    it('pmk.pmktrans.ru redirect to the Timeweb parking page -> parked_domain', () => {
        const verdict = detectJunkPage(pageOf(
            fixture('pmktrans_timeweb_parking.html'),
            'https://vh422.timeweb.ru/parking/?ref=pmk.pmktrans.ru',
            'pmk.pmktrans.ru',
        ));
        assert.equal(verdict?.status, 'parked_domain');
        // Even without the redirect, the page text says the domain is parked
        const sameHost = detectJunkPage(pageOf(fixture('pmktrans_timeweb_parking.html'), 'https://pmk.pmktrans.ru/', 'pmk.pmktrans.ru'));
        assert.equal(sameHost?.status, 'parked_domain');
    });

    it('davidchalle-couverture.com LWS "your domain was created" page -> placeholder_page', () => {
        const verdict = detectJunkPage(pageOf(
            fixture('davidchalle_lws_placeholder.html'),
            'https://www.davidchalle-couverture.com/',
            'davidchalle-couverture.com',
        ));
        assert.equal(verdict?.status, 'placeholder_page');
    });

    it('lannuaire.service-public.fr maintenance page -> placeholder_page (MAINTENANCE_PAGE)', () => {
        const html = `<html lang="fr"><head><title>Service Public est actuellement en maintenance</title></head>
            <body><h1>Service Public est actuellement en maintenance</h1><p>Merci de votre compréhension.</p></body></html>`;
        const verdict = detectJunkPage(pageOf(html, 'https://lannuaire.service-public.fr/gouvernement/a0c9', 'lannuaire.service-public.fr'));
        assert.equal(verdict?.status, 'placeholder_page');
        assert.equal(verdict.errorCode, 'MAINTENANCE_PAGE');
    });

    it('other vendors and placeholder kinds', () => {
        const cases = [
            ['<html><head><title>Just a moment...</title></head><body><script>window._cf_chl_opt={cvId:"3"}</script>Checking your browser</body></html>', 'blocked_challenge'],
            ['<html><head><title>Attention Required! | Cloudflare</title></head><body>Sorry, you have been blocked</body></html>', 'blocked_challenge'],
            ['<html><head><title>Access Denied</title></head><body><h1>Access Denied</h1>You don\'t have permission to access "http://www.x.com/" on this server.<p>Reference&#32;&#35;18.6a2c3e17.1733860000.1f2e3d</p></body></html>', 'blocked_challenge'],
            ['<html><head><title>x.com</title></head><body><script src="https://geo.captcha-delivery.com/captcha/?initialCid=a"></script></body></html>', 'blocked_challenge'],
            ['<html><body>Request unsuccessful. Incapsula incident ID: 123-456</body></html>', 'blocked_challenge'],
            ['<html><head><title>Вы не робот?</title></head><body>Подтвердите, что запросы отправляли вы, а не робот</body></html>', 'blocked_challenge'],
            ['<html><head><title>acme-widgets.com</title><script src="//www.google.com/adsense/domains/caf.js"></script></head><body>Related searches</body></html>', 'parked_domain'],
            ['<html><head><title>acme-widgets.com is for sale</title></head><body>Buy this domain. Make an offer on this domain today.</body></html>', 'parked_domain'],
            ['<html><head><title>Welcome to nginx!</title></head><body><h1>Welcome to nginx!</h1>If you see this page, the nginx web server is successfully installed.</body></html>', 'placeholder_page'],
            ['<html><head><title>Coming Soon</title></head><body><h1>Coming soon</h1><p>Our new website is launching soon.</p></body></html>', 'placeholder_page'],
            ['<html><head><title>Seite im Aufbau</title></head><body>Hier entsteht in Kürze eine neue Internetpräsenz.</body></html>', 'placeholder_page'],
        ];
        for (const [html, expected] of cases) {
            const verdict = detectJunkPage(pageOf(html, 'https://acme-widgets.com/', 'acme-widgets.com'));
            assert.equal(verdict?.status, expected, html.slice(0, 80));
        }
    });

    it('never flags a real company site (contact-form Turnstile, "coming soon" in copy, long pages)', () => {
        assert.equal(detectJunkPage(pageOf(REAL_SITE, 'https://acme-logistics.nl/', 'acme-logistics.nl')), null);
        // A legitimate cross-domain redirect (rebrand) is not a parked domain
        const rebrand = REAL_SITE.replace('Acme Logistics —', 'NewCo Logistics —');
        assert.equal(detectJunkPage(pageOf(rebrand, 'https://newco-logistics.com/', 'acme-logistics.nl')), null);
        // Cloudflare's routine JS-detection script on a normal (JS-rendered) page is not a challenge
        const shell = '<html><head><title>MarineTraffic: Global Ship Tracking Intelligence</title></head><body><div id="root"></div>'
            + '<script>(function(){var a=document.createElement("script");a.src="/cdn-cgi/challenge-platform/scripts/jsd/main.js?ray=1";})();</script></body></html>';
        assert.equal(detectJunkPage(pageOf(shell, 'https://www.marinetraffic.com/', 'marinetraffic.com')), null);
        const realChallenge = '<html><head><title>Just a moment...</title></head><body><script src="/cdn-cgi/challenge-platform/h/b/orchestrate/chl_page/v1?ray=1"></script></body></html>';
        assert.equal(detectJunkPage(pageOf(realChallenge, 'https://x.io/', 'x.io'))?.status, 'blocked_challenge');
        // A short but real homepage with contacts
        const small = '<html><head><title>Bäckerei Müller</title></head><body><h1>Bäckerei Müller</h1><p>Frische Brötchen seit 1952.</p><a href="/impressum">Impressum</a><a href="tel:+49301234567">030 1234567</a></body></html>';
        assert.equal(detectJunkPage(pageOf(small, 'https://baeckerei-mueller.de/', 'baeckerei-mueller.de')), null);
    });
});

// =============================================================================================
// 2. Billing gate: $0 for junk and contact-less rows, at the crawler and at the pipeline
// =============================================================================================
describe('Customer-value billing gate', () => {
    it('hasContactData / applyBillingGate', () => {
        assert.equal(hasContactData({ emailList: ['a@b.io'] }), true);
        assert.equal(hasContactData({ emailList: [], emails: [{ email: 'a@b.io' }] }), true);
        assert.equal(hasContactData({ phones: ['+4930123456'] }), true);
        assert.equal(hasContactData({ socialLinks: { linkedin: null, twitter: 'https://x.com/acme' } }), true);
        assert.equal(hasContactData({ emailList: [], phones: [], socialLinks: { linkedin: null }, techStack: ['HubSpot'], dnsAuth: { hasMx: true } }), false);

        const gated = applyBillingGate({ status: 'enriched', emailList: [], phones: [], socialLinks: {}, techStack: ['WordPress'] });
        assert.equal(gated.billable, false);
        assert.equal(gated.record.status, ROW_STATUS.NO_CONTACT_DATA);
        assert.equal(gated.record.errorCode, 'NO_CONTACT_DATA');
        assert.deepEqual(gated.record.techStack, ['WordPress']);
        assert.equal(applyBillingGate({ status: 'blocked_challenge', emailList: ['x@y.io'] }).billable, false);
        assert.equal(applyBillingGate({ status: 'enriched', emailList: ['x@y.io'] }).billable, true);
    });

    it('crawlDomain: parked page returns no hosting-company contacts, keeps DNS, status parked_domain', async () => {
        const parking = fixture('pmktrans_timeweb_parking.html');
        const result = await crawlDomain('pmk.pmktrans.ru', {
            checkAiReadiness: false,
            fetchFn: async (url) => htmlResponse('https://vh422.timeweb.ru/parking/?ref=pmk.pmktrans.ru', parking),
            dnsResolver: fakeResolver({
                'pmktrans.ru': { mx: [{ exchange: 'mx1.timeweb.ru', priority: 10 }], txt: [['v=spf1 include:_spf.timeweb.ru ~all']] },
            }),
        });
        assert.equal(result.status, 'parked_domain');
        assert.equal(result.errorCode, 'PARKED_DOMAIN');
        assert.deepEqual(result.emailList, []);
        assert.deepEqual(result.phones, []);
        assert.ok(Object.values(result.socialLinks).every((v) => v === null));
        assert.deepEqual(result.techStack, []);
        assert.equal(result.hasSpf, true, 'organisational-domain DNS is still reported');
        assert.ok(result.error.includes('not billed'));
    });

    it('crawlDomain: challenge page is never crawled further and has no contacts', async () => {
        const requested = [];
        const funda = fixture('funda_verification.html');
        const result = await crawlDomain('funda.nl', {
            verifyDnsAuth: false, checkAiReadiness: false,
            fetchFn: async (url) => {
                requested.push(url);
                return htmlResponse(url, funda);
            },
        });
        assert.equal(result.status, 'blocked_challenge');
        assert.deepEqual(requested, ['https://funda.nl/']);
        assert.deepEqual(result.emailList, []);
        assert.equal(result.socialLinks.linkedin, null);
    });

    it('crawlDomain: a real site with no email, phone or social -> no_contact_data with DNS + tech kept', async () => {
        const html = `<html lang="en"><head><title>Bricklin</title><script src="https://www.googletagmanager.com/gtag/js?id=G-ABCDE12345"></script></head>
            <body><h1>Software Arts</h1><p>${'History of the spreadsheet. '.repeat(40)}</p></body></html>`;
        const result = await crawlDomain('bricklin.com', {
            checkAiReadiness: false, maxPagesPerDomain: 1,
            fetchFn: async (url) => htmlResponse(url, html),
            dnsResolver: fakeResolver({ 'bricklin.com': { mx: [{ exchange: 'aspmx.l.google.com', priority: 1 }] } }),
        });
        assert.equal(result.status, 'no_contact_data');
        assert.equal(result.errorCode, 'NO_CONTACT_DATA');
        assert.ok(result.techStack.includes('Google Analytics 4'));
        assert.equal(result.emailProvider, 'Google Workspace');
    });

    it('pipeline: only rows with contact data are charged; junk / empty rows are $0 with honest labels', async () => {
        const rows = {
            'good.io': { status: 'enriched', emailList: ['hello@good.io'], phones: [], socialLinks: {} },
            'social.io': { status: 'enriched', emailList: [], phones: [], socialLinks: { linkedin: 'https://www.linkedin.com/company/social' } },
            'phone.io': { status: 'enriched', emailList: [], phones: ['+4930123456'], socialLinks: {} },
            'empty.io': { status: 'enriched', emailList: [], phones: [], socialLinks: { linkedin: null }, techStack: ['HubSpot'] },
            'cdek.ru': { status: 'blocked_challenge', errorCode: 'BLOCKED_CHALLENGE', emailList: [], phones: [] },
            'parked.ru': { status: 'parked_domain', errorCode: 'PARKED_DOMAIN', emailList: ['info@timeweb.ru'], phones: ['8 (495) 033-1081'] },
            'lws.fr': { status: 'placeholder_page', errorCode: 'PLACEHOLDER_PAGE', socialLinks: { facebook: 'https://www.facebook.com/lws.fr' } },
            'dead.io': { status: 'failed', errorCode: 'DNS_ERROR', emailList: [] },
        };
        const charges = [];
        const pushed = [];
        const summary = await runEnrichmentPipeline({
            input: parseActorInput({ domains: Object.keys(rows), maxConcurrency: 3 }),
            isPayPerEvent: true,
            getRemainingChargeable: () => 1_000,
            enrichFn: async (raw) => ({ input: raw, domain: raw, ...rows[raw] }),
            chargeFn: async (opts) => {
                charges.push(opts);
                return { chargedCount: 1, eventChargeLimitReached: false };
            },
            pushDataFn: async (row) => { pushed.push(row); },
        });
        assert.deepEqual(charges.map((c) => c.eventName), [CHARGE_EVENT_NAME, CHARGE_EVENT_NAME, CHARGE_EVENT_NAME]);
        assert.equal(summary.chargedCount, 3);
        assert.equal(summary.enrichedCount, 3);
        assert.equal(pushed.length, 8, 'every input gets exactly one row');
        const byDomain = Object.fromEntries(pushed.map((r) => [r.domain, r]));
        assert.equal(byDomain['empty.io'].status, 'no_contact_data');
        assert.deepEqual(byDomain['empty.io'].techStack, ['HubSpot']);
        assert.deepEqual(summary.notBilledByStatus, {
            no_contact_data: 1, blocked_challenge: 1, parked_domain: 1, placeholder_page: 1, failed: 1,
        });
        assert.deepEqual(pushed.filter((r) => r.status === 'enriched').map((r) => r.domain).sort(), ['good.io', 'phone.io', 'social.io']);
    });

    it('kill + resurrect with junk rows: junk is never charged, billed rows are never charged twice', async () => {
        const kv = new Map();
        const ledger = new Map();
        const dataset = [];
        const domains = Array.from({ length: 24 }, (_, i) => `c${i}.io`);
        const kindOf = (d) => ['enriched', 'blocked_challenge', 'no_contact_data', 'parked_domain'][Number(d.slice(1, -3)) % 4];
        const segment = (killAfterRows) => {
            let rows = 0;
            let dead = false;
            const hang = () => new Promise(() => {});
            return executeRun({
                input: parseActorInput({ domains, maxConcurrency: 4 }),
                isPayPerEvent: true,
                runId: 'RunJunk01',
                summaryIntervalMs: 0,
                enrichFn: async (d) => {
                    if (dead) return hang();
                    const kind = kindOf(d);
                    return kind === 'no_contact_data'
                        ? { input: d, domain: d, status: 'enriched', emailList: [], phones: [], socialLinks: {} }
                        : { input: d, domain: d, status: kind, emailList: kind === 'enriched' ? [`info@${d}`] : [] };
                },
                pushDataFn: async (row) => {
                    if (dead) return hang();
                    dataset.push(structuredClone(row));
                    if (killAfterRows && ++rows === killAfterRows) dead = true;
                    return undefined;
                },
                chargeFn: async ({ idempotencyKey }) => {
                    if (dead) return hang();
                    ledger.set(idempotencyKey, (ledger.get(idempotencyKey) ?? 0) + (ledger.has(idempotencyKey) ? 0 : 1));
                    return { chargedCount: 1, eventChargeLimitReached: false };
                },
                getValue: async (k) => structuredClone(kv.get(k)),
                setValue: async (k, v) => {
                    if (!dead) kv.set(k, structuredClone(v));
                },
                findDeliveredRows: async (keys) => {
                    const found = new Map();
                    for (const r of dataset) {
                        const k = `domain:${r.domain}`;
                        if (keys.has(k)) found.set(k, r.status === 'enriched' ? 'enriched' : 'failed');
                    }
                    return found;
                },
            });
        };
        const first = segment(9);
        await Promise.race([first, new Promise((r) => { setTimeout(r, 300); })]);
        await segment(0);
        const billedDomains = domains.filter((d) => kindOf(d) === 'enriched');
        assert.equal(ledger.size, billedDomains.length, 'one charge per contactful domain');
        assert.ok([...ledger.values()].every((n) => n === 1));
        const summary = kv.get(SUMMARY_KEY);
        assert.equal(summary.remainingDomains, 0);
        assert.equal(summary.chargedCount, billedDomains.length);
        assert.equal(kv.get(STATE_KEY).notBilled.blocked_challenge, 6);
        // Every domain has exactly one row in the dataset
        assert.equal(new Set(dataset.map((r) => r.domain)).size, 24);
        assert.equal(dataset.length, 24);
    });
});

// =============================================================================================
// 3. Subdomain DNS: organisational-domain fallback (13/14 subdomain rows were misleading)
// =============================================================================================
describe('Subdomain DNS falls back to the organisational domain', () => {
    const formula1 = {
        'formula1.com': {
            mx: [{ exchange: 'formula1-com.mail.protection.outlook.com', priority: 0 }],
            txt: [['v=spf1 include:spf.protection.outlook.com -all']],
        },
        '_dmarc.formula1.com': { txt: [['v=DMARC1; p=reject; rua=mailto:d@formula1.com']] },
        'selector1._domainkey.formula1.com': { txt: [['v=DKIM1; k=rsa; p=MIGf']] },
    };

    it('organizationalDomain uses the public suffix list', () => {
        assert.equal(organizationalDomain('tickets.formula1.com'), 'formula1.com');
        assert.equal(organizationalDomain('ambparigi.esteri.it'), 'esteri.it');
        assert.equal(organizationalDomain('www.calmac.co.uk'), 'calmac.co.uk');
        assert.equal(organizationalDomain('jp.ricoh.com'), 'ricoh.com');
        assert.equal(organizationalDomain('acme.github.io'), 'acme.github.io', 'private suffix: platform DNS is never inherited');
        assert.equal(organizationalDomain('93.184.216.34'), null);
    });

    it('tickets.formula1.com reports formula1.com MX / SPF / DMARC p=reject / DKIM with sources', async () => {
        const auth = await checkDomainDnsAuth('tickets.formula1.com', { resolver: fakeResolver(formula1) });
        assert.equal(auth.queriedDomain, 'tickets.formula1.com');
        assert.equal(auth.organizationalDomain, 'formula1.com');
        assert.equal(auth.hasMx, true);
        assert.equal(auth.emailProvider, 'Microsoft 365');
        assert.equal(auth.hasSpf, true);
        assert.equal(auth.dmarcPolicy, 'reject');
        assert.equal(auth.hasDkim, true);
        assert.deepEqual(auth.recordsSource, {
            mx: 'organizational_domain', spf: 'organizational_domain', dmarc: 'organizational_domain',
            dkim: 'organizational_domain', bimi: 'domain', mtaSts: 'domain',
        });
        assert.deepEqual(auth.subdomainOwnRecords, { hasMx: false, hasSpf: false, hasDmarc: false, hasDkim: false });
    });

    it('a subdomain\'s own records win; DMARC uses the parent sp= policy', async () => {
        const zones = {
            ...formula1,
            'shop.formula1.com': { mx: [{ exchange: 'mx.shopify.com', priority: 10 }], txt: [['v=spf1 include:shops.shopify.com ~all']] },
            '_dmarc.formula1.com': { txt: [['v=DMARC1; p=reject; sp=quarantine']] },
        };
        const auth = await checkDomainDnsAuth('shop.formula1.com', { resolver: fakeResolver(zones) });
        assert.deepEqual(auth.mxRecords.map((r) => r.exchange), ['mx.shopify.com']);
        assert.equal(auth.recordsSource.mx, 'domain');
        assert.equal(auth.spfQualifier, '~all');
        assert.equal(auth.dmarcPolicy, 'quarantine', 'RFC 7489: sp= applies to subdomains');
        assert.equal(auth.recordsSource.dmarc, 'organizational_domain');
    });

    it('apex and www. inputs are unchanged (no extra source labels)', async () => {
        const cache = createDnsCache();
        const auth = await checkDomainDnsAuth('www.formula1.com', { resolver: fakeResolver(formula1), cache });
        assert.equal(auth.domain, 'formula1.com');
        assert.equal(auth.recordsSource.mx, 'domain');
        assert.equal(auth.dmarcPolicy, 'reject');
    });

    it('crawlDomain on a subdomain exposes the organisational DMARC at top level', async () => {
        const result = await crawlDomain('tickets.formula1.com', {
            checkAiReadiness: false, maxPagesPerDomain: 1,
            fetchFn: async (url) => htmlResponse(url, '<html><body><a href="mailto:tickets@formula1.com">mail</a></body></html>'),
            dnsResolver: fakeResolver(formula1),
        });
        assert.equal(result.status, 'enriched');
        assert.equal(result.dmarcPolicy, 'reject');
        assert.equal(result.emailProvider, 'Microsoft 365');
        assert.equal(result.emails[0].isOnSiteDomain, true);
    });

    it('DKIM wildcard zones are reported as unknown, not as DKIM found', async () => {
        const wildcard = {
            'wild.io': { mx: [{ exchange: 'mx.wild.io', priority: 1 }] },
            [`google._domainkey.wild.io`]: { txt: [['v=DKIM1; p=MIGf']] },
            [`selector1._domainkey.wild.io`]: { txt: [['v=DKIM1; p=MIGf']] },
            [`${DKIM_WILDCARD_PROBE_SELECTOR}._domainkey.wild.io`]: { txt: [['v=DKIM1; p=MIGf']] },
        };
        const auth = await checkDomainDnsAuth('wild.io', { resolver: fakeResolver(wildcard) });
        assert.equal(auth.dkimWildcard, true);
        assert.equal(auth.hasDkim, null);
        assert.deepEqual(auth.dkimSelectorsFound, []);
    });

    it('recognises the mail filters the benchmark saw as self_hosted_or_custom', async () => {
        for (const [mx, provider] of [
            ['mx1.hes.trendmicro.eu', 'Trend Micro Email Security'],
            ['eu-smtp-inbound-1.mimecast.com', 'Mimecast'],
            ['mx-01-eu-central-1.prod.hydra.sophos.com', 'Sophos Email'],
            ['mx00.t-online.de', 'T-Online / Telekom'],
            ['mxbiz1.qq.com', 'Tencent / QQ Mail'],
        ]) {
            const auth = await checkDomainDnsAuth('acme.de', { resolver: fakeResolver({ 'acme.de': { mx: [{ exchange: mx, priority: 1 }] } }) });
            assert.equal(auth.emailProvider, provider, mx);
        }
    });
});

// =============================================================================================
// 4. Phones: (0), truncation, fax, duplicates
// =============================================================================================
describe('Phone extraction fixes', () => {
    it('removes the (0) trunk and never truncates long numbers', () => {
        assert.equal(stripTrunkZero('+49 (0)30 1234567'), '+49 30 1234567');
        assert.equal(normalizePhone('+49 (0)30 1234567'), '+49301234567');
        assert.equal(normalizePhone('+44 (0) 20 7946 0958'), '+442079460958');
        const $ = cheerio.load('<p>x</p>');
        assert.deepEqual(extractPhones($, 'Siège : +33 (0)1 85 14 62 50 — Paris'), ['+33185146250']);
        assert.deepEqual(extractPhones($, 'Call +1 415 555 0199 today'), ['+14155550199']);
        assert.deepEqual(extractPhones($, 'Tel. +49 (0) 89 / 12 34 56-0'), ['+49891234560']);
    });

    it('drops fax numbers in text and in tel: links', () => {
        const $ = cheerio.load('<p>x</p>');
        assert.deepEqual(extractPhones($, 'Tel: +49 30 1234567 | Fax: +49 30 1234568'), ['+49301234567']);
        assert.deepEqual(extractPhones($, 'Telefon +43 1 234 5678 Telefax +43 1 234 5679'), ['+4312345678']);
        assert.equal(isFaxContext('Contact us. Fax: '), true);
        assert.equal(isFaxContext('Phone: '), false);
        const $links = cheerio.load('<a href="tel:+4930111222">Tel +49 30 111 222</a> <span>Fax:</span><a href="tel:+4930111223">+49 30 111 223</a><a href="tel:+4930111224">Fax +49 30 111 224</a>');
        assert.deepEqual(extractPhones($links, ''), ['+4930111222']);
    });

    it('lists the same line once (national and international formats)', () => {
        assert.deepEqual(dedupePhones(['+49301234567', '030 1234567', '089 7654321']), ['+49301234567', '089 7654321']);
        const $ = cheerio.load('<a href="tel:030 1234567">030 1234567</a>');
        assert.deepEqual(extractPhones($, 'Zentrale +49 30 1234567'), ['+49301234567']);
    });
});

// =============================================================================================
// 5. Emails: glued text, placeholders, third parties
// =============================================================================================
describe('Email extraction fixes', () => {
    it('repairs or rejects addresses with neighbouring text glued on (benchmark examples)', () => {
        assert.equal(repairGluedEmail('privacy@nobeltec.com.customers'), 'privacy@nobeltec.com');
        assert.equal(repairGluedEmail('ra-press@mail.rakuten.comopens'), 'ra-press@mail.rakuten.com');
        assert.equal(repairGluedEmail('est770-516-0577info-us@ankarsrum.com'), 'info-us@ankarsrum.com');
        assert.equal(repairGluedEmail('info@calmac.co.uk'), 'info@calmac.co.uk');
        assert.equal(repairGluedEmail('x@foo.invalidtld'), null);
        assert.deepEqual(extractEmailsFromText('Write to privacy@nobeltec.com.Customers can also call.'), ['privacy@nobeltec.com']);
    });

    it('separates text at element boundaries in crawled pages', async () => {
        const html = `<html><body><p>Privacy: privacy@nobeltec.com</p><p>customers welcome</p>
            Email: ra-press@mail.rakuten.com<br>opens a new window
            <div>Our team</div><div>windowcustomerrelations@calmac.co.uk</div>
            <a href="mailto:customerrelations@calmac.co.uk">Customer relations</a></body></html>`;
        const result = await crawlDomain('nobeltec.com', {
            verifyDnsAuth: false, checkAiReadiness: false, maxPagesPerDomain: 1,
            fetchFn: async (url) => htmlResponse(url, html),
        });
        assert.ok(result.emailList.includes('privacy@nobeltec.com'));
        assert.ok(result.emailList.includes('ra-press@mail.rakuten.com'));
        assert.ok(!result.emailList.some((e) => /customers|opens|window/.test(e)), result.emailList.join(','));
    });

    it('drops placeholders, vendor addresses and privacy-policy third parties; flags off-site addresses', async () => {
        assert.equal(isPlaceholderEmail('nachname@firma.de'), true);
        assert.equal(isPlaceholderEmail('max.mustermann@beispiel.de'), true);
        assert.equal(isPlaceholderEmail('anna@acme.de'), false);
        assert.equal(thirdPartyEmailReason('privacy@google.com', { siteOrgDomain: 'acme.de', sourceUrls: ['https://acme.de/'] }), 'third_party_vendor');
        assert.equal(thirdPartyEmailReason('dpo@dpo-partners.eu', { siteOrgDomain: 'acme.de', sourceUrls: ['https://acme.de/datenschutz'] }), 'third_party_policy_page');
        assert.equal(thirdPartyEmailReason('dpo@dpo-partners.eu', { siteOrgDomain: 'acme.de', sourceUrls: ['https://acme.de/kontakt'] }), null);
        assert.equal(thirdPartyEmailReason('acme.shop@gmail.com', { siteOrgDomain: 'acme.de', sourceUrls: ['https://acme.de/datenschutz'] }), null);

        const pages = {
            'https://acme.de/': '<html lang="de"><body><a href="/kontakt">Kontakt</a><a href="/datenschutz">Datenschutz</a><a href="mailto:info@acme.de">info@acme.de</a></body></html>',
            'https://acme.de/kontakt': '<html><body>Vertrieb: vertrieb@acme-group.com, Beispiel: nachname@firma.de</body></html>',
            'https://acme.de/datenschutz': '<html><body>Datenschutzbeauftragter: dpo@extern-datenschutz.de. Google: privacy@google.com. Aufsicht: poststelle@bfdi.bund.de</body></html>',
        };
        const result = await crawlDomain('acme.de', {
            verifyDnsAuth: false, checkAiReadiness: false, maxPagesPerDomain: 3,
            fetchFn: async (url) => (pages[url] ? htmlResponse(url, pages[url]) : { url, status: 404, headers: {}, body: '' }),
        });
        assert.deepEqual([...result.emailList].sort(), ['info@acme.de', 'vertrieb@acme-group.com']);
        assert.equal(result.emails.find((e) => e.email === 'info@acme.de').isOnSiteDomain, true);
        assert.equal(result.emails.find((e) => e.email === 'vertrieb@acme-group.com').isOnSiteDomain, false);
    });
});

// =============================================================================================
// 6. GA4 and tag-manager detection (GA4 missed on 64/81)
// =============================================================================================
describe('GA4 and tag-manager detection', () => {
    const names = (html) => detectTechStack({ html }).map((t) => t.name);

    it('detects GA4 in gtag config, script URLs, proxies and inline config objects', () => {
        assert.ok(names("<script>gtag('config', 'G-ABC123XYZ9');</script>").includes('Google Analytics 4'));
        assert.ok(names('<script>gtag(`config`, `G-ABC123XYZ9`, { anonymize_ip: true });</script>').includes('Google Analytics 4'));
        assert.ok(names('<script async src="https://www.googletagmanager.com/gtag/js?l=dataLayer&amp;id=G-ABC123XYZ9"></script>').includes('Google Analytics 4'));
        assert.ok(names('<script async src="/metrics/gtag/js?id=G-ABC123XYZ9"></script>').includes('Google Analytics 4'));
        assert.ok(names('<script>window.__CONFIG__ = {"measurementId":"G-ABC123XYZ9"};</script>').includes('Google Analytics 4'));
        assert.ok(names('<script>window.dataLayer=window.dataLayer||[];var ids=["G-QWERTY1234"];</script>').includes('Google Analytics 4'));
        assert.ok(names("<script>__gtagTracker('config', 'G-ABC123XYZ9');</script>").includes('Google Analytics 4'));
    });

    it('no GA4 false positives from product codes or non-analytics scripts', () => {
        assert.ok(!names('<p>Order part G-SHOCK1234 or "G-12345678AB" from our catalog.</p>').includes('Google Analytics 4'));
        assert.ok(!names('<script>var sku = "G-AB12CD34EF";</script>').includes('Google Analytics 4'));
    });

    it('reads GTM / Google tag container IDs from a page', () => {
        const html = `<script>(function(w,d,s,l,i){})(window,document,'script','dataLayer','GTM-ABCD123');</script>
            <noscript><iframe src="https://www.googletagmanager.com/ns.html?id=GTM-ABCD123"></iframe></noscript>
            <script src="https://www.googletagmanager.com/gtag/js?id=GT-WXYZ987"></script>`;
        assert.deepEqual(extractTagManagerIds(html), ['GTM-ABCD123', 'GT-WXYZ987']);
        assert.equal(tagContainerUrl('GTM-ABCD123'), 'https://www.googletagmanager.com/gtm.js?id=GTM-ABCD123');
        assert.equal(tagContainerUrl('GT-WXYZ987'), 'https://www.googletagmanager.com/gtag/js?id=GT-WXYZ987');
    });

    it('scans container JSON (escaped custom HTML) for GA4, Meta, Clarity, LinkedIn, Hotjar, OneTrust', () => {
        const container = String.raw`var data = {"resource":{"tags":[
            {"function":"__gaawc","vtp_measurementId":"G-ABC123XYZ9","tag_id":1},
            {"function":"__html","vtp_html":"<script>!function(f,b,e,v){}(window,document,'script','https:\/\/connect.facebook.net\/en_US\/fbevents.js');fbq('init','123');<\/script>"},
            {"function":"__html","vtp_html":"<script>(function(c,l,a,r,i,t,y){t.src=\"https:\/\/www.clarity.ms\/tag\/\"+i})<\/script>"},
            {"function":"__bzi","vtp_id":"12345"},
            {"function":"__hjtc","vtp_hotjar_site_id":"999"},
            {"function":"__html","vtp_html":"<script src=\"https:\/\/cdn.cookielaw.org\/scripttemplates\/otSDKStub.js\"><\/script>"}
        ]}};`;
        const found = scanTagManagerContainer(container).map((t) => t.name).sort();
        assert.deepEqual(found, ['Google Analytics 4', 'Hotjar', 'LinkedIn Insight Tag', 'Meta Pixel', 'Microsoft Clarity', 'OneTrust']);
        assert.deepEqual(scanTagManagerContainer(''), []);
    });

    it('crawlDomain fetches each container once per run and merges its tags; failures are harmless', async () => {
        const home = (id) => `<html><head><script>(function(w,d,s,l,i){})(window,document,'script','dataLayer','${id}');</script></head>
            <body><a href="mailto:hi@acme.io">hi</a></body></html>`;
        const containerJs = '{"function":"__gaawc","vtp_measurementId":"G-ABC123XYZ9"} connect.facebook.net/en_US/fbevents.js';
        const containerRequests = [];
        const fetchFn = async (url) => {
            if (url.startsWith('https://www.googletagmanager.com/')) {
                containerRequests.push(url);
                if (url.includes('GTM-BROKEN1')) throw new Error('socket hang up');
                return { url, status: 200, headers: { 'content-type': 'application/javascript' }, body: containerJs, skippedByContentType: false };
            }
            const host = new URL(url).hostname;
            return htmlResponse(url, home(host === 'broken.io' ? 'GTM-BROKEN1' : 'GTM-SHARED1'));
        };
        const tagContainerCache = createTagContainerCache();
        const opts = { verifyDnsAuth: false, checkAiReadiness: false, maxPagesPerDomain: 1, fetchFn, tagContainerCache };
        const a = await crawlDomain('acme.io', opts);
        const b = await crawlDomain('acme-two.io', opts);
        const broken = await crawlDomain('broken.io', opts);
        assert.ok(a.techStack.includes('Google Analytics 4') && a.techStack.includes('Meta Pixel') && a.techStack.includes('Google Tag Manager'));
        assert.ok(b.techStack.includes('Google Analytics 4'));
        assert.equal(containerRequests.filter((u) => u.includes('GTM-SHARED1')).length, 1, 'cached across domains');
        assert.equal(broken.status, 'enriched');
        assert.ok(!broken.techStack.includes('Google Analytics 4'));
        // With tech detection off no container is fetched
        containerRequests.length = 0;
        await crawlDomain('acme-three.io', { ...opts, detectTechStack: false, tagContainerCache: createTagContainerCache() });
        assert.equal(containerRequests.length, 0);
    });
});

// =============================================================================================
// 7. Coverage helpers: deep-link root fallback, conventional contact paths
// =============================================================================================
describe('Contact coverage', () => {
    it('a deep link that returns 404 falls back to the site root', async () => {
        const result = await crawlDomain('https://acme.io/old/page', {
            verifyDnsAuth: false, checkAiReadiness: false, maxPagesPerDomain: 1,
            fetchFn: async (url) => (url === 'https://acme.io/'
                ? htmlResponse(url, '<html><body><a href="mailto:hi@acme.io">hi</a></body></html>')
                : { url, status: 404, headers: { 'content-type': 'text/html' }, body: 'nope', skippedByContentType: false }),
        });
        assert.equal(result.status, 'enriched');
        assert.equal(result.finalUrl, 'https://acme.io/');
    });

    it('tries conventional contact / imprint paths when the homepage links to none', async () => {
        assert.deepEqual(fallbackContactUrls('https://acme.de/', 'de'), ['https://acme.de/kontakt', 'https://acme.de/impressum']);
        assert.deepEqual(fallbackContactUrls('https://acme.io/x', 'en-us'), ['https://acme.io/contact', 'https://acme.io/contact-us']);
        const requested = [];
        const result = await crawlDomain('acme.io', {
            verifyDnsAuth: false, checkAiReadiness: false, maxPagesPerDomain: 3,
            fetchFn: async (url) => {
                requested.push(url);
                if (url === 'https://acme.io/') return htmlResponse(url, `<html lang="en"><body><div id="app">${'Product copy. '.repeat(50)}</div></body></html>`);
                if (url === 'https://acme.io/contact') return htmlResponse(url, '<html><body>Write to hello@acme.io</body></html>');
                return { url, status: 404, headers: {}, body: '', skippedByContentType: false };
            },
        });
        assert.ok(requested.includes('https://acme.io/contact'));
        assert.deepEqual(result.emailList, ['hello@acme.io']);
        assert.equal(result.status, 'enriched');
    });

    it('a fallback path that redirects off-site is ignored', async () => {
        const result = await crawlDomain('acme.io', {
            verifyDnsAuth: false, checkAiReadiness: false, maxPagesPerDomain: 2,
            fetchFn: async (url) => (url === 'https://acme.io/'
                ? htmlResponse(url, '<html lang="en"><body>Hello</body></html>')
                : htmlResponse('https://hosting-co.com/contact', '<html><body>support@hosting-co.com</body></html>')),
        });
        assert.equal(result.status, 'no_contact_data');
        assert.deepEqual(result.emailList, []);
    });
});

// =============================================================================================
// 8. Defaults: timeout, concurrency, schema registration, Docker, single PPE event
// =============================================================================================
describe('Run defaults and packaging', () => {
    const readJson = (p) => JSON.parse(fs.readFileSync(path.join(root, p), 'utf8'));

    it('default run options hold 250+ domains with a wide margin', () => {
        const actor = readJson('.actor/actor.json');
        const spec = readJson('docs/APIFY_DEPLOY_SPEC.json');
        assert.equal(actor.output, './output_schema.json');
        assert.ok(actor.defaultRunOptions.timeoutSecs >= 3600);
        assert.equal(spec.default_run_options.timeoutSecs, actor.defaultRunOptions.timeoutSecs);
        // 1024 MB: at 512 MB the 0.125 vCPU share starves concurrency 10 (QA cloud check: 37 request
        // timeouts and 139 enriched vs 10 and 167 at 1024 MB on the same 252 domains).
        assert.equal(spec.default_run_options.memoryMbytes, 1024);
        assert.equal(actor.defaultRunOptions.memoryMbytes, spec.default_run_options.memoryMbytes);
        assert.equal(actor.defaultMemoryMbytes, spec.default_run_options.memoryMbytes);
        // Benchmark latency: p95 20.8 s per domain. Even if every domain took p95, 250 domains finish
        // in 250 * 20.8 / concurrency seconds — far below the default timeout.
        const worstCaseSecs = (250 * 20.8) / DEFAULT_MAX_CONCURRENCY;
        assert.ok(worstCaseSecs * 5 < actor.defaultRunOptions.timeoutSecs, `${worstCaseSecs}s`);
        const input = readJson('.actor/input_schema.json');
        assert.equal(input.properties.maxConcurrency.default, DEFAULT_MAX_CONCURRENCY);
        assert.equal(parseActorInput({ domains: ['a.io'] }).maxConcurrency, DEFAULT_MAX_CONCURRENCY);
    });

    it('a 260-domain run at default concurrency processes and bills every contactful domain exactly once', async () => {
        const domains = Array.from({ length: 260 }, (_, i) => `d${i}.io`);
        let active = 0;
        let peak = 0;
        const charged = new Set();
        const summary = await runEnrichmentPipeline({
            input: parseActorInput({ domains }),
            isPayPerEvent: true,
            getRemainingChargeable: () => 10_000,
            enrichFn: async (d) => {
                active += 1;
                peak = Math.max(peak, active);
                await new Promise((r) => { setTimeout(r, 1 + (d.length % 3)); });
                active -= 1;
                return { input: d, domain: d, status: 'enriched', emailList: [`info@${d}`] };
            },
            chargeFn: async ({ idempotencyKey }) => {
                assert.ok(!charged.has(idempotencyKey));
                charged.add(idempotencyKey);
                return { chargedCount: 1, eventChargeLimitReached: false };
            },
            pushDataFn: async () => {},
        });
        assert.equal(summary.processedDomains, 260);
        assert.equal(summary.remainingDomains, 0);
        assert.equal(charged.size, 260);
        assert.equal(peak, DEFAULT_MAX_CONCURRENCY);
    });

    it('non-root Node 22 Docker image and a single domain-enriched PPE event', () => {
        const dockerfile = fs.readFileSync(path.join(root, 'Dockerfile'), 'utf8');
        assert.match(dockerfile, /^FROM apify\/actor-node:22\b/m);
        assert.match(dockerfile, /^USER myuser$/m);
        const spec = readJson('docs/APIFY_DEPLOY_SPEC.json');
        assert.deepEqual(Object.keys(spec.ppe_event), ['domain-enriched']);
        assert.ok(!JSON.stringify(spec.ppe_event).includes('apify-default-dataset-item'));
        const dataset = readJson('.actor/dataset_schema.json');
        assert.deepEqual(dataset.fields.properties.status.enum, [
            'enriched', 'failed', 'blocked_challenge', 'parked_domain', 'placeholder_page', 'no_contact_data',
        ]);
    });

    it('copy follows the positioning policy (no banned wrapper phrases)', () => {
        const copy = [
            fs.readFileSync(path.join(root, 'README.md'), 'utf8'),
            JSON.stringify(readJson('.actor/actor.json')),
            JSON.stringify(readJson('.actor/input_schema.json')),
            JSON.stringify(readJson('docs/APIFY_DEPLOY_SPEC.json')),
        ].join('\n').toLowerCase();
        for (const banned of ['free open api', 'free/official open api', 'no browser', 'no proxies', 'lightweight wrapper', 'thin wrapper', 'simple wrapper']) {
            assert.ok(!copy.includes(banned), banned);
        }
    });
});

describe('New quality regexes stay linear on hostile input', () => {
    it('phones, junk detection, GA4 and container scans finish fast on 2 MB pages', () => {
        const N = 2 * 1024 * 1024;
        const within = (ms, label, fn) => {
            const started = Date.now();
            fn();
            assert.ok(Date.now() - started < ms, `${label} took ${Date.now() - started}ms`);
        };
        const $ = cheerio.load('<p></p>');
        for (const unit of ['+1234567890123456789 ', '+49 (0) 1 / 2 / 3 / 4 / ', 'Fax: +4 ']) {
            within(1_500, `phones ${unit}`, () => extractPhones($, unit.repeat(Math.floor(300_000 / unit.length))));
        }
        for (const unit of ['coming soon ', 'verify you are human ', 'cdn-cgi/challenge-platform/', '<script id="anubis_', 'making sure you\'re not a bot ', '/.within.website/x/', '"G-', '\\u003c', 'GTM-ABCD ']) {
            const big = unit.repeat(Math.floor(N / unit.length));
            within(1_500, `junk ${unit}`, () => detectJunkPage({ html: big, title: big.slice(0, 500), visibleText: big, finalUrl: 'https://a.io/', inputDomain: 'a.io' }));
            within(2_000, `tech ${unit}`, () => detectTechStack({ html: `<script>${big}</script>` }));
            within(1_500, `container ${unit}`, () => scanTagManagerContainer(big));
        }
    });
});

// =============================================================================================
// T-054: Anubis proof-of-work challenge pages (2026-12-11 benchmark: local.ch billed, with
// github.com/TecharoHQ returned as the lead's social profile)
// =============================================================================================
describe('Anubis proof-of-work challenge pages are $0 blocked_challenge', () => {
    const ANUBIS = fixture('localch_anubis.html');

    const ANUBIS_ARTICLE = `<!doctype html><html lang="en"><head><title>How we cut scraper load by 80% — Northwind Hosting blog</title></head><body>
<nav><a href="/">Home</a><a href="/services">Services</a><a href="/blog">Blog</a><a href="/about">About</a><a href="/contact">Contact</a></nav>
<article><h1>How we cut scraper load by 80% with Anubis</h1>
<p>Last spring our customers' Git forges were hammered by AI crawlers. We evaluated several options and settled on Anubis, the open-source proof-of-work firewall by Techaro (source on <a href="https://github.com/TecharoHQ/anubis">GitHub</a>).</p>
<p>${'Anubis asks each new browser to solve a small proof-of-work puzzle before it can see the page, so a visitor sees a short "Making sure you\'re not a bot!" screen once. Scrapers that request millions of pages pay the cost many times over. '.repeat(8)}</p>
<p>${'We deployed it in front of Gitea and Forgejo instances, tuned the difficulty per route and monitored false positives for three weeks before rolling it out to every managed customer. '.repeat(6)}</p>
<pre><code>&lt;script id="anubis_challenge" type="application/json"&gt;...&lt;/script&gt;</code></pre>
<p>Want the same for your infrastructure? Write to <a href="mailto:sales@northwind-hosting.io">sales@northwind-hosting.io</a> or call <a href="tel:+493012345678">+49 30 12345678</a>.</p>
</article>
<footer>Northwind Hosting GmbH · <a href="https://www.linkedin.com/company/northwind-hosting">LinkedIn</a> · <a href="https://github.com/northwind-hosting">GitHub</a></footer>
</body></html>`;

    it('realistic Anubis interstitial (local.ch) -> blocked_challenge naming Anubis', () => {
        const verdict = detectJunkPage(pageOf(ANUBIS, 'https://www.local.ch/en', 'local.ch'));
        assert.equal(verdict?.status, 'blocked_challenge');
        assert.equal(verdict.errorCode, 'BLOCKED_CHALLENGE');
        assert.match(verdict.reason, /Anubis/);
    });

    it('Anubis variants without the markup markers are still recognised (title, footer text, auth cookie)', () => {
        const titleOnly = '<html><head><title>Making sure you’re not a bot!</title></head><body><h1>Making sure you’re not a bot!</h1><p>Loading...</p></body></html>';
        assert.equal(detectJunkPage(pageOf(titleOnly, 'https://git.example.org/', 'example.org'))?.status, 'blocked_challenge');
        const footerOnly = '<html><head><title>git.example.org</title></head><body><p>Loading...</p><p>Protected by Anubis From Techaro. Made with love in Canada.</p></body></html>';
        assert.equal(detectJunkPage(pageOf(footerOnly, 'https://git.example.org/', 'example.org'))?.status, 'blocked_challenge');
        const cookie = '<html><head><title>Loading</title><script>document.cookie="techaro.lol-anubis-auth=;"</script></head><body>Loading...</body></html>';
        assert.equal(detectJunkPage(pageOf(cookie, 'https://git.example.org/', 'example.org'))?.status, 'blocked_challenge');
    });

    it('a real article that only mentions Anubis (and links TecharoHQ) is not a challenge', () => {
        assert.equal(detectJunkPage(pageOf(ANUBIS_ARTICLE, 'https://northwind-hosting.io/', 'northwind-hosting.io')), null);
    });

    it('crawlDomain: Anubis homepage -> blocked_challenge, no contacts, no TecharoHQ social, not crawled further', async () => {
        const requested = [];
        const result = await crawlDomain('https://www.local.ch/en', {
            verifyDnsAuth: false, checkAiReadiness: false,
            fetchFn: async (url) => {
                requested.push(url);
                return htmlResponse('https://www.local.ch/en', ANUBIS);
            },
        });
        assert.equal(result.status, 'blocked_challenge');
        assert.equal(result.errorCode, 'BLOCKED_CHALLENGE');
        assert.equal(requested.length, 1);
        assert.deepEqual(result.emailList, []);
        assert.deepEqual(result.phones, []);
        assert.ok(Object.values(result.socialLinks).every((v) => v === null), JSON.stringify(result.socialLinks));
        assert.ok(!JSON.stringify(result).includes('github.com/TecharoHQ'));
        assert.equal(applyBillingGate(result).billable, false);
    });

    it('crawlDomain: real article keeps its own contacts and never returns the challenge vendor as its GitHub', async () => {
        const result = await crawlDomain('northwind-hosting.io', {
            verifyDnsAuth: false, checkAiReadiness: false, maxPagesPerDomain: 1,
            fetchFn: async () => htmlResponse('https://northwind-hosting.io/', ANUBIS_ARTICLE),
        });
        assert.equal(result.status, 'enriched');
        assert.ok(result.emailList.includes('sales@northwind-hosting.io'));
        assert.equal(result.socialLinks.github, 'https://github.com/northwind-hosting');
        assert.equal(result.socialLinks.linkedin, 'https://www.linkedin.com/company/northwind-hosting');
        assert.equal(applyBillingGate(result).billable, true);
    });

    it('crawlDomain: an Anubis challenge on a secondary page contributes nothing', async () => {
        const home = `<html lang="en"><head><title>Acme Freight</title></head><body><nav><a href="/contact">Contact</a></nav>
            <h1>Acme Freight</h1><p>${'Road and rail freight across the Alps. '.repeat(40)}</p></body></html>`;
        const result = await crawlDomain('acme-freight.ch', {
            verifyDnsAuth: false, checkAiReadiness: false, maxPagesPerDomain: 2,
            fetchFn: async (url) => (url.includes('/contact')
                ? htmlResponse('https://acme-freight.ch/contact', ANUBIS)
                : htmlResponse('https://acme-freight.ch/', home)),
        });
        assert.ok(Object.values(result.socialLinks).every((v) => v === null), JSON.stringify(result.socialLinks));
        assert.notEqual(result.status, 'enriched');
        assert.equal(applyBillingGate(result).billable, false);
    });

    it('isChallengeVendorSocial: vendor profile dropped for leads, kept for the vendor itself', () => {
        assert.equal(isChallengeVendorSocial('https://github.com/TecharoHQ', 'local.ch'), true);
        assert.equal(isChallengeVendorSocial('https://github.com/TecharoHQ', 'techaro.lol'), false);
        assert.equal(isChallengeVendorSocial('https://github.com/northwind-hosting', 'northwind-hosting.io'), false);
        assert.equal(isChallengeVendorSocial(null, 'local.ch'), false);
    });

    it('pipeline: an Anubis row is pushed once and Actor.charge() is never called for it', async () => {
        const anubisRow = await crawlDomain('https://www.local.ch/en', {
            verifyDnsAuth: false, checkAiReadiness: false,
            fetchFn: async () => htmlResponse('https://www.local.ch/en', ANUBIS),
        });
        const charges = [];
        const pushed = [];
        const summary = await runEnrichmentPipeline({
            input: parseActorInput({ domains: ['local.ch', 'good.io'] }),
            isPayPerEvent: true,
            getRemainingChargeable: () => 1_000,
            enrichFn: async (raw) => (raw === 'local.ch'
                ? { ...anubisRow, input: raw, domain: raw }
                : { input: raw, domain: raw, status: 'enriched', emailList: ['hello@good.io'], phones: [], socialLinks: {} }),
            chargeFn: async (opts) => {
                charges.push(opts);
                return { chargedCount: 1, eventChargeLimitReached: false };
            },
            pushDataFn: async (row) => { pushed.push(row); },
        });
        assert.equal(charges.length, 1);
        assert.equal(summary.chargedCount, 1);
        assert.equal(pushed.length, 2);
        const local = pushed.find((r) => r.domain === 'local.ch');
        assert.equal(local.status, 'blocked_challenge');
        assert.ok(!JSON.stringify(local).includes('TecharoHQ'));
        assert.deepEqual(summary.notBilledByStatus, { blocked_challenge: 1 });
    });
});

// =============================================================================================
// T-054: store-page copy matches the 2026-12-11 field benchmark
// =============================================================================================
describe('Store copy matches round-2 measurements', () => {
    const read = (p) => fs.readFileSync(path.join(root, p), 'utf8');
    const readJson = (p) => JSON.parse(read(p));

    it('output schema is valid and registered; deploy spec is valid JSON with a <= 60 char seoTitle', () => {
        const output = readJson('.actor/output_schema.json');
        assert.equal(output.actorOutputSchemaVersion, 1);
        assert.ok(Object.values(output.properties).some((p) => p.template.includes('{{links.apiDefaultDatasetUrl}}/items')));
        assert.equal(readJson('.actor/actor.json').output, './output_schema.json');
        const spec = readJson('docs/APIFY_DEPLOY_SPEC.json');
        assert.ok(spec.seoTitle.length <= 60, `${spec.seoTitle.length}: ${spec.seoTitle}`);
        assert.ok(spec.seoDescription.length <= 160, `${spec.seoDescription.length}`);
        assert.ok(!JSON.stringify(spec.ppe_event).includes('apify-default-dataset-item'));
        for (const p of ['.actor/input_schema.json', '.actor/dataset_schema.json']) readJson(p);
    });

    it('no contradicted claims: phone normalisation, "verified" contacts, all vendor addresses, RUN_SUMMARY on abort, GTM LinkedIn Insight', () => {
        const files = ['README.md', '.actor/actor.json', '.actor/input_schema.json', '.actor/dataset_schema.json',
            '.actor/output_schema.json', 'docs/APIFY_DEPLOY_SPEC.json'];
        const copy = files.map(read).join('\n');
        const lower = copy.toLowerCase();
        for (const claim of [
            'the national `(0)` is removed', 'long numbers are never truncated', 'listed once',
            'verified b2b contacts', 'verified contacts', 'verified emails',
            'drops vendor, platform and regulator', 'on abort, migration',
        ]) {
            assert.ok(!lower.includes(claim), claim);
        }
        const gtm = copy.split('\n').find((l) => l.includes('Tags loaded through Google Tag Manager'));
        assert.ok(gtm && !gtm.includes('LinkedIn Insight'));
        const spec = readJson('docs/APIFY_DEPLOY_SPEC.json');
        for (const field of [spec.title, spec.description, spec.seoTitle, spec.seoDescription, spec.ppe_event['domain-enriched'].eventDescription]) {
            assert.ok(!/verified/i.test(field), field);
        }
    });

    it('honest replacements are present (Anubis, "most", isOnSiteDomain, hard-kill RUN_SUMMARY, Public Beta, canonical slugs)', () => {
        const readme = read('README.md');
        assert.match(readme, /Drops most vendor, platform and regulator addresses/);
        assert.match(readme, /isOnSiteDomain: true/);
        assert.match(readme, /Recognised bot-protection challenges \([^)]*Anubis/);
        assert.match(readme, /After a hard kill, `RUN_SUMMARY` holds the last snapshot/);
        assert.match(readme, /not validated or converted to E\.164/);
        assert.match(readme, /^> \*\*Public Beta:\*\*/m);
        assert.ok(readme.includes('https://mcp.apify.com/?actors=velagrid/b2b-contact-mx-enricher'));
        assert.ok(readme.includes('https://github.com/velagridlabs/b2b-contact-mx-enricher'));
        assert.match(readJson('.actor/actor.json').description, /public on-page business contacts/);
        assert.match(readJson('docs/APIFY_DEPLOY_SPEC.json').description, /public on-page business contacts/);
    });
});
