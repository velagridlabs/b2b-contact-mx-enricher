# B2B Website Contact, Tech Stack & MX/SPF/DMARC Enricher

> **Public Beta:** Verify critical outputs independently while active hardening is underway.

**Predictable per-domain B2B lead enrichment — contacts, 100 B2B technologies, hiring (ATS) and pricing/security buying-intent signals, live MX/SPF/DKIM/DMARC/BIMI/MTA-STS deliverability checks, and AI/GEO readiness (`llms.txt`, `robots.txt`, `sitemap.xml`) in one fast run.**

Built by **VelaGrid Labs** · Predictable Pay-per-Event (`$0.002` / domain) · Bulk paste & scheduled runs · Zero-maintenance hosted pipeline · Workflow & MCP-ready for AI Agents.

**Actor:** [`velagrid/b2b-contact-mx-enricher`](https://apify.com/velagrid/b2b-contact-mx-enricher) · **Source:** [github.com/velagridlabs/b2b-contact-mx-enricher](https://github.com/velagridlabs/b2b-contact-mx-enricher)

---

## Why Per-Domain Enrichment Beats Per-Page Contact Scrapers

Legacy website contact scrapers bill you **per crawled page**. Point them at a SaaS company with a 400-post blog or paginated docs, and a single domain silently drains your credits before you even verify whether the emails have valid MX records.

**B2B Website Contact, Tech Stack & MX/SPF/DMARC Enricher** fixes the broken economics of B2B enrichment:

| Capability | VelaGrid B2B Enricher | Legacy Per-Page Contact Scrapers | Separate MX + Tech Stack APIs |
| :--- | :--- | :--- | :--- |
| **Pricing Model** | **Flat `$0.002` / domain that returns contact data** (`$2.00 / 1k`); challenge, parked, placeholder and contact-less domains are free | Unpredictable per-page crawl bills | `$10–$25 / 1k` combined across 3 tools |
| **Crawl Budget Control** | **5 high-signal pages/domain by default (hard max 8)** (Contact, About, Team, Imprint, Legal — never blogs/pagination) | Crawls hundreds of low-signal blog & archive pages | N/A |
| **Live MX / SPF / DMARC + Provider** | **Included** (Google Workspace, Microsoft 365, Proton, Zoho, Fastmail, Mimecast, Proofpoint, Cloudflare, HEY, etc.) | Not included | Separate subscription |
| **Deliverability Hardening (DKIM, BIMI, MTA-STS)** | **Included** — common DKIM selectors, BIMI logo/VMC, MTA-STS policy id | Not included | Separate deliverability tool |
| **Buying-Intent & Hiring Signals** | **Included** — pricing / careers / jobs / security / trust pages + ATS (Greenhouse, Lever, Ashby, Workable, BambooHR) | Not included | Separate intent-data subscription |
| **Email Quality Classification** | **`valid_mx` / `no_mx` / `disposable` / `isRole`** | Raw unverified strings (often image filenames) | Separate verifier |
| **B2B Tech Stack (100 Signatures)** | **Included** (CRM, Chat, Analytics, CMS, Payments, Auth, Cloud/CDN) | Not included | `$10 / 1k` standalone |
| **AI / GEO Readiness Signals** | **`/llms.txt`, `/robots.txt` AI bot rules (`GPTBot`, `ClaudeBot`, `PerplexityBot`), `sitemap.xml`** | Not included | Not included |
| **Operations & Pricing** | **Zero-maintenance hosted pipeline** (flat per-domain fee, no hidden add-ons) | Variable per-page crawl surcharges | Multiple API keys & rate limits |

---

## What Data You Get Per Domain

1. **Public On-Page Business Contacts & Social Profiles**
   - Extracts emails from `mailto:` links, JSON-LD structured data, Cloudflare `data-cfemail` protection, and human-obfuscated text (`hello [at] company [dot] com`, `(at)`, `AT ... DOT`).
   - Filters out asset filenames (`logo@2x.png`), Sentry DSNs, template placeholders (`example.com`, `nachname@firma.de`), and text glued onto an address at element boundaries (`privacy@acme.com.customers` is repaired to `privacy@acme.com`; an address without a real public suffix is dropped).
   - Drops most vendor, platform and regulator addresses that appear only in privacy / cookie / terms boilerplate. Some third-party addresses can remain (for example a web agency named in an imprint, or a vendor on a contact page), so every email carries `isOnSiteDomain`: filter on `isOnSiteDomain: true` to keep only addresses on the company's own domain (this also drops legitimate parent-group and free-mailbox addresses).
   - Captures phone numbers from `tel:` links, JSON-LD and international-format text on the page, skips numbers labelled as fax and drops exact duplicates. Numbers that start with `+` are returned as `+<digits>`; others are kept as written on the site. Phones are not validated or converted to E.164: national formats, `00` prefixes, a trunk `0` after the country code copied from the site's own `tel:` links, and the same line written in two formats can still appear, so normalise with a phone library (for example libphonenumber) if you need strict E.164. Canonical social profiles: **LinkedIn**, **X/Twitter**, **GitHub**, **Instagram**, **YouTube**, **Facebook**.
   - Smart multilingual high-signal link selector targets `/contact`, `/about`, `/team`, `/impressum`, `/imprint`, `/aviso-legal`, `/kontakt`, `/legal`, and `/privacy` — strictly same-site, never wandering into blogs or pagination. When a homepage links to none of them (JavaScript menus), the conventional contact / imprint paths are tried; a deep link that returns 404 falls back to the site root.
   - **Not the company's site? Not billed.** Recognised bot-protection challenges (Cloudflare, Akamai, Imperva, DataDome, Servicepipe, Anubis proof-of-work and others; never bypassed), parked or for-sale domains, hosting-company placeholders, coming-soon and maintenance pages are returned as `blocked_challenge`, `parked_domain` or `placeholder_page` with a reason, without the host's contacts, and cost $0.

2. **Live DNS Authentication & Email Deliverability Signals**
   - Live `MX` resolution with automatic **email provider detection** (Google Workspace, Microsoft 365, Proton Mail, Zoho Mail, Fastmail, Mimecast, Proofpoint, Cloudflare Email Routing, Amazon WorkMail/SES, HEY, Barracuda, Cisco, and more).
   - Live `SPF` (`v=spf1`) parsing including qualifier (`-all`, `~all`, `?all`, `+all`) and `include:` providers (revealing ESPs like HubSpot, SendGrid, Mailgun, Postmark, Amazon SES).
   - Live `_dmarc.<domain>` parsing (`p=reject` / `quarantine` / `none`, subdomain policy `sp`, `pct`, `rua`).
   - **Subdomain inputs** (`tickets.formula1.com`): when the host has no MX / SPF / DMARC / DKIM / BIMI / MTA-STS record of its own, the organisational domain's (public suffix list) is reported, DMARC with its `sp=` subdomain policy as in RFC 7489. `dnsAuth.recordsSource` says which domain every value came from, and `dnsAuth.subdomainOwnRecords` keeps the host's own answer.
   - **DKIM:** probes the common selectors `google`, `selector1`, `selector2`, `s1`, `hs1`, `k1` (TXT key or CNAME delegation) → `dkimSelectorsFound` + `hasDkim`. A zone that answers every selector (wildcard) is reported as `dkimWildcard: true` with `hasDkim: null`. `hasDkim: false` means none of these selectors was found, not that DKIM is absent.
   - **BIMI:** `default._bimi.<domain>` → `hasBimi`, logo URL (`bimiLogoUrl`) and whether a Verified Mark Certificate authority is published (`bimiHasVmc`).
   - **MTA-STS:** `_mta-sts.<domain>` → `hasMtaSts` and policy `mtaStsId`.
   - If a DNS query fails (timeout, SERVFAIL), the affected fields are `null` (unknown) rather than reported as missing. A DNS failure never fails the domain. Extra lookups use strict per-query timeouts and bounded concurrency.
   - Per-email classification: `status` (`valid_mx`, `no_mx`, `disposable`, `unchecked`), `isRole` (`sales@`, `info@`, `support@` vs personal), and `isDisposable`.

3. **Buying-Intent & Hiring Signals**
   - Detects same-site `/pricing`, `/careers`, `/jobs`, `/security` and `/trust` pages from the crawled pages' links (exact-host only — never cross-site, never fetched or crawled just for this): `pricingUrl`, `careersUrl`, `jobsUrl`, `securityTrustUrl`, plus the `intentPages` object.
   - Boolean flags ready for lead scoring: `hasPricingPage`, `isHiring`, `hasTrustCenter`.
   - **Hiring ATS detection** from scripts, links, iframes and embeds: **Greenhouse**, **Lever**, **Ashby**, **Workable**, **BambooHR** → `atsPlatforms` (also listed in `techStack` under the `hiring_ats` category).

4. **100 B2B Tech Stack Signatures**
   - **CRM & Marketing:** HubSpot, Salesforce/Pardot, Marketo, Klaviyo, Mailchimp, ActiveCampaign, Pipedrive, Apollo.io, Clearbit, 6sense, ZoomInfo, Brevo, Chili Piper, Customer.io.
   - **Support & Live Chat:** Intercom, Drift, Crisp, Zendesk, Freshdesk, Front, Help Scout, Tidio, LiveChat, Gorgias.
   - **Tags loaded through Google Tag Manager:** the public GTM / Google tag container a site references is read (at most 2 per domain, cached for the whole run), so GA4, Google Ads, Meta Pixel, Microsoft Clarity, Hotjar, HubSpot, OneTrust, Cookiebot and TikTok Pixel are found even when they are not in the page HTML.
   - **Analytics & Telemetry:** Google Analytics 4, Google Tag Manager, PostHog, Mixpanel, Amplitude, Plausible, Segment, Hotjar, Microsoft Clarity, Fathom, Heap, FullStory, Sentry, Datadog RUM, RudderStack, Pendo, Matomo, Umami.
   - **CMS & Frameworks:** Next.js, Nuxt, Astro, Webflow, Framer, WordPress, Ghost, Shopify, Wix, Squarespace, Drupal, Gatsby, SvelteKit, Remix, Contentful, Sanity, Storyblok, HubSpot CMS.
   - **Payments & Billing:** Stripe, Paddle, Lemon Squeezy, Chargebee, Braintree, PayPal, Adyen, Recurly.
   - **Auth, Security & Infrastructure:** Auth0, Clerk, Okta, WorkOS, Supabase, Firebase, reCAPTCHA, Cloudflare Turnstile, hCaptcha, Cloudflare, Vercel, Netlify, AWS CloudFront, Fastly, Akamai, Fly.io, Render, Heroku.
   - **Growth & Consent:** Calendly, Cal.com, Typeform, Tally, LinkedIn Insight Tag, Meta Pixel, Google Ads, Cookiebot, OneTrust.
   - **Hiring / ATS:** Greenhouse, Lever, Ashby, Workable, BambooHR.

5. **AI / GEO Readiness Signals**
   - Checks `/llms.txt` (rejecting false-positive SPA HTML catch-all pages), `/robots.txt`, and `sitemap.xml`.
   - Parses explicit `robots.txt` directives for AI crawlers including **GPTBot**, **ClaudeBot**, **PerplexityBot**, **OAI-SearchBot**, **Google-Extended**, and **CCBot**.

---

## Input Configuration

```json
{
  "domains": [
    "stripe.com",
    "linear.app"
  ],
  "domainsText": "apify.com, https://www.plausible.io/\nnotion.so; vercel.com",
  "maxPagesPerDomain": 5,
  "verifyDnsAuth": true,
  "detectTechStack": true,
  "checkAiReadiness": true,
  "maxConcurrency": 10,
  "requestTimeoutMs": 12000
}
```

| Field | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `domains` | `string[]` | *(optional)* | Domains (`stripe.com`) or full URLs (`https://linear.app`). Duplicates are automatically removed before billing. |
| `domainsText` | `string` | *(optional)* | **Bulk paste:** domains or URLs separated by newlines, commas, semicolons or spaces (e.g. a column copied from a spreadsheet or CRM export). Merged with `domains` and deduplicated case-insensitively, preserving order. Private/loopback/link-local/metadata IPs, internal hostnames and malformed entries are ignored (never enriched, never billed) and listed in `RUN_SUMMARY`. Max 10,000 entries / 500,000 characters. |
| `maxPagesPerDomain` | `integer` (`1–8`) | `5` | Max high-signal pages crawled per domain (homepage + contact/about/team/imprint/legal pages). |
| `verifyDnsAuth` | `boolean` | `true` | Run live MX, SPF, DKIM, DMARC, BIMI, MTA-STS, email provider, and per-email MX/disposable/role checks. |
| `detectTechStack` | `boolean` | `true` | Detect 100 B2B technologies (incl. hiring ATS) from HTML, scripts, links, meta tags, and HTTP headers. |
| `checkAiReadiness` | `boolean` | `true` | Inspect `/llms.txt`, `/robots.txt` AI bot directives, and `sitemap.xml`. |
| `maxConcurrency` | `integer` (`1–20`) | `10` | Parallel domains enriched concurrently. Runs below 1024 MB get proportionally less CPU, so the Actor caps this automatically (6 at 512 MB, 3 at 256 MB) and records `requested`, `effective`, `memoryMbytes` and `memoryCap` under `concurrency` in `RUN_SUMMARY`. |
| `requestTimeoutMs` | `integer` (`3000–30000`) | `12000` | Per-request HTTP timeout in milliseconds. |

At least one valid domain must be supplied via `domains` and/or `domainsText`. Existing `domains`-only inputs behave exactly as before.

**Run timeout:** the default run timeout is 3,600 s. Typical per-domain time is about 8–10 s (p95 about 21 s), so a default run of 10 parallel domains handles roughly 2,000–4,000 domains. For larger lists raise the run timeout, or Resurrect a timed-out run: it continues where it stopped and never charges a domain twice.

### `domainsText` Example

```json
{
  "domainsText": "stripe.com\nlinear.app, https://www.apify.com/about ; plausible.io\nSTRIPE.COM localhost 169.254.169.254"
}
```

This enriches `stripe.com`, `linear.app`, `apify.com` and `plausible.io` once each (case-insensitive duplicate `STRIPE.COM` removed); `localhost` and the cloud-metadata IP are rejected and reported under `domainsText.rejected` in the `RUN_SUMMARY` record.

---

## Example JSON Output

A company on Greenhouse would additionally show `"atsPlatforms": ["Greenhouse"]` and `"isHiring": true`.

```json
{
  "input": "apify.com",
  "domain": "apify.com",
  "finalUrl": "https://apify.com/",
  "status": "enriched",
  "errorCode": null,
  "httpStatus": 200,
  "title": "Apify: Marketplace of ready-to-run tools for AI",
  "description": "Thousands of tools to automate your business. Get real-time web data, track competitors, generate leads, and integrate your apps and AI agents.",
  "language": "en",
  "emailList": [
    "support@apify.com",
    "hello@apify.com"
  ],
  "emails": [
    {
      "email": "support@apify.com",
      "domain": "apify.com",
      "status": "valid_mx",
      "isRole": true,
      "isDisposable": false,
      "emailProvider": "Google Workspace",
      "sourceUrl": "https://apify.com/",
      "isOnSiteDomain": true
    },
    {
      "email": "hello@apify.com",
      "domain": "apify.com",
      "status": "valid_mx",
      "isRole": true,
      "isDisposable": false,
      "emailProvider": "Google Workspace",
      "sourceUrl": "https://apify.com/contact",
      "isOnSiteDomain": true
    }
  ],
  "phones": [],
  "socialLinks": {
    "linkedin": "https://www.linkedin.com/company/apify",
    "twitter": "https://x.com/apify",
    "github": "https://github.com/apify",
    "instagram": null,
    "youtube": null,
    "facebook": null
  },
  "emailProvider": "Google Workspace",
  "hasSpf": true,
  "dmarcPolicy": "reject",
  "dnsAuth": {
    "domain": "apify.com",
    "hasMx": true,
    "emailProvider": "Google Workspace",
    "mxRecords": [
      { "exchange": "aspmx.l.google.com", "priority": 1 },
      { "exchange": "alt1.aspmx.l.google.com", "priority": 5 },
      { "exchange": "alt2.aspmx.l.google.com", "priority": 5 }
    ],
    "hasSpf": true,
    "spfRecord": "v=spf1 a mx include:_spf.google.com include:mailgun.org include:amazonses.com include:19497222.spf05.hubspotemail.net -all",
    "spfQualifier": "-all",
    "spfIncludes": [
      "_spf.google.com",
      "mailgun.org",
      "amazonses.com",
      "19497222.spf05.hubspotemail.net"
    ],
    "hasDmarc": true,
    "dmarcPolicy": "reject",
    "dmarcSubdomainPolicy": "reject",
    "dmarcPct": 100,
    "hasRua": true,
    "dmarcRecord": "v=DMARC1; p=reject; sp=reject; pct=100; rua=mailto:dmarc-reports@apify.com; ri=604800",
    "hasBimi": true,
    "bimiRecord": "v=BIMI1;l=https://apify.com/ext/apify-bimi-logo.svg;a=https://apify.com/ext/apify-bimi-certificate.pem;avp=personal",
    "bimiLogoUrl": "https://apify.com/ext/apify-bimi-logo.svg",
    "bimiHasVmc": true,
    "bimiVmcUrl": "https://apify.com/ext/apify-bimi-certificate.pem",
    "hasMtaSts": true,
    "mtaStsId": "cf154d18ee3b5e8b",
    "mtaStsRecord": "v=STSv1; id=cf154d18ee3b5e8b",
    "hasDkim": true,
    "dkimSelectorsFound": ["google"],
    "dkimWildcard": false,
    "queriedDomain": "apify.com",
    "organizationalDomain": "apify.com",
    "recordsSource": { "mx": "domain", "spf": "domain", "dmarc": "domain", "dkim": "domain", "bimi": "domain", "mtaSts": "domain" }
  },
  "hasDkim": true,
  "dkimSelectorsFound": ["google"],
  "hasBimi": true,
  "hasMtaSts": true,
  "techStack": [
    "AWS CloudFront",
    "Intercom",
    "Next.js"
  ],
  "techStackByCategory": {
    "infrastructure": ["AWS CloudFront"],
    "support_chat": ["Intercom"],
    "cms_framework": ["Next.js"]
  },
  "intentPages": {
    "pricing": "https://apify.com/pricing",
    "careers": null,
    "jobs": "https://apify.com/jobs",
    "security": null,
    "trust": null
  },
  "pricingUrl": "https://apify.com/pricing",
  "careersUrl": null,
  "jobsUrl": "https://apify.com/jobs",
  "securityTrustUrl": null,
  "hasPricingPage": true,
  "isHiring": true,
  "hasTrustCenter": false,
  "atsPlatforms": [],
  "hasLlmsTxt": true,
  "aiReadiness": {
    "hasLlmsTxt": true,
    "llmsTxtUrl": "https://apify.com/llms.txt",
    "llmsTxtLength": 17570,
    "hasRobotsTxt": true,
    "hasSitemap": true,
    "sitemapUrls": ["https://apify.com/sitemap.xml"],
    "aiCrawlers": {
      "GPTBot": "unspecified",
      "ClaudeBot": "unspecified",
      "PerplexityBot": "unspecified"
    },
    "mentionedAiBots": []
  },
  "pagesCrawled": [
    "https://apify.com/",
    "https://apify.com/contact",
    "https://apify.com/about"
  ],
  "pagesCrawledCount": 3,
  "enrichedAt": "2026-12-08T14:17:24.927Z",
  "error": null
}
```

---

## Pay-per-Event Pricing

This Actor uses Apify's transparent **Pay-per-Event (PPE)** billing model:

| Event Name | Price | When It Is Charged |
| :--- | :--- | :--- |
| `domain-enriched` | **`$0.002`** (`$2.00` per 1,000 domains) | Charged **once** per domain that returns contact data (`status: "enriched"`: at least one email, phone or social profile), regardless of how many pages were inspected or how many DNS / deliverability / intent checks ran. |

### Fair-Billing Guarantees
- **You pay only for a usable lead row.** Every other row is delivered free with an honest `status`, `errorCode` and `error`:

  | `status` | Meaning | Charged |
  | :--- | :--- | :--- |
  | `enriched` | The company's site, with at least one email, phone or social profile | `$0.002` |
  | `no_contact_data` | The site was reached but no email, phone or social profile was found. DNS, tech-stack and intent data are included | free |
  | `blocked_challenge` | The homepage is a recognised bot-protection challenge, proof-of-work interstitial or CAPTCHA (never bypassed) | free |
  | `parked_domain` | The domain is parked, for sale, or redirects to a parking page | free |
  | `placeholder_page` | Hosting-company placeholder, default server page, coming-soon or maintenance page | free |
  | `failed` | Invalid input, unreachable website, HTTP 4xx/5xx, DNS failure or SSRF-blocked target | free |

  Junk pages never return the hosting company's or challenge vendor's contacts as the lead's. Invalid or blocked entries in `domainsText` are dropped before enrichment and cost nothing. `RUN_SUMMARY.notBilledByStatus` counts the free rows by status.
- **Automatic deduplication:** Submitting `stripe.com` and `https://www.stripe.com/` in the same run enriches and bills `stripe.com` only **once**.
- **No double billing on Resurrect:** progress (`PROCESSED_DOMAINS`) is saved to the key-value store right after every charge, and each charge carries a per-run, per-domain idempotency key, so a crashed, aborted, timed-out or migrated run that you **Resurrect** skips every domain it already billed and never writes its row twice.
- **Cumulative run summary:** `RUN_SUMMARY` is written at start, every few seconds during the run, on completion, on a graceful abort or migration and when the run stops shortly before its timeout, and reports totals for the whole run (including resurrected segments): processed, enriched, free (by status) and charged domains. After a hard kill, `RUN_SUMMARY` holds the last snapshot saved before the kill (it may still say `running` and lag a few domains behind), while `PROCESSED_DOMAINS` keeps the exact per-domain billing state that a Resurrect uses to continue with zero duplicate charges.
- **Strict spending cap:** Honors Apify's `maxTotalChargeUsd` budget limit immediately via `eventChargeLimitReached` — halting further enrichment cleanly the moment your budget is reached.

---

## AI Agents & MCP (`mcp.apify.com`)

Give your AI sales, SDR, RevOps, or market-research agent live B2B domain enrichment over the **Model Context Protocol (MCP)** via Apify's hosted MCP server (`https://mcp.apify.com/?actors=velagrid/b2b-contact-mx-enricher`).

### Connect in Claude Desktop, Cursor, or Any MCP Client

```json
{
  "mcpServers": {
    "apify": {
      "url": "https://mcp.apify.com/?actors=velagrid/b2b-contact-mx-enricher",
      "headers": {
        "Authorization": "Bearer YOUR_APIFY_API_TOKEN"
      }
    }
  }
}
```

### Example Agent Prompts
- *"Enrich `linear.app`, `plausible.io`, and `apify.com` — tell me which email provider they use, whether DMARC is enforced (`reject`), their frontend & support tech stack, and whether they publish `/llms.txt`."*
- *"Qualify these 25 SaaS prospect domains: filter for companies using HubSpot or Intercom on Google Workspace with valid MX contact emails."*
- *"From this list of domains, which are hiring (`isHiring`), publish a pricing page, and run Greenhouse or Lever? Rank by whether DKIM and DMARC `reject` are configured."*

---

## Built for Speed & Security

- **High-throughput hosted pipeline:** Fast cold starts, bounded concurrency, maintained tech/ATS signatures, and deterministic per-domain enrichment with predictable billing.
- **Hardened SSRF Protection:** Applies to every URL, redirect hop, and every `domainsText` entry. Whitelists `http:`/`https:` only, validates all resolved IPv4/IPv6 DNS records before every request and every redirect hop (max 5 hops), blocks loopback/private/link-local/CGNAT/metadata/IPv4-mapped IPv6 ranges, pins resolved IPs against DNS rebinding, and enforces a strict 2 MB response cap (including gzip decompression bomb protection).

---

**Author:** [VelaGrid Labs](https://apify.com/velagrid)  
**Source:** [github.com/velagridlabs/b2b-contact-mx-enricher](https://github.com/velagridlabs/b2b-contact-mx-enricher)  
**Support & Feedback:** Open an issue directly on the Actor's Issues tab on Apify Store.
