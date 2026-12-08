# B2B Website Contact, Tech Stack & MX/SPF/DMARC Enricher

**Predictable per-domain B2B lead enrichment — contacts, 90+ B2B technologies, live MX/SPF/DMARC email provider verification, and AI/GEO readiness (`llms.txt`, `robots.txt`, `sitemap.xml`) in one fast run.**

Built by **VelaGrid Labs** · Pay-per-Event (`$0.002` / domain) · MCP-ready for AI Agents · Zero residential proxies required.

---

## Why Per-Domain Enrichment Beats Per-Page Contact Scrapers

Legacy website contact scrapers bill you **per crawled page**. Point them at a SaaS company with a 400-post blog or paginated docs, and a single domain silently drains your credits before you even verify whether the emails have valid MX records.

**B2B Website Contact, Tech Stack & MX/SPF/DMARC Enricher** fixes the broken economics of B2B enrichment:

| Capability | VelaGrid B2B Enricher | Legacy Per-Page Contact Scrapers | Separate MX + Tech Stack APIs |
| :--- | :--- | :--- | :--- |
| **Pricing Model** | **Flat `$0.002` / enriched domain** (`$2.00 / 1k`) | Unpredictable per-page crawl bills | `$10–$25 / 1k` combined across 3 tools |
| **Crawl Budget Control** | **5 high-signal pages/domain by default (hard max 8)** (Contact, About, Team, Imprint, Legal — never blogs/pagination) | Crawls hundreds of low-signal blog & archive pages | N/A |
| **Live MX / SPF / DMARC + Provider** | **Included** (Google Workspace, Microsoft 365, Proton, Zoho, Fastmail, Mimecast, Proofpoint, Cloudflare, HEY, etc.) | Not included | Separate subscription |
| **Email Quality Classification** | **`valid_mx` / `no_mx` / `disposable` / `isRole`** | Raw unverified strings (often image filenames) | Separate verifier |
| **B2B Tech Stack (90+ Signatures)** | **Included** (CRM, Chat, Analytics, CMS, Payments, Auth, Cloud/CDN) | Not included | `$10 / 1k` standalone |
| **AI / GEO Readiness Signals** | **`/llms.txt`, `/robots.txt` AI bot rules (`GPTBot`, `ClaudeBot`, `PerplexityBot`), `sitemap.xml`** | Not included | Not included |
| **Proxy Overhead** | **Zero residential proxies** (pure HTTP + live DNS) | Often requires expensive proxies | API rate limits |

---

## What Data You Get Per Domain

1. **Verified B2B Contacts & Social Profiles**
   - Extracts emails from `mailto:` links, JSON-LD structured data, Cloudflare `data-cfemail` protection, and human-obfuscated text (`hello [at] company [dot] com`, `(at)`, `AT ... DOT`).
   - Filters out asset filenames (`logo@2x.png`), Sentry DSNs, and placeholder domains (`example.com`).
   - Captures normalized phone numbers (`tel:`, JSON-LD, international E.164 formats) and canonical social profiles (**LinkedIn**, **X/Twitter**, **GitHub**, **Instagram**, **YouTube**, **Facebook**).
   - Smart multilingual high-signal link selector targets `/contact`, `/about`, `/team`, `/impressum`, `/imprint`, `/aviso-legal`, `/kontakt`, `/legal`, and `/privacy` — strictly same-site, never wandering into blogs or pagination.

2. **Live DNS Authentication & Email Deliverability Signals**
   - Live `MX` resolution with automatic **email provider detection** (Google Workspace, Microsoft 365, Proton Mail, Zoho Mail, Fastmail, Mimecast, Proofpoint, Cloudflare Email Routing, Amazon WorkMail/SES, HEY, Barracuda, Cisco, and more).
   - Live `SPF` (`v=spf1`) parsing including qualifier (`-all`, `~all`, `?all`, `+all`) and `include:` providers (revealing ESPs like HubSpot, SendGrid, Mailgun, Postmark, Amazon SES).
   - Live `_dmarc.<domain>` parsing (`p=reject` / `quarantine` / `none`, subdomain policy `sp`, `pct`, `rua`).
   - If a DNS query fails (timeout, SERVFAIL), the affected fields are `null` (unknown) rather than reported as missing.
   - Per-email classification: `status` (`valid_mx`, `no_mx`, `disposable`, `unchecked`), `isRole` (`sales@`, `info@`, `support@` vs personal), and `isDisposable`.

3. **90+ B2B Tech Stack Signatures**
   - **CRM & Marketing:** HubSpot, Salesforce/Pardot, Marketo, Klaviyo, Mailchimp, ActiveCampaign, Pipedrive, Apollo.io, Clearbit, 6sense, ZoomInfo, Brevo, Chili Piper, Customer.io.
   - **Support & Live Chat:** Intercom, Drift, Crisp, Zendesk, Freshdesk, Front, Help Scout, Tidio, LiveChat, Gorgias.
   - **Analytics & Telemetry:** Google Analytics 4, Google Tag Manager, PostHog, Mixpanel, Amplitude, Plausible, Segment, Hotjar, Microsoft Clarity, Fathom, Heap, FullStory, Sentry, Datadog RUM, RudderStack, Pendo, Matomo, Umami.
   - **CMS & Frameworks:** Next.js, Nuxt, Astro, Webflow, Framer, WordPress, Ghost, Shopify, Wix, Squarespace, Drupal, Gatsby, SvelteKit, Remix, Contentful, Sanity, Storyblok, HubSpot CMS.
   - **Payments & Billing:** Stripe, Paddle, Lemon Squeezy, Chargebee, Braintree, PayPal, Adyen, Recurly.
   - **Auth, Security & Infrastructure:** Auth0, Clerk, Okta, WorkOS, Supabase, Firebase, reCAPTCHA, Cloudflare Turnstile, hCaptcha, Cloudflare, Vercel, Netlify, AWS CloudFront, Fastly, Akamai, Fly.io, Render, Heroku.
   - **Growth & Consent:** Calendly, Cal.com, Typeform, Tally, LinkedIn Insight Tag, Meta Pixel, Google Ads, Cookiebot, OneTrust.

4. **AI / GEO Readiness Signals**
   - Checks `/llms.txt` (rejecting false-positive SPA HTML catch-all pages), `/robots.txt`, and `sitemap.xml`.
   - Parses explicit `robots.txt` directives for AI crawlers including **GPTBot**, **ClaudeBot**, **PerplexityBot**, **OAI-SearchBot**, **Google-Extended**, and **CCBot**.

---

## Input Configuration

```json
{
  "domains": [
    "stripe.com",
    "linear.app",
    "apify.com"
  ],
  "maxPagesPerDomain": 5,
  "verifyDnsAuth": true,
  "detectTechStack": true,
  "checkAiReadiness": true,
  "maxConcurrency": 6,
  "requestTimeoutMs": 12000
}
```

| Field | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `domains` | `string[]` | *(required)* | Domains (`stripe.com`) or full URLs (`https://linear.app`). Duplicates are automatically removed before billing. |
| `maxPagesPerDomain` | `integer` (`1–8`) | `5` | Max high-signal pages crawled per domain (homepage + contact/about/team/imprint/legal pages). |
| `verifyDnsAuth` | `boolean` | `true` | Run live MX, SPF, DMARC, email provider, and per-email MX/disposable/role checks. |
| `detectTechStack` | `boolean` | `true` | Detect 90+ B2B technologies from HTML, scripts, links, meta tags, and HTTP headers. |
| `checkAiReadiness` | `boolean` | `true` | Inspect `/llms.txt`, `/robots.txt` AI bot directives, and `sitemap.xml`. |
| `maxConcurrency` | `integer` (`1–20`) | `6` | Parallel domains enriched concurrently. |
| `requestTimeoutMs` | `integer` (`3000–30000`) | `12000` | Per-request HTTP timeout in milliseconds. |

---

## Example JSON Output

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
      "sourceUrl": "https://apify.com/"
    },
    {
      "email": "hello@apify.com",
      "domain": "apify.com",
      "status": "valid_mx",
      "isRole": true,
      "isDisposable": false,
      "emailProvider": "Google Workspace",
      "sourceUrl": "https://apify.com/contact"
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
    "dmarcRecord": "v=DMARC1; p=reject; sp=reject; pct=100; rua=mailto:dmarc-reports@apify.com; ri=604800"
  },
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
    "https://apify.com/about",
    "https://apify.com/contact",
    "https://apify.com/partners",
    "https://apify.com/enterprise"
  ],
  "pagesCrawledCount": 5,
  "enrichedAt": "2026-12-08T14:17:24.927Z",
  "error": null
}
```

---

## Pay-per-Event Pricing

This Actor uses Apify's transparent **Pay-per-Event (PPE)** billing model:

| Event Name | Price | When It Is Charged |
| :--- | :--- | :--- |
| `domain-enriched` | **`$0.002`** (`$2.00` per 1,000 domains) | Charged **once** per successfully enriched domain, regardless of whether 1 or 5 pages were inspected. |

### Fair-Billing Guarantees
- **No charge for failed domains:** Invalid inputs, unreachable websites, HTTP 4xx/5xx errors, DNS failures, and SSRF-blocked targets emit a diagnostic `status: "failed"` record and are **never charged**.
- **Automatic deduplication:** Submitting `stripe.com` and `https://www.stripe.com/` in the same run enriches and bills `stripe.com` only **once**.
- **Strict spending cap:** Honors Apify's `maxTotalChargeUsd` budget limit immediately via `eventChargeLimitReached` — halting further enrichment cleanly the moment your budget is reached.

---

## AI Agents & MCP (`mcp.apify.com`)

Give your AI sales, SDR, RevOps, or market-research agent live B2B domain enrichment over the **Model Context Protocol (MCP)** via Apify's hosted MCP server (`https://mcp.apify.com`).

### Connect in Claude Desktop, Cursor, or Any MCP Client

```json
{
  "mcpServers": {
    "apify": {
      "url": "https://mcp.apify.com?actors=keratinous_molecule_o2d/b2b-contact-mx-enricher",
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

---

## Built for Speed & Security

- **Pure Node.js ESM + Live DNS:** Fast cold starts and sub-second per-domain enrichment without headless browser bloat or residential proxy bills.
- **Hardened SSRF Protection:** Whitelists `http:`/`https:` only, validates all resolved IPv4/IPv6 DNS records before every request and every redirect hop (max 5 hops), blocks loopback/private/link-local/CGNAT/metadata/IPv4-mapped IPv6 ranges, pins resolved IPs against DNS rebinding, and enforces a strict 2 MB response cap (including gzip decompression bomb protection).

---

**Author:** [VelaGrid Labs](https://apify.com)  
**Support & Feedback:** Open an issue directly on the Actor's Issues tab on Apify Store.
