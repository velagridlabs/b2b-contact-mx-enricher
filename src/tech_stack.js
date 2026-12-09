import { loadHtml } from './html.js';

/**
 * 80+ high-precision B2B technology signatures matched against HTTP headers,
 * <script src>, <link href>, <meta name="generator">, and targeted HTML/inline JS markers.
 *
 * These regexes run on up to 2 MB of untrusted input: never use an unbounded wildcard
 * (`.*`, `[^>]+`, `[^"']*`) between two literals. Bound it, or use a DOM `selectors` entry.
 */
export const TECH_SIGNATURES = [
    // =========================================================================
    // CRM, Marketing Automation & Revenue Intelligence
    // =========================================================================
    {
        name: 'HubSpot',
        category: 'crm_marketing',
        scripts: [/js\.hs-scripts\.com/i, /js\.hsforms\.net/i, /js\.hs-analytics\.net/i, /js\.hubspot\.com/i, /hs-banner\.com/i],
        html: [/id=["']hs-script-loader["']/i, /hbspt\.forms\.create/i],
        headers: [['set-cookie', /hubspotutk=/i]],
    },
    {
        name: 'HubSpot CMS',
        category: 'cms_framework',
        headers: [['x-powered-by', /hubspot/i], ['x-hs-content-group-id', /.+/]],
        metaGenerator: [/\bhubspot\b/i],
        html: [/hs-cta-wrapper/i, /<!--\s*start coded template:/i],
    },
    {
        name: 'Salesforce',
        category: 'crm_marketing',
        scripts: [/pi\.pardot\.com/i, /salesforceliveagent\.com/i, /force\.com\/embeddedservice/i, /salesforce\.com\/embeddedservice/i],
        html: [/piAId\s*=\s*['"]\d+['"]/i, /embedded_svc\.init/i, /webto\.salesforce\.com/i],
    },
    {
        name: 'Marketo',
        category: 'crm_marketing',
        scripts: [/munchkin\.marketo\.net/i, /marketo\.com\/js\/forms2/i],
        html: [/MktoForms2\.loadForm/i, /Munchkin\.init\(/i],
    },
    {
        name: 'Klaviyo',
        category: 'crm_marketing',
        scripts: [/static\.klaviyo\.com/i, /a\.klaviyo\.com/i],
        html: [/window\._learnq\b/i, /klaviyo\.push\(/i],
    },
    {
        name: 'Mailchimp',
        category: 'crm_marketing',
        scripts: [/chimpstatic\.com/i, /mc\.us\d+\.list-manage\.com/i],
        html: [/list-manage\.com\/subscribe\/post/i, /id=["']mc-embedded-subscribe-form["']/i],
    },
    {
        name: 'ActiveCampaign',
        category: 'crm_marketing',
        scripts: [/diffuser-cdn\.app-us1\.com/i, /trackcmp\.net/i, /\.activehosted\.com\/f\/embed/i],
        html: [/vgo\(['"]setAccount['"]/i],
    },
    {
        name: 'Pipedrive',
        category: 'crm_marketing',
        scripts: [/leadbooster-chat\.pipedrive\.com/i, /webforms\.pipedrive\.com/i],
        html: [/pipedriveLeadboosterConfig/i],
    },
    {
        name: 'Apollo.io',
        category: 'crm_marketing',
        scripts: [/assets\.apollo\.io\/micro\/website-tracker/i],
        html: [/trackingFunctions\.onLoad\(/i],
    },
    {
        name: 'Clearbit',
        category: 'crm_marketing',
        scripts: [/tag\.clearbitscripts\.com/i, /reveal\.clearbit\.com/i],
    },
    {
        name: '6sense',
        category: 'crm_marketing',
        scripts: [/j\.6sc\.co/i, /b\.6sc\.co/i],
        html: [/window\._6si\b/i],
    },
    {
        name: 'ZoomInfo',
        category: 'crm_marketing',
        scripts: [/ws\.zoominfo\.com/i, /schedule\.zoominfo\.com/i],
    },
    {
        name: 'Brevo',
        category: 'crm_marketing',
        scripts: [/sibautomation\.com/i, /cdn\.brevo\.com/i],
        html: [/window\.sendinblue\b/i, /window\.Brevo\b/i],
    },
    {
        name: 'Chili Piper',
        category: 'crm_marketing',
        scripts: [/js\.chilipiper\.com/i, /js\.na\.chilipiper\.com/i],
        html: [/ChiliPiper\.submit\(/i],
    },
    {
        name: 'Customer.io',
        category: 'crm_marketing',
        scripts: [/assets\.customer\.io\/assets\/track/i, /cdp\.customer\.io/i],
    },

    // =========================================================================
    // Customer Support & Live Chat
    // =========================================================================
    {
        name: 'Intercom',
        category: 'support_chat',
        scripts: [/widget\.intercom\.io/i, /js\.intercomcdn\.com/i],
        html: [/window\.intercomSettings\b/i, /Intercom\(['"]boot['"]/i],
    },
    {
        name: 'Drift',
        category: 'support_chat',
        scripts: [/js\.driftt\.com/i],
        html: [/drift\.load\(/i, /driftt\.com\/include/i],
    },
    {
        name: 'Crisp',
        category: 'support_chat',
        scripts: [/client\.crisp\.chat/i],
        html: [/window\.\$crisp\b/i, /CRISP_WEBSITE_ID/i],
    },
    {
        name: 'Zendesk',
        category: 'support_chat',
        scripts: [/static\.zdassets\.com/i, /ekr\.zdassets\.com/i, /assets\.zendesk\.com/i],
        html: [/zE\(['"]webWidget['"]/i, /zESettings/i],
    },
    {
        name: 'Freshdesk',
        category: 'support_chat',
        scripts: [/wchat\.freshchat\.com/i, /widget\.freshworks\.com/i, /euc-widget\.freshworks\.com/i, /freshdesk\.com\/.{0,200}widget/i],
        html: [/FreshworksWidget\(/i, /fcWidget\.init/i],
    },
    {
        name: 'Front',
        category: 'support_chat',
        scripts: [/chat-assets\.frontapp\.com/i],
        html: [/window\.FrontChat\b/i],
    },
    {
        name: 'Help Scout',
        category: 'support_chat',
        scripts: [/beacon-v2\.helpscout\.net/i],
        html: [/window\.Beacon\(['"]init['"]/i],
    },
    {
        name: 'Tidio',
        category: 'support_chat',
        scripts: [/code\.tidio\.co/i],
    },
    {
        name: 'LiveChat',
        category: 'support_chat',
        scripts: [/cdn\.livechatinc\.com/i],
        html: [/window\.__lc\s*=/i],
    },
    {
        name: 'Gorgias',
        category: 'support_chat',
        scripts: [/config\.gorgias\.chat/i],
    },

    // =========================================================================
    // Analytics, Product Telemetry & Observability
    // =========================================================================
    {
        name: 'Google Analytics 4',
        category: 'analytics',
        scripts: [/googletagmanager\.com\/gtag\/js\?[^"']{0,300}id=G-[A-Z0-9]+/i],
        html: [/gtag\(\s*['"]config['"]\s*,\s*['"]G-[A-Z0-9]{6,}['"]/i, /googletagmanager\.com\/gtag\/js\?id=G-[A-Z0-9]+/i],
    },
    {
        name: 'Google Tag Manager',
        category: 'analytics',
        scripts: [/googletagmanager\.com\/gtm\.js/i],
        html: [/googletagmanager\.com\/ns\.html\?id=GTM-[A-Z0-9]+/i, /['"]GTM-[A-Z0-9]{4,}['"]/],
    },
    {
        name: 'PostHog',
        category: 'analytics',
        scripts: [/(?:us|eu|app|cdn|us-assets|eu-assets)\.i?\.?posthog\.com/i, /posthog\.com\/static\/array\.js/i],
        html: [/posthog\.init\(/i, /phc_[A-Za-z0-9]{20,}/],
    },
    {
        name: 'Mixpanel',
        category: 'analytics',
        scripts: [/cdn\.mxpnl\.com/i, /api-js\.mixpanel\.com/i],
        html: [/mixpanel\.init\(/i],
    },
    {
        name: 'Amplitude',
        category: 'analytics',
        scripts: [/cdn\.amplitude\.com/i, /api2\.amplitude\.com/i],
        html: [/amplitude\.getInstance\(/i, /amplitude\.init\(/i],
    },
    {
        name: 'Plausible',
        category: 'analytics',
        scripts: [/plausible\.io\/js\//i],
        selectors: ['script[data-domain][src*="/js/script"]'],
        html: [
            /plausible\.io\/js\/script/i,
            /window\.plausible\s*=\s*window\.plausible/i,
        ],
    },
    {
        name: 'Segment',
        category: 'analytics',
        scripts: [/cdn\.segment\.com\/analytics\.js/i, /cdn\.segment\.io\/analytics\.js/i],
        html: [/analytics\.load\(\s*['"][A-Za-z0-9]{16,}['"]\s*\)/i],
    },
    {
        name: 'Hotjar',
        category: 'analytics',
        scripts: [/static\.hotjar\.com/i],
        html: [/window\._hjSettings\b/i, /h\.hj\s*=\s*h\.hj/i],
    },
    {
        name: 'Microsoft Clarity',
        category: 'analytics',
        scripts: [/clarity\.ms\/tag\//i],
        html: [/clarity\.ms\/tag\//i],
    },
    {
        name: 'Fathom Analytics',
        category: 'analytics',
        scripts: [/cdn\.usefathom\.com/i],
        html: [/cdn\.usefathom\.com\/script\.js/i],
    },
    {
        name: 'Heap',
        category: 'analytics',
        scripts: [/cdn\.heapanalytics\.com/i],
        html: [/heap\.load\(/i],
    },
    {
        name: 'FullStory',
        category: 'analytics',
        scripts: [/edge\.fullstory\.com/i, /fullstory\.com\/s\/fs\.js/i],
        html: [/window\['_fs_host'\]/i, /window\._fs_org\b/i],
    },
    {
        name: 'Sentry',
        category: 'analytics',
        scripts: [/browser\.sentry-cdn\.com/i, /js\.sentry-cdn\.com/i],
        html: [/Sentry\.init\(/i, /ingest(?:\.[a-z0-9-]+)?\.sentry\.io/i],
        headers: [['sentry-trace', /.+/]],
    },
    {
        name: 'Datadog RUM',
        category: 'analytics',
        scripts: [/datadoghq-browser-agent\.com/i],
        html: [/window\.DD_RUM\b/i],
    },
    {
        name: 'RudderStack',
        category: 'analytics',
        scripts: [/cdn\.rudderlabs\.com/i],
        html: [/rudderanalytics\.load\(/i],
    },
    {
        name: 'Pendo',
        category: 'analytics',
        scripts: [/cdn\.pendo\.io/i],
        html: [/pendo\.initialize\(/i],
    },
    {
        name: 'Matomo',
        category: 'analytics',
        scripts: [/matomo\.js/i, /piwik\.js/i],
        html: [/_paq\.push\(\s*\[\s*['"]trackPageView['"]/i],
    },
    {
        name: 'Umami',
        category: 'analytics',
        scripts: [/cloud\.umami\.is\/script\.js/i, /analytics\.umami\.is\/script\.js/i],
        html: [/data-website-id=["'][0-9a-f-]{36}["'][^<>]{0,300}umami/i],
    },

    // =========================================================================
    // CMS, Site Builders & Web Frameworks
    // =========================================================================
    {
        name: 'Next.js',
        category: 'cms_framework',
        headers: [['x-powered-by', /next\.js/i], ['x-nextjs-cache', /.+/], ['x-nextjs-matched-path', /.+/]],
        scripts: [/\/_next\/static\//i],
        selectors: ['script#__NEXT_DATA__'],
        html: [/self\.__next_f\.push/i],
    },
    {
        name: 'Nuxt',
        category: 'cms_framework',
        headers: [['x-powered-by', /\bnuxt\b/i]],
        scripts: [/\/_nuxt\//i],
        html: [/window\.__NUXT__/i, /id=["']__nuxt["']/i],
    },
    {
        name: 'Astro',
        category: 'cms_framework',
        metaGenerator: [/^astro\b/i],
        scripts: [/\/_astro\//i],
        html: [/<astro-island\b/i, /data-astro-cid-/i],
    },
    {
        name: 'Webflow',
        category: 'cms_framework',
        metaGenerator: [/\bwebflow\b/i],
        scripts: [/assets\.website-files\.com/i, /cdn\.prod\.website-files\.com/i, /d3e54v103j8qbb\.cloudfront\.net\/js\/jquery/i],
        links: [/assets\.website-files\.com/i, /cdn\.prod\.website-files\.com/i],
        html: [/data-wf-site=["'][a-f0-9]{16,}["']/i, /data-wf-page=["'][a-f0-9]{16,}["']/i],
    },
    {
        name: 'Framer',
        category: 'cms_framework',
        metaGenerator: [/\bframer\b/i],
        scripts: [/framerusercontent\.com/i, /events\.framer\.com/i],
        links: [/framerusercontent\.com/i],
        html: [/data-framer-hydrate/i, /id=["']__framer-badge-container["']/i],
    },
    {
        name: 'WordPress',
        category: 'cms_framework',
        metaGenerator: [/\bwordpress\b/i],
        scripts: [/\/wp-content\//i, /\/wp-includes\//i],
        links: [/\/wp-content\//i, /\/wp-json\//i],
        headers: [['x-powered-by', /wordpress/i], ['link', /rel="https:\/\/api\.w\.org\/"/i]],
    },
    {
        name: 'Ghost',
        category: 'cms_framework',
        metaGenerator: [/^ghost\b/i],
        headers: [['x-powered-by', /\bghost\b/i], ['x-ghost-cache-status', /.+/]],
        scripts: [/\/ghost\/api\//i, /unpkg\.com\/@tryghost\//i],
    },
    {
        name: 'Shopify',
        category: 'cms_framework',
        headers: [['x-shopify-stage', /.+/], ['x-sorting-hat-shopid', /.+/], ['powered-by', /shopify/i]],
        scripts: [/cdn\.shopify\.com/i],
        links: [/cdn\.shopify\.com/i],
        html: [/Shopify\.theme\s*=/i, /Shopify\.shop\s*=/i],
    },
    {
        name: 'Wix',
        category: 'cms_framework',
        metaGenerator: [/\bwix\.com\b/i],
        headers: [['x-wix-request-id', /.+/]],
        scripts: [/static\.parastorage\.com/i, /static\.wixstatic\.com/i],
        links: [/static\.wixstatic\.com/i],
    },
    {
        name: 'Squarespace',
        category: 'cms_framework',
        headers: [['server', /\bsquarespace\b/i], ['x-servedby', /squarespace/i]],
        scripts: [/static1\.squarespace\.com/i, /assets\.squarespace\.com/i],
        html: [/<!--\s*This is Squarespace\.\s*-->/i, /Static\.SQUARESPACE_CONTEXT/i],
    },
    {
        name: 'Drupal',
        category: 'cms_framework',
        metaGenerator: [/\bdrupal\b/i],
        headers: [['x-generator', /\bdrupal\b/i], ['x-drupal-cache', /.+/], ['x-drupal-dynamic-cache', /.+/]],
        html: [/data-drupal-selector=/i, /drupalSettings/],
    },
    {
        name: 'Gatsby',
        category: 'cms_framework',
        metaGenerator: [/^gatsby\b/i],
        html: [/id=["']___gatsby["']/i, /window\.___gatsby/i],
    },
    {
        name: 'SvelteKit',
        category: 'cms_framework',
        html: [/__sveltekit_[a-z0-9]+/i, /data-sveltekit-preload-data/i],
    },
    {
        name: 'Remix',
        category: 'cms_framework',
        html: [/window\.__remixContext\b/i, /window\.__remixManifest\b/i],
    },
    {
        name: 'Contentful',
        category: 'cms_framework',
        links: [/images\.ctfassets\.net/i, /cdn\.contentful\.com/i],
        html: [/images\.ctfassets\.net\//i],
    },
    {
        name: 'Sanity',
        category: 'cms_framework',
        links: [/cdn\.sanity\.io/i],
        html: [/cdn\.sanity\.io\/images\//i],
    },
    {
        name: 'Storyblok',
        category: 'cms_framework',
        links: [/a\.storyblok\.com/i, /a2\.storyblok\.com/i],
        html: [/a\.storyblok\.com\/f\//i],
    },

    // =========================================================================
    // Payments & Billing
    // =========================================================================
    {
        name: 'Stripe',
        category: 'payments',
        scripts: [/js\.stripe\.com/i, /checkout\.stripe\.com/i],
        links: [/js\.stripe\.com/i, /checkout\.stripe\.com/i, /billing\.stripe\.com/i],
        html: [/js\.stripe\.com\/v3/i, /Stripe\(\s*['"]pk_(?:live|test)_/i],
    },
    {
        name: 'Paddle',
        category: 'payments',
        scripts: [/cdn\.paddle\.com/i],
        html: [/Paddle\.Setup\(/i, /Paddle\.Initialize\(/i],
    },
    {
        name: 'Lemon Squeezy',
        category: 'payments',
        scripts: [/assets\.lemonsqueezy\.com\/lemon\.js/i, /app\.lemonsqueezy\.com\/js/i],
        html: [/lemonsqueezy\.com\/checkout/i],
    },
    {
        name: 'Chargebee',
        category: 'payments',
        scripts: [/js\.chargebee\.com/i],
        html: [/Chargebee\.init\(/i],
    },
    {
        name: 'Braintree',
        category: 'payments',
        scripts: [/js\.braintreegateway\.com/i],
        html: [/braintree\.client\.create/i],
    },
    {
        name: 'PayPal',
        category: 'payments',
        scripts: [/paypal\.com\/sdk\/js/i, /paypalobjects\.com\/api\/checkout/i],
    },
    {
        name: 'Adyen',
        category: 'payments',
        scripts: [/checkoutshopper-(?:live|test)\.adyen\.com/i],
        html: [/AdyenCheckout\(/i],
    },
    {
        name: 'Recurly',
        category: 'payments',
        scripts: [/js\.recurly\.com/i],
        html: [/recurly\.configure\(/i],
    },

    // =========================================================================
    // Auth, Identity, Databases & Security
    // =========================================================================
    {
        name: 'Auth0',
        category: 'auth_security',
        scripts: [/cdn\.auth0\.com/i],
        html: [/\.auth0\.com\/authorize/i, /createAuth0Client/i],
    },
    {
        name: 'Clerk',
        category: 'auth_security',
        scripts: [/clerk\.browser\.js/i, /\.clerk\.accounts\.dev/i],
        html: [/data-clerk-publishable-key=/i, /window\.Clerk\b/i, /pk_(?:live|test)_[A-Za-z0-9]{20,}clerk/i],
    },
    {
        name: 'Okta',
        category: 'auth_security',
        scripts: [/global\.oktacdn\.com/i, /oktacdn\.com/i],
        html: [/oktaSignIn/i],
    },
    {
        name: 'WorkOS',
        category: 'auth_security',
        scripts: [/cdn\.workos\.com/i],
        html: [/api\.workos\.com\/sso/i],
    },
    {
        name: 'Supabase',
        category: 'auth_security',
        html: [/https:\/\/[a-z0-9-]+\.supabase\.co/i],
    },
    {
        name: 'Firebase',
        category: 'auth_security',
        scripts: [/gstatic\.com\/firebasejs\//i, /\/__\/firebase\//i],
        html: [/firebaseapp\.com/i],
    },
    {
        name: 'reCAPTCHA',
        category: 'auth_security',
        scripts: [/google\.com\/recaptcha\/api\.js/i, /recaptcha\.net\/recaptcha\/api\.js/i],
        html: [/class=["'][^"']*\bg-recaptcha\b/i],
    },
    {
        name: 'Cloudflare Turnstile',
        category: 'auth_security',
        scripts: [/challenges\.cloudflare\.com\/turnstile/i],
        html: [/class=["'][^"']*\bcf-turnstile\b/i],
    },
    {
        name: 'hCaptcha',
        category: 'auth_security',
        scripts: [/js\.hcaptcha\.com/i, /hcaptcha\.com\/1\/api\.js/i],
        html: [/class=["'][^"']*\bh-captcha\b/i],
    },

    // =========================================================================
    // Cloud, CDN & Hosting Infrastructure
    // =========================================================================
    {
        name: 'Cloudflare',
        category: 'infrastructure',
        headers: [['cf-ray', /.+/], ['server', /\bcloudflare\b/i], ['cf-cache-status', /.+/]],
        scripts: [/cdnjs\.cloudflare\.com/i, /static\.cloudflareinsights\.com/i],
    },
    {
        name: 'Vercel',
        category: 'infrastructure',
        headers: [['x-vercel-id', /.+/], ['server', /\bvercel\b/i], ['x-vercel-cache', /.+/]],
        scripts: [/\/_vercel\/insights\/script\.js/i, /va\.vercel-scripts\.com/i],
    },
    {
        name: 'Netlify',
        category: 'infrastructure',
        headers: [['x-nf-request-id', /.+/], ['server', /\bnetlify\b/i]],
    },
    {
        name: 'AWS CloudFront',
        category: 'infrastructure',
        headers: [['x-amz-cf-id', /.+/], ['x-amz-cf-pop', /.+/], ['via', /cloudfront/i]],
    },
    {
        name: 'Fastly',
        category: 'infrastructure',
        headers: [['x-fastly-request-id', /.+/], ['x-served-by', /^cache-[a-z0-9-]+/i]],
    },
    {
        name: 'Akamai',
        category: 'infrastructure',
        headers: [['x-akamai-transformed', /.+/], ['server', /akamaighost/i]],
        scripts: [/\.akamaihd\.net/i],
    },
    {
        name: 'Fly.io',
        category: 'infrastructure',
        headers: [['fly-request-id', /.+/], ['server', /^fly\//i]],
    },
    {
        name: 'Render',
        category: 'infrastructure',
        headers: [['x-render-origin-server', /.+/]],
    },
    {
        name: 'Heroku',
        category: 'infrastructure',
        headers: [['via', /\bvegur\b/i]],
    },

    // =========================================================================
    // Scheduling, Forms, Paid Acquisition & Consent
    // =========================================================================
    {
        name: 'Calendly',
        category: 'growth_tools',
        scripts: [/assets\.calendly\.com/i],
        links: [/assets\.calendly\.com/i],
        html: [/calendly-inline-widget/i, /Calendly\.initPopupWidget/i],
    },
    {
        name: 'Cal.com',
        category: 'growth_tools',
        scripts: [/app\.cal\.com\/embed\/embed\.js/i, /cal\.com\/embed\/embed\.js/i],
    },
    {
        name: 'Typeform',
        category: 'growth_tools',
        scripts: [/embed\.typeform\.com/i],
        html: [/data-tf-live=/i, /data-tf-widget=/i],
    },
    {
        name: 'Tally',
        category: 'growth_tools',
        scripts: [/tally\.so\/widgets\/embed\.js/i],
    },
    {
        name: 'LinkedIn Insight Tag',
        category: 'growth_tools',
        scripts: [/snap\.licdn\.com\/li\.lms-analytics/i],
        html: [/_linkedin_partner_id\s*=/i],
    },
    {
        name: 'Meta Pixel',
        category: 'growth_tools',
        scripts: [/connect\.facebook\.net\/[^"']{0,200}\/fbevents\.js/i],
        html: [/fbq\(\s*['"]init['"]/i],
    },
    {
        name: 'Google Ads',
        category: 'growth_tools',
        scripts: [/googleadservices\.com\/pagead\/conversion/i, /googletagmanager\.com\/gtag\/js\?[^"']{0,300}id=AW-/i],
        html: [/gtag\(\s*['"]config['"]\s*,\s*['"]AW-\d+['"]/i],
    },
    {
        name: 'Cookiebot',
        category: 'growth_tools',
        scripts: [/consent\.cookiebot\.com/i],
        html: [/id=["']Cookiebot["']/i],
    },
    {
        name: 'OneTrust',
        category: 'growth_tools',
        scripts: [/cdn\.cookielaw\.org/i, /optanon\.blob\.core\.windows\.net/i],
        html: [/id=["']onetrust-consent-sdk["']/i],
    },
];


/**
 * Applicant-tracking-system (ATS) signatures: a reliable B2B hiring-intent signal.
 * `urls` match script/link/anchor/iframe URLs only (never prose), `html` matches embed markers.
 * Every pattern is literal-anchored with no unbounded wildcards (URLs are capped before matching).
 */
export const ATS_SIGNATURES = [
    {
        name: 'Greenhouse',
        category: 'hiring_ats',
        urls: [/\/\/(?:boards|job-boards)(?:\.eu)?\.greenhouse\.io(?=[/:?#]|$)/i],
        html: [/\bgrnhse_app\b/i],
    },
    {
        name: 'Lever',
        category: 'hiring_ats',
        urls: [/\/\/(?:jobs|api)(?:\.eu)?\.lever\.co(?=[/:?#]|$)/i],
    },
    {
        name: 'Ashby',
        category: 'hiring_ats',
        urls: [/\/\/jobs\.ashbyhq\.com(?=[/:?#]|$)/i],
        html: [/\bashby_embed\b/i],
    },
    {
        name: 'Workable',
        category: 'hiring_ats',
        urls: [/\/\/apply\.workable\.com(?=[/:?#]|$)/i, /\/\/(?:[a-z0-9-]{1,63}\.){1,2}workable\.com\/j\//i],
    },
    {
        name: 'BambooHR',
        category: 'hiring_ats',
        urls: [/\/\/(?:[a-z0-9-]{1,63}\.){0,2}bamboohr\.com\/(?:careers|jobs)(?=[/?#]|$)/i],
    },
];

/**
 * Detect B2B technologies from a single page's HTML, HTTP response headers, and optional Cheerio instance.
 *
 * @param {{
 *   html?: string,
 *   headers?: Record<string, string>,
 *   $?: import('cheerio').CheerioAPI,
 * }} input
 * @returns {Array<{ name: string, category: string }>}
 */
export function detectTechStack({ html = '', headers = {}, $ = null } = {}) {
    return matchSignatures(TECH_SIGNATURES, { html, headers, $ });
}

/**
 * Detect the applicant-tracking system(s) behind a careers page from a page's scripts, links,
 * iframes and embed markers. Independent of the (optional) full tech-stack detection.
 *
 * @param {{ html?: string, $?: import('cheerio').CheerioAPI | null }} input
 * @returns {string[]} sorted ATS platform names
 */
export function detectAtsPlatforms({ html = '', $ = null } = {}) {
    return matchSignatures(ATS_SIGNATURES, { html, headers: {}, $ })
        .map((d) => d.name)
        .sort((a, b) => a.localeCompare(b));
}

// ATS signatures are part of the regular tech stack too (category `hiring_ats`)
TECH_SIGNATURES.push(...ATS_SIGNATURES);

const MAX_COLLECTED_URLS = 3_000;
const MAX_COLLECTED_URL_LENGTH = 2_048;

/**
 * Match a signature list against a page. Collected URLs are bounded in count and length.
 * @param {typeof TECH_SIGNATURES} signatures
 * @param {{ html: string, headers: Record<string, any>, $: import('cheerio').CheerioAPI | null }} page
 * @returns {Array<{ name: string, category: string }>}
 */
function matchSignatures(signatures, { html, headers, $ }) {
    const normalizedHeaders = {};
    for (const [k, v] of Object.entries(headers || {})) {
        normalizedHeaders[k.toLowerCase()] = Array.isArray(v) ? v.join(', ') : String(v ?? '');
    }

    const doc = $ ?? (html ? loadHtml(html) : null);

    const scriptSrcs = [];
    const linkHrefs = [];
    const pageUrls = []; // script src, link href, anchor href, iframe src (for `urls` signatures)
    const metaGenerators = [];

    const collect = (list, value) => {
        if (value && list.length < MAX_COLLECTED_URLS) {
            list.push(value.length > MAX_COLLECTED_URL_LENGTH ? value.slice(0, MAX_COLLECTED_URL_LENGTH) : value);
        }
    };

    if (doc) {
        doc('script[src]').each((_, el) => {
            const src = doc(el).attr('src');
            collect(scriptSrcs, src);
            collect(pageUrls, src);
        });
        doc('link[href]').each((_, el) => {
            const href = doc(el).attr('href');
            collect(linkHrefs, href);
            collect(pageUrls, href);
        });
        doc('a[href]').each((_, el) => collect(pageUrls, doc(el).attr('href')));
        doc('iframe[src]').each((_, el) => collect(pageUrls, doc(el).attr('src')));
        doc('meta[name="generator" i]').each((_, el) => {
            const content = doc(el).attr('content');
            if (content) metaGenerators.push(content);
        });
    }

    const detected = [];
    const seen = new Set();

    for (const sig of signatures) {
        if (seen.has(sig.name)) continue;

        let matched = false;

        if (!matched && sig.headers) {
            for (const [hdrName, regex] of sig.headers) {
                const val = normalizedHeaders[hdrName.toLowerCase()];
                if (val && regex.test(val)) {
                    matched = true;
                    break;
                }
            }
        }

        if (!matched && sig.metaGenerator && metaGenerators.length > 0) {
            matched = sig.metaGenerator.some((re) => metaGenerators.some((gen) => re.test(gen)));
        }

        if (!matched && sig.scripts && scriptSrcs.length > 0) {
            matched = sig.scripts.some((re) => scriptSrcs.some((src) => re.test(src)));
        }

        if (!matched && sig.links && linkHrefs.length > 0) {
            matched = sig.links.some((re) => linkHrefs.some((href) => re.test(href)));
        }

        if (!matched && sig.urls && pageUrls.length > 0) {
            matched = sig.urls.some((re) => pageUrls.some((u) => re.test(u)));
        }

        if (!matched && sig.selectors && doc) {
            matched = sig.selectors.some((selector) => doc(selector).length > 0);
        }

        if (!matched && sig.html && html) {
            matched = sig.html.some((re) => re.test(html));
        }

        if (matched) {
            seen.add(sig.name);
            detected.push({ name: sig.name, category: sig.category });
        }
    }

    return detected;
}

/**
 * Merge technology detections across multiple crawled pages of a domain.
 * @param {Array<Array<{ name: string, category: string }>>} detectionLists
 * @returns {{ techStack: string[], techStackByCategory: Record<string, string[]> }}
 */
export function mergeTechDetections(detectionLists) {
    const byName = new Map();
    for (const list of detectionLists) {
        if (!Array.isArray(list)) continue;
        for (const item of list) {
            if (item && item.name && !byName.has(item.name)) {
                byName.set(item.name, item.category || 'other');
            }
        }
    }

    const techStack = [...byName.keys()].sort((a, b) => a.localeCompare(b));
    /** @type {Record<string, string[]>} */
    const techStackByCategory = {};

    for (const name of techStack) {
        const cat = byName.get(name);
        if (!techStackByCategory[cat]) techStackByCategory[cat] = [];
        techStackByCategory[cat].push(name);
    }

    return { techStack, techStackByCategory };
}
