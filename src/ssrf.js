import dns from 'node:dns/promises';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import zlib from 'node:zlib';

export const MAX_RESPONSE_BYTES = 2 * 1024 * 1024; // 2 MB hard cap
export const DEFAULT_MAX_REDIRECTS = 5;
export const DEFAULT_TIMEOUT_MS = 12_000;
export const DEFAULT_USER_AGENT =
    'Mozilla/5.0 (compatible; VelaGridB2BEnricher/1.0; +https://apify.com)';

const REDIRECT_STATUS_CODES = new Set([301, 302, 303, 307, 308]);

const BLOCKED_HOSTNAMES = new Set([
    'localhost',
    'localhost.localdomain',
    'ip6-localhost',
    'ip6-loopback',
    'metadata.google.internal',
    'metadata.goog',
    'instance-data',
    'instance-data.ec2.internal',
]);

const BLOCKED_HOSTNAME_SUFFIXES = [
    '.localhost',
    '.local',
    '.localdomain',
    '.internal',
    '.home.arpa',
];

export class SsrfError extends Error {
    /**
     * @param {string} code
     * @param {string} message
     */
    constructor(code, message) {
        super(message);
        this.name = 'SsrfError';
        this.code = code;
    }
}

/**
 * Strip trailing occurrences of a single character in linear time.
 * (`/x+$/` backtracks quadratically on attacker-controlled `xxxx…xy` strings.)
 * @param {string} str
 * @param {string} char
 */
export function trimTrailing(str, char) {
    let end = str.length;
    while (end > 0 && str[end - 1] === char) end -= 1;
    return str.slice(0, end);
}

/**
 * Parse a dotted-quad IPv4 string into an unsigned 32-bit integer, or null if invalid.
 * @param {string} ip
 * @returns {number | null}
 */
export function parseIpv4ToInt(ip) {
    if (typeof ip !== 'string') return null;
    const parts = ip.split('.');
    if (parts.length !== 4) return null;
    let value = 0;
    for (const part of parts) {
        if (!/^\d{1,3}$/.test(part)) return null;
        if (part.length > 1 && part.startsWith('0')) return null;
        const octet = Number(part);
        if (octet < 0 || octet > 255) return null;
        value = (value * 256) + octet;
    }
    return value >>> 0;
}

/**
 * @param {string} cidr
 * @returns {{ network: number, mask: number }}
 */
function compileIpv4Cidr(cidr) {
    const [ipStr, prefixStr] = cidr.split('/');
    const ipInt = parseIpv4ToInt(ipStr);
    const prefix = Number(prefixStr);
    if (ipInt === null || !Number.isInteger(prefix) || prefix < 0 || prefix > 32) {
        throw new Error(`Invalid IPv4 CIDR: ${cidr}`);
    }
    const mask = prefix === 0 ? 0 : ((0xffffffff << (32 - prefix)) >>> 0);
    return { network: (ipInt & mask) >>> 0, mask };
}

const BLOCKED_IPV4_RANGES = [
    '0.0.0.0/8',          // "This" network (RFC 1122)
    '10.0.0.0/8',         // Private-Use (RFC 1918)
    '100.64.0.0/10',      // Shared Address Space / CGNAT (RFC 6598)
    '127.0.0.0/8',        // Loopback (RFC 1122)
    '168.63.129.16/32',   // Azure platform / metadata virtual IP
    '169.254.0.0/16',     // Link-Local & Cloud Metadata (RFC 3927)
    '172.16.0.0/12',      // Private-Use (RFC 1918)
    '192.0.0.0/24',       // IETF Protocol Assignments (RFC 6890)
    '192.0.2.0/24',       // TEST-NET-1 (RFC 5737)
    '192.88.99.0/24',     // 6to4 Relay Anycast (RFC 7526)
    '192.168.0.0/16',     // Private-Use (RFC 1918)
    '198.18.0.0/15',      // Benchmarking (RFC 2544)
    '198.51.100.0/24',    // TEST-NET-2 (RFC 5737)
    '203.0.113.0/24',     // TEST-NET-3 (RFC 5737)
    '224.0.0.0/4',        // Multicast (RFC 5771)
    '240.0.0.0/4',        // Reserved & Broadcast 255.255.255.255 (RFC 1112)
].map(compileIpv4Cidr);

/**
 * Parse an IPv6 string (including :: compression and embedded IPv4) into a 128-bit BigInt.
 * Returns null if invalid.
 * @param {string} rawIp
 * @returns {bigint | null}
 */
export function parseIpv6ToBigInt(rawIp) {
    if (typeof rawIp !== 'string') return null;
    let ip = rawIp.trim().toLowerCase();
    if (ip.startsWith('[') && ip.endsWith(']')) {
        ip = ip.slice(1, -1);
    }
    // Strip zone ID if present (zone-qualified addresses are link-local anyway)
    const zoneIdx = ip.indexOf('%');
    if (zoneIdx !== -1) {
        ip = ip.slice(0, zoneIdx);
    }
    if (!ip || ip.includes(':::')) return null;

    // Handle embedded IPv4 tail (e.g. ::ffff:127.0.0.1 or 64:ff9b::10.0.0.1)
    const lastColon = ip.lastIndexOf(':');
    if (lastColon !== -1 && ip.slice(lastColon + 1).includes('.')) {
        const ipv4Part = ip.slice(lastColon + 1);
        const ipv4Int = parseIpv4ToInt(ipv4Part);
        if (ipv4Int === null) return null;
        const high16 = ((ipv4Int >>> 16) & 0xffff).toString(16);
        const low16 = (ipv4Int & 0xffff).toString(16);
        ip = `${ip.slice(0, lastColon)}:${high16}:${low16}`;
    }

    const doubleColonParts = ip.split('::');
    if (doubleColonParts.length > 2) return null;

    let groups;
    if (doubleColonParts.length === 2) {
        const left = doubleColonParts[0] ? doubleColonParts[0].split(':') : [];
        const right = doubleColonParts[1] ? doubleColonParts[1].split(':') : [];
        const missing = 8 - (left.length + right.length);
        if (missing < 1) return null;
        groups = [...left, ...Array(missing).fill('0'), ...right];
    } else {
        groups = ip.split(':');
        if (groups.length !== 8) return null;
    }

    let result = 0n;
    for (const group of groups) {
        if (!/^[0-9a-f]{1,4}$/.test(group)) return null;
        result = (result << 16n) | BigInt(parseInt(group, 16));
    }
    return result;
}

/**
 * @param {string} cidr
 * @returns {{ network: bigint, mask: bigint }}
 */
function compileIpv6Cidr(cidr) {
    const [ipStr, prefixStr] = cidr.split('/');
    const ipBig = parseIpv6ToBigInt(ipStr);
    const prefix = Number(prefixStr);
    if (ipBig === null || !Number.isInteger(prefix) || prefix < 0 || prefix > 128) {
        throw new Error(`Invalid IPv6 CIDR: ${cidr}`);
    }
    const shift = BigInt(128 - prefix);
    const mask = prefix === 0 ? 0n : (((1n << 128n) - 1n) ^ ((1n << shift) - 1n));
    return { network: ipBig & mask, mask };
}

const BLOCKED_IPV6_RANGES = [
    '::/128',             // Unspecified
    '::1/128',            // Loopback
    '::/96',              // IPv4-compatible IPv6 (deprecated)
    '::ffff:0:0/96',      // IPv4-mapped IPv6 (e.g. ::ffff:127.0.0.1, ::ffff:169.254.169.254)
    '64:ff9b::/96',       // NAT64 Well-Known Prefix
    '64:ff9b:1::/48',     // NAT64 Local-Use
    '100::/64',           // Discard-Only
    '2001::/23',          // IETF Protocol Assignments (incl. Teredo, ORCHID, benchmarking)
    '2001:db8::/32',      // Documentation
    '2002::/16',          // 6to4
    '3fff::/20',          // Documentation (RFC 9637)
    'fc00::/7',           // Unique Local Address (ULA)
    'fe80::/10',          // Link-Local
    'fec0::/10',          // Site-Local (deprecated)
    'ff00::/8',           // Multicast
].map(compileIpv6Cidr);

// Only 2000::/3 is globally routable unicast; everything else is non-public by definition.
const GLOBAL_UNICAST_IPV6 = compileIpv6Cidr('2000::/3');

/**
 * Returns true if an IPv4 or IPv6 address belongs to any loopback, private,
 * link-local, CGNAT, metadata, multicast, reserved, or IPv4-mapped IPv6 range.
 * Fails closed (returns true) on unparseable inputs.
 * @param {string} rawIp
 * @returns {boolean}
 */
export function isBlockedIp(rawIp) {
    if (typeof rawIp !== 'string') return true;
    const trimmed = rawIp.trim();
    if (!trimmed) return true;
    // Zone-scoped IPv6 (e.g. fe80::1%eth0) is always non-public
    if (trimmed.includes('%')) return true;

    const stripped = trimmed.startsWith('[') && trimmed.endsWith(']')
        ? trimmed.slice(1, -1)
        : trimmed;

    const ipVersion = net.isIP(stripped);
    if (ipVersion === 4) {
        const ipInt = parseIpv4ToInt(stripped);
        if (ipInt === null) return true;
        return BLOCKED_IPV4_RANGES.some(({ network, mask }) => ((ipInt & mask) >>> 0) === network);
    }

    if (ipVersion === 6 || stripped.includes(':')) {
        const ipBig = parseIpv6ToBigInt(stripped);
        if (ipBig === null) return true;
        if ((ipBig & GLOBAL_UNICAST_IPV6.mask) !== GLOBAL_UNICAST_IPV6.network) return true;
        return BLOCKED_IPV6_RANGES.some(({ network, mask }) => (ipBig & mask) === network);
    }

    // Fail closed for unrecognized IP strings
    return true;
}

/**
 * Check whether a hostname is explicitly local/internal/metadata.
 * @param {string} hostname
 * @returns {boolean}
 */
export function isBlockedHostname(hostname) {
    if (typeof hostname !== 'string') return true;
    const clean = trimTrailing(hostname.trim().toLowerCase(), '.');
    if (!clean) return true;
    if (clean.includes('%') || /\s/.test(clean)) return true;
    if (BLOCKED_HOSTNAMES.has(clean)) return true;
    if (BLOCKED_HOSTNAME_SUFFIXES.some((suffix) => clean.endsWith(suffix))) return true;
    return false;
}

/**
 * Normalize a user-supplied domain or URL string into a canonical domain and starting URL.
 * Rejects non-http(s) protocols, embedded credentials, and malformed hostnames.
 * @param {string} rawInput
 * @returns {{ domain: string, startUrl: string, hadExplicitScheme: boolean }}
 */
export function normalizeTargetDomain(rawInput) {
    if (typeof rawInput !== 'string') {
        throw new SsrfError('INVALID_INPUT', 'Domain input must be a non-empty string');
    }
    const trimmed = rawInput.trim();
    if (!trimmed || trimmed.length > 2048 || /[\s\r\n\t]/.test(trimmed)) {
        throw new SsrfError('INVALID_INPUT', `Invalid domain or URL: "${rawInput}"`);
    }

    // `example.com:443/path` is a host with a port, not a URL with scheme `example.com:`
    const isHostWithPort = /^[^/:?#@]+\.[^/:?#@]+:\d{1,5}(?:[/?#]|$)/.test(trimmed);
    const hasScheme = !isHostWithPort && /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed);
    const candidate = hasScheme ? trimmed : `https://${trimmed}`;

    let parsed;
    try {
        parsed = new URL(candidate);
    } catch {
        throw new SsrfError('INVALID_URL', `Malformed URL or domain: "${rawInput}"`);
    }

    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        throw new SsrfError(
            'INVALID_PROTOCOL',
            `Blocked protocol "${parsed.protocol}" — only http: and https: are allowed`,
        );
    }

    if (parsed.username || parsed.password) {
        throw new SsrfError('SSRF_BLOCKED', 'URLs with embedded credentials are not allowed');
    }

    const rawHost = trimTrailing(parsed.hostname.toLowerCase(), '.');
    const hostWithoutBrackets = rawHost.startsWith('[') && rawHost.endsWith(']')
        ? rawHost.slice(1, -1)
        : rawHost;

    if (!hostWithoutBrackets || hostWithoutBrackets.length > 253) {
        throw new SsrfError('INVALID_HOST', `Invalid hostname in "${rawInput}"`);
    }

    if (isBlockedHostname(hostWithoutBrackets)) {
        throw new SsrfError('SSRF_BLOCKED_HOST', `Blocked local/internal hostname: ${hostWithoutBrackets}`);
    }

    // If hostname is an IP literal (IPv4 or IPv6), validate immediately
    if (net.isIP(hostWithoutBrackets) !== 0 || hostWithoutBrackets.includes(':')) {
        if (isBlockedIp(hostWithoutBrackets)) {
            throw new SsrfError('SSRF_BLOCKED_IP', `Blocked non-public IP literal: ${hostWithoutBrackets}`);
        }
        throw new SsrfError('INVALID_HOST', `Direct IP addresses are not valid B2B domains: ${hostWithoutBrackets}`);
    }

    // Must contain at least one dot for a valid public domain name
    if (!hostWithoutBrackets.includes('.')) {
        throw new SsrfError('INVALID_HOST', `Hostname must be a fully qualified domain: ${hostWithoutBrackets}`);
    }

    const canonicalDomain = hostWithoutBrackets.startsWith('www.') && hostWithoutBrackets.slice(4).includes('.')
        ? hostWithoutBrackets.slice(4)
        : hostWithoutBrackets;

    const startUrl = hasScheme
        ? `${parsed.protocol}//${parsed.host}${parsed.pathname || '/'}${parsed.search}`
        : `https://${hostWithoutBrackets}${parsed.port ? `:${parsed.port}` : ''}/`;

    return {
        domain: canonicalDomain,
        startUrl,
        hadExplicitScheme: hasScheme,
    };
}

/**
 * Default DNS lookup wrapper returning all A and AAAA records with a timeout.
 * @param {string} hostname
 * @param {number} timeoutMs
 * @returns {Promise<Array<{ address: string, family: number }>>}
 */
async function defaultDnsLookupAll(hostname, timeoutMs) {
    let timer;
    try {
        const lookupPromise = dns.lookup(hostname, { all: true, verbatim: true });
        const timeoutPromise = new Promise((_, reject) => {
            timer = setTimeout(() => {
                reject(new SsrfError('DNS_TIMEOUT', `DNS resolution timed out for ${hostname}`));
            }, timeoutMs);
            if (typeof timer.unref === 'function') timer.unref();
        });
        return await Promise.race([lookupPromise, timeoutPromise]);
    } finally {
        clearTimeout(timer);
    }
}

/**
 * Validate a URL's protocol, hostname, and ALL resolved DNS A/AAAA records.
 * Returns the parsed URL and a pinned safe IP address to prevent DNS rebinding.
 *
 * @param {string} rawUrl
 * @param {{
 *   dnsLookup?: (hostname: string) => Promise<Array<{ address: string, family: number }>>,
 *   timeoutMs?: number,
 * }} [options]
 * @returns {Promise<{
 *   url: URL,
 *   pinnedAddress: { address: string, family: number },
 *   resolvedAddresses: Array<{ address: string, family: number }>,
 * }>}
 */
export async function validateAndResolveUrl(rawUrl, options = {}) {
    let parsed;
    try {
        parsed = new URL(rawUrl);
    } catch {
        throw new SsrfError('INVALID_URL', `Invalid URL: ${rawUrl}`);
    }

    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        throw new SsrfError(
            'INVALID_PROTOCOL',
            `Blocked protocol "${parsed.protocol}" — only http: and https: are allowed`,
        );
    }

    if (parsed.username || parsed.password) {
        throw new SsrfError('SSRF_BLOCKED', 'URLs with embedded credentials are not allowed');
    }

    const hostname = trimTrailing(parsed.hostname.toLowerCase(), '.');
    const strippedHost = hostname.startsWith('[') && hostname.endsWith(']')
        ? hostname.slice(1, -1)
        : hostname;

    if (isBlockedHostname(strippedHost)) {
        throw new SsrfError('SSRF_BLOCKED_HOST', `Blocked local/internal hostname: ${strippedHost}`);
    }

    // Handle IP literals directly
    const ipFamily = net.isIP(strippedHost);
    if (ipFamily !== 0 || strippedHost.includes(':')) {
        if (isBlockedIp(strippedHost)) {
            throw new SsrfError('SSRF_BLOCKED_IP', `Blocked non-public IP address: ${strippedHost}`);
        }
        const pinned = { address: strippedHost, family: ipFamily || 6 };
        return { url: parsed, pinnedAddress: pinned, resolvedAddresses: [pinned] };
    }

    const dnsTimeout = Math.min(options.timeoutMs ?? DEFAULT_TIMEOUT_MS, 5_000);
    let records;
    try {
        records = options.dnsLookup
            ? await options.dnsLookup(strippedHost)
            : await defaultDnsLookupAll(strippedHost, dnsTimeout);
    } catch (err) {
        if (err instanceof SsrfError) throw err;
        throw new SsrfError('DNS_ERROR', `DNS resolution failed for ${strippedHost}: ${err.message}`);
    }

    if (!Array.isArray(records) || records.length === 0) {
        throw new SsrfError('DNS_ERROR', `No DNS A/AAAA records found for ${strippedHost}`);
    }

    // Check EVERY resolved A and AAAA address — reject if ANY record points to a private/blocked range
    for (const rec of records) {
        const addr = typeof rec === 'string' ? rec : rec?.address;
        if (!addr || isBlockedIp(addr)) {
            throw new SsrfError(
                'SSRF_BLOCKED_IP',
                `DNS for ${strippedHost} resolved to blocked IP address: ${addr}`,
            );
        }
    }

    const normalizedRecords = records.map((rec) => {
        if (typeof rec === 'string') {
            return { address: rec, family: net.isIP(rec) || 4 };
        }
        return { address: rec.address, family: rec.family || net.isIP(rec.address) || 4 };
    });

    // Prefer IPv4 when both IPv4 and IPv6 exist for reliable Docker/cloud egress
    const pinnedAddress = normalizedRecords.find((r) => r.family === 4) ?? normalizedRecords[0];

    return {
        url: parsed,
        pinnedAddress,
        resolvedAddresses: normalizedRecords,
    };
}

/**
 * Read a Node.js readable HTTP response stream with decompression and a strict byte cap
 * applied to both compressed wire bytes and decompressed output bytes (defends against gzip bombs).
 *
 * @param {import('node:http').IncomingMessage} res
 * @param {import('node:http').ClientRequest} req
 * @param {{ maxBytes: number, strictSizeLimit?: boolean }} options
 * @returns {Promise<{ buffer: Buffer, truncated: boolean, wireBytes: number }>}
 */
export function readBoundedResponse(res, req, { maxBytes = MAX_RESPONSE_BYTES, strictSizeLimit = false } = {}) {
    return new Promise((resolve, reject) => {
        const encoding = String(res.headers['content-encoding'] || '').trim().toLowerCase();
        let rawBytes = 0;
        let outputBytes = 0;
        let truncated = false;
        let settled = false;
        const chunks = [];

        let stream = res;
        let decompressor = null;

        if (encoding === 'gzip' || encoding === 'x-gzip') {
            decompressor = zlib.createGunzip();
        } else if (encoding === 'deflate') {
            decompressor = zlib.createInflate();
        } else if (encoding === 'br') {
            decompressor = zlib.createBrotliDecompress();
        }

        const finish = (err, result) => {
            if (settled) return;
            settled = true;
            if (err) {
                reject(err);
            } else {
                resolve(result);
            }
        };

        const stopStreams = () => {
            if (decompressor && !decompressor.destroyed) {
                decompressor.destroy();
            }
            if (!res.destroyed) {
                res.destroy();
            }
            if (req && !req.destroyed) {
                req.destroy();
            }
        };

        // Guard raw wire size before decompression
        res.on('data', (chunk) => {
            if (settled) return;
            rawBytes += chunk.length;
            if (rawBytes > maxBytes) {
                if (strictSizeLimit) {
                    finish(new SsrfError('RESPONSE_TOO_LARGE', `Response exceeded ${maxBytes} bytes limit`));
                    stopStreams();
                } else if (decompressor) {
                    truncated = true;
                    finish(null, {
                        buffer: Buffer.concat(chunks, outputBytes),
                        truncated: true,
                        wireBytes: rawBytes,
                    });
                    stopStreams();
                }
            }
        });

        res.on('error', (err) => {
            if (settled || truncated) return;
            finish(err);
            stopStreams();
        });

        if (decompressor) {
            res.pipe(decompressor);
            stream = decompressor;
            decompressor.on('error', (err) => {
                if (settled || truncated) return;
                finish(err);
                stopStreams();
            });
        }

        stream.on('data', (chunk) => {
            if (settled) return;
            if (outputBytes + chunk.length > maxBytes) {
                if (strictSizeLimit) {
                    finish(new SsrfError('RESPONSE_TOO_LARGE', `Decoded response exceeded ${maxBytes} bytes limit`));
                    stopStreams();
                    return;
                }
                const remaining = maxBytes - outputBytes;
                if (remaining > 0) {
                    chunks.push(chunk.subarray(0, remaining));
                    outputBytes += remaining;
                }
                truncated = true;
                finish(null, {
                    buffer: Buffer.concat(chunks, outputBytes),
                    truncated: true,
                    wireBytes: rawBytes,
                });
                stopStreams();
                return;
            }
            chunks.push(chunk);
            outputBytes += chunk.length;
        });

        stream.on('end', () => {
            finish(null, {
                buffer: Buffer.concat(chunks, outputBytes),
                truncated,
                wireBytes: rawBytes,
            });
        });

        stream.on('close', () => {
            if (!settled && truncated) {
                finish(null, {
                    buffer: Buffer.concat(chunks, outputBytes),
                    truncated: true,
                    wireBytes: rawBytes,
                });
            }
        });
    });
}

/**
 * Execute a single HTTP/HTTPS request pinned to a pre-validated IP address.
 * Does NOT follow redirects automatically.
 *
 * @param {URL} url
 * @param {{ address: string, family: number }} pinnedAddress
 * @param {{
 *   method?: string,
 *   headers?: Record<string, string>,
 *   timeoutMs: number,
 *   maxBytes: number,
 *   strictSizeLimit?: boolean,
 *   allowedContentTypes?: string[] | null,
 * }} options
 */
function executePinnedRequest(url, pinnedAddress, options) {
    return new Promise((resolve, reject) => {
        const isHttps = url.protocol === 'https:';
        const transport = isHttps ? https : http;
        const method = options.method || 'GET';
        const bareHost = trimTrailing(url.hostname.replace(/^\[|\]$/g, ''), '.');

        let settled = false;
        let timer;

        const finish = (err, value) => {
            if (settled) return;
            settled = true;
            clearTimeout(timer);
            if (err) reject(err);
            else resolve(value);
        };

        const req = transport.request(
            {
                protocol: url.protocol,
                hostname: bareHost,
                port: url.port ? Number(url.port) : (isHttps ? 443 : 80),
                path: `${url.pathname}${url.search}`,
                method,
                // SNI + certificate verification use the real hostname; the socket goes to the pinned IP.
                // RFC 6066 forbids IP literals in SNI.
                servername: isHttps && !net.isIP(bareHost) ? bareHost : '',
                // No connection pooling: a socket must never be reused across validations.
                agent: false,
                headers: {
                    'user-agent': DEFAULT_USER_AGENT,
                    accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,text/plain;q=0.8,*/*;q=0.5',
                    'accept-encoding': 'gzip, deflate, br',
                    'accept-language': 'en-US,en;q=0.9',
                    connection: 'close',
                    ...options.headers,
                },
                lookup: (_host, lookupOpts, cb) => {
                    if (typeof lookupOpts === 'function') {
                        cb = lookupOpts;
                        lookupOpts = {};
                    }
                    if (lookupOpts && lookupOpts.all) {
                        cb(null, [{ address: pinnedAddress.address, family: pinnedAddress.family }]);
                    } else {
                        cb(null, pinnedAddress.address, pinnedAddress.family);
                    }
                },
            },
            async (res) => {
                const status = res.statusCode ?? 0;
                const headers = {};
                for (const [k, v] of Object.entries(res.headers)) {
                    headers[k.toLowerCase()] = Array.isArray(v) ? v.join(', ') : (v ?? '');
                }

                // On redirects or HEAD requests, drop the connection and return headers. Draining the
                // body instead would let a server stream forever after the timeout was cleared.
                if (REDIRECT_STATUS_CODES.has(status) || method === 'HEAD') {
                    finish(null, {
                        status,
                        headers,
                        body: '',
                        byteLength: 0,
                        truncated: false,
                        skippedByContentType: false,
                    });
                    res.destroy();
                    req.destroy();
                    return;
                }

                // Optional Content-Type gate to avoid downloading binary assets
                if (Array.isArray(options.allowedContentTypes) && options.allowedContentTypes.length > 0) {
                    const ct = (headers['content-type'] || '').toLowerCase();
                    if (ct && !options.allowedContentTypes.some((allowed) => ct.includes(allowed))) {
                        res.destroy();
                        req.destroy();
                        finish(null, {
                            status,
                            headers,
                            body: '',
                            byteLength: 0,
                            truncated: false,
                            skippedByContentType: true,
                        });
                        return;
                    }
                }

                try {
                    const { buffer, truncated } = await readBoundedResponse(res, req, {
                        maxBytes: options.maxBytes,
                        strictSizeLimit: options.strictSizeLimit,
                    });
                    finish(null, {
                        status,
                        headers,
                        body: buffer.toString('utf8'),
                        byteLength: buffer.length,
                        truncated,
                        skippedByContentType: false,
                    });
                } catch (err) {
                    finish(err);
                }
            },
        );

        timer = setTimeout(() => {
            req.destroy();
            finish(new SsrfError('TIMEOUT', `Request timed out after ${options.timeoutMs}ms for ${url.href}`));
        }, options.timeoutMs);
        if (typeof timer.unref === 'function') timer.unref();

        req.on('error', (err) => {
            if (settled) return;
            finish(err);
        });

        req.end();
    });
}

/**
 * Perform an SSRF-safe HTTP/HTTPS fetch with:
 * - http:/https: protocol whitelist
 * - DNS A/AAAA pre-resolution & IP validation before EVERY request and EVERY redirect hop
 * - TCP socket IP pinning (prevents DNS rebinding)
 * - Manual redirect handling (max 5 hops by default)
 * - Hard 2 MB response size cap (wire + decompressed)
 * - Deadline timeout across all hops
 *
 * @param {string} startUrl
 * @param {{
 *   method?: string,
 *   headers?: Record<string, string>,
 *   timeoutMs?: number,
 *   maxRedirects?: number,
 *   maxBytes?: number,
 *   strictSizeLimit?: boolean,
 *   allowedContentTypes?: string[] | null,
 *   dnsLookup?: (hostname: string) => Promise<Array<{ address: string, family: number }>>,
 * }} [options]
 * @returns {Promise<{
 *   url: string,
 *   status: number,
 *   headers: Record<string, string>,
 *   body: string,
 *   byteLength: number,
 *   truncated: boolean,
 *   redirectCount: number,
 *   skippedByContentType: boolean,
 * }>}
 */
export async function safeFetch(startUrl, options = {}) {
    const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    const maxRedirects = options.maxRedirects ?? DEFAULT_MAX_REDIRECTS;
    const maxBytes = options.maxBytes ?? MAX_RESPONSE_BYTES;
    const deadline = Date.now() + timeoutMs;

    let currentUrl = startUrl;
    let redirectCount = 0;

    while (true) {
        const remainingMs = deadline - Date.now();
        if (remainingMs <= 0) {
            throw new SsrfError('TIMEOUT', `Request timed out after ${timeoutMs}ms for ${startUrl}`);
        }

        const { url, pinnedAddress } = await validateAndResolveUrl(currentUrl, {
            dnsLookup: options.dnsLookup,
            timeoutMs: remainingMs,
        });

        const hopRemainingMs = Math.max(250, deadline - Date.now());
        const doRequest = options._requestFn ?? executePinnedRequest;
        const response = await doRequest(url, pinnedAddress, {
            method: options.method || 'GET',
            headers: options.headers,
            timeoutMs: hopRemainingMs,
            maxBytes,
            strictSizeLimit: options.strictSizeLimit,
            allowedContentTypes: options.allowedContentTypes,
        });

        if (REDIRECT_STATUS_CODES.has(response.status)) {
            const location = response.headers.location;
            if (!location) {
                return {
                    url: url.href,
                    status: response.status,
                    headers: response.headers,
                    body: response.body,
                    byteLength: response.byteLength,
                    truncated: response.truncated,
                    redirectCount,
                    skippedByContentType: response.skippedByContentType,
                };
            }

            if (redirectCount >= maxRedirects) {
                throw new SsrfError(
                    'TOO_MANY_REDIRECTS',
                    `Exceeded maximum redirects (${maxRedirects}) starting from ${startUrl}`,
                );
            }

            let nextUrl;
            try {
                nextUrl = new URL(location, url).href;
            } catch {
                throw new SsrfError('INVALID_REDIRECT', `Invalid redirect Location header: ${location}`);
            }

            redirectCount += 1;
            currentUrl = nextUrl;
            continue;
        }

        return {
            url: url.href,
            status: response.status,
            headers: response.headers,
            body: response.body,
            byteLength: response.byteLength,
            truncated: response.truncated,
            redirectCount,
            skippedByContentType: response.skippedByContentType,
        };
    }
}
