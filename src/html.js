import * as cheerio from 'cheerio';

// HTML parsing cost grows with (nesting depth × tags), so cap the opening + closing tags parsed.
export const MAX_HTML_TAGS = 40_000;

/**
 * Parse untrusted HTML with htmlparser2. The default parse5 backend can take minutes (or run out
 * of memory) on deeply nested / mis-nested markup that fits within the 2 MB response cap.
 * @param {string} html
 */
export function loadHtml(html) {
    const tagStart = /<\/?[a-zA-Z]/g;
    let tags = 0;
    let match;
    let bounded = html;
    while ((match = tagStart.exec(html)) !== null) {
        tags += 1;
        if (tags > MAX_HTML_TAGS) {
            bounded = html.slice(0, match.index);
            break;
        }
    }
    return cheerio.load(bounded, { xml: { xmlMode: false, decodeEntities: true } });
}
