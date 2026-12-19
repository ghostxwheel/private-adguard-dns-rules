// Post-processes the raw merged output of hostlist-compiler (run with
// transformations: [] - just fetch + concatenate, no processing) and
// replicates what the compiler's own "RemoveComments" + "Compress" +
// "Deduplicate" transformations do, but efficiently.
//
// Rule parsing/classification (is this a /etc/hosts line? a bare domain? an
// adblock "||domain^" rule?) is delegated straight to @adguard/
// hostlist-compiler's own rule.js utilities, so it stays byte-for-byte
// consistent with however that package defines those formats - no
// duplicated regexes to drift out of sync.
//
// What's reimplemented is only the redundant-subdomain elimination from its
// compress.js (discard "||sub.example.com^" when "||example.com^" - or any
// parent domain - already exists). The original does this with
// `filtered.splice(i, 1)` inside a loop over the full (multi-million-line)
// array. Array.splice is O(n) per call, so that pass is O(n^2) overall -
// confirmed by benchmarking it: compressing ~772K lines took ~48s, but
// ~3.4M lines (4.4x more) didn't finish in 10 minutes. This script does the
// equivalent check with a Set for membership tests and a single filter()
// pass instead, which is O(n * avg-label-depth) - effectively linear.
//
// Also normalizes "domain.com #Company - Category" leftovers - a shape
// hostlist-compiler itself doesn't recognize as any known rule format, so
// it used to pass these through untouched.
const fs = require('fs');
const readline = require('readline');
const ruleUtils = require('@adguard/hostlist-compiler/src/rule');

const INPUT = process.argv[2] || 'dns-blacklist.txt';
const OUTPUT = process.argv[3] || 'dns-blacklist.txt';
const TMP = `${OUTPUT}.tmp`;

const ADBLOCK_RULE_RE = /^(@@)?\|\|[a-z0-9_*.-]+\^(\$[a-z0-9,=~|_.-]+)?$/i;
// At least two labels, letters/digits/hyphen/underscore only, max 253 chars.
const LOOSE_HOSTNAME_RE = /^(?=.{1,253}$)([a-z0-9_-]{1,63}\.)+[a-z0-9_-]{1,63}$/i;
// IPv4 rules stay: AdGuard Home blocks DNS answers that contain the address.
// Only the hosts-file sink/loopback addresses are dropped.
const SINK_IP_RE = /^(0\.0\.0\.0|127(\.\d{1,3}){3})$/;
// Multi-label names from /etc/hosts headers (single-label ones already fail
// LOOSE_HOSTNAME_RE).
const HOSTS_FILE_NAMES = new Set(['localhost.localdomain']);

// Mirrors compress.js's extractHostnames(): "a.b.c" -> ["a.b.c", "b.c", "c"]
function parentChain(hostname) {
  const parts = hostname.split('.');
  const chain = [];
  for (let i = 0; i < parts.length; i += 1) {
    chain.push(parts.slice(i).join('.'));
  }
  return chain;
}

async function main() {
  const input = readline.createInterface({
    input: fs.createReadStream(INPUT),
    crlfDelay: Infinity,
  });

  const stats = {
    total: 0,
    droppedBang: 0,
    droppedHash: 0,
    etcHostsExpanded: 0,
    justDomain: 0,
    convertedInlineComment: 0,
    alreadyAdblock: 0,
    passedThrough: 0,
    looseHostname: 0,
    droppedInvalid: 0,
    droppedInvalidHost: 0,
  };
  const invalidSamples = [];
  const invalidHostSamples = [];

  // entries preserves original encounter order; each item is either
  // { host: 'example.com' } (compressible, subject to redundancy check)
  // or { raw: 'some literal rule text' } (kept as-is, never discarded).
  const entries = [];
  const seenHosts = new Set();
  const seenRaw = new Set();
  const allHosts = new Set(); // full hostname universe, for the redundancy pass

  // Every hostname goes through one final check, whichever parser produced it.
  // hostlist-compiler's parsers accept things that aren't usable domains:
  // "||millida.net/^" came out of loadAdblockRuleProperties with the slash
  // kept, and /etc/hosts headers yield "localhost", "local", "broadcasthost",
  // "0.0.0.0" etc. Trailing "/" and "." are stripped; what's left must have at
  // least two labels and must not be 0.0.0.0/127.x or a hosts-file name.
  function addHost(hostname) {
    const key = hostname.toLowerCase().replace(/[/.]+$/, '');
    if (!LOOSE_HOSTNAME_RE.test(key) || SINK_IP_RE.test(key) || HOSTS_FILE_NAMES.has(key)) {
      stats.droppedInvalidHost++;
      if (invalidHostSamples.length < 10) invalidHostSamples.push(hostname.slice(0, 120));
      return;
    }
    allHosts.add(key);
    if (!seenHosts.has(key)) {
      seenHosts.add(key);
      entries.push({ host: key });
    }
  }

  function addRaw(text) {
    if (!seenRaw.has(text)) {
      seenRaw.add(text);
      entries.push({ raw: text });
    }
  }

  for await (const line of input) {
    stats.total++;

    if (line.trim().length === 0) {
      stats.droppedBlank = (stats.droppedBlank || 0) + 1;
      continue;
    }
    if (line.startsWith('!')) {
      stats.droppedBang++;
      continue;
    }
    if (line.trimStart().startsWith('#')) {
      stats.droppedHash++;
      continue;
    }

    // Already-well-formed "||domain^" (with no other modifiers).
    const adblockProps = ruleUtils.loadAdblockRuleProperties(line);
    if (adblockProps.hostname && !adblockProps.whitelist && !adblockProps.options) {
      stats.alreadyAdblock++;
      addHost(adblockProps.hostname);
      continue;
    }

    // "0.0.0.0 domain.com [domain2 ...] [#comment]" style lines.
    if (ruleUtils.isEtcHostsRule(line)) {
      const { hostnames } = ruleUtils.loadEtcHostsRuleProperties(line);
      if (hostnames.length > 0) {
        stats.etcHostsExpanded++;
        for (const h of hostnames) addHost(h);
        continue;
      }
    }

    // Bare "domain.com" lines.
    if (ruleUtils.isJustDomain(line)) {
      stats.justDomain++;
      addHost(line);
      continue;
    }

    // "domain.com #Company - Category" - not recognized by any of the
    // above (the trailing comment breaks isJustDomain's whole-string
    // match, and it doesn't start with an IP so isEtcHostsRule rejects it
    // too), so hostlist-compiler leaves these untouched. Clean them up.
    const hashIdx = line.indexOf(' #');
    if (hashIdx !== -1) {
      const domain = line.slice(0, hashIdx).trim();
      if (ruleUtils.isJustDomain(domain)) {
        stats.convertedInlineComment++;
        addHost(domain);
        continue;
      }
    }

    // Anything left is only kept if it's a well-formed adblock network rule
    // (e.g. "@@||example.com^" or "||example.com^$important") or a hostname
    // that isJustDomain rejects only for an underscore ("fb_servpub-a.akamaihd.net").
    // Everything else is dropped rather than passed through: a source that
    // returns an HTML page instead of a list (adblock.mahakala.is did) would
    // otherwise inject markup/JS into the output, and some lists contain bare
    // words ("club", "date") or header text that aren't hostnames at all.
    const trimmed = line.trim();
    if (ADBLOCK_RULE_RE.test(trimmed)) {
      stats.passedThrough++;
      addRaw(trimmed);
      continue;
    }
    // Also accepts a trailing "/" or "." ("millida.net/"), which addHost strips.
    const noTrailing = trimmed.replace(/[/.]+$/, '');
    if (LOOSE_HOSTNAME_RE.test(noTrailing)) {
      stats.looseHostname++;
      addHost(noTrailing);
      continue;
    }
    // Same for "||millida.net/^".
    const slashRule = trimmed.match(/^\|\|([a-z0-9_.-]+)[/.]+\^$/i);
    if (slashRule && LOOSE_HOSTNAME_RE.test(slashRule[1])) {
      stats.looseHostname++;
      addHost(slashRule[1]);
      continue;
    }
    stats.droppedInvalid++;
    if (invalidSamples.length < 10) invalidSamples.push(trimmed.slice(0, 120));
  }

  // Redundancy pass: discard a host if any of its parent domains (not
  // itself) is also present - same rule as compress.js, computed via a Set
  // instead of repeated array splicing.
  const discard = new Set();
  for (const key of seenHosts) {
    const chain = parentChain(key);
    for (let i = 1; i < chain.length; i += 1) {
      if (allHosts.has(chain[i])) {
        discard.add(key);
        break;
      }
    }
  }

  const output = fs.createWriteStream(TMP);
  let outputLines = 0;
  let redundantSubdomains = 0;
  for (const entry of entries) {
    if (entry.host !== undefined) {
      if (discard.has(entry.host)) {
        redundantSubdomains++;
        continue;
      }
      output.write(`||${entry.host}^\n`);
    } else {
      output.write(`${entry.raw}\n`);
    }
    outputLines++;
  }

  await new Promise((resolve) => output.end(resolve));
  fs.renameSync(TMP, OUTPUT);

  console.log('[normalize-blacklist] input lines:', stats.total);
  console.log('[normalize-blacklist] dropped "!" comment lines:', stats.droppedBang);
  console.log('[normalize-blacklist] dropped "#" comment/separator lines:', stats.droppedHash);
  console.log('[normalize-blacklist] already "||domain^" lines:', stats.alreadyAdblock);
  console.log('[normalize-blacklist] /etc/hosts-style lines expanded:', stats.etcHostsExpanded);
  console.log('[normalize-blacklist] bare "just domain" lines:', stats.justDomain);
  console.log('[normalize-blacklist] converted "domain #comment" lines:', stats.convertedInlineComment);
  console.log('[normalize-blacklist] kept adblock rules with modifiers/exceptions:', stats.passedThrough);
  console.log('[normalize-blacklist] loose hostnames (e.g. underscores):', stats.looseHostname);
  console.log('[normalize-blacklist] dropped invalid lines:', stats.droppedInvalid);
  if (invalidSamples.length > 0) {
    console.log('[normalize-blacklist] invalid line samples:', JSON.stringify(invalidSamples));
  }
  console.log('[normalize-blacklist] dropped invalid hostnames:', stats.droppedInvalidHost);
  if (invalidHostSamples.length > 0) {
    console.log('[normalize-blacklist] invalid hostname samples:', JSON.stringify(invalidHostSamples));
  }
  console.log('[normalize-blacklist] discarded as redundant subdomains:', redundantSubdomains);
  console.log('[normalize-blacklist] output lines:', outputLines);
}

main().catch((err) => {
  console.error('[normalize-blacklist] failed:', err);
  process.exit(1);
});
