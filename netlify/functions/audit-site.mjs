import { GoogleGenAI } from "@google/genai";

const USER_AGENT =
  "Mozilla/5.0 (compatible; CiteVisibilityBot/1.0; +https://cite.thecitationagency.com/audit/)";

const AI_CRAWLERS = [
  { id: "Googlebot", label: "Google Search / AI Overviews", role: "search" },
  { id: "Bingbot", label: "Bing / Copilot Search", role: "search" },
  { id: "OAI-SearchBot", label: "ChatGPT Search (Citations)", role: "search" },
  { id: "PerplexityBot", label: "Perplexity AI Search", role: "search" },
  { id: "Claude-SearchBot", label: "Claude Search (Citations)", role: "search" },
  { id: "GPTBot", label: "OpenAI Model Training", role: "training" },
  { id: "ClaudeBot", label: "Anthropic Model Training", role: "training" },
  { id: "Google-Extended", label: "Google Gemini Training", role: "training" },
];

const CHALLENGE_TITLE_RE =
  /^(?:just a moment\.{0,3}|attention required!?\s*(?:\|\s*cloudflare)?|checking your browser.*|verify you are human.*|human verification|bot verification|ddos[- ]guard|one more step|access denied|request blocked)$/i;

const LOCAL_SCHEMA_TYPES = new Set([
  "localbusiness",
  "homeandconstructionbusiness",
  "generalcontractor",
  "roofingcontractor",
  "plumber",
  "electrician",
  "hvacbusiness",
  "housepainter",
  "autorepair",
  "movingcompany",
  "locksmith",
  "landscaper",
  "organization",
  "professionalservice",
  "realestateagent",
  "dentist",
  "legalservice",
  "accountingservice",
  "restaurant",
]);

function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
    },
  });
}

function isPrivateOrBlockedHost(hostname) {
  const h = String(hostname || "").toLowerCase().trim();
  if (!h || !h.includes(".")) return true;
  if (
    h === "localhost" ||
    h.endsWith(".local") ||
    h.endsWith(".internal") ||
    h.endsWith(".localhost") ||
    h === "0.0.0.0" ||
    h.startsWith("127.") ||
    h.startsWith("10.") ||
    h.startsWith("192.168.") ||
    h.startsWith("169.254.") ||
    /^172\.(1[6-9]|2\d|3[0-1])\./.test(h) ||
    h.includes(":")
  ) {
    return true;
  }
  return false;
}

function normalizeUrl(raw) {
  let s = String(raw || "").trim();
  if (!s) return null;
  if (!/^https?:\/\//i.test(s)) s = `https://${s}`;
  try {
    const u = new URL(s);
    if (!["http:", "https:"].includes(u.protocol)) return null;
    if (isPrivateOrBlockedHost(u.hostname)) return null;
    return u;
  } catch {
    return null;
  }
}

async function safeFetch(url, timeoutMs = 7000, maxBytes = 450000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const t0 = Date.now();
  try {
    const res = await fetch(url, {
      redirect: "follow",
      signal: controller.signal,
      headers: {
        "User-Agent": USER_AGENT,
        Accept: "text/html,application/xhtml+xml,text/plain,application/xml;q=0.9,*/*;q=0.8",
      },
    });
    const finalUrl = res.url || url;
    try {
      const parsedFinal = new URL(finalUrl);
      if (isPrivateOrBlockedHost(parsedFinal.hostname)) {
        throw new Error("Blocked redirect target");
      }
    } catch {
      throw new Error("Invalid redirect target");
    }

    const reader = res.body?.getReader();
    let text = "";
    if (reader) {
      const decoder = new TextDecoder("utf-8", { fatal: false });
      let received = 0;
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        received += value.byteLength;
        text += decoder.decode(value, { stream: true });
        if (received >= maxBytes) {
          try { await reader.cancel(); } catch {}
          break;
        }
      }
      text += decoder.decode();
    } else {
      text = (await res.text()).slice(0, maxBytes);
    }

    return {
      ok: res.ok,
      status: res.status,
      finalUrl,
      ms: Date.now() - t0,
      contentType: res.headers.get("content-type") || "",
      xRobotsTag: res.headers.get("x-robots-tag") || "",
      cfMitigated: res.headers.get("cf-mitigated") || "",
      server: res.headers.get("server") || "",
      text,
    };
  } catch (err) {
    return {
      ok: false,
      status: 0,
      finalUrl: url,
      ms: Date.now() - t0,
      contentType: "",
      xRobotsTag: "",
      cfMitigated: "",
      server: "",
      text: "",
      error: err?.name === "AbortError" ? "Request timed out" : err?.message || "Fetch failed",
    };
  } finally {
    clearTimeout(timer);
  }
}

function detectBotChallenge(res) {
  if (!res) return { detected: false, provider: "", httpStatus: 0, message: "" };
  const headSample = String(res.text || "").slice(0, 12000);
  const titleMatch = headSample.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  const title = titleMatch ? decodeHtmlEntities(titleMatch[1]) : "";
  const cfMitigated = /challenge/i.test(res.cfMitigated || "");
  const hasCfMarkers =
    /cdn-cgi\/challenge-platform|__cf_chl_|cf-browser-verification|challenges\.cloudflare\.com\/turnstile|_cf_chl_opt/i.test(
      headSample
    );
  const hasOtherWafMarkers =
    /datadome\.co|perimeterx|px-captcha|incapsula|imperva|sucuri_cloudproxy|aws-waf-captcha|awswaf|akamai.*bot|captcha-delivery/i.test(
      headSample
    );
  const hasChallengeTitle = CHALLENGE_TITLE_RE.test(title);
  const challengeStatus = res.status === 403 || res.status === 429 || res.status === 503;

  const detected =
    cfMitigated ||
    (hasChallengeTitle && (challengeStatus || hasCfMarkers || hasOtherWafMarkers)) ||
    (challengeStatus && (hasCfMarkers || hasOtherWafMarkers));

  if (!detected) {
    return { detected: false, provider: "", httpStatus: res.status || 0, message: "" };
  }

  let provider = "Edge WAF / Bot Protection";
  if (cfMitigated || hasCfMarkers || /cloudflare/i.test(res.server || "")) {
    provider = "Cloudflare";
  } else if (/sucuri/i.test(headSample + (res.server || ""))) {
    provider = "Sucuri WAF";
  } else if (/datadome/i.test(headSample)) {
    provider = "DataDome";
  } else if (/aws|awswaf/i.test(headSample)) {
    provider = "AWS WAF";
  } else if (/imperva|incapsula/i.test(headSample)) {
    provider = "Imperva / Incapsula";
  } else if (/akamai/i.test(headSample + (res.server || ""))) {
    provider = "Akamai Bot Manager";
  }

  return {
    detected: true,
    provider,
    httpStatus: res.status || 0,
    message: `${provider} returned an automated bot-verification challenge (HTTP ${res.status || "blocked"}${
      title ? `, "${title}"` : ""
    }) before serving live HTML. Even when robots.txt allows search bots, strict CDN/WAF bot-challenge rules can block AI search indexers (OAI-SearchBot, PerplexityBot, Claude-SearchBot) and automated audit tools from reading your title, headings, schema, and contact details.`,
  };
}

function decodeHtmlEntities(str) {
  return String(str || "")
    .replace(/&amp;/gi, "&")
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&apos;/gi, "'")
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">")
    .replace(/&nbsp;/gi, " ")
    .replace(/\s+/g, " ")
    .trim();
}

function getMetaContent(html, attrName, attrVal) {
  const re1 = new RegExp(
    `<meta[^>]*${attrName}\\s*=\\s*["']${attrVal}["'][^>]*content\\s*=\\s*["']([^"']*)["'][^>]*>`,
    "i"
  );
  const re2 = new RegExp(
    `<meta[^>]*content\\s*=\\s*["']([^"']*)["'][^>]*${attrName}\\s*=\\s*["']${attrVal}["'][^>]*>`,
    "i"
  );
  const m = html.match(re1) || html.match(re2);
  return m ? decodeHtmlEntities(m[1]) : "";
}

function parseRobotsForBots(robotsText) {
  const lines = String(robotsText || "")
    .split(/\r?\n/)
    .map((l) => l.replace(/#.*$/, "").trim())
    .filter(Boolean);

  const groups = [];
  let currentAgents = [];
  let currentRules = [];
  const sitemaps = [];

  for (const line of lines) {
    const idx = line.indexOf(":");
    if (idx === -1) continue;
    const key = line.slice(0, idx).trim().toLowerCase();
    const val = line.slice(idx + 1).trim();

    if (key === "sitemap") {
      if (val) sitemaps.push(val);
    } else if (key === "user-agent") {
      if (currentRules.length > 0 && currentAgents.length > 0) {
        groups.push({ agents: currentAgents, rules: currentRules });
        currentAgents = [];
        currentRules = [];
      }
      currentAgents.push(val.toLowerCase());
    } else if (key === "disallow" || key === "allow") {
      currentRules.push({ type: key, path: val });
    }
  }
  if (currentAgents.length > 0) {
    groups.push({ agents: currentAgents, rules: currentRules });
  }

  function isRootBlocked(botName) {
    const b = botName.toLowerCase();
    const specific = groups.filter((g) => g.agents.some((a) => a === b));
    const wildcard = groups.filter((g) => g.agents.includes("*"));
    const applicable = specific.length > 0 ? specific : wildcard;
    if (applicable.length === 0) return false;

    let allowRoot = false;
    let disallowRoot = false;
    for (const g of applicable) {
      for (const r of g.rules) {
        if (r.type === "allow" && (r.path === "/" || r.path === "/*")) allowRoot = true;
        if (r.type === "disallow" && (r.path === "/" || r.path === "/*")) disallowRoot = true;
      }
    }
    return disallowRoot && !allowRoot;
  }

  const matrix = AI_CRAWLERS.map((bot) => ({
    bot: bot.id,
    label: bot.label,
    role: bot.role,
    allowed: !isRootBlocked(bot.id),
  }));

  return { matrix, sitemaps };
}

function isPlaceholderPhone(raw) {
  const digits = String(raw || "").replace(/\D/g, "");
  const ten = digits.length === 11 && digits.startsWith("1") ? digits.slice(1) : digits;
  if (ten.length !== 10) return true;
  const exchange = ten.slice(3, 6);
  const sub = ten.slice(6);
  return exchange === "555" || exchange === "000" || ten === "1234567890" || /^(\d)\1{6}$/.test(ten.slice(3)) || (exchange === "123" && sub === "4567");
}

function guessBrandFromTitle(title) {
  if (!title) return "";
  const parts = title.split(/\s*[|—–]\s*|\s+-\s+/).map((s) => s.trim()).filter(Boolean);
  if (parts.length <= 1) return title.trim().slice(0, 70);
  const scored = parts.map((p, idx) => {
    let score = 0;
    if (p.length >= 3 && p.length <= 42) score += 3;
    if (/\b(LLC|Inc|Co\.?|Services|Pros|Roofing|Plumbing|HVAC|Landscaping|Electric|Auto|Garage|Studio|Agency|Buildz|Construction|Remodel|Painting|Concrete)\b/i.test(p)) score += 3;
    if (idx === parts.length - 1 || idx === 0) score += 1;
    if (/^[A-Za-z\s]+,\s*[A-Z]{2}$/.test(p)) score -= 4;
    if (/^\s*(Home|Welcome|Official Site)\s*$/i.test(p)) score -= 5;
    if (p.split(/\s+/).length > 7) score -= 2;
    return { p, score };
  });
  scored.sort((a, b) => b.score - a.score);
  return scored[0]?.p || parts[0];
}

function extractLinkedProfiles(html) {
  const found = new Map();
  const platforms = [
    { name: "Google Maps / GBP", re: /^https?:\/\/(?:www\.)?(?:g\.page\/|maps\.app\.goo\.gl\/|google\.com\/maps\/place\/)/i },
    { name: "Facebook", re: /^https?:\/\/(?:www\.|m\.)?facebook\.com\/(?!sharer|share|tr\b|plugins|dialog)[a-z0-9._-]{2,}/i },
    { name: "Instagram", re: /^https?:\/\/(?:www\.)?instagram\.com\/(?!p\/|explore)[a-z0-9._]{2,}/i },
    { name: "Yelp", re: /^https?:\/\/(?:www\.)?yelp\.com\/biz\/[a-z0-9-]+/i },
    { name: "BBB", re: /^https?:\/\/(?:www\.)?bbb\.org\/us\/[^\s"'<>]+/i },
    { name: "LinkedIn", re: /^https?:\/\/(?:www\.)?linkedin\.com\/(?:company|in)\/[a-z0-9_-]+/i },
    { name: "Nextdoor", re: /^https?:\/\/(?:www\.)?nextdoor\.com\/pages\/[^\s"'<>]+/i },
    { name: "Angi", re: /^https?:\/\/(?:www\.)?angi\.com\/companylist\/[^\s"'<>]+/i },
    { name: "Clutch", re: /^https?:\/\/(?:www\.)?clutch\.co\/profile\/[^\s"'<>]+/i },
    { name: "GitHub", re: /^https?:\/\/(?:www\.)?github\.com\/[a-z0-9_-]+/i },
  ];
  for (const m of html.matchAll(/href\s*=\s*["'](https?:\/\/[^"'\s<>]+)["']/gi)) {
    const url = m[1].trim();
    for (const p of platforms) {
      if (!found.has(p.name) && p.re.test(url)) {
        found.set(p.name, { platform: p.name, url });
      }
    }
  }
  return [...found.values()];
}

function extractSchemaAndEntity(html, title, ogSiteName) {
  const types = new Set();
  const sameAs = new Set();
  const matches = [...html.matchAll(/<script[^>]*type\s*=\s*["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/gi)];

  let entityName = "";
  let entityCity = "";
  let entityPhone = "";

  function walk(node) {
    if (!node || typeof node !== "object") return;
    if (Array.isArray(node)) {
      node.forEach(walk);
      return;
    }
    const rawTypes = node["@type"]
      ? (Array.isArray(node["@type"]) ? node["@type"] : [node["@type"]]).filter((t) => typeof t === "string" && t.trim())
      : [];
    rawTypes.forEach((t) => types.add(t.trim()));

    const isBizNode = rawTypes.some((t) => LOCAL_SCHEMA_TYPES.has(t.toLowerCase()));
    if (isBizNode) {
      if (!entityName && typeof node.name === "string" && node.name.trim().length >= 2) {
        entityName = decodeHtmlEntities(node.name).slice(0, 80);
      }
      if (!entityPhone && typeof node.telephone === "string" && !isPlaceholderPhone(node.telephone)) {
        entityPhone = node.telephone.trim().slice(0, 30);
      }
      if (node.sameAs) {
        const arr = Array.isArray(node.sameAs) ? node.sameAs : [node.sameAs];
        arr.forEach((u) => {
          if (typeof u === "string" && /^https?:\/\//i.test(u.trim())) sameAs.add(u.trim());
        });
      }
    }

    if (!entityCity && node.address && typeof node.address === "object") {
      const loc = typeof node.address.addressLocality === "string" ? node.address.addressLocality.trim() : "";
      const reg = typeof node.address.addressRegion === "string" ? node.address.addressRegion.trim() : "";
      if (loc) entityCity = reg ? `${loc}, ${reg}` : loc;
    }

    if (node["@graph"]) walk(node["@graph"]);
    for (const val of Object.values(node)) {
      if (val && typeof val === "object") walk(val);
    }
  }

  let validBlocks = 0;
  for (const m of matches) {
    try {
      const parsed = JSON.parse(m[1].trim());
      validBlocks++;
      walk(parsed);
    } catch {
      // Ignore malformed JSON-LD block
    }
  }

  if (!entityName && ogSiteName) entityName = ogSiteName.slice(0, 80);
  if (!entityName && title) entityName = guessBrandFromTitle(title);

  const visibleHtml = html.replace(/<script[\s\S]*?<\/script>/gi, "").replace(/<style[\s\S]*?<\/style>/gi, "");
  if (!entityPhone) {
    for (const pm of visibleHtml.matchAll(/\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}/g)) {
      if (!isPlaceholderPhone(pm[0])) {
        entityPhone = pm[0].trim();
        break;
      }
    }
  }

  if (!entityCity) {
    const cityMatch = `${title} ${visibleHtml.slice(0, 4000)}`.match(
      /\b([A-Z][a-z]+(?:\s+[A-Z][a-z]+){0,2}),\s*(AL|AK|AZ|AR|CA|CO|CT|DE|FL|GA|HI|ID|IL|IN|IA|KS|KY|LA|ME|MD|MA|MI|MN|MS|MO|MT|NE|NV|NH|NJ|NM|NY|NC|ND|OH|OK|OR|PA|RI|SC|SD|TN|TX|UT|VT|VA|WA|WV|WI|WY)\b/
    );
    if (cityMatch) entityCity = `${cityMatch[1]}, ${cityMatch[2]}`;
  }

  const linkedProfiles = extractLinkedProfiles(html);

  return {
    blocks: validBlocks,
    types: [...types],
    entity: {
      name: entityName,
      city: entityCity,
      phone: entityPhone,
      sameAs: [...sameAs].slice(0, 8),
      linkedProfiles: linkedProfiles.slice(0, 8),
    },
  };
}

async function runDeterministicAudit(targetUrl, { businessName = "", cityTrade = "" }) {
  const origin = targetUrl.origin;
  const pageRes = await safeFetch(targetUrl.href, 7500, 450000);
  const botChallenge = detectBotChallenge(pageRes);

  let effectiveOrigin = origin;
  try {
    effectiveOrigin = new URL(pageRes.finalUrl).origin;
  } catch {}

  const [robotsRes, defaultSitemapRes, llmsRes] = await Promise.all([
    safeFetch(`${effectiveOrigin}/robots.txt`, 4000, 100000),
    safeFetch(`${effectiveOrigin}/sitemap.xml`, 4000, 200000),
    safeFetch(`${effectiveOrigin}/llms.txt`, 4000, 100000),
  ]);

  const robotsChallenged = detectBotChallenge(robotsRes).detected;
  const robotsOk = robotsRes.ok && !robotsChallenged && !/text\/html/i.test(robotsRes.contentType);
  const { matrix: crawlerMatrix, sitemaps: robotsSitemaps } = robotsOk
    ? parseRobotsForBots(robotsRes.text)
    : {
        matrix: AI_CRAWLERS.map((b) => ({ bot: b.id, label: b.label, role: b.role, allowed: true })),
        sitemaps: [],
      };

  // If /sitemap.xml wasn't found directly, check robots.txt custom sitemaps + common WordPress/Yoast paths
  let sitemapRes = defaultSitemapRes;
  let sitemapPathUsed = "/sitemap.xml";
  const isXmlSitemap = (res) =>
    res && res.ok && !detectBotChallenge(res).detected && /<(?:urlset|sitemapindex)\b/i.test(res.text);

  if (!isXmlSitemap(sitemapRes) && robotsSitemaps.length > 0) {
    const candidate = normalizeUrl(robotsSitemaps[0]);
    if (candidate) {
      const customRes = await safeFetch(candidate.href, 4000, 200000);
      if (isXmlSitemap(customRes)) {
        sitemapRes = customRes;
        sitemapPathUsed = candidate.pathname || candidate.href;
      }
    }
  }
  if (!isXmlSitemap(sitemapRes)) {
    const [idxRes, wpRes] = await Promise.all([
      safeFetch(`${effectiveOrigin}/sitemap_index.xml`, 3500, 200000),
      safeFetch(`${effectiveOrigin}/wp-sitemap.xml`, 3500, 200000),
    ]);
    if (isXmlSitemap(idxRes)) {
      sitemapRes = idxRes;
      sitemapPathUsed = "/sitemap_index.xml";
    } else if (isXmlSitemap(wpRes)) {
      sitemapRes = wpRes;
      sitemapPathUsed = "/wp-sitemap.xml";
    }
  }
  const sitemapOk = isXmlSitemap(sitemapRes);
  const sitemapUrls = sitemapOk
    ? (sitemapRes.text.match(/<loc>/gi) || []).length
    : 0;

  const llmsChallenged = detectBotChallenge(llmsRes).detected;
  const llmsOk =
    llmsRes.ok &&
    !llmsChallenged &&
    !/<html\b|<!doctype\s+html/i.test(llmsRes.text.slice(0, 400)) &&
    llmsRes.text.trim().length >= 40;

  // Never parse bot-challenge interstitial HTML as the business's real page content
  const html = botChallenge.detected ? "" : pageRes.text || "";
  const isHttps = /^https:\/\//i.test(pageRes.finalUrl);
  const titleMatch = html.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  const title = titleMatch ? decodeHtmlEntities(titleMatch[1]) : "";
  const metaDesc = getMetaContent(html, "name", "description");
  const robotsMeta = getMetaContent(html, "name", "robots");
  const viewportMeta = getMetaContent(html, "name", "viewport");
  const ogTitle = getMetaContent(html, "property", "og:title");
  const ogDesc = getMetaContent(html, "property", "og:description");
  const ogImage = getMetaContent(html, "property", "og:image");
  const ogSiteName = getMetaContent(html, "property", "og:site_name");
  const h1Match = html.match(/<h1\b[^>]*>([\s\S]*?)<\/h1>/i);
  const h1 = h1Match ? decodeHtmlEntities(h1Match[1].replace(/<[^>]+>/g, " ")) : "";
  const canonicalMatch =
    html.match(/<link[^>]*rel\s*=\s*["']canonical["'][^>]*href\s*=\s*["']([^"']+)["'][^>]*>/i) ||
    html.match(/<link[^>]*href\s*=\s*["']([^"']+)["'][^>]*rel\s*=\s*["']canonical["'][^>]*>/i);
  const canonical = canonicalMatch ? canonicalMatch[1].trim() : "";

  const hasTelLink = /href\s*=\s*["']tel:/i.test(html);
  const hasVisiblePhone = /\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}/.test(html.replace(/<script[\s\S]*?<\/script>/gi, ""));
  const hasNoindex =
    !botChallenge.detected &&
    (/\bnoindex\b/i.test(robotsMeta) || /\bnoindex\b/i.test(pageRes.xRobotsTag));

  const schema = botChallenge.detected
    ? {
        blocks: 0,
        types: [],
        entity: {
          name: businessName || "",
          city: cityTrade || "",
          phone: "",
          sameAs: [],
          linkedProfiles: [],
          source: businessName ? "user_input" : "blocked_by_waf",
        },
      }
    : (() => {
        const extracted = extractSchemaAndEntity(html, title, ogSiteName);
        return {
          ...extracted,
          entity: { ...extracted.entity, source: extracted.entity.name ? "html" : "none" },
        };
      })();
  const hasLocalSchema = schema.types.some((t) => LOCAL_SCHEMA_TYPES.has(t.toLowerCase()));
  const hasFaqSchema = schema.types.some((t) => t.toLowerCase() === "faqpage");
  const blockedSearchBots = crawlerMatrix.filter((b) => !b.allowed && b.role === "search");
  const blockedTrainingBots = crawlerMatrix.filter((b) => !b.allowed && b.role === "training");

  // Local keyword relevance check (if user gave city/trade)
  const searchTokens = `${cityTrade} ${businessName}`
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter((w) => w.length >= 4);
  const headText = `${title} ${metaDesc} ${h1}`.toLowerCase();
  const matchedTokens = [...new Set(searchTokens.filter((w) => headText.includes(w)))];

  // Build exact 10-point weighted checklist (sum = 100 pts)
  const checks = [];

  // 1. Live HTTPS & Response Speed (12 pts)
  let c1Pts = 0;
  let c1Status = "fail";
  let c1Detail = botChallenge.detected
    ? `${botChallenge.provider} intercepted live crawl with an HTTP ${pageRes.status} bot challenge in ${pageRes.ms}ms.`
    : pageRes.error
      ? `Could not load site (${pageRes.error}).`
      : `Returned HTTP ${pageRes.status} in ${pageRes.ms}ms.`;
  if (!botChallenge.detected && pageRes.ok && isHttps) {
    c1Pts = pageRes.ms <= 2200 ? 12 : 9;
    c1Status = pageRes.ms <= 2200 ? "pass" : "warn";
    c1Detail = `HTTPS 200 OK in ${pageRes.ms}ms (${pageRes.finalUrl}).`;
  } else if (!botChallenge.detected && pageRes.ok && !isHttps) {
    c1Pts = 5;
    c1Status = "warn";
    c1Detail = `Loaded over insecure HTTP (${pageRes.finalUrl})—Google & browsers flag non-HTTPS sites.`;
  }
  checks.push({
    id: "https",
    name: "HTTPS, SSL & Live Response Speed",
    points: c1Pts,
    maxPoints: 12,
    status: c1Status,
    detail: c1Detail,
  });

  // 2. Crawlability & noindex Trap (10 pts)
  const c2Ok = !botChallenge.detected && pageRes.ok && !hasNoindex;
  checks.push({
    id: "crawl",
    name: "Indexability & No-Index Trap Check",
    points: c2Ok ? 10 : 0,
    maxPoints: 10,
    status: c2Ok ? "pass" : "fail",
    detail: botChallenge.detected
      ? `Blocked by ${botChallenge.provider} bot-verification challenge (HTTP ${pageRes.status})—verify your CDN/WAF allows verified Googlebot, OAI-SearchBot, PerplexityBot, and Claude-SearchBot past challenges.`
      : !pageRes.ok
        ? "Page did not return HTTP 200 for crawlers."
        : hasNoindex
          ? `Blocked by noindex directive (${robotsMeta || pageRes.xRobotsTag})—Google & AI search cannot index this page.`
          : "Cleanly indexable—no noindex trap found in HTML meta or HTTP headers.",
  });

  // 3. robots.txt & AI Crawler Access (12 pts)
  let c3Pts = 12;
  let c3Status = "pass";
  let c3Detail = robotsOk
    ? "robots.txt found and all 8 major Google & AI search/training crawlers are allowed."
    : robotsChallenged
      ? `${botChallenge.provider || "Edge WAF"} challenged /robots.txt—crawlers may not be able to read crawl rules.`
      : "No robots.txt found (crawlers default to allowed, though explicit AI search allow rules + Sitemap line help).";
  if (!robotsOk) {
    c3Pts = robotsChallenged ? 4 : 8;
    c3Status = "warn";
  } else if (blockedSearchBots.length > 0) {
    const googleBlocked = blockedSearchBots.some((b) => b.bot === "Googlebot");
    c3Pts = Math.max(0, 12 - (googleBlocked ? 8 : 0) - blockedSearchBots.filter((b) => b.bot !== "Googlebot").length * 3);
    c3Status = googleBlocked ? "fail" : "warn";
    c3Detail = `robots.txt blocks search/citation crawlers (${blockedSearchBots.map((b) => b.bot).join(", ")})—directly limiting Google & AI search citations.`;
  } else if (blockedTrainingBots.length > 0) {
    c3Detail = `All search & AI citation crawlers are open; training-only bots (${blockedTrainingBots.map((b) => b.bot).join(", ")}) are opted out via robots.txt.`;
  }
  if (botChallenge.detected && robotsOk) {
    c3Pts = Math.min(c3Pts, 6);
    c3Status = "warn";
    c3Detail = `robots.txt permits search bots, BUT ${botChallenge.provider} challenged the live homepage (HTTP ${pageRes.status})—check edge WAF / Bot Fight Mode settings so OAI-SearchBot, PerplexityBot, and Claude-SearchBot aren't blocked upstream.`;
  }
  checks.push({
    id: "robots",
    name: "robots.txt & AI Crawler Gate Check",
    points: c3Pts,
    maxPoints: 12,
    status: c3Status,
    detail: c3Detail,
  });

  // 4. XML Sitemap (8 pts)
  checks.push({
    id: "sitemap",
    name: "XML Sitemap Discovery",
    points: sitemapOk ? 8 : 0,
    maxPoints: 8,
    status: sitemapOk ? "pass" : botChallenge.detected ? "warn" : "fail",
    detail: sitemapOk
      ? `Valid XML sitemap detected at ${sitemapPathUsed} with ${sitemapUrls} URL${sitemapUrls === 1 ? "" : "s"}.`
      : botChallenge.detected
        ? `No accessible XML sitemap detected (may be missing or blocked behind ${botChallenge.provider} bot protection).`
        : "No valid /sitemap.xml, /sitemap_index.xml, or /wp-sitemap.xml detected—Google & Bing discover service pages slower without one.",
  });

  // 5. llms.txt AI Agent Discovery (10 pts)
  checks.push({
    id: "llms",
    name: "llms.txt AI Agent Spec File",
    points: llmsOk ? 10 : 0,
    maxPoints: 10,
    status: llmsOk ? "pass" : "warn",
    detail: llmsOk
      ? `Live /llms.txt detected (${llmsRes.text.trim().length.toLocaleString()} chars)—ChatGPT, Claude & Perplexity can read your exact facts.`
      : llmsChallenged
        ? `/llms.txt could not be verified behind ${botChallenge.provider || "Edge WAF"} bot protection.`
        : "No /llms.txt file found. Adding one gives AI engines a clean summary of your services, pricing, and service area.",
  });

  // 6. Title, Meta Description & H1 Clarity (12 pts)
  const wafSkipNote = `Skipped — live homepage HTML was unreadable behind ${botChallenge.provider} bot challenge (HTTP ${pageRes.status}).`;
  let c6Pts = 0;
  if (!botChallenge.detected) {
    if (title.length >= 15) c6Pts += 4;
    if (metaDesc.length >= 50) c6Pts += 4;
    if (h1.length >= 8) c6Pts += 4;
  }
  const c6Status = botChallenge.detected ? "warn" : c6Pts >= 10 ? "pass" : c6Pts >= 6 ? "warn" : "fail";
  const missingBits = [
    !title ? "missing <title>" : "",
    !metaDesc ? "missing meta description" : "",
    !h1 ? "missing H1 heading" : "",
  ].filter(Boolean);
  checks.push({
    id: "onpage",
    name: "Title, Meta Description & H1 Local Clarity",
    points: c6Pts,
    maxPoints: 12,
    status: c6Status,
    detail: botChallenge.detected
      ? wafSkipNote
      : missingBits.length > 0
        ? `Gaps found: ${missingBits.join(", ")}.`
        : `Title (${title.length} chars), meta description (${metaDesc.length} chars), and H1 all present${
            searchTokens.length > 0
              ? matchedTokens.length > 0
                ? `—matches "${matchedTokens.slice(0, 3).join(", ")}".`
                : "—but your city/trade keywords are missing from the main title/H1."
              : "."
          }`,
  });

  // 7. Mobile Viewport & Click-to-Call Phone (10 pts)
  let c7Pts = 0;
  if (!botChallenge.detected) {
    if (viewportMeta) c7Pts += 5;
    if (hasTelLink) c7Pts += 5;
    else if (hasVisiblePhone) c7Pts += 2;
  }
  checks.push({
    id: "mobile",
    name: "Mobile Viewport & Click-to-Call Readiness",
    points: c7Pts,
    maxPoints: 10,
    status: botChallenge.detected ? "warn" : c7Pts >= 9 ? "pass" : c7Pts >= 5 ? "warn" : "fail",
    detail: botChallenge.detected
      ? wafSkipNote
      : viewportMeta && hasTelLink
        ? "Mobile viewport configured and clickable tel: phone link detected."
        : !viewportMeta
          ? "Missing mobile viewport meta tag—site may render zoomed-out on phones."
          : hasVisiblePhone
            ? "Mobile viewport OK, but phone number is not wrapped in a clickable tel: link."
            : "Mobile viewport OK, but no clickable tel: phone link found for quick local calls.",
  });

  // 8. LocalBusiness & FAQPage JSON-LD Schema (14 pts)
  let c8Pts = 0;
  if (!botChallenge.detected) {
    if (hasLocalSchema) c8Pts += 10;
    else if (schema.blocks > 0) c8Pts += 5;
    if (hasFaqSchema) c8Pts += 4;
  }
  checks.push({
    id: "schema",
    name: "LocalBusiness & FAQPage JSON-LD Schema",
    points: c8Pts,
    maxPoints: 14,
    status: botChallenge.detected ? "warn" : c8Pts >= 10 ? "pass" : c8Pts >= 5 ? "warn" : "fail",
    detail: botChallenge.detected
      ? wafSkipNote
      : schema.types.length > 0
        ? `Detected JSON-LD types: ${schema.types.slice(0, 6).join(", ")}${
            !hasLocalSchema ? " (missing LocalBusiness/Organization entity)." : !hasFaqSchema ? " (add FAQPage for extra AI answer extraction)." : "."
          }`
        : "Zero JSON-LD structured data detected—Google and AI engines have to guess your services, area served, and contact details.",
  });

  // 9. Canonical Tag (6 pts)
  const canonicalOk = !botChallenge.detected && Boolean(canonical) && /^https:\/\//i.test(canonical);
  checks.push({
    id: "canonical",
    name: "Canonical URL Alignment",
    points: botChallenge.detected ? 0 : canonicalOk ? 6 : canonical ? 3 : 0,
    maxPoints: 6,
    status: botChallenge.detected ? "warn" : canonicalOk ? "pass" : canonical ? "warn" : "fail",
    detail: botChallenge.detected
      ? wafSkipNote
      : canonicalOk
        ? `Clean HTTPS canonical tag set (${canonical}).`
        : canonical
          ? `Canonical points to non-HTTPS or relative URL (${canonical}).`
          : "No <link rel=\"canonical\"> tag found—risks duplicate www/non-www indexing.",
  });

  // 10. Open Graph & Social Preview Tags (6 pts)
  let c10Pts = 0;
  if (!botChallenge.detected) {
    if (ogTitle) c10Pts += 2;
    if (ogDesc) c10Pts += 2;
    if (ogImage) c10Pts += 2;
  }
  checks.push({
    id: "opengraph",
    name: "Facebook / SMS Link Preview (Open Graph)",
    points: c10Pts,
    maxPoints: 6,
    status: botChallenge.detected ? "warn" : c10Pts === 6 ? "pass" : c10Pts >= 4 ? "warn" : "fail",
    detail: botChallenge.detected
      ? wafSkipNote
      : c10Pts === 6
        ? "og:title, og:description, and og:image all present for clean link shares."
        : "Incomplete Open Graph tags—sharing your link on Facebook or SMS may show a blank or ugly preview.",
  });

  const technicalScore = checks.reduce((sum, c) => sum + c.points, 0);

  return {
    reachable: pageRes.ok && !botChallenge.detected,
    httpStatus: pageRes.status,
    responseMs: pageRes.ms,
    finalUrl: pageRes.finalUrl,
    hostname: new URL(pageRes.finalUrl || targetUrl.href).hostname,
    technicalScore,
    botChallenge,
    detectedEntity: schema.entity,
    snippetPreview: botChallenge.detected
      ? {
          title: `(Blocked by ${botChallenge.provider} Bot Challenge — HTML unreadable)`,
          description: botChallenge.message,
          h1: "(Unreadable behind edge WAF bot challenge)",
          canonical: "(Unreadable behind edge WAF bot challenge)",
          schemaTypes: [],
          sitemapUrls,
          hasLlmsTxt: llmsOk,
        }
      : {
          title: title || "(Missing <title> tag)",
          description: metaDesc || "(Missing meta description — Google will guess snippet text from page body.)",
          h1: h1 || "(No H1 heading detected)",
          canonical: canonical || "(None)",
          schemaTypes: schema.types,
          sitemapUrls,
          hasLlmsTxt: llmsOk,
        },
    crawlerMatrix,
    checks,
  };
}

const AI_VISIBILITY_SCHEMA = {
  type: "object",
  properties: {
    websiteFoundInSearch: {
      type: "string",
      enum: ["yes", "partial", "no", "unknown"],
    },
    verifiedBusinessName: { type: "string" },
    aiReadinessVerdict: { type: "string" },
    summary: { type: "string" },
    profilesFound: {
      type: "array",
      items: {
        type: "object",
        properties: {
          platform: { type: "string" },
          url: { type: "string" },
          note: { type: "string" },
        },
        required: ["platform", "note"],
      },
    },
    topBlockers: {
      type: "array",
      items: { type: "string" },
    },
  },
  required: ["websiteFoundInSearch", "aiReadinessVerdict", "summary", "profilesFound", "topBlockers"],
};

const AI_GROUNDING_PROMPT = `You are Cite, a forensic local Google & AI Search visibility auditor built by The Citation Agency (San Tan Valley, AZ).
Use live Google Search grounding to check where the user's business and website actually appear in organic web search right now.

STRICT ACCURACY, COST-BUDGET & ANTI-FALSE-NEGATIVE RULES (CRITICAL):
1. SEARCH BUDGET (STRICT): Execute AT MOST 2 Google Search queries total per audit (do not issue exploratory follow-up loops). Combine brand name + city/state in one query and use site:<hostname> as the second query.
2. ALWAYS search using the real business name + city/state when known in addition to site:<hostname> — NEVER judge a business solely by searching its raw domain name string!
3. EDGE WAF / BOT CHALLENGE RULE: If Part 1 reports an Edge WAF / Bot Challenge (e.g., Cloudflare HTTP 403), NEVER claim the live page is "missing an H1 tag, meta description, or schema"—because HTML could not be inspected behind the firewall. Instead, identify the real business name from Google's organic index (via site:<hostname>), put that clean name in verifiedBusinessName (never a challenge phrase like "Just a moment..."), and make whitelisting verified search & AI crawlers (Googlebot, OAI-SearchBot, PerplexityBot, Claude-SearchBot) past CDN/WAF bot challenges your #1 topBlocker.
4. Google Web Search grounding reads ORGANIC WEB PAGES and third-party web directories (Yelp, Facebook, BBB, Angi, Nextdoor, MapQuest, local directories) — it does NOT directly inspect the Google Maps / Google Business Profile Local Pack sidebar card.
5. THEREFORE, NEVER claim a business "has no Google Business Profile", "is missing a GBP", or "is absent from Google Maps." A business very often has an active Google Business Profile even when no google.com/maps URL appears in organic web snippets.
6. If organic web search surfaces the business's own website but does not surface strong third-party directory pages (Yelp, Facebook, BBB, Angi, Nextdoor, local directories), state that accurately—e.g. "Organic web results surfaced your website, but major third-party directories (Yelp, Facebook, BBB, Angi) did not rank prominently for your brand name—verify your Google Business Profile and local directory listings all use the exact same business name and HTTPS website URL."
7. ONLY list URLs in profilesFound that actually appeared in your live Google Search grounding results OR were explicitly detected on the audited website's own HTML/sameAs (label those clearly as "Linked on Website"). NEVER invent or guess URLs, review counts, or star ratings.
8. Ground at least 2 of the 3 topBlockers in the 100% verified deterministic technical findings from Part 1 (whenever technical gaps exist) so every blocker is indisputable and verifiable on the spot.
9. Never promise guaranteed #1 Google rankings or guaranteed ChatGPT recommendations. Plain, practical English for a small business owner. Zero AI clichés ("elevate", "unlock", "game-changer", "seamless").`;

function extractGroundingQueries(interaction) {
  const seenIds = new Set();
  const queries = [];
  const candidates = [
    ...(Array.isArray(interaction?.steps) ? interaction.steps : []),
    ...(Array.isArray(interaction?.outputs) ? interaction.outputs : []),
  ];
  for (const step of candidates) {
    if (!step || step.type !== "google_search_call") continue;
    if (step.id && seenIds.has(step.id)) continue;
    if (step.id) seenIds.add(step.id);
    const qs = step.arguments?.queries;
    if (Array.isArray(qs) && qs.length > 0) {
      for (const q of qs) {
        if (typeof q === "string" && q.trim()) queries.push(q.trim());
      }
    } else {
      queries.push("(google_search_call)");
    }
  }
  return queries;
}

function buildFallbackAiPresence(tech, { businessName, cityTrade }) {
  const failing = tech.checks
    .filter((c) => c.status !== "pass")
    .sort((a, b) => (b.maxPoints - b.points) - (a.maxPoints - a.points));

  const topBlockers = failing.slice(0, 3).map((c) => `${c.name}: ${c.detail}`);
  const highScoreTips = [
    "Keep your Business Name, phone number, and service towns identical across your website, Google Business Profile, Facebook, and local directories.",
    "Add dedicated town + service pages with plain-English pricing and FAQs so Google AI Overviews and ChatGPT can cite specific answers.",
    "Earn steady, recent customer reviews mentioning both your trade and city—AI search tools weigh recent third-party proof heavily.",
  ];
  for (const tip of highScoreTips) {
    if (topBlockers.length >= 3) break;
    topBlockers.push(tip);
  }

  return {
    engine: "deterministic",
    groundingQueriesCount: 0,
    websiteFoundInSearch: tech.reachable ? "unknown" : "no",
    aiReadinessVerdict: tech.botChallenge?.detected
      ? `Edge WAF Bot Challenge Detected (${tech.botChallenge.provider})`
      : tech.technicalScore >= 80
        ? "Strong Technical & AI Foundation"
        : tech.technicalScore >= 55
          ? "Partially Ready — Key Google & AI Gaps Found"
          : "High Risk of Being Missed by Google & AI Search",
    summary: tech.botChallenge?.detected
      ? tech.botChallenge.message
      : tech.reachable
        ? `Your live website (${tech.hostname}) scored ${tech.technicalScore}/100 on Cite's 10-point technical & AI crawler audit.${
            businessName || cityTrade ? ` Live Google Search grounding activates automatically once GEMINI_API_KEY is connected on Netlify.` : ""
          }`
        : `Cite could not reach ${tech.hostname} live (HTTP ${tech.httpStatus || "unreachable"}). If our server can't load your site, Googlebot and AI crawlers can't read it either.`,
    profilesFound: tech.reachable
      ? [{ platform: "Website (Direct Live Check)", url: tech.finalUrl, note: `HTTP ${tech.httpStatus} in ${tech.responseMs}ms` }]
      : [],
    topBlockers,
  };
}

async function runGroundedAiLookup(apiKey, tech, { businessName, cityTrade }) {
  if (!apiKey) return buildFallbackAiPresence(tech, { businessName, cityTrade });

  try {
    const client = new GoogleGenAI({
      apiKey,
      httpOptions: { baseUrl: "https://generativelanguage.googleapis.com" },
    });

    const failingSummary = tech.checks
      .filter((c) => c.status !== "pass")
      .map((c) => `- ${c.name} (${c.points}/${c.maxPoints}): ${c.detail}`)
      .join("\n");

    const entity = tech.detectedEntity || {};
    const wafBlocked = Boolean(tech.botChallenge?.detected);
    const effectiveBiz = businessName || entity.name || tech.hostname;
    const effectiveLocation = cityTrade || entity.city || "";
    const linkedSummary = [
      ...(entity.linkedProfiles || []).map((p) => `${p.platform}: ${p.url}`),
      ...(entity.sameAs || []).map((u) => `JSON-LD sameAs: ${u}`),
    ].join("; ");

    const searchInstructions =
      wafBlocked && !businessName
        ? [
            `Run AT MOST 2 Google web searches total:`,
            `1) site:${tech.hostname}`,
            `2) Only if needed after query 1 identifies the real business name, run ONE brand + city query to verify third-party directories.`,
          ]
        : [
            `Run AT MOST 2 Google web searches total:`,
            `1) "${effectiveBiz}" ${effectiveLocation ? `"${effectiveLocation}"` : ""}`.trim(),
            `2) site:${tech.hostname}`,
          ];

    const prompt = [
      `Target Website: ${tech.finalUrl} (hostname: ${tech.hostname})`,
      wafBlocked
        ? `Edge WAF / Bot Challenge Detected: YES (${tech.botChallenge.provider}, HTTP ${tech.botChallenge.httpStatus}) — live homepage HTML could NOT be parsed in Part 1. Do NOT report missing HTML tags/schema as confirmed defects.`
        : "",
      `Effective Business Name: ${
        wafBlocked && !businessName
          ? `(Unreadable behind ${tech.botChallenge.provider} WAF — resolve from site:${tech.hostname} organic search results and return it in verifiedBusinessName)`
          : `${effectiveBiz}${businessName ? " (user-entered)" : " (auto-detected from site HTML/JSON-LD)"}`
      }`,
      effectiveLocation ? `Effective City / Trade: ${effectiveLocation}` : "",
      entity.phone ? `Auto-Detected Business Phone: ${entity.phone}` : "",
      linkedSummary ? `External Profiles Already Linked on Website HTML: ${linkedSummary}` : "",
      `Deterministic 10-Point Score: ${tech.technicalScore}/100`,
      `Detected Title: ${tech.snippetPreview.title}`,
      `Detected H1: ${tech.snippetPreview.h1}`,
      `Detected JSON-LD Types: ${tech.snippetPreview.schemaTypes.join(", ") || "None"}`,
      `Has llms.txt: ${tech.snippetPreview.hasLlmsTxt ? "Yes" : "No"}`,
      failingSummary ? `Verified Technical Findings from Part 1:\n${failingSummary}` : "All 10 technical checks passed.",
      ...searchInstructions,
      `Check whether the website is indexed in organic search, return the clean business name in verifiedBusinessName, list any verified third-party web profiles that surface (Facebook, Yelp, BBB, Angi, Nextdoor, Clutch, local directories—plus any profiles linked on the site HTML), NEVER claim Google Business Profile / Google Maps is missing from web-only results, and return 3 strictly accurate, high-impact topBlockers (prioritizing verified Part 1 findings first).`,
    ]
      .filter(Boolean)
      .join("\n");

    const interaction = await client.interactions.create({
      model: "gemini-3.8-flash",
      store: false,
      tools: [{ type: "google_search" }],
      generation_config: { thinking_level: "low" },
      system_instruction: AI_GROUNDING_PROMPT,
      input: prompt,
      response_format: {
        type: "text",
        mime_type: "application/json",
        schema: AI_VISIBILITY_SCHEMA,
      },
    });

    const groundingQueries = extractGroundingQueries(interaction);
    const parsed = JSON.parse(interaction.output_text);
    return {
      engine: "gemini-3.8-flash+google_search",
      groundingQueriesCount: groundingQueries.length,
      ...parsed,
    };
  } catch (err) {
    console.error("Cite grounded AI lookup fallback:", err?.message || err);
    return buildFallbackAiPresence(tech, { businessName, cityTrade });
  }
}

export default async (req) => {
  if (req.method !== "POST") {
    return jsonResponse({ error: "Method Not Allowed" }, 405);
  }

  let body;
  try {
    body = await req.json();
  } catch {
    return jsonResponse({ error: "Invalid JSON payload." }, 400);
  }

  const rawUrl = typeof body.url === "string" ? body.url.trim().slice(0, 300) : "";
  const businessName = typeof body.businessName === "string" ? body.businessName.trim().slice(0, 120) : "";
  const cityTrade = typeof body.cityTrade === "string" ? body.cityTrade.trim().slice(0, 140) : "";

  const parsedUrl = normalizeUrl(rawUrl);
  if (!parsedUrl) {
    return jsonResponse(
      { error: "Please enter a valid public website URL (e.g. https://yourbusiness.com)." },
      400
    );
  }

  const tech = await runDeterministicAudit(parsedUrl, { businessName, cityTrade });
  const apiKey =
    (typeof Netlify !== "undefined" && Netlify.env?.get("GEMINI_API_KEY")) ||
    process.env.GEMINI_API_KEY ||
    "";

  const aiPresence = await runGroundedAiLookup(apiKey, tech, { businessName, cityTrade });

  // If Edge WAF blocked HTML entity extraction, adopt verified business name from Google's organic index
  if (tech.botChallenge?.detected && !tech.detectedEntity?.name && aiPresence?.verifiedBusinessName) {
    const cleaned = String(aiPresence.verifiedBusinessName).trim().slice(0, 80);
    if (cleaned && !CHALLENGE_TITLE_RE.test(cleaned)) {
      tech.detectedEntity = {
        ...tech.detectedEntity,
        name: cleaned,
        source: "google_search_index",
      };
    }
  }

  return jsonResponse(
    {
      auditedAt: new Date().toISOString(),
      input: { url: parsedUrl.href, businessName, cityTrade },
      ...tech,
      aiPresence,
    },
    200
  );
};
