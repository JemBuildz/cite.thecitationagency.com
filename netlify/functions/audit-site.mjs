import { GoogleGenAI } from "@google/genai";

const USER_AGENT =
  "Mozilla/5.0 (compatible; CiteVisibilityBot/1.0; +https://cite.thecitationagency.com/audit/)";

const AI_CRAWLERS = [
  { id: "Googlebot", label: "Google Search / AI Overviews" },
  { id: "OAI-SearchBot", label: "ChatGPT Search" },
  { id: "GPTBot", label: "OpenAI / GPTBot" },
  { id: "PerplexityBot", label: "Perplexity AI" },
  { id: "ClaudeBot", label: "Claude / Anthropic" },
  { id: "Google-Extended", label: "Google Gemini" },
];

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
      text: "",
      error: err?.name === "AbortError" ? "Request timed out" : err?.message || "Fetch failed",
    };
  } finally {
    clearTimeout(timer);
  }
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
    allowed: !isRootBlocked(bot.id),
  }));

  return { matrix, sitemaps };
}

function extractSchemaTypes(html) {
  const types = new Set();
  const matches = [...html.matchAll(/<script[^>]*type\s*=\s*["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/gi)];

  function walk(node) {
    if (!node || typeof node !== "object") return;
    if (Array.isArray(node)) {
      node.forEach(walk);
      return;
    }
    if (node["@type"]) {
      const arr = Array.isArray(node["@type"]) ? node["@type"] : [node["@type"]];
      arr.forEach((t) => {
        if (typeof t === "string" && t.trim()) types.add(t.trim());
      });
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
  return { blocks: validBlocks, types: [...types] };
}

async function runDeterministicAudit(targetUrl, { businessName = "", cityTrade = "" }) {
  const origin = targetUrl.origin;
  const pageRes = await safeFetch(targetUrl.href, 7500, 450000);

  let effectiveOrigin = origin;
  try {
    effectiveOrigin = new URL(pageRes.finalUrl).origin;
  } catch {}

  const [robotsRes, defaultSitemapRes, llmsRes] = await Promise.all([
    safeFetch(`${effectiveOrigin}/robots.txt`, 4000, 100000),
    safeFetch(`${effectiveOrigin}/sitemap.xml`, 4000, 200000),
    safeFetch(`${effectiveOrigin}/llms.txt`, 4000, 100000),
  ]);

  const robotsOk = robotsRes.ok && !/text\/html/i.test(robotsRes.contentType);
  const { matrix: crawlerMatrix, sitemaps: robotsSitemaps } = robotsOk
    ? parseRobotsForBots(robotsRes.text)
    : {
        matrix: AI_CRAWLERS.map((b) => ({ bot: b.id, label: b.label, allowed: true })),
        sitemaps: [],
      };

  // If /sitemap.xml wasn't found directly but robots.txt lists a custom sitemap, check it too
  let sitemapRes = defaultSitemapRes;
  if (!sitemapRes.ok && robotsSitemaps.length > 0) {
    const candidate = normalizeUrl(robotsSitemaps[0]);
    if (candidate) sitemapRes = await safeFetch(candidate.href, 4000, 200000);
  }
  const sitemapOk =
    sitemapRes.ok && /<(?:urlset|sitemapindex)\b/i.test(sitemapRes.text);
  const sitemapUrls = sitemapOk
    ? (sitemapRes.text.match(/<loc>/gi) || []).length
    : 0;

  const llmsOk =
    llmsRes.ok &&
    !/<html\b|<!doctype\s+html/i.test(llmsRes.text.slice(0, 400)) &&
    llmsRes.text.trim().length >= 40;

  const html = pageRes.text || "";
  const isHttps = /^https:\/\//i.test(pageRes.finalUrl);
  const titleMatch = html.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  const title = titleMatch ? decodeHtmlEntities(titleMatch[1]) : "";
  const metaDesc = getMetaContent(html, "name", "description");
  const robotsMeta = getMetaContent(html, "name", "robots");
  const viewportMeta = getMetaContent(html, "name", "viewport");
  const ogTitle = getMetaContent(html, "property", "og:title");
  const ogDesc = getMetaContent(html, "property", "og:description");
  const ogImage = getMetaContent(html, "property", "og:image");
  const h1Match = html.match(/<h1\b[^>]*>([\s\S]*?)<\/h1>/i);
  const h1 = h1Match ? decodeHtmlEntities(h1Match[1].replace(/<[^>]+>/g, " ")) : "";
  const canonicalMatch =
    html.match(/<link[^>]*rel\s*=\s*["']canonical["'][^>]*href\s*=\s*["']([^"']+)["'][^>]*>/i) ||
    html.match(/<link[^>]*href\s*=\s*["']([^"']+)["'][^>]*rel\s*=\s*["']canonical["'][^>]*>/i);
  const canonical = canonicalMatch ? canonicalMatch[1].trim() : "";

  const hasTelLink = /href\s*=\s*["']tel:/i.test(html);
  const hasVisiblePhone = /\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}/.test(html.replace(/<script[\s\S]*?<\/script>/gi, ""));
  const hasNoindex =
    /\bnoindex\b/i.test(robotsMeta) || /\bnoindex\b/i.test(pageRes.xRobotsTag);

  const schema = extractSchemaTypes(html);
  const hasLocalSchema = schema.types.some((t) => LOCAL_SCHEMA_TYPES.has(t.toLowerCase()));
  const hasFaqSchema = schema.types.some((t) => t.toLowerCase() === "faqpage");
  const blockedBots = crawlerMatrix.filter((b) => !b.allowed);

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
  let c1Detail = pageRes.error
    ? `Could not load site (${pageRes.error}).`
    : `Returned HTTP ${pageRes.status} in ${pageRes.ms}ms.`;
  if (pageRes.ok && isHttps) {
    c1Pts = pageRes.ms <= 2200 ? 12 : 9;
    c1Status = pageRes.ms <= 2200 ? "pass" : "warn";
    c1Detail = `HTTPS 200 OK in ${pageRes.ms}ms (${pageRes.finalUrl}).`;
  } else if (pageRes.ok && !isHttps) {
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
  const c2Ok = pageRes.ok && !hasNoindex;
  checks.push({
    id: "crawl",
    name: "Indexability & No-Index Trap Check",
    points: c2Ok ? 10 : 0,
    maxPoints: 10,
    status: c2Ok ? "pass" : "fail",
    detail: !pageRes.ok
      ? "Page did not return HTTP 200 for crawlers."
      : hasNoindex
        ? `Blocked by noindex directive (${robotsMeta || pageRes.xRobotsTag})—Google & AI search cannot index this page.`
        : "Cleanly indexable—no noindex trap found in HTML meta or HTTP headers.",
  });

  // 3. robots.txt & AI Crawler Access (12 pts)
  let c3Pts = 12;
  let c3Status = "pass";
  let c3Detail = robotsOk
    ? "robots.txt found and all 6 major Google & AI crawlers are allowed."
    : "No robots.txt found (crawlers default to allowed, though explicit AI allow rules + Sitemap line help).";
  if (!robotsOk) {
    c3Pts = 8;
    c3Status = "warn";
  } else if (blockedBots.length > 0) {
    c3Pts = Math.max(0, 12 - blockedBots.length * 4);
    c3Status = blockedBots.some((b) => b.bot === "Googlebot") ? "fail" : "warn";
    c3Detail = `robots.txt blocks ${blockedBots.map((b) => b.bot).join(", ")}—limiting AI search citations.`;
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
    status: sitemapOk ? "pass" : "fail",
    detail: sitemapOk
      ? `Valid XML sitemap detected with ${sitemapUrls} URL${sitemapUrls === 1 ? "" : "s"}.`
      : "No valid /sitemap.xml detected—Google & Bing discover service pages slower without one.",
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
      : "No /llms.txt file found. Adding one gives AI engines a clean summary of your services, pricing, and service area.",
  });

  // 6. Title, Meta Description & H1 Clarity (12 pts)
  let c6Pts = 0;
  if (title.length >= 15) c6Pts += 4;
  if (metaDesc.length >= 50) c6Pts += 4;
  if (h1.length >= 8) c6Pts += 4;
  const c6Status = c6Pts >= 10 ? "pass" : c6Pts >= 6 ? "warn" : "fail";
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
    detail:
      missingBits.length > 0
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
  if (viewportMeta) c7Pts += 5;
  if (hasTelLink) c7Pts += 5;
  else if (hasVisiblePhone) c7Pts += 2;
  checks.push({
    id: "mobile",
    name: "Mobile Viewport & Click-to-Call Readiness",
    points: c7Pts,
    maxPoints: 10,
    status: c7Pts >= 9 ? "pass" : c7Pts >= 5 ? "warn" : "fail",
    detail:
      viewportMeta && hasTelLink
        ? "Mobile viewport configured and clickable tel: phone link detected."
        : !viewportMeta
          ? "Missing mobile viewport meta tag—site may render zoomed-out on phones."
          : hasVisiblePhone
            ? "Mobile viewport OK, but phone number is not wrapped in a clickable tel: link."
            : "Mobile viewport OK, but no clickable tel: phone link found for quick local calls.",
  });

  // 8. LocalBusiness & FAQPage JSON-LD Schema (14 pts)
  let c8Pts = 0;
  if (hasLocalSchema) c8Pts += 10;
  else if (schema.blocks > 0) c8Pts += 5;
  if (hasFaqSchema) c8Pts += 4;
  checks.push({
    id: "schema",
    name: "LocalBusiness & FAQPage JSON-LD Schema",
    points: c8Pts,
    maxPoints: 14,
    status: c8Pts >= 10 ? "pass" : c8Pts >= 5 ? "warn" : "fail",
    detail:
      schema.types.length > 0
        ? `Detected JSON-LD types: ${schema.types.slice(0, 6).join(", ")}${
            !hasLocalSchema ? " (missing LocalBusiness/Organization entity)." : !hasFaqSchema ? " (add FAQPage for extra AI answer extraction)." : "."
          }`
        : "Zero JSON-LD structured data detected—Google and AI engines have to guess your services, area served, and contact details.",
  });

  // 9. Canonical Tag (6 pts)
  const canonicalOk = Boolean(canonical) && /^https:\/\//i.test(canonical);
  checks.push({
    id: "canonical",
    name: "Canonical URL Alignment",
    points: canonicalOk ? 6 : canonical ? 3 : 0,
    maxPoints: 6,
    status: canonicalOk ? "pass" : canonical ? "warn" : "fail",
    detail: canonicalOk
      ? `Clean HTTPS canonical tag set (${canonical}).`
      : canonical
        ? `Canonical points to non-HTTPS or relative URL (${canonical}).`
        : "No <link rel=\"canonical\"> tag found—risks duplicate www/non-www indexing.",
  });

  // 10. Open Graph & Social Preview Tags (6 pts)
  let c10Pts = 0;
  if (ogTitle) c10Pts += 2;
  if (ogDesc) c10Pts += 2;
  if (ogImage) c10Pts += 2;
  checks.push({
    id: "opengraph",
    name: "Facebook / SMS Link Preview (Open Graph)",
    points: c10Pts,
    maxPoints: 6,
    status: c10Pts === 6 ? "pass" : c10Pts >= 4 ? "warn" : "fail",
    detail:
      c10Pts === 6
        ? "og:title, og:description, and og:image all present for clean link shares."
        : "Incomplete Open Graph tags—sharing your link on Facebook or SMS may show a blank or ugly preview.",
  });

  const technicalScore = checks.reduce((sum, c) => sum + c.points, 0);

  return {
    reachable: pageRes.ok,
    httpStatus: pageRes.status,
    responseMs: pageRes.ms,
    finalUrl: pageRes.finalUrl,
    hostname: new URL(pageRes.finalUrl || targetUrl.href).hostname,
    technicalScore,
    snippetPreview: {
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
Use live Google Search grounding to check where the user's business and website actually appear right now.

Strict honesty rules:
- ONLY list profilesFound and URLs that actually appeared in your live Google Search grounding results (or the user's own audited URL if indexed). NEVER invent or guess URLs, review counts, or rankings.
- If the website did not appear in search results, say so plainly (websiteFoundInSearch: "no" or "partial").
- Never promise guaranteed #1 Google rankings or guaranteed ChatGPT recommendations.
- Plain, practical English for a small business owner. Zero AI clichés ("elevate", "unlock", "game-changer", "seamless").
- Return exactly 3 specific, high-impact items in topBlockers combining what you observed in live Google Search + the deterministic 10-point technical audit results provided.`;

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
    websiteFoundInSearch: tech.reachable ? "unknown" : "no",
    aiReadinessVerdict:
      tech.technicalScore >= 80
        ? "Strong Technical & AI Foundation"
        : tech.technicalScore >= 55
          ? "Partially Ready — Key Google & AI Gaps Found"
          : "High Risk of Being Missed by Google & AI Search",
    summary: tech.reachable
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

    const prompt = [
      `Target Website: ${tech.finalUrl} (hostname: ${tech.hostname})`,
      businessName ? `Business Name: ${businessName}` : "",
      cityTrade ? `City & Trade: ${cityTrade}` : "",
      `Deterministic 10-Point Score: ${tech.technicalScore}/100`,
      `Detected Title: ${tech.snippetPreview.title}`,
      `Detected H1: ${tech.snippetPreview.h1}`,
      `Detected JSON-LD Types: ${tech.snippetPreview.schemaTypes.join(", ") || "None"}`,
      `Has llms.txt: ${tech.snippetPreview.hasLlmsTxt ? "Yes" : "No"}`,
      failingSummary ? `Technical Gaps Found:\n${failingSummary}` : "All 10 technical checks passed.",
      `Search live Google results for "${businessName || tech.hostname}" ${cityTrade ? `and "${cityTrade}"` : ""} plus site:${tech.hostname} to check whether the website appears in search, which third-party profiles show up (Facebook, Yelp, Google Maps/Business, BBB, Angi, local directories), and return the 3 highest-impact blockers in strict JSON matching the schema.`,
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

    const parsed = JSON.parse(interaction.output_text);
    return { engine: "gemini-3.8-flash+google_search", ...parsed };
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
