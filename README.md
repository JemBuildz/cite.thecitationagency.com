# Cite (`cite.`) by The Citation Agency

> Owner-controlled local websites (`$260` one-time), Written Public Visibility Checks (`$17` one-time), optional 1-on-1 Live Launch & Setup (`$143` one-time), Free **PostLab** Facebook Post Scanner (`$0`), and **San Tan Valley Pros** hyper-local directory authority—with zero monthly retainers and zero Google or Facebook logins.

## Included Files
- `public/index.html` — Production **Cite** storefront (`Outfit` display typography, **Arizona Copper & Desert Sand** palette `#C96B45` / `#F5E8DC` / `#102A43` / `#F7F4EE`, Hero Quick-Scan URL bar, interactive 1-year/3-year cost comparison table vs. Theo.site/Wix/Agencies, official brushed-steel winking `#` mascot, `/blog/` hub + 3 guides, `/contact/` page, and full `@graph` JSON-LD covering `Organization`, `WebSite`, `Service` + `OfferCatalog`, and `FAQPage`).
- `public/audit/index.html` & `netlify/functions/audit-site.mjs` — **Cite Free Google & AI Visibility Scanner** (`/audit/`):
  - **Part 1 (Deterministic 10-Point Audit):** Checks live HTTPS/speed, `noindex` traps, 6-bot AI crawler access in `robots.txt` (`Googlebot`, `OAI-SearchBot`, `GPTBot`, `PerplexityBot`, `ClaudeBot`, `Google-Extended`), `sitemap.xml`, `llms.txt`, `<title>`/meta/`H1`, mobile viewport + `tel:`, `LocalBusiness`/`FAQPage` JSON-LD, canonical URL, and Open Graph tags.
  - **Part 2 (Live Google & AI Presence Check):** Uses `gemini-3.8-flash` with `google_search` grounding (`store: false`, `thinking_level: "low"`) to report whether the site appears in live search, which third-party profiles show up instead, and the top 3 blockers (gracefully falls back to deterministic blockers if `GEMINI_API_KEY` is unset).
- `public/robots.txt` — Explicitly welcomes major Search & AI crawlers (`OAI-SearchBot`, `GPTBot`, `PerplexityBot`, `Claude-SearchBot`, `ClaudeBot`, `Google-Extended`).
- `public/sitemap.xml` — Canonical XML sitemap including `/audit/`.
- `public/llms.txt` — Structured AI agent specification with dated facts, verified pricing, and ecosystem links.
- `netlify.toml` — Security headers, asset caching, `publish = "public"`, and Netlify Functions (`netlify/functions`).

## Deploy to Netlify
1. Push to `https://github.com/JemBuildz/cite.thecitationagency.com.git` and connect to Netlify (`publish = "public"`).
2. Add `GEMINI_API_KEY` in **Netlify → Site configuration → Environment variables** to enable Part 2 live Google Search grounding (`gemini-3.8-flash`). Part 1 deterministic checks run without any API key.
