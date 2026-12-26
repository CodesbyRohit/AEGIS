import type { AgentId, AgentMeta, Finding, PassedCheck } from "./types";

export const DEMO_REPO_URL = "https://github.com/acme-commerce/shopflow-ai";
export const DEMO_APP_URL = "https://shopflow-ai.vercel.app";

export const AGENTS: AgentMeta[] = [
  {
    id: "security",
    name: "Security Agent",
    shortName: "Security",
    tagline: "OWASP Top 10, secrets, auth & injection checks mapped to MITRE ATT&CK",
    scope: ["Hardcoded API keys", "Injection & XSS", "Broken auth", "MITRE ATT&CK"],
    accentColor: "#fb7185",
    dotClass: "bg-rose-400",
    badgeClass: "bg-rose-500/10 text-rose-300 border-rose-500/25",
    borderActiveClass: "border-rose-500/40",
    barClass: "bg-rose-400",
  },
  {
    id: "functional",
    name: "Functional QA Agent",
    shortName: "Functional QA",
    tagline: "Core user flows, checkout forms, validation & API resilience",
    scope: ["Checkout & forms", "Input validation", "API error handling", "Edge cases"],
    accentColor: "#fbbf24",
    dotClass: "bg-amber-400",
    badgeClass: "bg-amber-500/10 text-amber-300 border-amber-500/25",
    borderActiveClass: "border-amber-500/40",
    barClass: "bg-amber-400",
  },
  {
    id: "quality",
    name: "Code Quality Agent",
    shortName: "Code Quality",
    tagline: "Maintainability, module structure, duplication & type safety",
    scope: ["God modules", "Duplicate logic", "Strict typing", "Architecture"],
    accentColor: "#38bdf8",
    dotClass: "bg-sky-400",
    badgeClass: "bg-sky-500/10 text-sky-300 border-sky-500/25",
    borderActiveClass: "border-sky-500/40",
    barClass: "bg-sky-400",
  },
  {
    id: "dependency",
    name: "Dependency Agent",
    shortName: "Dependencies",
    tagline: "Outdated CVEs, vulnerable versions & AI-hallucinated npm packages",
    scope: ["Fake packages", "Known CVEs", "Outdated libs", "Supply chain"],
    accentColor: "#818cf8",
    dotClass: "bg-indigo-400",
    badgeClass: "bg-indigo-500/10 text-indigo-300 border-indigo-500/25",
    borderActiveClass: "border-indigo-500/40",
    barClass: "bg-indigo-400",
  },
];

export const AGENT_MAP: Record<AgentId, AgentMeta> = Object.fromEntries(
  AGENTS.map((a) => [a.id, a])
) as Record<AgentId, AgentMeta>;

export const BASE_DEMO_FINDINGS: Finding[] = [
  // SECURITY AGENT (5)
  {
    id: "sec-1",
    title: "Hardcoded Stripe & OpenAI secret keys in source code",
    severity: "critical",
    agent: "security",
    file: "src/lib/stripe.ts",
    line: 14,
    owaspCategory: "A02:2021 – Cryptographic Failures",
    mitreId: "T1552.001",
    mitreName: "Unsecured Credentials: Credentials In Files",
    businessImpact:
      "Live payment and AI API keys are written directly into the code. Anyone who views or leaks the repository can charge your accounts or steal billing funds.",
    evidence: `// src/lib/stripe.ts:12-17
import Stripe from "stripe";

export const stripe = new Stripe(
  "sk_live_51Nx9K2aBCdEF0123456789REDACTED_KEY",
  { apiVersion: "2024-06-20" }
);
export const OPENAI_KEY = "sk-proj-9a8b7c6dREDACTED_DEMO_KEY";`,
    whyRisky:
      "Secret keys committed to Git persist permanently in commit history even if deleted later. Automated scanners harvest exposed keys within minutes of a push, enabling unauthorized refunds, data access, and runaway API spend.",
    suggestedFixSummary:
      "Rotate both keys immediately, move them into server-only environment variables, and fail fast at startup if required env vars are missing.",
    suggestedFixCode: `import Stripe from "stripe";

const stripeSecret = process.env.STRIPE_SECRET_KEY;
if (!stripeSecret) {
  throw new Error("Missing required env var: STRIPE_SECRET_KEY");
}

export const stripe = new Stripe(stripeSecret, {
  apiVersion: "2024-06-20",
});`,
    introducedAtProgress: 24,
    resolvedInPass: 1,
  },
  {
    id: "sec-2",
    title: "SQL injection in product search endpoint",
    severity: "critical",
    agent: "security",
    file: "src/app/api/products/route.ts",
    line: 31,
    owaspCategory: "A03:2021 – Injection",
    mitreId: "T1190",
    mitreName: "Exploit Public-Facing Application",
    businessImpact:
      "Shoppers' search text is pasted directly into database commands. An attacker can manipulate the search box to read, modify, or wipe your entire customer database.",
    evidence: `// src/app/api/products/route.ts:28-33
export async function GET(req: Request) {
  const query = new URL(req.url).searchParams.get("q") ?? "";
  const sql = \`SELECT id, name, price FROM products WHERE name ILIKE '%\${query}%'\`;
  const rows = await db.execute(sql);
  return Response.json({ products: rows });
}`,
    whyRisky:
      "String interpolation mixes untrusted user input with executable SQL syntax. Classic payloads like `' UNION SELECT email, password_hash, role FROM users--` bypass filters and dump sensitive tables.",
    suggestedFixSummary:
      "Use parameterized queries or ORM query builders so user input is always bound as data, never executable SQL.",
    suggestedFixCode: `export async function GET(req: Request) {
  const query = (new URL(req.url).searchParams.get("q") ?? "").trim().slice(0, 80);
  const rows = await db.query(
    "SELECT id, name, price FROM products WHERE name ILIKE $1 LIMIT 50",
    [\`%\${query}%\`]
  );
  return Response.json({ products: rows });
}`,
    introducedAtProgress: 42,
    resolvedInPass: 1,
  },
  {
    id: "sec-3",
    title: "User passwords hashed with unsalted MD5",
    severity: "critical",
    agent: "security",
    file: "src/lib/auth.ts",
    line: 57,
    owaspCategory: "A02:2021 – Cryptographic Failures",
    mitreId: "T1110.002",
    mitreName: "Brute Force: Password Cracking",
    businessImpact:
      "User passwords are not protected properly, which can lead to a full customer account leak. If your database is ever exposed, attackers can reverse passwords in seconds.",
    evidence: `// src/lib/auth.ts:55-60
import crypto from "crypto";

export function hashPassword(password: string) {
  return crypto.createHash("md5").update(password).digest("hex");
}

export function verifyPassword(input: string, stored: string) {
  return hashPassword(input) === stored;
}`,
    whyRisky:
      "MD5 is cryptographically broken and runs billions of guesses per second on consumer GPUs. Without a unique per-user salt and a slow memory-hard KDF, identical passwords share identical hashes and fall immediately to rainbow tables.",
    suggestedFixSummary:
      "Replace MD5 with Argon2id or bcrypt (cost >= 12) and verify hashes using a constant-time comparison helper.",
    suggestedFixCode: `import bcrypt from "bcryptjs";

const SALT_ROUNDS = 12;

export async function hashPassword(password: string): Promise<string> {
  return bcrypt.hash(password, SALT_ROUNDS);
}

export async function verifyPassword(input: string, stored: string): Promise<boolean> {
  return bcrypt.compare(input, stored);
}`,
    introducedAtProgress: 59,
    resolvedInPass: 1,
  },
  {
    id: "sec-4",
    title: "Broken authentication on admin orders route",
    severity: "critical",
    agent: "security",
    file: "src/middleware.ts",
    line: 22,
    owaspCategory: "A01:2021 – Broken Access Control",
    mitreId: "T1078",
    mitreName: "Valid Accounts",
    businessImpact:
      "The admin order dashboard only checks if a cookie exists—not who owns it or whether they are an admin. Any visitor can view every customer's home address and order history.",
    evidence: `// src/middleware.ts:19-27
const JWT_SECRET = process.env.JWT_SECRET || "dev-secret";

export function middleware(req: NextRequest) {
  if (req.nextUrl.pathname.startsWith("/api/admin")) {
    const token = req.cookies.get("session")?.value;
    if (!token) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }
  return NextResponse.next();
}`,
    whyRisky:
      "First, a hardcoded fallback secret (`dev-secret`) lets attackers forge valid JWTs if the env var is missing. Second, middleware only verifies token presence—never signature, expiration, or `role === 'admin'`—giving any spoofed cookie access to privileged endpoints.",
    suggestedFixSummary:
      "Require a strong secret from environment variables, cryptographically verify JWT signatures and expiry, and enforce role checks inside every admin API handler.",
    suggestedFixCode: `import { jwtVerify } from "jose";

const secret = process.env.JWT_SECRET;
if (!secret || secret.length < 32) {
  throw new Error("JWT_SECRET must be set to a random 32+ character secret");
}
const key = new TextEncoder().encode(secret);

export async function requireAdmin(token?: string) {
  if (!token) return null;
  const { payload } = await jwtVerify(token, key, { algorithms: ["HS256"] });
  return payload.role === "admin" ? payload : null;
}`,
    introducedAtProgress: 74,
    resolvedInPass: 1,
  },
  {
    id: "sec-5",
    title: "Stored Cross-Site Scripting (XSS) in customer reviews",
    severity: "medium",
    agent: "security",
    file: "src/components/ReviewCard.tsx",
    line: 48,
    owaspCategory: "A03:2021 – Injection",
    mitreId: "T1059.007",
    mitreName: "Command and Scripting Interpreter: JavaScript",
    businessImpact:
      "A malicious shopper could post a fake product review containing hidden code that runs inside other customers' browsers, hijacking their logged-in shopping sessions.",
    evidence: `// src/components/ReviewCard.tsx:45-52
export function ReviewCard({ review }: { review: { author: string; htmlBody: string } }) {
  return (
    <article className="rounded-lg border p-4">
      <h4>{review.author}</h4>
      <div dangerouslySetInnerHTML={{ __html: review.htmlBody }} />
    </article>
  );
}`,
    whyRisky:
      "Passing unescaped user-submitted HTML into `dangerouslySetInnerHTML` executes arbitrary `<script>` or `<img onerror=...>` payloads for every user viewing the product page, enabling session theft or checkout redirection.",
    suggestedFixSummary:
      "Render reviews as plain text via standard JSX interpolation, or sanitize explicitly with DOMPurify using a strict allowlist if rich formatting is required.",
    suggestedFixCode: `export function ReviewCard({ review }: { review: { author: string; body: string } }) {
  return (
    <article className="rounded-lg border p-4">
      <h4>{review.author}</h4>
      <p className="whitespace-pre-line">{review.body}</p>
    </article>
  );
}`,
    introducedAtProgress: 86,
    resolvedInPass: 2,
  },

  // FUNCTIONAL QA AGENT (3)
  {
    id: "qa-1",
    title: "Missing input validation allows negative checkout quantities",
    severity: "medium",
    agent: "functional",
    file: "src/app/api/checkout/route.ts",
    line: 19,
    owaspCategory: "A04:2021 – Insecure Design",
    mitreId: "T1565.001",
    mitreName: "Data Manipulation: Stored Data Manipulation",
    businessImpact:
      "The checkout API trusts prices and quantities sent from the user's browser. A buyer can enter negative numbers or change the price to $0.01 and place free orders.",
    evidence: `// src/app/api/checkout/route.ts:16-24
export async function POST(req: Request) {
  const { items, total } = await req.json();
  // Trusts client-provided total and item quantities!
  const charge = await stripe.paymentIntents.create({
    amount: Math.round(total * 100),
    currency: "usd",
  });
  return Response.json({ clientSecret: charge.client_secret, items });
}`,
    whyRisky:
      "Without server-side schema validation (e.g. Zod) and authoritative price lookup, attackers trivially tamper with POST payloads to purchase goods below cost, trigger negative refunds, or corrupt inventory totals.",
    suggestedFixSummary:
      "Validate request structure with Zod (positive integers only) and recompute order totals strictly on the server from database product prices.",
    suggestedFixCode: `import { z } from "zod";

const CheckoutSchema = z.object({
  items: z.array(
    z.object({
      productId: z.string().uuid(),
      quantity: z.number().int().min(1).max(20),
    })
  ).min(1),
});

export async function POST(req: Request) {
  const parsed = CheckoutSchema.safeParse(await req.json());
  if (!parsed.success) {
    return Response.json({ error: "Invalid cart items" }, { status: 400 });
  }
  const serverTotal = await calculateTotalFromDatabase(parsed.data.items);
  // Create payment intent from serverTotal, never client total
}`,
    introducedAtProgress: 34,
    resolvedInPass: 2,
  },
  {
    id: "qa-2",
    title: "No double-submit guard or empty-cart handling at checkout",
    severity: "medium",
    agent: "functional",
    file: "src/components/CheckoutForm.tsx",
    line: 83,
    owaspCategory: "A04:2021 – Insecure Design",
    mitreId: "T1499",
    mitreName: "Endpoint Denial of Service",
    businessImpact:
      "Clicking 'Pay Now' twice charges customers multiple times, and opening checkout with an empty cart crashes the page with a blank screen.",
    evidence: `// src/components/CheckoutForm.tsx:80-89
async function handlePay() {
  const firstItem = cart.items[0];
  await fetch("/api/checkout", {
    method: "POST",
    body: JSON.stringify({ items: cart.items, label: firstItem.name }),
  });
  router.push("/success");
}`,
    whyRisky:
      "Missing button disable states, missing idempotency keys, and unchecked array access (`cart.items[0]`) cause duplicate payment intents on slow mobile networks and unhandled runtime TypeErrors on empty carts.",
    suggestedFixSummary:
      "Guard against empty carts before submitting, disable the button while pending, check `res.ok`, and attach an `Idempotency-Key` header to payment requests.",
    suggestedFixCode: `async function handlePay() {
  if (isSubmitting || cart.items.length === 0) return;
  setIsSubmitting(true);
  try {
    const res = await fetch("/api/checkout", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Idempotency-Key": checkoutAttemptId,
      },
      body: JSON.stringify({ items: cart.items }),
    });
    if (!res.ok) throw new Error("Payment failed. Please retry.");
    router.push("/success");
  } finally {
    setIsSubmitting(false);
  }
}`,
    introducedAtProgress: 56,
    resolvedInPass: 2,
  },
  {
    id: "qa-3",
    title: "Poor error handling leaks stack traces & returns HTTP 200",
    severity: "medium",
    agent: "functional",
    file: "src/app/api/orders/[id]/route.ts",
    line: 44,
    owaspCategory: "A05:2021 – Security Misconfiguration",
    mitreId: "T1592",
    mitreName: "Gather Victim Host Information",
    businessImpact:
      "When an order lookup fails, the app tells the browser it succeeded while exposing internal server file paths and database details useful to attackers.",
    evidence: `// src/app/api/orders/[id]/route.ts:41-48
} catch (err: any) {
  console.log(err);
  return Response.json({
    ok: true,
    error: err.message,
    stack: err.stack,
  });
}`,
    whyRisky:
      "Returning HTTP 200 on failure breaks frontend error states and monitoring alerts. Sending `err.stack` directly to clients exposes internal architecture, library versions, and database schema hints.",
    suggestedFixSummary:
      "Log structured error details server-side with a correlation ID, and return a generic error message with an appropriate HTTP 4xx/5xx status code.",
    suggestedFixCode: `} catch (err) {
  const requestId = crypto.randomUUID();
  console.error("order_lookup_failed", { requestId, err });
  return Response.json(
    { error: "Unable to load order right now.", requestId },
    { status: 500 }
  );
}`,
    introducedAtProgress: 78,
    resolvedInPass: 2,
  },

  // CODE QUALITY AGENT (3)
  {
    id: "qual-1",
    title: "Monolithic 640-line CartService with duplicated tax & price logic",
    severity: "medium",
    agent: "quality",
    file: "src/services/CartService.ts",
    line: 1,
    owaspCategory: "N/A – Maintainability",
    mitreId: "N/A",
    mitreName: "Code Architecture & Reliability",
    businessImpact:
      "Shopping cart totals are calculated in three different places with slightly different rounding rules. This leads to wrong bills and slows down every future update.",
    evidence: `// src/services/CartService.ts:1-6, 412-419 (640 lines total)
// Duplicates currency & tax formulas also found in:
//   - src/components/CartDrawer.tsx:91
//   - src/app/api/checkout/route.ts:38
export function computeSubtotal(items: any[]) {
  return items.reduce((sum, i) => sum + i.price * i.qty * 1.08, 0);
}`,
    whyRisky:
      "AI-generated code frequently copy-pastes business logic across client and server files. Floating-point multiplication (`price * qty * 1.08`) drifts by pennies between cart preview and invoice, causing support disputes and fragile refactors.",
    suggestedFixSummary:
      "Centralize pricing in a pure, integer-cents module (`src/lib/pricing.ts`) shared across API and UI, and split `CartService` into focused state, persistence, and pricing modules.",
    suggestedFixCode: `// src/lib/pricing.ts — single source of truth using integer cents
export interface PricedItem {
  unitPriceCents: number;
  quantity: number;
}

export function calculateTotals(items: PricedItem[], taxRateBps = 800) {
  const subtotalCents = items.reduce(
    (sum, item) => sum + item.unitPriceCents * item.quantity,
    0
  );
  const taxCents = Math.round((subtotalCents * taxRateBps) / 10_000);
  return { subtotalCents, taxCents, totalCents: subtotalCents + taxCents };
}`,
    introducedAtProgress: 38,
    resolvedInPass: 2,
  },
  {
    id: "qual-2",
    title: "Unsafe `any` types and silent catch blocks hide bugs",
    severity: "low",
    agent: "quality",
    file: "src/lib/apiClient.ts",
    line: 29,
    owaspCategory: "N/A – Maintainability",
    mitreId: "N/A",
    mitreName: "Type Safety & Observability",
    businessImpact:
      "When background requests fail, the app quietly ignores the error. Users see stale or blank screens without knowing what went wrong.",
    evidence: `// src/lib/apiClient.ts:27-35
export async function fetchJSON(url: string): Promise<any> {
  try {
    const res = await fetch(url);
    return await res.json();
  } catch {
    return null;
  }
}`,
    whyRisky:
      "Returning `Promise<any>` disables TypeScript safety for every caller, while empty `catch { return null; }` blocks mask network outages, expired sessions, and malformed JSON during testing and production.",
    suggestedFixSummary:
      "Use generic return types, check `res.ok`, and propagate typed errors so UI components can display clear recovery states.",
    suggestedFixCode: `export async function fetchJSON<T>(url: string): Promise<T> {
  const res = await fetch(url);
  if (!res.ok) {
    throw new Error(\`Request failed (\${res.status}) for \${url}\`);
  }
  return (await res.json()) as T;
}`,
    introducedAtProgress: 64,
    resolvedInPass: 3,
  },
  {
    id: "qual-3",
    title: "Unused dead endpoints & hardcoded promo rules",
    severity: "low",
    agent: "quality",
    file: "src/lib/pricing.ts",
    line: 12,
    owaspCategory: "N/A – Maintainability",
    mitreId: "N/A",
    mitreName: "Attack Surface Hygiene",
    businessImpact:
      "Leftover AI draft code—including old test discounts like 'SAVE99'—is still sitting in production files, increasing the risk of accidental abuse.",
    evidence: `// src/lib/pricing.ts:10-16
const PROMO_CODES: Record<string, number> = {
  WELCOME10: 0.1,
  VIP50: 0.5,
  SAVE99: 0.99, // leftover AI test coupon
};`,
    whyRisky:
      "Hardcoded promotional rules in client-accessible modules bypass marketing expiry controls and can expose near-100% test coupons discovered by inspecting JavaScript bundles.",
    suggestedFixSummary:
      "Store promo codes with expiration timestamps and usage limits on the server, and remove unused prototype files before release.",
    suggestedFixCode: `export async function validatePromoCode(code: string) {
  const normalized = code.trim().toUpperCase();
  return db.promoCode.findFirst({
    where: {
      code: normalized,
      active: true,
      expiresAt: { gt: new Date() },
    },
  });
}`,
    introducedAtProgress: 84,
    resolvedInPass: 3,
  },

  // DEPENDENCY AGENT (3)
  {
    id: "dep-1",
    title: "Hallucinated / fake npm package detected (`stripe-node-helpers-ai`)",
    severity: "critical",
    agent: "dependency",
    file: "package.json",
    line: 27,
    owaspCategory: "A06:2021 – Vulnerable & Outdated Components",
    mitreId: "T1195.002",
    mitreName: "Supply Chain Compromise: Compromise Software Supply Chain",
    businessImpact:
      "The AI invented a package name that does not come from Stripe. Attackers register fake names like this ('slopsquatting') to sneak harmful code into your app during install.",
    evidence: `// package.json:24-29
"dependencies": {
  "stripe": "^14.25.0",
  "stripe-node-helpers-ai": "^1.0.3", // NOT published on npm / unverified owner
  "zod": "^3.23.8"
}`,
    whyRisky:
      "LLMs routinely hallucinate plausible-sounding package names. When developers blindly run `npm install`, they either fail builds or install malicious squatted packages whose `postinstall` scripts steal `.env` secrets and SSH keys.",
    suggestedFixSummary:
      "Remove `stripe-node-helpers-ai` immediately, audit lockfiles for unexpected scripts, and use the official `stripe` SDK helpers directly.",
    suggestedFixCode: `// Remove hallucinated package and run clean reinstall:
// npm uninstall stripe-node-helpers-ai
// npm install --ignore-scripts

// Replace helper import with official Stripe SDK:
import Stripe from "stripe";
export const formatStripeAmount = (cents: number) => Math.round(cents);`,
    introducedAtProgress: 29,
    resolvedInPass: 1,
  },
  {
    id: "dep-2",
    title: "Outdated `lodash@4.17.15` vulnerable to prototype pollution",
    severity: "medium",
    agent: "dependency",
    file: "package.json",
    line: 19,
    owaspCategory: "A06:2021 – Vulnerable & Outdated Components",
    mitreId: "T1190",
    mitreName: "Exploit Public-Facing Application",
    businessImpact:
      "Your app relies on a 5-year-old helper library with known security bugs that could let attackers disrupt the server or manipulate user permissions.",
    evidence: `// package.json:18-21
"dependencies": {
  "lodash": "4.17.15", // CVE-2020-8203 & CVE-2021-23337
  "date-fns": "^3.6.0"
}`,
    whyRisky:
      "`lodash` versions prior to 4.17.21 are affected by Prototype Pollution (`zipObjectDeep`) and Command Injection via template compilation. Both are flagged in standard security advisories and easily exploited via nested JSON.",
    suggestedFixSummary:
      "Upgrade `lodash` to `>= 4.17.21` (or replace with native ES2022 helpers) and enforce `npm audit` in CI.",
    suggestedFixCode: `// package.json
"dependencies": {
  "lodash": "^4.17.21"
}
// Then update lockfile:
// npm install lodash@4.17.21`,
    introducedAtProgress: 52,
    resolvedInPass: 2,
  },
  {
    id: "dep-3",
    title: "Outdated `next@13.4.2` with published security advisories",
    severity: "low",
    agent: "dependency",
    file: "package.json",
    line: 22,
    owaspCategory: "A06:2021 – Vulnerable & Outdated Components",
    mitreId: "T1190",
    mitreName: "Exploit Public-Facing Application",
    businessImpact:
      "The core web framework is several versions behind, missing important stability fixes and protective updates against malformed web requests.",
    evidence: `// package.json:21-24
"dependencies": {
  "next": "13.4.2", // Behind patched 14.2.x / 15.x security release line
  "react": "18.2.0"
}`,
    whyRisky:
      "Pinned older Next.js 13.4 builds miss Server Action origin checks, image optimization hardening, and middleware security patches backported to newer minor releases.",
    suggestedFixSummary:
      "Schedule an upgrade to a current patched Next.js release and verify middleware and route handlers against the migration guide.",
    suggestedFixCode: `// Upgrade to a supported, patched Next.js release:
// npm install next@15 react@19 react-dom@19
// Verify with: npm run build`,
    introducedAtProgress: 76,
    resolvedInPass: 3,
  },
];

export const BASE_PASSED_CHECKS: PassedCheck[] = [
  {
    id: "pass-1",
    agent: "security",
    label: "HTTPS-only cookies attribute configured on OAuth callback",
    plainSummary: "External sign-in cookies are restricted to encrypted connections.",
    unlockedAtPass: 1,
  },
  {
    id: "pass-2",
    agent: "security",
    label: "Content Security Policy baseline template present",
    plainSummary: "Basic rules exist to limit where browser scripts can load from.",
    unlockedAtPass: 1,
  },
  {
    id: "pass-3",
    agent: "security",
    label: "No `eval()` or `new Function()` dynamic code execution",
    plainSummary: "The app does not run arbitrary text strings as live program code.",
    unlockedAtPass: 1,
  },
  {
    id: "pass-4",
    agent: "functional",
    label: "Health check endpoint (`/api/health`) responds within SLA",
    plainSummary: "Monitoring can reliably check whether the app is online.",
    unlockedAtPass: 1,
  },
  {
    id: "pass-5",
    agent: "functional",
    label: "Product catalog pagination enforces upper limit",
    plainSummary: "Browsing products cannot accidentally crash the server with huge requests.",
    unlockedAtPass: 1,
  },
  {
    id: "pass-6",
    agent: "functional",
    label: "404 & global React error boundary present",
    plainSummary: "Broken links show a friendly page instead of a blank crash screen.",
    unlockedAtPass: 1,
  },
  {
    id: "pass-7",
    agent: "quality",
    label: "TypeScript strict mode enabled in `tsconfig.json`",
    plainSummary: "Automated type checking catches many common coding mistakes early.",
    unlockedAtPass: 1,
  },
  {
    id: "pass-8",
    agent: "quality",
    label: "Consistent App Router folder convention",
    plainSummary: "Pages and API routes follow a clear, standard project layout.",
    unlockedAtPass: 1,
  },
  {
    id: "pass-9",
    agent: "quality",
    label: "`.env.local` properly excluded via `.gitignore`",
    plainSummary: "Local secret configuration files are ignored from normal uploads.",
    unlockedAtPass: 1,
  },
  {
    id: "pass-10",
    agent: "dependency",
    label: "Deterministic `package-lock.json` committed",
    plainSummary: "Builds install the exact same package versions every time.",
    unlockedAtPass: 1,
  },
  {
    id: "pass-11",
    agent: "dependency",
    label: "Zero GPL / viral license conflicts detected",
    plainSummary: "Installed open-source packages are safe for commercial deployment.",
    unlockedAtPass: 1,
  },
  {
    id: "pass-12",
    agent: "dependency",
    label: "No circular workspace dependencies found",
    plainSummary: "Internal libraries load cleanly without tangled references.",
    unlockedAtPass: 1,
  },
  // Unlocked on re-run #1 (Pass 2: Criticals resolved)
  {
    id: "pass-13",
    agent: "security",
    label: "No hardcoded secrets or live API keys detected",
    plainSummary: "All payment and AI keys are securely read from environment settings.",
    unlockedAtPass: 2,
  },
  {
    id: "pass-14",
    agent: "security",
    label: "Parameterized database queries enforced on search API",
    plainSummary: "Customer search input can no longer alter database commands.",
    unlockedAtPass: 2,
  },
  {
    id: "pass-15",
    agent: "security",
    label: "Strong bcrypt password hashing with unique salts",
    plainSummary: "Customer passwords are now strongly scrambled before saving.",
    unlockedAtPass: 2,
  },
  {
    id: "pass-16",
    agent: "security",
    label: "Admin route enforces signed JWT & role verification",
    plainSummary: "Only verified administrators can view customer order dashboards.",
    unlockedAtPass: 2,
  },
  {
    id: "pass-17",
    agent: "dependency",
    label: "Zero hallucinated or unverified npm packages",
    plainSummary: "Every software package matches a verified official registry release.",
    unlockedAtPass: 2,
  },
  // Unlocked on re-run #2 (Pass 3: Mediums resolved)
  {
    id: "pass-18",
    agent: "security",
    label: "Customer reviews safely escaped against XSS",
    plainSummary: "Posted reviews can only display plain text, blocking hidden scripts.",
    unlockedAtPass: 3,
  },
  {
    id: "pass-19",
    agent: "functional",
    label: "Server-side Zod validation & authoritative order pricing",
    plainSummary: "Checkout always verifies real product prices and valid quantities.",
    unlockedAtPass: 3,
  },
  {
    id: "pass-20",
    agent: "functional",
    label: "Idempotent checkout submission & empty-cart protection",
    plainSummary: "Double-clicking Pay Now will not charge customers twice.",
    unlockedAtPass: 3,
  },
  {
    id: "pass-21",
    agent: "functional",
    label: "Structured error responses without internal stack traces",
    plainSummary: "Errors return safe, friendly messages without leaking server details.",
    unlockedAtPass: 3,
  },
  {
    id: "pass-22",
    agent: "quality",
    label: "Centralized integer-cents pricing module verified",
    plainSummary: "All screens and invoices now agree on exact order totals.",
    unlockedAtPass: 3,
  },
  {
    id: "pass-23",
    agent: "dependency",
    label: "No known high/critical CVEs in direct dependencies",
    plainSummary: "All flagged vulnerable libraries have been updated to safe versions.",
    unlockedAtPass: 3,
  },
];

export const MINOR_AGENT_SUGGESTIONS: Record<AgentId, { at: number; message: string; location: string }[]> = {
  security: [
    { at: 14, message: "Indexing auth handlers, middleware & API routes for OWASP checks", location: "src/" },
    { at: 32, message: "Checking entropy of string literals for potential leaked API tokens", location: "src/lib/" },
    { at: 66, message: "Mapping confirmed risks to MITRE ATT&CK v15 enterprise techniques", location: "report-engine" },
  ],
  functional: [
    { at: 16, message: "Tracing primary user journey: Browse → Cart → Checkout → Receipt", location: "src/app/" },
    { at: 46, message: "Testing edge cases for empty arrays, zero quantities & slow networks", location: "src/components/" },
    { at: 70, message: "Tip: Add automated Playwright smoke test for checkout submission", location: "tests/" },
  ],
  quality: [
    { at: 18, message: "Parsing AST complexity, file lengths & duplicated helper functions", location: "src/services/" },
    { at: 49, message: "Tip: Extract shared currency formatter into `src/lib/format.ts`", location: "src/components/" },
    { at: 73, message: "Checking TypeScript strictness, `any` density & unused exports", location: "tsconfig.json" },
  ],
  dependency: [
    { at: 15, message: "Verifying package names & publish provenance against npm registry", location: "package.json" },
    { at: 41, message: "Cross-referencing semver ranges with OSV & NVD advisory database", location: "package-lock.json" },
    { at: 68, message: "Checking install scripts (`postinstall`) and license compatibility", location: "node_modules/" },
  ],
};
