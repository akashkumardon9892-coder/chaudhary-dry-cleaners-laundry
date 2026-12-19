import crypto from "crypto";
import fs from "fs";
import http from "http";
import express, { type NextFunction, type Request, type Response } from "express";
import path from "path";
import { fileURLToPath } from "url";
import dotenv from "dotenv";
import { GoogleGenAI } from "@google/genai";

dotenv.config();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = 3000;
const FIREBASE_DB_URL =
  "https://chaudhary-dry-cleaners-default-rtdb.asia-southeast1.firebasedatabase.app";
const PRIMARY_OWNER_GMAIL = "akashkumardon9892@gmail.com";

const SESSION_SECRET =
  process.env.ADMIN_SESSION_SECRET && process.env.ADMIN_SESSION_SECRET.length >= 16
    ? process.env.ADMIN_SESSION_SECRET
    : crypto.randomBytes(32).toString("hex");

function loadFirebaseWebApiKey(): string {
  try {
    const raw = fs.readFileSync(
      path.resolve(__dirname, "firebase-applet-config.json"),
      "utf-8"
    );
    const parsed = JSON.parse(raw) as { apiKey?: string };
    return String(parsed?.apiKey || "").trim();
  } catch {
    return "";
  }
}

const FIREBASE_WEB_API_KEY = loadFirebaseWebApiKey();

const ai = new GoogleGenAI({
  apiKey: process.env.GEMINI_API_KEY,
  httpOptions: { headers: { "User-Agent": "aistudio-build" } },
});

interface SecurityEvent {
  id: string;
  at: number;
  type:
    | "AUTH_SUCCESS"
    | "AUTH_BLOCKED_EMAIL"
    | "AUTH_WRONG_PIN"
    | "AUTH_LOCKOUT"
    | "PIN_CHANGED"
    | "ORIGIN_BLOCKED"
    | "RATE_LIMITED";
  email?: string;
  ip: string;
  detail: string;
}

const securityEvents: SecurityEvent[] = [];
function recordSecurityEvent(ev: Omit<SecurityEvent, "id" | "at">) {
  securityEvents.unshift({
    id: `sec_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
    at: Date.now(),
    ...ev,
  });
  if (securityEvents.length > 50) {
    securityEvents.length = 50;
  }
}

const rateBuckets = new Map<string, number[]>();
function checkRateLimit(
  bucketKey: string,
  maxRequests: number,
  windowMs: number
): boolean {
  const now = Date.now();
  const prev = rateBuckets.get(bucketKey) || [];
  const active = prev.filter((ts) => now - ts < windowMs);
  if (active.length >= maxRequests) {
    rateBuckets.set(bucketKey, active);
    return false;
  }
  active.push(now);
  rateBuckets.set(bucketKey, active);
  return true;
}

const pinFailTracker = new Map<
  string,
  { count: number; lockUntil: number; strikes: number }
>();

function getClientIp(req: Request): string {
  const fwd = req.headers["x-forwarded-for"];
  if (typeof fwd === "string" && fwd.trim()) {
    return fwd.split(",")[0].trim();
  }
  return req.ip || req.socket?.remoteAddress || "unknown";
}

function hasDangerousKeys(val: unknown, depth = 0): boolean {
  if (depth > 8 || !val || typeof val !== "object") return false;
  if (Array.isArray(val)) {
    return val.some((item) => hasDangerousKeys(item, depth + 1));
  }
  for (const key of Object.keys(val as Record<string, unknown>)) {
    if (key === "__proto__" || key === "constructor" || key === "prototype") {
      return true;
    }
    if (hasDangerousKeys((val as Record<string, unknown>)[key], depth + 1)) {
      return true;
    }
  }
  return false;
}

function hashPinScrypt(pin6: string): string {
  const salt = crypto.randomBytes(16).toString("hex");
  const hash = crypto.scryptSync(pin6, salt, 64).toString("hex");
  return `${salt}:${hash}`;
}

function verifyPinScrypt(pin6: string, storedHash: string): boolean {
  const parts = String(storedHash || "").split(":");
  if (parts.length !== 2) return false;
  const [salt, hexHash] = parts;
  if (!salt || !hexHash) return false;
  try {
    const derived = crypto.scryptSync(pin6, salt, 64);
    const expected = Buffer.from(hexHash, "hex");
    if (derived.length !== expected.length) return false;
    return crypto.timingSafeEqual(derived, expected);
  } catch {
    return false;
  }
}

function constantTimeStringEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(String(a), "utf-8");
  const bufB = Buffer.from(String(b), "utf-8");
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function signAdminSessionToken(email: string): { token: string; expiresAt: number } {
  const expiresAt = Date.now() + 4 * 60 * 60 * 1000; // 4-hour TTL
  const payloadObj = {
    email: email.trim().toLowerCase(),
    exp: expiresAt,
    nonce: crypto.randomBytes(12).toString("hex"),
  };
  const payloadB64 = Buffer.from(JSON.stringify(payloadObj), "utf-8").toString(
    "base64url"
  );
  const sig = crypto
    .createHmac("sha256", SESSION_SECRET)
    .update(payloadB64)
    .digest("base64url");
  return { token: `${payloadB64}.${sig}`, expiresAt };
}

function verifyAdminSessionToken(
  token: string | undefined
): { email: string; exp: number } | null {
  if (!token || typeof token !== "string") return null;
  const parts = token.trim().split(".");
  if (parts.length !== 2) return null;
  const [payloadB64, sigB64] = parts;
  if (!payloadB64 || !sigB64) return null;
  const expectedSig = crypto
    .createHmac("sha256", SESSION_SECRET)
    .update(payloadB64)
    .digest("base64url");
  if (!constantTimeStringEqual(sigB64, expectedSig)) {
    return null;
  }
  try {
    const parsed = JSON.parse(
      Buffer.from(payloadB64, "base64url").toString("utf-8")
    ) as { email?: string; exp?: number };
    if (!parsed?.email || typeof parsed.exp !== "number") return null;
    if (Date.now() > parsed.exp) return null;
    return { email: parsed.email.toLowerCase(), exp: parsed.exp };
  } catch {
    return null;
  }
}

async function verifyFirebaseIdToken(
  idToken: string
): Promise<{ email: string; emailVerified: boolean } | null> {
  if (!idToken || !FIREBASE_WEB_API_KEY) return null;
  try {
    const res = await fetch(
      `https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=${encodeURIComponent(
        FIREBASE_WEB_API_KEY
      )}`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ idToken }),
      }
    );
    if (!res.ok) return null;
    const data = (await res.json()) as {
      users?: Array<{ email?: string; emailVerified?: boolean }>;
    };
    const user = data?.users?.[0];
    const email = String(user?.email || "").trim().toLowerCase();
    if (!email) return null;
    return { email, emailVerified: Boolean(user?.emailVerified) };
  } catch {
    return null;
  }
}

async function fetchAuthorizedGmailsFromDb(): Promise<string[]> {
  try {
    const res = await fetch(`${FIREBASE_DB_URL}/settings/authorizedGmails.json`, {
      cache: "no-store",
    });
    if (!res.ok) return [PRIMARY_OWNER_GMAIL];
    const data = await res.json();
    const list = Array.isArray(data)
      ? data
      : data && typeof data === "object"
        ? Object.values(data)
        : [];
    let extra = "";
    for (const raw of list) {
      const e = String(raw || "").trim().toLowerCase();
      if (e && e.includes("@") && e !== PRIMARY_OWNER_GMAIL && !extra) {
        extra = e;
      }
    }
    return extra ? [PRIMARY_OWNER_GMAIL, extra] : [PRIMARY_OWNER_GMAIL];
  } catch {
    return [PRIMARY_OWNER_GMAIL];
  }
}

async function readPinStateFromDb(): Promise<{
  pinHash: string | null;
  legacyPin: string | null;
}> {
  try {
    const [hashRes, legacyRes] = await Promise.all([
      fetch(`${FIREBASE_DB_URL}/security/adminPinHash.json`, { cache: "no-store" }),
      fetch(`${FIREBASE_DB_URL}/settings/adminPin.json`, { cache: "no-store" }),
    ]);
    const hashVal = hashRes.ok ? await hashRes.json() : null;
    const legacyVal = legacyRes.ok ? await legacyRes.json() : null;
    const cleanHash =
      typeof hashVal === "string" && hashVal.includes(":") ? hashVal : null;
    const cleanLegacy =
      legacyVal !== null &&
      legacyVal !== undefined &&
      /^\d{6}$/.test(String(legacyVal).trim())
        ? String(legacyVal).trim()
        : null;
    return { pinHash: cleanHash, legacyPin: cleanLegacy };
  } catch {
    return { pinHash: null, legacyPin: null };
  }
}

const activeAdminSessions = new Map<
  string,
  { email: string; tokenHash: string; expiresAt: number }
>();

function safeEmailKey(email: string): string {
  return email.trim().toLowerCase().replace(/[^a-z0-9_-]/g, "_");
}

function sha256Hex(val: string): string {
  return crypto.createHash("sha256").update(val).digest("hex");
}

function parseCookies(req: Request): Record<string, string> {
  const header = String(req.headers.cookie || "");
  const out: Record<string, string> = {};
  if (!header) return out;
  for (const part of header.split(";")) {
    const idx = part.indexOf("=");
    if (idx <= 0) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    try {
      out[k] = decodeURIComponent(v);
    } catch {
      out[k] = v;
    }
  }
  return out;
}

function setAdminPersistCookie(req: Request, res: Response, rawSecret: string) {
  const isHttps =
    req.secure ||
    String(req.headers["x-forwarded-proto"] || "")
      .toLowerCase()
      .includes("https");
  const maxAgeSec = 30 * 24 * 60 * 60;
  const attrs = [
    `cdc_admin_sess=${encodeURIComponent(rawSecret)}`,
    "Path=/",
    `Max-Age=${maxAgeSec}`,
    "HttpOnly",
    isHttps ? "SameSite=None" : "SameSite=Lax",
    ...(isHttps ? ["Secure"] : []),
  ];
  res.setHeader("Set-Cookie", attrs.join("; "));
}

function clearAdminPersistCookie(req: Request, res: Response) {
  const isHttps =
    req.secure ||
    String(req.headers["x-forwarded-proto"] || "")
      .toLowerCase()
      .includes("https");
  const attrs = [
    "cdc_admin_sess=",
    "Path=/",
    "Max-Age=0",
    "HttpOnly",
    isHttps ? "SameSite=None" : "SameSite=Lax",
    ...(isHttps ? ["Secure"] : []),
  ];
  res.setHeader("Set-Cookie", attrs.join("; "));
}

async function createPersistentAdminSession(
  req: Request,
  res: Response,
  email: string
): Promise<void> {
  const cleanEmail = email.trim().toLowerCase();
  const rawSecret = crypto.randomBytes(32).toString("hex");
  const tokenHash = sha256Hex(rawSecret);
  const expiresAt = Date.now() + 30 * 24 * 60 * 60 * 1000;
  const record = { email: cleanEmail, tokenHash, expiresAt };
  activeAdminSessions.set(cleanEmail, record);
  setAdminPersistCookie(req, res, rawSecret);
  try {
    await fetch(
      `${FIREBASE_DB_URL}/security/activeSessions/${safeEmailKey(cleanEmail)}.json`,
      {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(record),
      }
    );
  } catch {
    // non-fatal if RTDB unavailable
  }
}

async function verifyPersistentAdminSession(
  req: Request,
  email: string
): Promise<boolean> {
  const cleanEmail = email.trim().toLowerCase();
  const cookies = parseCookies(req);
  const cookieSecret = cookies["cdc_admin_sess"];
  if (!cookieSecret) return false;
  const cookieHash = sha256Hex(cookieSecret);

  const mem = activeAdminSessions.get(cleanEmail);
  if (mem && mem.expiresAt > Date.now() && constantTimeStringEqual(cookieHash, mem.tokenHash)) {
    return true;
  }

  try {
    const r = await fetch(
      `${FIREBASE_DB_URL}/security/activeSessions/${safeEmailKey(cleanEmail)}.json`,
      { cache: "no-store" }
    );
    if (!r.ok) return false;
    const data = (await r.json()) as {
      email?: string;
      tokenHash?: string;
      expiresAt?: number;
    } | null;
    if (
      data &&
      data.email === cleanEmail &&
      typeof data.expiresAt === "number" &&
      data.expiresAt > Date.now() &&
      typeof data.tokenHash === "string" &&
      constantTimeStringEqual(cookieHash, data.tokenHash)
    ) {
      activeAdminSessions.set(cleanEmail, {
        email: cleanEmail,
        tokenHash: data.tokenHash,
        expiresAt: data.expiresAt,
      });
      return true;
    }
  } catch {
    return false;
  }
  return false;
}

async function revokePersistentAdminSession(email?: string): Promise<void> {
  if (!email) return;
  const cleanEmail = email.trim().toLowerCase();
  activeAdminSessions.delete(cleanEmail);
  try {
    await fetch(
      `${FIREBASE_DB_URL}/security/activeSessions/${safeEmailKey(cleanEmail)}.json`,
      { method: "DELETE" }
    );
  } catch {
    // ignore
  }
}

async function savePinHashToDb(pinHash: string): Promise<boolean> {
  try {
    const res = await fetch(`${FIREBASE_DB_URL}/security/adminPinHash.json`, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(pinHash),
    });
    // Clear legacy plaintext PIN node so plaintext PIN is never stored remotely
    await fetch(`${FIREBASE_DB_URL}/settings/adminPin.json`, {
      method: "DELETE",
    }).catch(() => {});
    return res.ok;
  } catch {
    return false;
  }
}

interface AuthedRequest extends Request {
  adminSession?: { email: string; exp: number };
}

function requireAdminBearer(
  req: AuthedRequest,
  res: Response,
  next: NextFunction
) {
  const authHeader = String(req.headers.authorization || "");
  if (!authHeader.startsWith("Bearer ")) {
    return res.status(401).json({ error: "Admin session verification required." });
  }
  const token = authHeader.slice(7).trim();
  const session = verifyAdminSessionToken(token);
  if (!session) {
    return res
      .status(401)
      .json({ error: "Admin session expired or invalid. Please re-unlock Admin." });
  }
  req.adminSession = session;
  return next();
}

interface AiCommandBody {
  command?: string;
  lang?: "en" | "hi" | "mr";
  mode?: "assistant" | "website_edit";
  aiSpeedMode?: "fast" | "detailed";
  history?: Array<{ q: string; a: string }>;
  categoriesSummary?: Array<{
    id: string;
    titleEn: string;
    items: Array<{
      id: string;
      nameEn: string;
      rate: number;
      subPieces?: Array<{ id: string; nameEn: string; rate: number }>;
    }>;
  }>;
  offersSummary?: Array<{ code: string; percent: number; active: boolean }>;
  urgentCharge?: number;
  settingsSummary?: {
    pickupCharge?: number;
    returnCharge?: number;
    urgentCharge?: number;
    freeDeliveryMin?: number;
    deliveryRadiusKm?: number;
    royalTimingEn?: string;
    dryTimingEn?: string;
    shopAddressLine?: string;
    customShayariEn?: string | null;
    heroTitleEn?: string;
    heroSubEn?: string;
    shopIsOpen?: boolean;
  };
  ordersSummary?: {
    totalOrders: number;
    livePendingCount: number;
    deliveredCount: number;
    todayOrdersCount: number;
    todayRevenue: number;
    unpaidCount?: number;
    unpaidTotal?: number;
    remainingClothesCount?: number;
    expensesTotal?: number;
    recentOrders: Array<{
      invoiceNo: string;
      customerName: string;
      customerPhone?: string;
      roomFlatNo?: string;
      buildingName?: string;
      areaLabel?: string;
      fullAddress?: string;
      grandTotal: number;
      status: string;
      paymentStatus: string;
      timeSlot: string;
      deliveryTimeLabel?: string;
      isUrgent?: boolean;
      clothesCount?: number;
      itemsSummary?: string;
    }>;
  };
}

const RESPONSE_SCHEMA = {
  type: "object",
  properties: {
    replyText: {
      type: "string",
      description:
        "Clear, crisp spoken-friendly answer or confirmation in the user's language (en, hi, or mr).",
    },
    actionType: {
      type: "string",
      enum: [
        "ADD_GARMENT",
        "UPDATE_RATE",
        "ADD_SECTION",
        "ADD_OFFER",
        "UPDATE_CHARGES",
        "UPDATE_SHAYARI",
        "UPDATE_TIMINGS",
        "TOGGLE_VISIBILITY",
        "UPDATE_HERO",
        "UPDATE_SHOP_STATUS",
        "NONE",
      ],
    },
    categoryId: { type: "string" },
    sectionTitleEn: { type: "string" },
    sectionTitleHi: { type: "string" },
    sectionTitleMr: { type: "string" },
    garmentId: { type: "string" },
    garmentNameEn: { type: "string" },
    garmentNameHi: { type: "string" },
    garmentNameMr: { type: "string" },
    rate: { type: "number" },
    offerCode: { type: "string" },
    offerPercent: { type: "number" },
    offerTitleEn: { type: "string" },
    offerTitleHi: { type: "string" },
    offerTitleMr: { type: "string" },
    urgentCharge: { type: "number" },
    pickupCharge: { type: "number" },
    returnCharge: { type: "number" },
    freeDeliveryMin: { type: "number" },
    shayariEn: { type: "string" },
    shayariHi: { type: "string" },
    shayariMr: { type: "string" },
    royalTimingEn: { type: "string" },
    royalTimingHi: { type: "string" },
    royalTimingMr: { type: "string" },
    dryTimingEn: { type: "string" },
    dryTimingHi: { type: "string" },
    dryTimingMr: { type: "string" },
    visibilityKey: {
      type: "string",
      enum: [
        "showShopOpenStatus",
        "showDeliveryTimes",
        "showLoyaltyBanner",
        "showRepeatLastOrder",
        "showLanguageSwitcher",
        "showQrCodeCard",
        "showShayariBanner",
        "showSpecialOffers",
        "showLiveLocationWidget",
        "showUrgentExpress",
        "showPromoCodeInput",
        "showCustomerPhotoUpload",
        "showShareWebsiteBtn",
        "showOrderHistoryBox",
      ],
    },
    visibilityValue: { type: "boolean" },
    heroTitleEn: { type: "string" },
    heroTitleHi: { type: "string" },
    heroTitleMr: { type: "string" },
    heroSubEn: { type: "string" },
    heroSubHi: { type: "string" },
    heroSubMr: { type: "string" },
    shopIsOpen: { type: "boolean" },
  },
  required: ["replyText", "actionType"],
};

function parseModelJson(rawText: string) {
  let clean = rawText.trim();
  const fenced = clean.match(/```(?:json)?\s*([\s\S]*?)```/i);
  if (fenced && fenced[1]) {
    clean = fenced[1].trim();
  }
  const firstBrace = clean.indexOf("{");
  const lastBrace = clean.lastIndexOf("}");
  if (firstBrace >= 0 && lastBrace > firstBrace) {
    clean = clean.slice(firstBrace, lastBrace + 1);
  }
  const parsed = JSON.parse(clean);
  if (!parsed || typeof parsed !== "object" || !parsed.replyText) {
    throw new Error("Invalid JSON structure from model");
  }
  return parsed;
}

function findMatchingCatalogItem(
  q: string,
  categories: NonNullable<AiCommandBody["categoriesSummary"]>
): { id: string; nameEn: string; rate: number; zoneTitle: string } | null {
  for (const cat of categories) {
    for (const item of cat.items || []) {
      const tokens = (item.nameEn || "")
        .toLowerCase()
        .split(/[\s,/&()-]+/)
        .filter((t) => t.length >= 4);
      if (tokens.some((tok) => q.includes(tok))) {
        return {
          id: item.id,
          nameEn: item.nameEn,
          rate: item.rate,
          zoneTitle: cat.titleEn,
        };
      }
      for (const piece of item.subPieces || []) {
        const pTokens = (piece.nameEn || "")
          .toLowerCase()
          .split(/[\s,/&()-]+/)
          .filter((t) => t.length >= 4);
        if (pTokens.some((tok) => q.includes(tok))) {
          return {
            id: piece.id,
            nameEn: piece.nameEn,
            rate: piece.rate,
            zoneTitle: cat.titleEn,
          };
        }
      }
    }
  }
  return null;
}

function buildLocalStoreMatch(
  command: string,
  lang: "en" | "hi" | "mr",
  body: AiCommandBody
): { confident: boolean; result: Record<string, unknown> } {
  const q = command.toLowerCase();
  const orders = body.ordersSummary;
  const settings = body.settingsSummary;
  const offers = (body.offersSummary || []).filter((o) => o.active);
  const categories = body.categoriesSummary || [];
  const numMatch = command.match(/(\d+(?:\.\d+)?)/);
  const numericVal = numMatch ? Number(numMatch[1]) : null;

  // 1. Shop Open / Close edit command
  if (
    (q.includes("shop") || q.includes("store") || q.includes("dukan") || q.includes("दुकान")) &&
    (q.includes("close") || q.includes("band") || q.includes("बंद") || q.includes("open") || q.includes("khol") || q.includes("खोल"))
  ) {
    const isClose =
      q.includes("close") || q.includes("band") || q.includes("बंद");
    return {
      confident: true,
      result: {
        actionType: "UPDATE_SHOP_STATUS",
        shopIsOpen: !isClose,
        replyText:
          lang === "hi"
            ? isClose
              ? "दुकान स्टेटस 'बंद (Shop Closed)' पर सेट करने का प्रस्ताव तैयार है।"
              : "दुकान स्टेटस 'खुला (Shop Open)' पर सेट करने का प्रस्ताव तैयार है।"
            : lang === "mr"
              ? isClose
                ? "दुकान स्थिती 'बंद (Shop Closed)' सेट करण्याचा प्रस्ताव तयार आहे."
                : "दुकान स्थिती 'सुरू (Shop Open)' सेट करण्याचा प्रस्ताव तयार आहे."
              : isClose
                ? "Prepared website update: set Store Status to Shop Closed."
                : "Prepared website update: set Store Status to Shop Open.",
      },
    };
  }

  // 2. Display visibility switch commands (show / hide sections)
  const visChecks: Array<{
    key: string;
    words: string[];
    labelEn: string;
  }> = [
    { key: "showShayariBanner", words: ["shayari", "quote", "care note", "शायरी"], labelEn: "Shayari & Care Banner" },
    { key: "showSpecialOffers", words: ["offer", "promo strip", "ऑफर"], labelEn: "Special Offers Strip" },
    { key: "showQrCodeCard", words: ["qr", "qr code", "क्यूआर"], labelEn: "Footer QR Code Card" },
    { key: "showDeliveryTimes", words: ["timing", "delivery time", "समय", "टाइम"], labelEn: "Delivery Timing Badges" },
    { key: "showLoyaltyBanner", words: ["loyalty", "referral", "लॉयल्टी"], labelEn: "Loyalty & Referral Banner" },
    { key: "showLiveLocationWidget", words: ["location", "gps", "map", "लोकेशन"], labelEn: "Live Location & Map Widget" },
    { key: "showUrgentExpress", words: ["urgent", "express", "अर्जेंट"], labelEn: "Urgent Express Option" },
  ];
  const wantsHide = q.includes("hide") || q.includes("off") || q.includes("chhupa") || q.includes("hata") || q.includes("छुपा") || q.includes("हटा");
  const wantsShow = q.includes("show") || q.includes("on") || q.includes("dikha") || q.includes("chalu") || q.includes("दिखा") || q.includes("चालू");
  if (wantsHide || wantsShow) {
    const matchedVis = visChecks.find((v) => v.words.some((w) => q.includes(w)));
    if (matchedVis) {
      const nextVal = wantsShow && !wantsHide;
      return {
        confident: true,
        result: {
          actionType: "TOGGLE_VISIBILITY",
          visibilityKey: matchedVis.key,
          visibilityValue: nextVal,
          replyText:
            lang === "hi"
              ? `${matchedVis.labelEn} को ग्राहक वेबसाइट पर ${nextVal ? "चालू (Show)" : "बंद (Hide)"} करने का ट्रायल तैयार है।`
              : lang === "mr"
                ? `${matchedVis.labelEn} ग्राहक वेबसाइटवर ${nextVal ? "सुरू (Show)" : "बंद (Hide)"} करण्याची ट्रायल तयार आहे.`
                : `Prepared trial preview to ${nextVal ? "SHOW" : "HIDE"} ${matchedVis.labelEn} on the customer website.`,
        },
      };
    }
  }

  // 3. Explicit rate / charge updates
  if (
    numericVal !== null &&
    (q.includes("urgent") || q.includes("pickup") || q.includes("delivery") || q.includes("free") || q.includes("अर्जेंट") || q.includes("पिकअप")) &&
    (q.includes("set") || q.includes("change") || q.includes("update") || q.includes("make") || q.includes("karo") || q.includes("₹") || q.includes("rs") || q.includes("करो") || q.includes("बदल"))
  ) {
    if (q.includes("pickup") || q.includes("पिकअप")) {
      return {
        confident: true,
        result: {
          actionType: "UPDATE_CHARGES",
          pickupCharge: numericVal,
          replyText:
            lang === "hi"
              ? `पिकअप चार्ज ₹${numericVal} करने का अपडेट तैयार है।`
              : `Pickup charge set to ₹${numericVal}.`,
        },
      };
    }
    if (q.includes("free")) {
      return {
        confident: true,
        result: {
          actionType: "UPDATE_CHARGES",
          freeDeliveryMin: numericVal,
          replyText:
            lang === "hi"
              ? `फ्री डिलीवरी न्यूनतम ऑर्डर ₹${numericVal} पर सेट है।`
              : `Free delivery minimum threshold set to ₹${numericVal}.`,
        },
      };
    }
    return {
      confident: true,
      result: {
        actionType: "UPDATE_CHARGES",
        urgentCharge: numericVal,
        replyText:
          lang === "hi"
            ? `अर्जेंट एक्सप्रेस चार्ज ₹${numericVal} पर अपडेट किया गया।`
            : lang === "mr"
              ? `अर्जंट शुल्क ₹${numericVal} वर अपडेट केले आहे.`
              : `Urgent express charge set to ₹${numericVal}.`,
      },
    };
  }

  if (
    numericVal !== null &&
    (q.includes("set") || q.includes("update") || q.includes("change") || q.includes("rate") || q.includes("karo") || q.includes("करो") || q.includes("बदल"))
  ) {
    const matchedItem = findMatchingCatalogItem(q, categories);
    if (matchedItem) {
      return {
        confident: true,
        result: {
          actionType: "UPDATE_RATE",
          garmentId: matchedItem.id,
          rate: numericVal,
          replyText:
            lang === "hi"
              ? `${matchedItem.nameEn} का रेट ₹${matchedItem.rate} से ₹${numericVal} करने के लिए तैयार है।`
              : `Prepared rate update for ${matchedItem.nameEn}: ₹${matchedItem.rate} → ₹${numericVal}.`,
        },
      };
    }
  }

  // 4. Pending Bills / Unpaid Dues query
  if (
    q.includes("unpaid") ||
    q.includes("due") ||
    q.includes("pending bill") ||
    q.includes("baaki") ||
    q.includes("baki") ||
    q.includes("बाकी") ||
    q.includes("बकाया")
  ) {
    const uCnt = orders?.unpaidCount ?? 0;
    const uTotal = orders?.unpaidTotal ?? 0;
    const unpaidSamples = (orders?.recentOrders || [])
      .filter((o) => o.paymentStatus !== "PAID")
      .slice(0, 3)
      .map((o) => `${o.customerName} (₹${o.grandTotal})`)
      .join(", ");
    return {
      confident: true,
      result: {
        actionType: "NONE",
        replyText:
          lang === "hi"
            ? `अभी कुल ${uCnt} अनपेड/बाकी बिल हैं, कुल बाकी राशि ₹${uTotal} है${unpaidSamples ? ` (प्रमुख: ${unpaidSamples})` : ""}।`
            : lang === "mr"
              ? `सध्या एकूण ${uCnt} बाकी बिले आहेत, एकूण येणे ₹${uTotal} आहे${unpaidSamples ? ` (${unpaidSamples})` : ""}.`
              : `You currently have ${uCnt} pending/unpaid bills totaling ₹${uTotal}${unpaidSamples ? ` — including ${unpaidSamples}` : ""}.`,
      },
    };
  }

  // 5. Remaining / Undelivered Clothes query
  if (
    q.includes("remaining") ||
    q.includes("cloth") ||
    q.includes("kapde") ||
    q.includes("deliver") ||
    q.includes("कपड़े") ||
    q.includes("डिलीवरी")
  ) {
    const remOrders = orders?.livePendingCount ?? 0;
    const remClothes = orders?.remainingClothesCount ?? 0;
    const sampleNames = (orders?.recentOrders || [])
      .filter((o) => o.status !== "delivered")
      .slice(0, 3)
      .map((o) => `${o.customerName} (${o.clothesCount ?? 0} pcs)`)
      .join(", ");
    return {
      confident: true,
      result: {
        actionType: "NONE",
        replyText:
          lang === "hi"
            ? `अभी ${remOrders} सक्रिय ऑर्डर में कुल ${remClothes} कपड़े डिलीवरी के लिए बाकी हैं${sampleNames ? `: ${sampleNames}` : ""}।`
            : lang === "mr"
              ? `सध्या ${remOrders} ऑर्डर्समध्ये एकूण ${remClothes} कपडे डिलिव्हरीसाठी बाकी आहेत${sampleNames ? `: ${sampleNames}` : ""}.`
              : `${remOrders} active orders have ${remClothes} remaining clothes awaiting delivery${sampleNames ? ` (${sampleNames})` : ""}.`,
      },
    };
  }

  // 5b. Who ordered & Where from (Latest / New Order Details)
  if (
    q.includes("किसका") ||
    q.includes("कहाँ") ||
    q.includes("कहा ") ||
    q.includes("kahan") ||
    q.includes("kiska") ||
    q.includes("whose") ||
    q.includes("who ordered") ||
    q.includes("where") ||
    q.includes("latest") ||
    q.includes("नया ऑर्डर") ||
    q.includes("ताज़ा") ||
    q.includes("new order") ||
    q.includes("koणाची") ||
    q.includes("कुठून") ||
    q.includes("address") ||
    q.includes("पता")
  ) {
    const recents = orders?.recentOrders || [];
    const activeOnes = recents.filter((o) => o.status !== "delivered");
    const targetList = activeOnes.length > 0 ? activeOnes : recents;
    if (targetList.length === 0) {
      return {
        confident: true,
        result: {
          actionType: "NONE",
          replyText:
            lang === "hi"
              ? "अभी कोई ऑर्डर दर्ज नहीं है।"
              : lang === "mr"
                ? "सध्या कोणतीही ऑर्डर नोंदवलेली नाही."
                : "There are no recorded orders right now.",
        },
      };
    }
    const formatLoc = (o: NonNullable<AiCommandBody["ordersSummary"]>["recentOrders"][number]) =>
      [o.roomFlatNo, o.buildingName, o.areaLabel || o.fullAddress].filter(Boolean).join(", ") ||
      "औंध, पुणे";
    const lines = targetList.slice(0, 3).map((o) => {
      const loc = formatLoc(o);
      if (lang === "hi") {
        return `${o.customerName} (${loc}, ${o.clothesCount ?? 0} कपड़े, ₹${o.grandTotal}, स्टेटस: ${o.status})`;
      }
      if (lang === "mr") {
        return `${o.customerName} (${loc}, ${o.clothesCount ?? 0} कपडे, ₹${o.grandTotal}, स्थिती: ${o.status})`;
      }
      return `${o.customerName} from ${loc} (${o.clothesCount ?? 0} clothes, ₹${o.grandTotal}, ${o.status})`;
    });
    return {
      confident: true,
      result: {
        actionType: "NONE",
        replyText:
          lang === "hi"
            ? `ताज़ा ऑर्डर: ${lines.join(" · ")}।`
            : lang === "mr"
              ? `ताज्या ऑर्डर्स: ${lines.join(" · ")}.`
              : `Latest orders: ${lines.join(" · ")}.`,
      },
    };
  }

  // 6. Customer lookup by name in recentOrders
  for (const ord of orders?.recentOrders || []) {
    const cName = (ord.customerName || "").trim().toLowerCase();
    if (cName.length >= 3 && q.includes(cName)) {
      return {
        confident: true,
        result: {
          actionType: "NONE",
          replyText:
            lang === "hi"
              ? `${ord.customerName} (${ord.invoiceNo}): ₹${ord.grandTotal}, स्टेटस ${ord.status}, पेमेंट ${ord.paymentStatus}, स्लॉट ${ord.timeSlot}।`
              : `Order ${ord.invoiceNo} for ${ord.customerName}: ₹${ord.grandTotal}, status "${ord.status}", payment ${ord.paymentStatus}, slot ${ord.timeSlot}.`,
        },
      };
    }
  }

  // 7. Orders / Revenue / Expenses query
  if (
    q.includes("order") ||
    q.includes("revenue") ||
    q.includes("earning") ||
    q.includes("kamai") ||
    q.includes("profit") ||
    q.includes("expense") ||
    q.includes("today") ||
    q.includes("aaj") ||
    q.includes("ऑर्डर") ||
    q.includes("कमाई") ||
    q.includes("खर्च") ||
    q.includes("आज")
  ) {
    const todayCnt = orders?.todayOrdersCount ?? 0;
    const todayRev = orders?.todayRevenue ?? 0;
    const livePending = orders?.livePendingCount ?? 0;
    const delivered = orders?.deliveredCount ?? 0;
    const exp = orders?.expensesTotal ?? 0;
    return {
      confident: true,
      result: {
        actionType: "NONE",
        replyText:
          lang === "hi"
            ? `आज ${todayCnt} ऑर्डर (₹${todayRev} बिलिंग) हैं। लाइव पेंडिंग: ${livePending}, डिलीवर: ${delivered}, कुल खर्च: ₹${exp}।`
            : lang === "mr"
              ? `आज ${todayCnt} ऑर्डर्स (₹${todayRev}) आहेत. पेंडिंग: ${livePending}, डिलिव्हर: ${delivered}, एकूण खर्च: ₹${exp}.`
              : `Today: ${todayCnt} orders (₹${todayRev}). Live pending: ${livePending}, delivered: ${delivered}, recorded expenses: ₹${exp}.`,
      },
    };
  }

  // 8. Offers & Charges query
  if (
    q.includes("offer") ||
    q.includes("promo") ||
    q.includes("discount") ||
    q.includes("charge") ||
    q.includes("ऑफर") ||
    q.includes("प्रोमो") ||
    q.includes("छूट")
  ) {
    const offerStr =
      offers.length > 0
        ? offers.map((o) => `${o.code} (${o.percent}% OFF)`).join(", ")
        : "None";
    return {
      confident: true,
      result: {
        actionType: "NONE",
        replyText:
          lang === "hi"
            ? `सक्रिय ऑफर: ${offerStr}। पिकअप ₹${settings?.pickupCharge ?? 20}, रिटर्न ₹${settings?.returnCharge ?? 20}, अर्जेंट ₹${settings?.urgentCharge ?? 50}।`
            : `Active offers: ${offerStr}. Charges — Pickup ₹${settings?.pickupCharge ?? 20}, Return ₹${settings?.returnCharge ?? 20}, Urgent ₹${settings?.urgentCharge ?? 50}, Free delivery above ₹${settings?.freeDeliveryMin ?? 300}.`,
      },
    };
  }

  // 9. Garment catalog rate lookup
  const catalogMatch = findMatchingCatalogItem(q, categories);
  if (catalogMatch) {
    return {
      confident: true,
      result: {
        actionType: "NONE",
        replyText:
          lang === "hi"
            ? `${catalogMatch.zoneTitle} में ${catalogMatch.nameEn} का वर्तमान रेट ₹${catalogMatch.rate} है।`
            : `Current rate for ${catalogMatch.nameEn} (${catalogMatch.zoneTitle}) is ₹${catalogMatch.rate}.`,
      },
    };
  }

  // Fallback snapshot when AI models are unavailable
  const totalGarments = categories.reduce((s, c) => s + (c.items?.length || 0), 0);
  const hintTopics = [
    `${orders?.todayOrdersCount ?? 0} today orders (₹${orders?.todayRevenue ?? 0})`,
    `${orders?.unpaidCount ?? 0} pending bills (₹${orders?.unpaidTotal ?? 0} due)`,
    `${orders?.remainingClothesCount ?? 0} remaining clothes`,
    `${totalGarments} garments across ${categories.length} zones`,
  ];
  return {
    confident: false,
    result: {
      actionType: "NONE",
      replyText:
        lang === "hi"
          ? `आपके सवाल "${command}" के लिए लाइव डेटा: ${hintTopics.join(" · ")}। किसी कपड़े का रेट, ग्राहक नाम या बदलाव पूछें।`
          : lang === "mr"
            ? `"${command}" साठी लाइव्ह माहिती: ${hintTopics.join(" · ")}. कपड्याचा दर, थकबाकी किंवा वेबसाइट बदल विचारू शकता.`
            : `Live snapshot for "${command}": ${hintTopics.join(" · ")}. Ask about a specific garment rate, customer name, pending bill, or give an edit instruction.`,
    },
  };
}

async function runModelWithTimeout(
  model: string,
  input: string,
  systemInstruction: string,
  thinkingLevel: "low" | "medium" | "minimal",
  timeoutMs: number
): Promise<string> {
  const callPromise = ai.interactions.create({
    model,
    input,
    system_instruction: systemInstruction,
    generation_config: { thinking_level: thinkingLevel },
    store: false,
    response_format: {
      type: "text",
      mime_type: "application/json",
      schema: RESPONSE_SCHEMA,
    },
  });

  const timeoutPromise = new Promise<never>((_, reject) =>
    setTimeout(() => reject(new Error(`Timeout calling ${model}`)), timeoutMs)
  );

  const interaction = await Promise.race([callPromise, timeoutPromise]);
  const rawText = interaction.output_text?.trim();
  if (!rawText) {
    throw new Error(`Empty response from ${model}`);
  }
  return rawText;
}

async function startServer() {
  const app = express();
  app.set("trust proxy", 1);

  // Global Hardened Security Headers (allow iframe preview while blocking MIME sniffing & unsafe features)
  app.use((_req, res, next) => {
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
    res.setHeader("X-DNS-Prefetch-Control", "off");
    res.setHeader(
      "Permissions-Policy",
      "camera=(), geolocation=(self), microphone=(self)"
    );
    next();
  });

  app.use(express.json({ limit: "2mb" }));

  // Prototype-pollution & same-origin CSRF protection on all /api/* POST routes
  app.use("/api", (req, res, next) => {
    if (hasDangerousKeys(req.body)) {
      return res.status(400).json({ error: "Invalid request payload." });
    }
    if (req.method !== "GET" && req.method !== "HEAD") {
      const origin = req.headers.origin;
      if (origin) {
        try {
          const originHost = new URL(origin).host.toLowerCase();
          const reqHost = String(
            req.headers["x-forwarded-host"] || req.headers.host || ""
          )
            .split(",")[0]
            .trim()
            .toLowerCase();
          const appUrlHost = process.env.APP_URL
            ? new URL(process.env.APP_URL).host.toLowerCase()
            : "";
          if (
            reqHost &&
            originHost !== reqHost &&
            (!appUrlHost || originHost !== appUrlHost)
          ) {
            recordSecurityEvent({
              type: "ORIGIN_BLOCKED",
              ip: getClientIp(req),
              detail: `Blocked cross-origin ${req.method} from ${originHost}`,
            });
            return res.status(403).json({ error: "Cross-origin request blocked." });
          }
        } catch {
          return res.status(403).json({ error: "Invalid Origin header." });
        }
      }
    }
    return next();
  });

  // Check whether an owner PIN has already been configured (requires verified Google ID token)
  app.post("/api/admin/pin-status", async (req, res) => {
    const idToken = String(req.body?.idToken || "").trim();
    const verified = await verifyFirebaseIdToken(idToken);
    if (!verified) {
      return res.status(401).json({ error: "Google sign-in verification required." });
    }
    const allowed = await fetchAuthorizedGmailsFromDb();
    if (!allowed.includes(verified.email)) {
      return res.status(403).json({ error: "Email not authorized." });
    }
    const envPin =
      process.env.ADMIN_PIN && /^\d{6}$/.test(process.env.ADMIN_PIN.trim())
        ? process.env.ADMIN_PIN.trim()
        : null;
    if (envPin) {
      return res.json({ pinConfigured: true, usingEnvOverride: true });
    }
    const { pinHash, legacyPin } = await readPinStateFromDb();
    return res.json({
      pinConfigured: Boolean(pinHash || legacyPin),
      usingEnvOverride: false,
    });
  });

  // Server-Side 2-Step Owner Verification (Google ID Token + Scrypt PIN + Brute-Force Lockout)
  app.post("/api/admin/verify", async (req, res) => {
    const ip = getClientIp(req);
    if (!checkRateLimit(`verify:${ip}`, 15, 5 * 60 * 1000)) {
      recordSecurityEvent({
        type: "RATE_LIMITED",
        ip,
        detail: "Too many admin verification requests",
      });
      return res.status(429).json({
        error: "Too many requests. Please wait a few minutes and try again.",
      });
    }

    const idToken = String(req.body?.idToken || "").trim();
    const pin = String(req.body?.pin || "").trim();

    const verified = await verifyFirebaseIdToken(idToken);
    if (!verified || !verified.emailVerified) {
      return res
        .status(401)
        .json({ error: "Verified Google Sign-In required before entering password." });
    }

    const allowed = await fetchAuthorizedGmailsFromDb();
    if (!allowed.includes(verified.email)) {
      recordSecurityEvent({
        type: "AUTH_BLOCKED_EMAIL",
        email: verified.email,
        ip,
        detail: "Blocked login attempt from unauthorized Gmail",
      });
      return res.status(403).json({
        error: `Access Denied: ${verified.email} is not in the authorized Owner Gmail list.`,
      });
    }

    const lockKey = `${ip}:${verified.email}`;
    const tracker = pinFailTracker.get(lockKey) || {
      count: 0,
      lockUntil: 0,
      strikes: 0,
    };
    const now = Date.now();
    if (tracker.lockUntil > now) {
      const waitSec = Math.ceil((tracker.lockUntil - now) / 1000);
      return res.status(429).json({
        error: `Security lockout active. Wait ${waitSec} seconds before retrying.`,
        lockUntil: tracker.lockUntil,
      });
    }

    if (!/^\d{6}$/.test(pin)) {
      return res
        .status(400)
        .json({ error: "Password must be exactly 6 numeric digits." });
    }

    const envPin =
      process.env.ADMIN_PIN && /^\d{6}$/.test(process.env.ADMIN_PIN.trim())
        ? process.env.ADMIN_PIN.trim()
        : null;

    let pinValid = false;
    if (envPin) {
      pinValid = constantTimeStringEqual(pin, envPin);
    } else {
      const { pinHash, legacyPin } = await readPinStateFromDb();
      if (!pinHash && !legacyPin) {
        return res.status(409).json({
          needsSetup: true,
          error: "No 6-digit owner PIN configured yet. Please set your PIN first.",
        });
      }
      if (pinHash) {
        pinValid = verifyPinScrypt(pin, pinHash);
      } else if (legacyPin) {
        pinValid = constantTimeStringEqual(pin, legacyPin);
        if (pinValid) {
          // Upgrade legacy plaintext PIN in RTDB to salted scrypt hash automatically
          await savePinHashToDb(hashPinScrypt(pin));
        }
      }
    }

    if (!pinValid) {
      tracker.count += 1;
      if (tracker.count >= 5) {
        tracker.strikes += 1;
        const lockDurationMs = Math.min(15 * 60 * 1000, 60 * 1000 * tracker.strikes);
        tracker.lockUntil = Date.now() + lockDurationMs;
        tracker.count = 0;
        pinFailTracker.set(lockKey, tracker);
        recordSecurityEvent({
          type: "AUTH_LOCKOUT",
          email: verified.email,
          ip,
          detail: `Locked for ${Math.round(lockDurationMs / 1000)}s after 5 wrong PIN attempts`,
        });
        return res.status(429).json({
          error: `5 incorrect attempts! Locked for ${Math.round(
            lockDurationMs / 1000
          )} seconds for security.`,
          lockUntil: tracker.lockUntil,
        });
      }
      pinFailTracker.set(lockKey, tracker);
      recordSecurityEvent({
        type: "AUTH_WRONG_PIN",
        email: verified.email,
        ip,
        detail: `Wrong PIN attempt (${tracker.count}/5)`,
      });
      return res.status(401).json({
        error: `Incorrect 6-digit password (${5 - tracker.count} attempts left).`,
      });
    }

    pinFailTracker.delete(lockKey);
    const { token, expiresAt } = signAdminSessionToken(verified.email);
    await createPersistentAdminSession(req, res, verified.email);
    recordSecurityEvent({
      type: "AUTH_SUCCESS",
      email: verified.email,
      ip,
      detail: "Verified 2-step Admin unlock",
    });
    return res.json({ token, expiresAt, email: verified.email });
  });

  // Restore Persistent Admin Session Across Page Refreshes (Requires Valid Firebase ID Token + HttpOnly Session Cookie)
  app.post("/api/admin/restore-session", async (req, res) => {
    const idToken = String(req.body?.idToken || "").trim();
    const verified = await verifyFirebaseIdToken(idToken);
    if (!verified || !verified.emailVerified) {
      return res.status(401).json({ restored: false });
    }
    const allowed = await fetchAuthorizedGmailsFromDb();
    if (!allowed.includes(verified.email)) {
      return res.status(403).json({ restored: false });
    }
    const validPersist = await verifyPersistentAdminSession(req, verified.email);
    if (!validPersist) {
      return res.status(401).json({ restored: false });
    }
    const { token, expiresAt } = signAdminSessionToken(verified.email);
    return res.json({ restored: true, token, expiresAt, email: verified.email });
  });

  // Explicit Admin Logout (Revokes HttpOnly Session Cookie + RTDB Active Session)
  app.post("/api/admin/logout", async (req, res) => {
    const authHeader = String(req.headers.authorization || "");
    const bearerEmail = authHeader.startsWith("Bearer ")
      ? verifyAdminSessionToken(authHeader.slice(7).trim())?.email
      : undefined;
    const idToken = String(req.body?.idToken || "").trim();
    const verified = idToken ? await verifyFirebaseIdToken(idToken) : null;
    await revokePersistentAdminSession(bearerEmail || verified?.email);
    clearAdminPersistCookie(req, res);
    return res.json({ ok: true });
  });

  // First-Run One-Time Owner PIN Setup (when no PIN is set in env or RTDB yet)
  app.post("/api/admin/setup-pin", async (req, res) => {
    const ip = getClientIp(req);
    if (!checkRateLimit(`setup:${ip}`, 8, 5 * 60 * 1000)) {
      return res.status(429).json({ error: "Too many setup requests." });
    }
    const idToken = String(req.body?.idToken || "").trim();
    const newPin = String(req.body?.newPin || "").trim();
    if (!/^\d{6}$/.test(newPin)) {
      return res.status(400).json({ error: "PIN must be exactly 6 numeric digits." });
    }
    const verified = await verifyFirebaseIdToken(idToken);
    if (!verified || !verified.emailVerified) {
      return res.status(401).json({ error: "Verified Google Sign-In required." });
    }
    const allowed = await fetchAuthorizedGmailsFromDb();
    if (!allowed.includes(verified.email)) {
      return res.status(403).json({ error: "Unauthorized Google account." });
    }
    if (process.env.ADMIN_PIN && /^\d{6}$/.test(process.env.ADMIN_PIN.trim())) {
      return res.status(409).json({ error: "PIN is managed via environment configuration." });
    }
    const { pinHash, legacyPin } = await readPinStateFromDb();
    if (pinHash || legacyPin) {
      return res.status(409).json({ error: "Owner PIN is already configured." });
    }
    const saved = await savePinHashToDb(hashPinScrypt(newPin));
    if (!saved) {
      return res.status(502).json({ error: "Failed to persist owner PIN." });
    }
    const { token, expiresAt } = signAdminSessionToken(verified.email);
    await createPersistentAdminSession(req, res, verified.email);
    recordSecurityEvent({
      type: "PIN_CHANGED",
      email: verified.email,
      ip,
      detail: "Initial 6-digit Owner PIN configured (scrypt hashed)",
    });
    return res.json({ token, expiresAt, email: verified.email });
  });

  // Change 6-Digit Owner PIN (Requires Active Bearer Session Token)
  app.post("/api/admin/change-pin", requireAdminBearer, async (req: AuthedRequest, res) => {
    const newPin = String(req.body?.newPin || "").trim();
    if (!/^\d{6}$/.test(newPin)) {
      return res.status(400).json({ error: "PIN must be exactly 6 numeric digits." });
    }
    if (process.env.ADMIN_PIN && /^\d{6}$/.test(process.env.ADMIN_PIN.trim())) {
      return res.status(409).json({
        error: "Server ADMIN_PIN environment variable is active and overrides dashboard PIN.",
      });
    }
    const ok = await savePinHashToDb(hashPinScrypt(newPin));
    if (!ok) {
      return res.status(502).json({ error: "Failed to store encrypted PIN in cloud." });
    }
    recordSecurityEvent({
      type: "PIN_CHANGED",
      email: req.adminSession?.email,
      ip: getClientIp(req),
      detail: "6-digit Owner PIN updated & hashed with scrypt",
    });
    return res.json({ ok: true });
  });

  // Read Security Audit Events (Requires Active Bearer Session Token)
  app.get("/api/admin/security-events", requireAdminBearer, (_req, res) => {
    return res.json({ events: securityEvents.slice(0, 20) });
  });

  // Protected Fast AI Admin Assistant & Voice Controller
  app.post("/api/ai-admin", requireAdminBearer, async (req: AuthedRequest, res) => {
    const ip = getClientIp(req);
    if (!checkRateLimit(`ai:${ip}`, 35, 60 * 1000)) {
      return res.status(429).json({ error: "AI rate limit reached. Wait a few seconds." });
    }

    const body = (req.body || {}) as AiCommandBody;
    const command = String(body.command || "").trim().slice(0, 600);
    const lang: "en" | "hi" | "mr" =
      body.lang === "hi" || body.lang === "mr" ? body.lang : "en";
    const mode = body.mode === "website_edit" ? "website_edit" : "assistant";
    const speedMode = body.aiSpeedMode === "detailed" ? "detailed" : "fast";

    if (!command) {
      return res.status(400).json({ error: "Command or question is required." });
    }

    // Instant sub-10ms local match for direct live-store queries & toggles in Fast mode
    const localMatch = buildLocalStoreMatch(command, lang, body);
    if (speedMode === "fast" && localMatch.confident) {
      return res.json(localMatch.result);
    }

    if (!process.env.GEMINI_API_KEY) {
      return res.json(localMatch.result);
    }

    const langLabel =
      lang === "hi"
        ? "Hindi (Devanagari, natural conversational voice style)"
        : lang === "mr"
          ? "Marathi (Devanagari, natural conversational voice style)"
          : "English (clear, natural spoken style)";

    const compactCatalog = (body.categoriesSummary || []).map((c) => ({
      id: c.id,
      title: c.titleEn,
      items: (c.items || []).map((it) => {
        const sub =
          it.subPieces && it.subPieces.length > 0
            ? ` [${it.subPieces.map((p) => `${p.id}:${p.nameEn}=₹${p.rate}`).join(", ")}]`
            : "";
        return `${it.id}:${it.nameEn}=₹${it.rate}${sub}`;
      }),
    }));

    const recentHistoryText =
      Array.isArray(body.history) && body.history.length > 0
        ? body.history
            .slice(0, 4)
            .map((h) => `User: ${h.q}\nAssistant: ${h.a}`)
            .join("\n")
        : "None";

    const systemInstruction = `You are Akash's instant voice-ready Store Operations & Website Edit Assistant for Chaudhary Dry Cleaners and Laundry (संजीवनी मेडी पॉइंट हॉस्पिटल, औंध, पुणे - 411007 / Sanjeevani Medipoint Hospital, Aundh, Pune - 411007).
Mode: ${mode === "website_edit" ? "WEBSITE EDIT PROPOSAL (return exact actionType + updated fields for Trial Preview)" : "LIVE STORE Q&A (reply concisely in 1-2 spoken-ready sentences using exact live data)"}.
Reply Language: ${langLabel}. Keep answers crisp and natural so text-to-speech reads them smoothly right away.
When asked about orders (who placed an order, where it came from, latest orders), always mention the customer name AND exact flat/building/area location from recentOrders.
Understand Hindi, Hinglish (Roman Hindi), Marathi, and English seamlessly.
Keep store name strictly "Chaudhary Dry Cleaners and Laundry" and owner name strictly "Akash".

Live Store Data:
- Settings: ${JSON.stringify(body.settingsSummary || { urgentCharge: body.urgentCharge ?? 50 })}
- Orders & Pending Dues Summary: ${JSON.stringify(body.ordersSummary || {})}
- Offers: ${JSON.stringify(body.offersSummary || [])}
- Compact Catalog: ${JSON.stringify(compactCatalog)}
- Recent Context:
${recentHistoryText}

Rules:
- Questions (orders, who ordered, address/location, pending bills, remaining clothes, revenue, expenses, rates, offers, greetings, business advice): set actionType="NONE" and answer directly from live data.
- Garment rate edits: actionType="UPDATE_RATE", garmentId, rate.
- New garment: actionType="ADD_GARMENT", categoryId, garmentNameEn/Hi/Mr, rate.
- New section: actionType="ADD_SECTION", sectionTitleEn/Hi/Mr.
- Offer/promo: actionType="ADD_OFFER", offerCode, offerPercent, offerTitleEn/Hi/Mr.
- Charges: actionType="UPDATE_CHARGES" (pickupCharge/returnCharge/urgentCharge/freeDeliveryMin).
- Shayari/care note: actionType="UPDATE_SHAYARI" with shayariEn/Hi/Mr.
- Timings: actionType="UPDATE_TIMINGS".
- Section visibility: actionType="TOGGLE_VISIBILITY", visibilityKey, visibilityValue.
- Hero headline/subtitle: actionType="UPDATE_HERO" with heroTitleEn/Hi/Mr and/or heroSubEn/Hi/Mr.
- Shop open/close: actionType="UPDATE_SHOP_STATUS" with shopIsOpen (true/false).`;

    try {
      const rawText = await runModelWithTimeout(
        "gemini-4-hydrogen",
        command,
        systemInstruction,
        speedMode === "detailed" ? "medium" : "low",
        speedMode === "detailed" ? 8000 : 4500
      );
      return res.json(parseModelJson(rawText));
    } catch (primaryErr) {
      console.warn(
        "Primary AI model failed, falling back to gemini-3.5-flash-lite:",
        primaryErr instanceof Error ? primaryErr.message : primaryErr
      );
      try {
        const fallbackText = await runModelWithTimeout(
          "gemini-3.5-flash-lite",
          command,
          systemInstruction,
          "minimal",
          3500
        );
        return res.json(parseModelJson(fallbackText));
      } catch (secondaryErr) {
        console.warn(
          "Secondary AI model failed, using smart local store fallback:",
          secondaryErr instanceof Error ? secondaryErr.message : secondaryErr
        );
        return res.json(localMatch.result);
      }
    }
  });

  const httpServer = http.createServer(app);

  if (process.env.NODE_ENV !== "production") {
    const { createServer: createViteServer } = await import("vite");
    const vite = await createViteServer({
      server: {
        middlewareMode: true,
        hmr: { server: httpServer },
      },
      appType: "spa",
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, "dist");
    app.use(express.static(distDir));
    app.get("*", (_req, res) => {
      res.sendFile(path.join(distDir, "index.html"));
    });
  }

  httpServer.listen(PORT, "0.0.0.0", () => {
    console.log(`Chaudhary Dry Cleaners and Laundry server listening on port ${PORT}`);
  });
}

startServer();
