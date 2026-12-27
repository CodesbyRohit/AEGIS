// Clean TypeScript benchmark fixture (expected: zero security findings).
import * as cp from "child_process";
import * as crypto from "crypto";
import * as https from "https";
import cors from "cors";
import jwt from "jsonwebtoken";

export async function searchProductsSafe(db: any, term: string) {
  return db.query("SELECT id, name FROM products WHERE name = $1", [term]);
}

export function runDiagnosticSafe(host: string) {
  cp.execFile("ping", ["-c", "1", host]);
}

export function renderCommentSafe(el: HTMLElement, text: string) {
  el.textContent = text;
}

export function safeDigest(input: string) {
  return crypto.createHash("sha256").update(input).digest("hex");
}

export const secureAgent = new https.Agent({ rejectUnauthorized: true });

export function makeTokenSafe(payload: object) {
  const secret = process.env.JWT_SECRET;
  if (!secret) {
    throw new Error("JWT_SECRET is required");
  }
  return jwt.sign(payload, secret);
}

export const strictCors = cors({ origin: ["https://app.example.com"], credentials: true });
