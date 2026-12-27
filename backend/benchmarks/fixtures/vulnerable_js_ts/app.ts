// Controlled vulnerable TypeScript/JavaScript benchmark fixture for AEGIS M3-A.
import * as cp from "child_process";
import * as crypto from "crypto";
import * as fs from "fs";
import * as https from "https";
import cors from "cors";
import jwt from "jsonwebtoken";

export async function searchProducts(db: any, term: string) {
  return db.query(`SELECT id, name FROM products WHERE name = '${term}'`);
}

export function runDiagnostic(host: string) {
  cp.exec(`ping -c 1 ${host}`);
}

export function renderComment(el: HTMLElement, html: string) {
  el.innerHTML = html;
}

export function evalExpr(code: string) {
  return eval(code);
}

export function legacyDigest(input: string) {
  return crypto.createHash("md5").update(input).digest("hex");
}

export function readUserFile(userFile: string) {
  return fs.readFileSync("/srv/uploads/" + userFile, "utf8");
}

export const insecureAgent = new https.Agent({ rejectUnauthorized: false });

export function makeToken(payload: object) {
  return jwt.sign(payload, "hardcoded-fixture-jwt-secret-value");
}

export const openCors = cors({ origin: "*", credentials: true });
