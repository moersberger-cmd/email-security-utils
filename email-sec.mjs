/**
 * Zero-dependency SPF/DMARC parser + AES-256-GCM URL-fragment ephemeral note reference (ESM).
 * Web apps: https://dmarc.moersbergerit.de/ & https://sealedinbox.eu/
 */
import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";

export function parseDmarc(record) {
  const raw = String(record || "").trim().replace(/^"|"$/g, "");
  const tags = {};
  const warnings = [];
  for (const part of raw.split(";")) {
    const p = part.trim();
    if (!p) continue;
    const eq = p.indexOf("=");
    if (eq === -1) {
      warnings.push(`Invalid tag: ${p}`);
      continue;
    }
    tags[p.slice(0, eq).trim().toLowerCase()] = p.slice(eq + 1).trim();
  }
  const policy = tags.p || null;
  const valid = tags.v === "DMARC1" && ["none", "quarantine", "reject"].includes(policy);
  if (policy === "none") warnings.push("p=none monitors only and does not block spoofed mail.");
  if (!tags.rua) warnings.push("No rua reporting address configured.");
  return { valid, policy, subdomainPolicy: tags.sp || policy, tags, warnings };
}

export function parseSpf(record) {
  const tokens = String(record || "").trim().replace(/^"|"$/g, "").split(/\s+/).filter(Boolean);
  if (!tokens.length || tokens[0].toLowerCase() !== "v=spf1") {
    return { valid: false, dnsLookups: 0, allQualifier: null, warnings: ["Record must start with v=spf1."] };
  }
  let lookups = 0;
  let allQualifier = null;
  const warnings = [];
  for (const tok of tokens.slice(1)) {
    const clean = tok.replace(/^[+\-~?]/, "").toLowerCase();
    if (clean === "all") {
      allQualifier = "+-~?".includes(tok[0]) ? tok[0] : "+";
      continue;
    }
    if (/^(include:|exists:|redirect=|a($|[:/])|mx($|[:/])|ptr($|:))/.test(clean)) {
      lookups += 1;
    }
  }
  if (lookups > 10) warnings.push(`Exceeds RFC 7208 10 DNS lookup limit (${lookups}).`);
  if (allQualifier === "+") warnings.push("+all allows any host to send mail.");
  return { valid: lookups <= 10 && allQualifier !== "+", dnsLookups: lookups, allQualifier, warnings };
}

export function encryptEphemeralNote(plaintext) {
  const key = randomBytes(32);
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  const ciphertext = Buffer.concat([cipher.update(String(plaintext), "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    keyFragment: key.toString("base64url"),
    payload: {
      alg: "AES-256-GCM",
      iv: iv.toString("base64url"),
      tag: tag.toString("base64url"),
      ct: ciphertext.toString("base64url"),
    },
  };
}

export function decryptEphemeralNote(payload, keyFragment) {
  const key = Buffer.from(keyFragment, "base64url");
  const iv = Buffer.from(payload.iv, "base64url");
  const tag = Buffer.from(payload.tag, "base64url");
  const ct = Buffer.from(payload.ct, "base64url");
  const decipher = createDecipheriv("aes-256-gcm", key, iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ct), decipher.final()]).toString("utf8");
}
