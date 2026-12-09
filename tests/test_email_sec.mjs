import test from "node:test";
import assert from "node:assert/strict";
import { parseDmarc, parseSpf, encryptEphemeralNote, decryptEphemeralNote } from "../email-sec.mjs";

test("parseDmarc & parseSpf validate records", () => {
  assert.equal(parseDmarc("v=DMARC1; p=reject; rua=mailto:a@b.de").valid, true);
  assert.equal(parseSpf("v=spf1 include:a.de mx -all").dnsLookups, 2);
  assert.equal(parseSpf("v=spf1 +all").valid, false);
});

test("AES-256-GCM ephemeral note roundtrip works", () => {
  const secret = "Geheimer Einmal-Zugangscode: 492817";
  const { keyFragment, payload } = encryptEphemeralNote(secret);
  assert.equal(decryptEphemeralNote(payload, keyFragment), secret);
});
