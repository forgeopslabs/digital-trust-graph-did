import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import test from "node:test";

import {
  createDemoVpToken,
  decodeCompactJwtPayload,
  extractCredentialId,
  signEd25519CompactJwt
} from "../lib/oidc4-helpers.mjs";

test("signEd25519CompactJwt creates compact JWT with expected payload", () => {
  const { privateKey } = generateKeyPairSync("ed25519");
  const privateKeyPem = privateKey.export({ type: "pkcs8", format: "pem" });

  const token = signEd25519CompactJwt({
    privateKeyPem,
    kid: "did:dtg:dev:alice#key-1",
    typ: "openid4vci-proof+jwt",
    claims: {
      iss: "did:dtg:dev:alice",
      aud: "http://127.0.0.1:8082",
      nonce: "nonce-123",
      jti: "proof-1"
    }
  });

  const payload = decodeCompactJwtPayload(token);
  assert.equal(payload.iss, "did:dtg:dev:alice");
  assert.equal(payload.nonce, "nonce-123");
  assert.equal(payload.jti, "proof-1");
});

test("extractCredentialId reads jti from credential JWT payload", () => {
  const header = Buffer.from(JSON.stringify({ alg: "none", typ: "JWT" })).toString("base64url");
  const payload = Buffer.from(JSON.stringify({ jti: "urn:uuid:cred-1" })).toString("base64url");
  const token = `${header}.${payload}.sig`;
  assert.equal(extractCredentialId(token), "urn:uuid:cred-1");
});

test("extractCredentialId rejects payload without jti", () => {
  const header = Buffer.from(JSON.stringify({ alg: "none", typ: "JWT" })).toString("base64url");
  const payload = Buffer.from(JSON.stringify({ sub: "did:dtg:dev:alice" })).toString("base64url");
  const token = `${header}.${payload}.sig`;
  assert.throws(() => extractCredentialId(token), /valid jti/);
});

test("createDemoVpToken creates compact jwt-like token", () => {
  const token = createDemoVpToken({
    did: "did:dtg:dev:alice",
    aud: "wallet-ui",
    nonce: "nonce-1",
    transactionId: "tx-1"
  });

  const payload = decodeCompactJwtPayload(token);
  assert.equal(payload.aud, "wallet-ui");
  assert.equal(payload.tx, "tx-1");
});
