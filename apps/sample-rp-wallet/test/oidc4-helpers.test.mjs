import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import test from "node:test";

import {
  createDemoVpToken,
  decodeCompactJwtPayload,
  extractIssuedCredentialJwt,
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

test("extractIssuedCredentialJwt supports legacy credential field", () => {
  const header = Buffer.from(JSON.stringify({ alg: "none", typ: "JWT" })).toString("base64url");
  const payload = Buffer.from(JSON.stringify({ jti: "urn:uuid:cred-legacy" })).toString("base64url");
  const token = `${header}.${payload}.sig`;
  assert.equal(extractIssuedCredentialJwt({ credential: token }), token);
});

test("extractIssuedCredentialJwt supports final credentials array", () => {
  const header = Buffer.from(JSON.stringify({ alg: "none", typ: "JWT" })).toString("base64url");
  const payload = Buffer.from(JSON.stringify({ jti: "urn:uuid:cred-final" })).toString("base64url");
  const token = `${header}.${payload}.sig`;
  assert.equal(
    extractIssuedCredentialJwt({
      credential: null,
      credentials: [{ format: "dc+sd-jwt", credential: token }]
    }),
    token
  );
});

test("extractIssuedCredentialJwt rejects missing credential jwt", () => {
  assert.throws(
    () => extractIssuedCredentialJwt({ credential: null, credentials: [] }),
    /missing compact JWT/
  );
});

test("createDemoVpToken creates compact jwt-like token", () => {
  const { privateKey } = generateKeyPairSync("ed25519");
  const privateKeyPem = privateKey.export({ type: "pkcs8", format: "pem" });

  const token = createDemoVpToken({
    privateKeyPem,
    kid: "did:dtg:dev:alice#key-1",
    did: "did:dtg:dev:alice",
    aud: "wallet-ui",
    nonce: "nonce-1",
    transactionId: "tx-1"
  });

  const [headerSegment] = token.split(".");
  const header = JSON.parse(Buffer.from(headerSegment, "base64url").toString("utf8"));
  const payload = decodeCompactJwtPayload(token);
  assert.equal(header.alg, "EdDSA");
  assert.equal(header.kid, "did:dtg:dev:alice#key-1");
  assert.equal(payload.aud, "wallet-ui");
  assert.equal(payload.sub, "did:dtg:dev:alice");
  assert.equal(payload.vp.holder, "did:dtg:dev:alice");
  assert.equal(payload.jti, "vp-tx-1");
});
