import { createPrivateKey, sign } from "node:crypto";

function parseCompactJwt(token) {
  const parts = token.split(".");
  if (parts.length !== 3) {
    throw new Error("token must be a compact JWT with three segments");
  }
  return parts;
}

function decodeBase64UrlSegment(segment, label) {
  try {
    return Buffer.from(segment, "base64url");
  } catch (error) {
    throw new Error(`${label} segment is not valid base64url`);
  }
}

export function decodeCompactJwtPayload(token) {
  const [, payloadSegment] = parseCompactJwt(token);
  const payloadBytes = decodeBase64UrlSegment(payloadSegment, "payload");
  try {
    return JSON.parse(payloadBytes.toString("utf8"));
  } catch (error) {
    throw new Error("payload segment is not valid JSON");
  }
}

export function extractCredentialId(token) {
  const payload = decodeCompactJwtPayload(token);
  const credentialId = payload?.jti;
  if (typeof credentialId !== "string" || credentialId.trim().length === 0) {
    throw new Error("credential JWT does not contain a valid jti");
  }
  return credentialId;
}

export function extractIssuedCredentialJwt(credentialResponse) {
  if (
    typeof credentialResponse?.credential === "string"
    && credentialResponse.credential.split(".").length === 3
  ) {
    return credentialResponse.credential;
  }
  if (Array.isArray(credentialResponse?.credentials)) {
    const firstCredential = credentialResponse.credentials.find((entry) =>
      typeof entry?.credential === "string" && entry.credential.split(".").length === 3
    );
    if (firstCredential) {
      return firstCredential.credential;
    }
  }
  throw new Error("credential response missing compact JWT");
}

export function signEd25519CompactJwt({ privateKeyPem, kid, typ, claims }) {
  const privateKey = createPrivateKey(privateKeyPem);
  const header = {
    alg: "EdDSA",
    typ,
    kid
  };
  const encodedHeader = Buffer.from(JSON.stringify(header)).toString("base64url");
  const encodedPayload = Buffer.from(JSON.stringify(claims)).toString("base64url");
  const signingInput = `${encodedHeader}.${encodedPayload}`;
  const signature = sign(null, Buffer.from(signingInput, "utf8"), privateKey).toString("base64url");
  return `${signingInput}.${signature}`;
}

export function createDemoVpToken({ privateKeyPem, kid, did, aud, nonce, transactionId }) {
  const now = Math.floor(Date.now() / 1000);
  return signEd25519CompactJwt({
    privateKeyPem,
    kid,
    typ: "openid4vp+jwt",
    claims: {
      iss: did,
      sub: did,
      aud,
      nonce,
      iat: now,
      exp: now + 300,
      jti: `vp-${transactionId}`,
      vp: {
        "@context": ["https://www.w3.org/2018/credentials/v1"],
        type: ["VerifiablePresentation"],
        holder: did,
        id: `urn:uuid:${transactionId}`
      }
    }
  });
}
