import { createHash, createPrivateKey, createPublicKey, randomUUID, sign } from "node:crypto";
import http from "node:http";
import { readFile } from "node:fs/promises";
import {
  createDemoVpToken,
  extractIssuedCredentialJwt,
  extractCredentialId,
  signEd25519CompactJwt
} from "./lib/oidc4-helpers.mjs";

const sampleAppHost = process.env.SAMPLE_APP_HOST ?? "127.0.0.1";
const parsedSampleAppPort = Number.parseInt(process.env.SAMPLE_APP_PORT ?? "3000", 10);
const sampleAppPort = Number.isFinite(parsedSampleAppPort) ? parsedSampleAppPort : 3000;
const sampleDid = process.env.DID ?? "did:dtg:dev:alice";
const oidc4vpMode = (() => {
  const rawMode = (process.env.OIDC4VP_MODE ?? "final").toLowerCase();
  if (rawMode === "compatibility" || rawMode === "compat") {
    return "compat";
  }
  return "final";
})();

const config = {
  host: sampleAppHost,
  port: sampleAppPort,
  gatewayBaseUrl: (process.env.GATEWAY_BASE_URL ?? "http://127.0.0.1:8080").replace(/\/+$/, ""),
  resolverBaseUrl: (process.env.RESOLVER_BASE_URL ?? "http://127.0.0.1:8081").replace(/\/+$/, ""),
  oidcIssuer: (process.env.OIDC_ISSUER ?? "http://127.0.0.1:8082").replace(/\/+$/, ""),
  did: sampleDid,
  verificationMethodId: process.env.VERIFICATION_METHOD_ID ?? `${sampleDid}#key-1`,
  clientId: process.env.CLIENT_ID ?? "wallet-ui",
  domain: process.env.DOMAIN ?? "wallet.local",
  redirectUri: process.env.REDIRECT_URI ?? `http://${sampleAppHost}:${sampleAppPort}/callback`,
  scope: process.env.SCOPE ?? "openid did_auth",
  oidc4vpMode,
  credentialConfigurationId: process.env.CREDENTIAL_CONFIGURATION_ID ?? "IdentityCredential",
  oidc4vciProofAudOverride: (process.env.OIDC4VCI_PROOF_AUD_OVERRIDE ?? "").trim(),
  signingKeyPath: process.env.SIGNING_KEY_PATH ?? ".local/keys/alice/did_ed25519_private.pem"
};

function jsonResponse(response, statusCode, payload) {
  const body = JSON.stringify(payload);
  response.writeHead(statusCode, {
    "content-type": "application/json",
    "content-length": Buffer.byteLength(body).toString()
  });
  response.end(body);
}

function textResponse(response, statusCode, body, contentType = "text/plain; charset=utf-8") {
  response.writeHead(statusCode, {
    "content-type": contentType,
    "content-length": Buffer.byteLength(body).toString()
  });
  response.end(body);
}

function htmlResponse(response, statusCode, body) {
  textResponse(response, statusCode, body, "text/html; charset=utf-8");
}

async function readPrivateKeyPem() {
  return readFile(config.signingKeyPath, "utf8");
}

function publicKeyMultibaseFromPrivateKey(privateKeyPem) {
  const privateKey = createPrivateKey(privateKeyPem);
  const publicKeyDer = createPublicKey(privateKey).export({
    format: "der",
    type: "spki"
  });
  const keyBytes = publicKeyDer.subarray(publicKeyDer.length - 32);
  if (keyBytes.length !== 32) {
    throw new Error("derived public key is not 32 bytes");
  }
  return `base64:${keyBytes.toString("base64")}`;
}

function signChallengeMessageBase64(message, privateKeyPem) {
  const privateKey = createPrivateKey(privateKeyPem);
  const signatureBytes = sign(null, Buffer.from(message, "utf8"), privateKey);
  return signatureBytes.toString("base64");
}

function createPkceVerifier() {
  return `${randomUUID().replace(/-/g, "")}${randomUUID().replace(/-/g, "")}`;
}

function derivePkceS256Challenge(codeVerifier) {
  return createHash("sha256").update(codeVerifier, "utf8").digest("base64url");
}

async function requestJson(url, options = {}) {
  const response = await fetch(url, options);
  const contentType = response.headers.get("content-type") ?? "";
  let body;
  if (contentType.includes("application/json")) {
    body = await response.json();
  } else {
    body = await response.text();
  }

  return {
    ok: response.ok,
    status: response.status,
    headers: response.headers,
    body
  };
}

function authorizeUrl(params) {
  const url = new URL(`${config.gatewayBaseUrl}/v1/auth/authorize`);
  url.searchParams.set("response_type", "code");
  url.searchParams.set("client_id", params.clientId);
  url.searchParams.set("redirect_uri", params.redirectUri);
  url.searchParams.set("scope", params.scope);
  url.searchParams.set("state", params.state);
  url.searchParams.set("nonce", params.nonce);
  url.searchParams.set("domain", params.domain);
  url.searchParams.set("did", params.did);
  if (params.codeChallenge !== undefined) {
    url.searchParams.set("code_challenge", params.codeChallenge);
  }
  if (params.codeChallengeMethod !== undefined) {
    url.searchParams.set("code_challenge_method", params.codeChallengeMethod);
  }
  if (params.code !== undefined) {
    url.searchParams.set("code", params.code);
  }
  return url.toString();
}

function errorDetails(label, result) {
  const body = result.body;
  if (body && typeof body === "object") {
    const oauthError = typeof body.error === "string" ? body.error : "";
    const oauthDescription = typeof body.error_description === "string" ? body.error_description : "";
    if (oauthError.length > 0) {
      return `${label} failed: status=${result.status}, error=${oauthError}, description=${oauthDescription}`;
    }
    const legacyCode = typeof body.code === "string" ? body.code : "";
    const legacyMessage = typeof body.message === "string" ? body.message : "";
    if (legacyCode.length > 0 || legacyMessage.length > 0) {
      return `${label} failed: status=${result.status}, code=${legacyCode}, message=${legacyMessage}`;
    }
  }
  return `${label} failed: status=${result.status}, body=${JSON.stringify(body)}`;
}

async function resolveFinalCredentialIssueResponse(initialCredentialIssue, accessToken) {
  if (initialCredentialIssue?.deferred !== true) {
    return {
      finalIssue: initialCredentialIssue,
      deferredCompletion: null
    };
  }

  const transactionId = typeof initialCredentialIssue?.transactionId === "string"
    ? initialCredentialIssue.transactionId.trim()
    : "";
  if (transactionId.length === 0) {
    throw new Error(
      `oidc4vci deferred response missing transactionId: ${JSON.stringify(initialCredentialIssue)}`
    );
  }

  const deferredCompletionResult = await requestJson(
    `${config.gatewayBaseUrl}/v1/auth/oidc4vci/deferred-credentials`,
    {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${accessToken}`
      },
      body: JSON.stringify({
        transactionId
      })
    }
  );
  if (!deferredCompletionResult.ok) {
    throw new Error(errorDetails("oidc4vci deferred credential completion", deferredCompletionResult));
  }

  return {
    finalIssue: deferredCompletionResult.body,
    deferredCompletion: deferredCompletionResult.body
  };
}

async function ensureDidExists() {
  const resolveUrl = `${config.resolverBaseUrl}/v1/dids/${encodeURIComponent(config.did)}`;
  const resolveResult = await requestJson(resolveUrl);
  if (resolveResult.ok) {
    return {
      status: "exists",
      did: config.did,
      verificationMethodId: config.verificationMethodId,
      resolution: resolveResult.body
    };
  }
  if (resolveResult.status !== 404) {
    throw new Error(errorDetails("resolve DID", resolveResult));
  }

  const privateKeyPem = await readPrivateKeyPem();
  const publicKeyMultibase = publicKeyMultibaseFromPrivateKey(privateKeyPem);
  const createPayload = {
    did: config.did,
    verificationMethod: [
      {
        id: config.verificationMethodId,
        controller: config.did,
        keyType: "ed25519",
        publicKeyMultibase
      }
    ],
    authentication: [config.verificationMethodId],
    assertionMethod: [config.verificationMethodId],
    service: [],
    actor: config.did
  };

  const createResult = await requestJson(`${config.resolverBaseUrl}/v1/dids`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(createPayload)
  });

  if (createResult.ok || createResult.status === 409) {
    return {
      status: createResult.ok ? "created" : "exists",
      did: config.did,
      verificationMethodId: config.verificationMethodId,
      publicKeyMultibase,
      createResult: createResult.body
    };
  }

  throw new Error(errorDetails("create DID", createResult));
}

async function runDidLoginFlow() {
  const privateKeyPem = await readPrivateKeyPem();
  const state = randomUUID();
  const nonce = randomUUID();
  const codeVerifier = createPkceVerifier();
  const codeChallenge = derivePkceS256Challenge(codeVerifier);

  const commonAuthorizeFields = {
    clientId: config.clientId,
    redirectUri: config.redirectUri,
    scope: config.scope,
    state,
    nonce,
    domain: config.domain,
    did: config.did,
    codeChallenge,
    codeChallengeMethod: "S256"
  };

  const bootstrapResult = await requestJson(authorizeUrl(commonAuthorizeFields));
  if (!bootstrapResult.ok) {
    throw new Error(errorDetails("authorize bootstrap", bootstrapResult));
  }

  const challengeResult = await requestJson(`${config.gatewayBaseUrl}/v1/auth/challenge`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      did: config.did,
      clientId: config.clientId,
      domain: config.domain,
      audience: config.clientId,
      redirectUri: config.redirectUri,
      scope: config.scope,
      state,
      nonce,
      codeChallenge,
      codeChallengeMethod: "S256"
    })
  });
  if (!challengeResult.ok) {
    throw new Error(errorDetails("request challenge", challengeResult));
  }

  const signatureBase64 = signChallengeMessageBase64(challengeResult.body.message, privateKeyPem);
  const verifyResult = await requestJson(`${config.gatewayBaseUrl}/v1/auth/verify`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      challengeId: challengeResult.body.challengeId,
      did: config.did,
      signatureBase64,
      verificationMethodId: config.verificationMethodId
    })
  });
  if (!verifyResult.ok) {
    throw new Error(errorDetails("verify challenge", verifyResult));
  }

  const authorizationCode = verifyResult.body.authorizationCode;
  if (!verifyResult.body.valid || authorizationCode == null) {
    throw new Error(`verification rejected: body=${JSON.stringify(verifyResult.body)}`);
  }

  const authorizeRedirectResponse = await fetch(
    authorizeUrl({ ...commonAuthorizeFields, code: authorizationCode }),
    {
      method: "GET",
      redirect: "manual"
    }
  );

  const tokenResult = await requestJson(`${config.gatewayBaseUrl}/v1/auth/token`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      grantType: "authorization_code",
      code: authorizationCode,
      clientId: config.clientId,
      redirectUri: config.redirectUri,
      codeVerifier
    })
  });
  if (!tokenResult.ok) {
    throw new Error(errorDetails("exchange token", tokenResult));
  }

  return {
    did: config.did,
    verificationMethodId: config.verificationMethodId,
    bootstrap: bootstrapResult.body,
    challenge: {
      challengeId: challengeResult.body.challengeId,
      nonce: challengeResult.body.nonce,
      expiresAt: challengeResult.body.expiresAt
    },
    verify: verifyResult.body,
    authorizeRedirect: {
      status: authorizeRedirectResponse.status,
      location: authorizeRedirectResponse.headers.get("location")
    },
    token: tokenResult.body
  };
}

function buildOidc4VciProofJwt(privateKeyPem, cNonce, audience) {
  const now = Math.floor(Date.now() / 1000);
  return signEd25519CompactJwt({
    privateKeyPem,
    kid: config.verificationMethodId,
    typ: "openid4vci-proof+jwt",
    claims: {
      iss: config.did,
      sub: config.did,
      aud: audience,
      nonce: cNonce,
      iat: now,
      exp: now + 300,
      jti: `proof-${randomUUID()}`
    }
  });
}

function resolveOidc4VciProofAudience(oidc4vciMetadata) {
  const credentialIssuer = typeof oidc4vciMetadata?.credential_issuer === "string"
    ? oidc4vciMetadata.credential_issuer.trim()
    : "";
  if (credentialIssuer.length === 0) {
    throw new Error(`oidc4vci metadata missing credential_issuer: ${JSON.stringify(oidc4vciMetadata)}`);
  }

  const audienceOverride = config.oidc4vciProofAudOverride;
  if (audienceOverride.length > 0) {
    if (audienceOverride !== credentialIssuer) {
      console.warn(
        `[sample-rp-wallet] WARNING: using OIDC4VCI proof aud override (${audienceOverride}) instead of credential_issuer (${credentialIssuer}).`
      );
    }
    return {
      credentialIssuer,
      proofAudience: audienceOverride,
      overrideApplied: true
    };
  }

  return {
    credentialIssuer,
    proofAudience: credentialIssuer,
    overrideApplied: false
  };
}

async function runOidc4Flow() {
  const privateKeyPem = await readPrivateKeyPem();
  const nonce = randomUUID();
  const state = randomUUID();
  const sessionId = randomUUID();
  const useCompatibilityMode = config.oidc4vpMode === "compat";

  const oidc4vpMetadataResult = await requestJson(`${config.gatewayBaseUrl}/v1/auth/oidc4vp/metadata`);
  if (!oidc4vpMetadataResult.ok) {
    throw new Error(errorDetails("oidc4vp metadata", oidc4vpMetadataResult));
  }

  const requestObjectPayload = {
    clientId: config.clientId,
    responseUri: config.redirectUri,
    redirectUri: useCompatibilityMode ? config.redirectUri : undefined,
    responseMode: "direct_post",
    nonce,
    state,
    sessionId,
    scope: config.scope,
    presentationDefinition: useCompatibilityMode
      ? {
          id: "sample-presentation-definition",
          input_descriptors: [
            {
              id: "descriptor-1",
              constraints: {}
            }
          ]
        }
      : undefined,
    dcql: useCompatibilityMode
      ? undefined
      : {
          credentials: [{ id: "descriptor-1" }]
        }
  };
  const requestObjectResult = await requestJson(
    `${config.gatewayBaseUrl}/v1/auth/oidc4vp/request-object`,
    {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(requestObjectPayload)
    }
  );
  if (!requestObjectResult.ok) {
    throw new Error(errorDetails("oidc4vp request-object create", requestObjectResult));
  }

  const requestObject = requestObjectResult.body;
  const validateResult = await requestJson(
    `${config.gatewayBaseUrl}/v1/auth/oidc4vp/request-object/validate`,
    {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        requestObject: requestObject.requestObject,
        requestObjectId: requestObject.requestObjectId,
        clientId: config.clientId,
        responseUri: config.redirectUri,
        redirectUri: useCompatibilityMode ? config.redirectUri : undefined,
        nonce,
        state,
        sessionId
      })
    }
  );
  if (!validateResult.ok) {
    throw new Error(errorDetails("oidc4vp request-object validate", validateResult));
  }

  const vpToken = createDemoVpToken({
    did: config.did,
    aud: config.clientId,
    nonce,
    transactionId: requestObject.transactionId
  });
  const presentationSubmission = {
    id: "sample-submission-1",
    descriptor_map: [
      {
        id: "descriptor-1",
        path: "$.vp_token",
        format: "jwt_vp_json"
      }
    ]
  };
  let directPostRequestBody;
  let directPostRequestHeaders;
  if (useCompatibilityMode) {
    directPostRequestHeaders = { "content-type": "application/json" };
    directPostRequestBody = JSON.stringify({
      requestObjectId: requestObject.requestObjectId,
      clientId: config.clientId,
      responseUri: config.redirectUri,
      redirectUri: config.redirectUri,
      nonce,
      state,
      sessionId,
      transactionId: requestObject.transactionId,
      vpToken,
      presentationSubmission
    });
  } else {
    directPostRequestHeaders = {
      "content-type": "application/x-www-form-urlencoded"
    };
    directPostRequestBody = new URLSearchParams({
      state,
      vp_token: vpToken,
      presentation_submission: JSON.stringify(presentationSubmission)
    }).toString();
  }
  const directPostResult = await requestJson(
    `${config.gatewayBaseUrl}/v1/auth/oidc4vp/response/direct-post`,
    {
      method: "POST",
      headers: directPostRequestHeaders,
      body: directPostRequestBody
    }
  );
  if (!directPostResult.ok) {
    throw new Error(errorDetails("oidc4vp direct-post", directPostResult));
  }

  const oidc4vciMetadataResult = await requestJson(`${config.gatewayBaseUrl}/v1/auth/oidc4vci/metadata`);
  if (!oidc4vciMetadataResult.ok) {
    throw new Error(errorDetails("oidc4vci metadata", oidc4vciMetadataResult));
  }
  const proofAudienceConfig = resolveOidc4VciProofAudience(oidc4vciMetadataResult.body);

  const credentialOfferResult = await requestJson(
    `${config.gatewayBaseUrl}/v1/auth/oidc4vci/credential-offers`,
    {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        credentialConfigurationId: config.credentialConfigurationId,
        credentialSubjectDid: config.did,
        issuerState: `sample-rp-wallet-${Date.now()}`,
        expiresInSeconds: 300
      })
    }
  );
  if (!credentialOfferResult.ok) {
    throw new Error(errorDetails("oidc4vci credential-offer create", credentialOfferResult));
  }

  const offer = credentialOfferResult.body;
  const credentialOfferDocumentResult = await requestJson(
    `${config.gatewayBaseUrl}/v1/auth/oidc4vci/credential-offers/${encodeURIComponent(offer.offerId)}`
  );
  if (!credentialOfferDocumentResult.ok) {
    throw new Error(errorDetails("oidc4vci credential-offer get", credentialOfferDocumentResult));
  }

  const tokenForm = new URLSearchParams({
    grant_type: "urn:ietf:params:oauth:grant-type:pre-authorized_code",
    "pre-authorized_code": offer.preAuthorizedCode,
    client_id: config.clientId
  });
  const tokenResult = await requestJson(`${config.gatewayBaseUrl}/v1/auth/token`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: tokenForm.toString()
  });
  if (!tokenResult.ok) {
    throw new Error(errorDetails("oidc4vci token exchange", tokenResult));
  }

  const accessToken = tokenResult.body.accessToken;
  const cNonce = tokenResult.body.cNonce;
  if (typeof accessToken !== "string" || accessToken.trim().length === 0) {
    throw new Error(`token exchange missing accessToken: ${JSON.stringify(tokenResult.body)}`);
  }
  if (typeof cNonce !== "string" || cNonce.trim().length === 0) {
    throw new Error(`token exchange missing cNonce: ${JSON.stringify(tokenResult.body)}`);
  }

  if (
    !proofAudienceConfig.overrideApplied
    && proofAudienceConfig.proofAudience !== proofAudienceConfig.credentialIssuer
  ) {
    throw new Error(
      `proof audience preflight mismatch: aud=${proofAudienceConfig.proofAudience} credential_issuer=${proofAudienceConfig.credentialIssuer}`
    );
  }
  const proofJwt = buildOidc4VciProofJwt(privateKeyPem, cNonce, proofAudienceConfig.proofAudience);
  const credentialIssuePayload = useCompatibilityMode
    ? {
        format: "vc+sd-jwt",
        credentialConfigurationId: config.credentialConfigurationId,
        proof: {
          proofType: "jwt",
          jwt: proofJwt
        },
        credentialSubject: {
          id: config.did,
          givenName: "Alice"
        }
      }
    : {
        format: "dc+sd-jwt",
        credentialConfigurationId: config.credentialConfigurationId,
        proofs: {
          jwt: [proofJwt]
        },
        credentialSubject: {
          id: config.did,
          givenName: "Alice"
        }
      };
  const credentialIssueResult = await requestJson(`${config.gatewayBaseUrl}/v1/auth/oidc4vci/credentials`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      authorization: `Bearer ${accessToken}`
    },
    body: JSON.stringify(credentialIssuePayload)
  });
  if (!credentialIssueResult.ok) {
    throw new Error(errorDetails("oidc4vci credential issue", credentialIssueResult));
  }
  const finalizedCredential = await resolveFinalCredentialIssueResponse(
    credentialIssueResult.body,
    accessToken
  );

  let credentialJwt;
  try {
    credentialJwt = extractIssuedCredentialJwt(finalizedCredential.finalIssue);
  } catch (error) {
    throw new Error(`${error.message}: ${JSON.stringify(finalizedCredential.finalIssue)}`);
  }
  const credentialId = extractCredentialId(credentialJwt);
  const anchorResult = await requestJson(
    `${config.resolverBaseUrl}/v1/anchors/${encodeURIComponent(credentialId)}`
  );

  return {
    did: config.did,
    verificationMethodId: config.verificationMethodId,
    oidc4vpMode: config.oidc4vpMode,
    oidc4vpMetadata: oidc4vpMetadataResult.body,
    requestObject: requestObjectResult.body,
    requestObjectValidation: validateResult.body,
    directPost: directPostResult.body,
    oidc4vciMetadata: oidc4vciMetadataResult.body,
    oidc4vciProofAudience: proofAudienceConfig.proofAudience,
    oidc4vciCredentialIssuer: proofAudienceConfig.credentialIssuer,
    credentialOffer: credentialOfferResult.body,
    credentialOfferDocument: credentialOfferDocumentResult.body,
    token: tokenResult.body,
    credentialIssueInitial: credentialIssueResult.body,
    credentialIssue: finalizedCredential.finalIssue,
    deferredCredentialCompletion: finalizedCredential.deferredCompletion,
    credentialId,
    anchorLookup: anchorResult.ok
      ? { found: true, payload: anchorResult.body }
      : { found: false, status: anchorResult.status, payload: anchorResult.body },
    validationSummary: {
      directPostAccepted: directPostResult.body?.accepted === true,
      credentialIssued: typeof credentialJwt === "string",
      anchorFound: anchorResult.ok
    }
  };
}

function indexHtml() {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Digital Trust Graph - Sample RP Wallet</title>
  <style>
    :root {
      --bg-0: #0a111f;
      --bg-1: #10223f;
      --panel: rgba(10, 18, 34, 0.82);
      --line: rgba(120, 177, 255, 0.32);
      --text: #eef5ff;
      --muted: #9db3d1;
      --accent: #51f0b8;
      --accent-2: #69a2ff;
      --error: #ff9f9f;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      min-height: 100vh;
      color: var(--text);
      font-family: "Avenir Next", "Segoe UI", "Helvetica Neue", sans-serif;
      background:
        radial-gradient(100rem 35rem at 15% -20%, #1f4f8f 0%, transparent 60%),
        radial-gradient(80rem 40rem at 90% 10%, #235d55 0%, transparent 58%),
        linear-gradient(155deg, var(--bg-0), var(--bg-1));
      display: grid;
      place-items: center;
      padding: 1.5rem;
    }
    .shell {
      width: min(1050px, 100%);
      border: 1px solid var(--line);
      background: var(--panel);
      border-radius: 18px;
      box-shadow: 0 32px 65px rgba(0, 0, 0, 0.42);
      overflow: hidden;
      backdrop-filter: blur(4px);
    }
    .header {
      padding: 1.25rem 1.5rem;
      border-bottom: 1px solid var(--line);
      display: grid;
      gap: 0.25rem;
    }
    .title {
      margin: 0;
      font-size: clamp(1.1rem, 3vw, 1.5rem);
      letter-spacing: 0.02em;
    }
    .subtitle {
      margin: 0;
      color: var(--muted);
      font-size: 0.95rem;
    }
    .body {
      padding: 1.25rem;
      display: grid;
      gap: 1rem;
    }
    .actions {
      display: flex;
      flex-wrap: wrap;
      gap: 0.75rem;
    }
    button {
      border: 1px solid rgba(145, 206, 255, 0.35);
      background: linear-gradient(120deg, rgba(81, 240, 184, 0.2), rgba(105, 162, 255, 0.22));
      color: var(--text);
      border-radius: 12px;
      padding: 0.7rem 1rem;
      font-size: 0.95rem;
      cursor: pointer;
      transition: transform 140ms ease, border-color 140ms ease;
    }
    button:hover {
      transform: translateY(-1px);
      border-color: rgba(145, 206, 255, 0.66);
    }
    .status {
      display: grid;
      gap: 0.5rem;
      font-size: 0.92rem;
      color: var(--muted);
    }
    pre {
      margin: 0;
      width: 100%;
      overflow: auto;
      border-radius: 12px;
      border: 1px solid var(--line);
      background: rgba(5, 12, 25, 0.88);
      color: #dbe8ff;
      padding: 1rem;
      line-height: 1.35;
      font-family: "JetBrains Mono", "SFMono-Regular", Menlo, Consolas, monospace;
      min-height: 260px;
    }
    .error { color: var(--error); }
    @media (max-width: 720px) {
      .body { padding: 1rem; }
      pre { min-height: 220px; }
    }
  </style>
</head>
<body>
  <main class="shell">
    <header class="header">
      <h1 class="title">Sample Relying Party + Wallet Emulator</h1>
      <p class="subtitle">Runs OIDC4VP + OIDC4VCI flow artifacts, plus legacy DID-auth, against your Digital Trust Graph services.</p>
    </header>
    <section class="body">
      <div class="actions">
        <button id="setup">1) Setup DID</button>
        <button id="oidc4">2) OIDC4VP + OIDC4VCI</button>
        <button id="legacy">3) Legacy DID-auth</button>
        <button id="config">4) Show Config</button>
      </div>
      <div class="status" id="status"></div>
      <pre id="output">Ready.</pre>
    </section>
  </main>
  <script>
    const statusEl = document.getElementById("status");
    const outputEl = document.getElementById("output");

    function setStatus(text, isError = false) {
      statusEl.textContent = text;
      statusEl.className = isError ? "status error" : "status";
    }

    function setOutput(payload) {
      outputEl.textContent = typeof payload === "string" ? payload : JSON.stringify(payload, null, 2);
    }

    async function call(endpoint, options = {}) {
      const response = await fetch(endpoint, options);
      const contentType = response.headers.get("content-type") || "";
      const payload = contentType.includes("application/json")
        ? await response.json()
        : await response.text();
      if (!response.ok) {
        throw new Error(\`status=\${response.status}, payload=\${JSON.stringify(payload)}\`);
      }
      return payload;
    }

    document.getElementById("setup").addEventListener("click", async () => {
      setStatus("Setting up DID...");
      try {
        const payload = await call("/api/setup-did", { method: "POST" });
        setStatus("DID setup complete.");
        setOutput(payload);
      } catch (error) {
        setStatus("DID setup failed.", true);
        setOutput(String(error));
      }
    });

    document.getElementById("oidc4").addEventListener("click", async () => {
      setStatus("Running OIDC4VP + OIDC4VCI flow...");
      try {
        const payload = await call("/api/oidc4-flow", { method: "POST" });
        setStatus("OIDC4 flow completed.");
        setOutput(payload);
      } catch (error) {
        setStatus("OIDC4 flow failed.", true);
        setOutput(String(error));
      }
    });

    document.getElementById("legacy").addEventListener("click", async () => {
      setStatus("Running legacy DID-auth flow...");
      try {
        const payload = await call("/api/legacy-login", { method: "POST" });
        setStatus("Legacy flow completed.");
        setOutput(payload);
      } catch (error) {
        setStatus("Legacy flow failed.", true);
        setOutput(String(error));
      }
    });

    document.getElementById("config").addEventListener("click", async () => {
      setStatus("Loading config...");
      try {
        const payload = await call("/api/config");
        setStatus("Config loaded.");
        setOutput(payload);
      } catch (error) {
        setStatus("Could not load config.", true);
        setOutput(String(error));
      }
    });
  </script>
</body>
</html>`;
}

function callbackHtml(url) {
  const code = url.searchParams.get("code");
  const state = url.searchParams.get("state");
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Sample Callback</title>
  <style>
    body {
      font-family: "Avenir Next", "Segoe UI", sans-serif;
      margin: 2rem;
      color: #10223f;
      background: #f4f8ff;
    }
    .card {
      max-width: 760px;
      border: 1px solid #c8d8ef;
      background: white;
      border-radius: 14px;
      padding: 1rem 1.2rem;
    }
    code { word-break: break-all; }
  </style>
</head>
<body>
  <div class="card">
    <h1>Callback Received</h1>
    <p><strong>code:</strong> <code>${code ?? "(missing)"}</code></p>
    <p><strong>state:</strong> <code>${state ?? "(missing)"}</code></p>
    <p>You can return to the sample app tab.</p>
  </div>
</body>
</html>`;
}

const server = http.createServer(async (request, response) => {
  try {
    const requestUrl = new URL(request.url ?? "/", `http://${request.headers.host ?? "localhost"}`);

    if (request.method === "GET" && requestUrl.pathname === "/") {
      htmlResponse(response, 200, indexHtml());
      return;
    }

    if (request.method === "GET" && requestUrl.pathname === "/callback") {
      htmlResponse(response, 200, callbackHtml(requestUrl));
      return;
    }

    if (request.method === "GET" && requestUrl.pathname === "/api/config") {
      jsonResponse(response, 200, {
        host: config.host,
        port: config.port,
        gatewayBaseUrl: config.gatewayBaseUrl,
        resolverBaseUrl: config.resolverBaseUrl,
        oidcIssuer: config.oidcIssuer,
        did: config.did,
        verificationMethodId: config.verificationMethodId,
        clientId: config.clientId,
        domain: config.domain,
        redirectUri: config.redirectUri,
        scope: config.scope,
        oidc4vpMode: config.oidc4vpMode,
        credentialConfigurationId: config.credentialConfigurationId,
        oidc4vciProofAudOverride: config.oidc4vciProofAudOverride,
        signingKeyPath: config.signingKeyPath
      });
      return;
    }

    if (request.method === "POST" && requestUrl.pathname === "/api/setup-did") {
      const result = await ensureDidExists();
      jsonResponse(response, 200, {
        ok: true,
        timestamp: new Date().toISOString(),
        ...result
      });
      return;
    }

    if (request.method === "POST" && requestUrl.pathname === "/api/oidc4-flow") {
      const result = await runOidc4Flow();
      jsonResponse(response, 200, {
        ok: true,
        mode: "oidc4vp_oidc4vci",
        timestamp: new Date().toISOString(),
        ...result
      });
      return;
    }

    if (request.method === "POST" && requestUrl.pathname === "/api/legacy-login") {
      const result = await runDidLoginFlow();
      jsonResponse(response, 200, {
        ok: true,
        mode: "legacy_did_auth",
        timestamp: new Date().toISOString(),
        ...result
      });
      return;
    }

    if (request.method === "POST" && requestUrl.pathname === "/api/login") {
      const result = await runDidLoginFlow();
      jsonResponse(response, 200, {
        ok: true,
        mode: "legacy_did_auth",
        timestamp: new Date().toISOString(),
        ...result
      });
      return;
    }

    textResponse(response, 404, "not found");
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    jsonResponse(response, 500, {
      code: "500",
      message
    });
  }
});

server.listen(config.port, config.host, () => {
  console.log(
    `sample app listening on http://${config.host}:${config.port} (DID=${config.did}, VM=${config.verificationMethodId})`
  );
});
