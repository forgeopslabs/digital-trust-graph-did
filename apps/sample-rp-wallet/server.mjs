import { createHash, createPrivateKey, createPublicKey, randomUUID, sign } from "node:crypto";
import http from "node:http";
import { readFile } from "node:fs/promises";
import {
  createDemoVpToken,
  extractIssuedCredentialJwt,
  extractCredentialId,
  signEd25519CompactJwt
} from "./lib/oidc4-helpers.mjs";
import { createLoginSessionStore } from "./lib/login-session-store.mjs";

const sampleAppHost = process.env.SAMPLE_APP_HOST ?? "127.0.0.1";
const parsedSampleAppPort = Number.parseInt(process.env.SAMPLE_APP_PORT ?? "3000", 10);
const sampleAppPort = Number.isFinite(parsedSampleAppPort) ? parsedSampleAppPort : 3000;
const sampleAppBaseUrl = `http://${sampleAppHost}:${sampleAppPort}`;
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
  signingKeyPath: process.env.SIGNING_KEY_PATH ?? ".local/keys/alice/did_ed25519_private.pem",
  loginSessionTtlMs: (() => {
    const parsed = Number.parseInt(process.env.SAMPLE_APP_LOGIN_SESSION_TTL_MS ?? "900000", 10);
    return Number.isFinite(parsed) && parsed > 0 ? parsed : 900000;
  })()
};

const loginSessionStore = createLoginSessionStore({
  ttlMs: config.loginSessionTtlMs
});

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

function sanitizeLoginSession(session) {
  if (!session) {
    return null;
  }
  const { codeVerifier, ...visibleSession } = session;
  return visibleSession;
}

function resolveAbsoluteUrl(location) {
  if (typeof location !== "string" || location.trim().length === 0) {
    return null;
  }
  try {
    return new URL(location, sampleAppBaseUrl).toString();
  } catch (error) {
    return null;
  }
}

async function startDidLoginExperience() {
  const didSetup = await ensureDidExists();
  const state = randomUUID();
  const nonce = randomUUID();
  const codeVerifier = createPkceVerifier();
  const codeChallenge = derivePkceS256Challenge(codeVerifier);

  const authorizeFields = {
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

  const bootstrapResult = await requestJson(authorizeUrl(authorizeFields));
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

  const session = loginSessionStore.create({
    did: config.did,
    verificationMethodId: config.verificationMethodId,
    clientId: config.clientId,
    domain: config.domain,
    redirectUri: config.redirectUri,
    scope: config.scope,
    state,
    nonce,
    codeVerifier,
    codeChallenge,
    status: "challenge_ready",
    bootstrap: bootstrapResult.body,
    challenge: challengeResult.body
  });

  const walletApprovalUrl = `${sampleAppBaseUrl}/wallet/approve?sessionId=${encodeURIComponent(session.id)}`;
  return {
    ok: true,
    didSetup,
    session: sanitizeLoginSession(session),
    walletApprovalUrl
  };
}

async function approveDidLoginExperience(sessionId) {
  const session = loginSessionStore.getById(sessionId);
  if (!session) {
    throw new Error(`login session not found or expired: ${sessionId}`);
  }
  if (session.status === "completed" && typeof session.token === "object") {
    return {
      ok: true,
      reused: true,
      session: sanitizeLoginSession(session),
      redirectTo: session.authorizeRedirect?.location ?? null
    };
  }

  const challengeMessage = typeof session.challenge?.message === "string"
    ? session.challenge.message
    : "";
  const challengeId = session.challenge?.challengeId;
  if (challengeMessage.length === 0 || challengeId == null) {
    throw new Error(`login session missing challenge payload: ${session.id}`);
  }

  const privateKeyPem = await readPrivateKeyPem();
  const signatureBase64 = signChallengeMessageBase64(challengeMessage, privateKeyPem);
  const verifyResult = await requestJson(`${config.gatewayBaseUrl}/v1/auth/verify`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      challengeId,
      did: session.did,
      signatureBase64,
      verificationMethodId: session.verificationMethodId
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
    authorizeUrl({
      clientId: session.clientId,
      redirectUri: session.redirectUri,
      scope: session.scope,
      state: session.state,
      nonce: session.nonce,
      domain: session.domain,
      did: session.did,
      codeChallenge: session.codeChallenge,
      codeChallengeMethod: "S256",
      code: authorizationCode
    }),
    {
      method: "GET",
      redirect: "manual"
    }
  );
  const redirectLocation = resolveAbsoluteUrl(authorizeRedirectResponse.headers.get("location"));
  if (!redirectLocation) {
    throw new Error(
      `authorize redirect did not provide callback location (status=${authorizeRedirectResponse.status})`
    );
  }

  const updatedSession = loginSessionStore.update(session.id, {
    status: "verified",
    verify: verifyResult.body,
    signatureBase64,
    authorizationCode,
    authorizeRedirect: {
      status: authorizeRedirectResponse.status,
      location: redirectLocation
    }
  });

  return {
    ok: true,
    session: sanitizeLoginSession(updatedSession),
    redirectTo: redirectLocation
  };
}

async function finalizeDidLoginCallback(requestUrl) {
  const oauthError = requestUrl.searchParams.get("error");
  if (typeof oauthError === "string" && oauthError.trim().length > 0) {
    return {
      ok: false,
      error: oauthError,
      errorDescription: requestUrl.searchParams.get("error_description")
    };
  }

  const state = requestUrl.searchParams.get("state") ?? "";
  const code = requestUrl.searchParams.get("code") ?? "";
  if (state.trim().length === 0 || code.trim().length === 0) {
    return {
      ok: false,
      error: "invalid_callback",
      errorDescription: "callback is missing code/state query parameters"
    };
  }

  const session = loginSessionStore.getByState(state);
  if (!session) {
    return {
      ok: false,
      error: "unknown_state",
      errorDescription: "no login session found for callback state"
    };
  }

  if (session.status === "completed" && typeof session.token === "object") {
    return {
      ok: true,
      reused: true,
      session: sanitizeLoginSession(session),
      token: session.token
    };
  }

  const tokenResult = await requestJson(`${config.gatewayBaseUrl}/v1/auth/token`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      grantType: "authorization_code",
      code,
      clientId: session.clientId,
      redirectUri: session.redirectUri,
      codeVerifier: session.codeVerifier
    })
  });
  if (!tokenResult.ok) {
    const updatedSession = loginSessionStore.update(session.id, {
      status: "failed",
      callback: {
        state,
        code,
        receivedAt: new Date().toISOString()
      },
      callbackError: errorDetails("exchange token", tokenResult)
    });
    return {
      ok: false,
      error: "token_exchange_failed",
      errorDescription: updatedSession?.callbackError ?? "token exchange failed",
      session: sanitizeLoginSession(updatedSession)
    };
  }

  const updatedSession = loginSessionStore.update(session.id, {
    status: "completed",
    callback: {
      state,
      code,
      receivedAt: new Date().toISOString()
    },
    token: tokenResult.body
  });

  return {
    ok: true,
    session: sanitizeLoginSession(updatedSession),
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
  const didSetup = await ensureDidExists();
  const privateKeyPem = await readPrivateKeyPem();
  const nonce = randomUUID();
  const state = randomUUID();
  const sessionId = randomUUID();
  const useCompatibilityMode = config.oidc4vpMode === "compat";

  const oidc4vpMetadataUrl = `${config.gatewayBaseUrl}/v1/auth/oidc4vp/metadata`;
  const oidc4vpMetadataResult = await requestJson(oidc4vpMetadataUrl);
  if (!oidc4vpMetadataResult.ok) {
    throw new Error(
      `oidc4vp metadata failed at ${oidc4vpMetadataUrl}: ` +
      `status=${oidc4vpMetadataResult.status}, body=${JSON.stringify(oidc4vpMetadataResult.body)}`
    );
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
    privateKeyPem,
    kid: config.verificationMethodId,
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

  const oidc4vciMetadataUrl = `${config.gatewayBaseUrl}/v1/auth/oidc4vci/metadata`;
  const oidc4vciMetadataResult = await requestJson(oidc4vciMetadataUrl);
  if (!oidc4vciMetadataResult.ok) {
    throw new Error(
      `oidc4vci metadata failed at ${oidc4vciMetadataUrl}: ` +
      `status=${oidc4vciMetadataResult.status}, body=${JSON.stringify(oidc4vciMetadataResult.body)}`
    );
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

  const preAuthorizedGrantType = "urn:ietf:params:oauth:grant-type:pre-authorized_code";
  const tokenForm = new URLSearchParams({
    grant_type: preAuthorizedGrantType,
    "pre-authorized_code": offer.preAuthorizedCode,
    client_id: config.clientId
  });
  let tokenResult = await requestJson(`${config.gatewayBaseUrl}/v1/auth/token`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: tokenForm.toString()
  });
  if (tokenResult.status === 415) {
    tokenResult = await requestJson(`${config.gatewayBaseUrl}/v1/auth/token`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        grantType: preAuthorizedGrantType,
        preAuthorizedCode: offer.preAuthorizedCode,
        clientId: config.clientId
      })
    });
  }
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
    didSetup,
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

async function checkStackHealth() {
  const checks = {
    resolver: await requestJson(`${config.resolverBaseUrl}/readyz`),
    oidc: await requestJson(`${config.oidcIssuer}/readyz`),
    gateway: await requestJson(`${config.gatewayBaseUrl}/readyz`),
    gatewayOidc4VpMetadata: await requestJson(`${config.gatewayBaseUrl}/v1/auth/oidc4vp/metadata`),
    gatewayOidc4VciMetadata: await requestJson(`${config.gatewayBaseUrl}/v1/auth/oidc4vci/metadata`)
  };

  const summary = Object.fromEntries(
    Object.entries(checks).map(([name, result]) => [
      name,
      {
        ok: result.ok,
        status: result.status
      }
    ])
  );

  return {
    ok: Object.values(summary).every((entry) => entry.ok),
    timestamp: new Date().toISOString(),
    summary,
    details: checks
  };
}

async function runFullDemoFlow() {
  const stackHealth = await checkStackHealth();
  if (!stackHealth.ok) {
    throw new Error(`stack health check failed: ${JSON.stringify(stackHealth.summary)}`);
  }

  const didSetup = await ensureDidExists();
  const oidc4Flow = await runOidc4Flow();
  const legacyFlow = await runDidLoginFlow();

  return {
    stackHealth: stackHealth.summary,
    didSetup,
    oidc4Flow,
    legacyFlow,
    validationSummary: {
      didReady: didSetup.status === "created" || didSetup.status === "exists",
      oidc4FlowCompleted: oidc4Flow.validationSummary?.directPostAccepted === true,
      legacyTokenIssued: typeof legacyFlow?.token?.accessToken === "string",
      credentialAnchored: oidc4Flow.validationSummary?.anchorFound === true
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
      <p class="subtitle">Complete local demo from zero: stack health, DID bootstrap, OIDC4VP + OIDC4VCI issuance, and legacy DID-auth migration flow.</p>
    </header>
    <section class="body">
      <div class="actions">
        <button id="experience">A) User DID Login Experience</button>
        <button id="full">0) Run Full Demo</button>
        <button id="health">1) Stack Health</button>
        <button id="setup">2) Setup DID</button>
        <button id="oidc4">3) OIDC4VP + OIDC4VCI</button>
        <button id="legacy">4) Legacy DID-auth</button>
        <button id="config">5) Show Config</button>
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

    document.getElementById("full").addEventListener("click", async () => {
      setStatus("Running full demo flow from scratch...");
      try {
        const payload = await call("/api/full-demo", { method: "POST" });
        setStatus("Full demo flow completed.");
        setOutput(payload);
      } catch (error) {
        setStatus("Full demo flow failed.", true);
        setOutput(String(error));
      }
    });

    document.getElementById("experience").addEventListener("click", async () => {
      setStatus("Preparing DID login session and wallet approval...");
      try {
        const payload = await call("/api/ux/start-login", { method: "POST" });
        setOutput(payload);
        setStatus("Redirecting to wallet approval screen...");
        window.location.href = payload.walletApprovalUrl;
      } catch (error) {
        setStatus("Could not start user DID login experience.", true);
        setOutput(String(error));
      }
    });

    document.getElementById("health").addEventListener("click", async () => {
      setStatus("Checking service readiness...");
      try {
        const payload = await call("/api/stack-health");
        setStatus(payload.ok ? "All required services are healthy." : "Some services are unhealthy.", !payload.ok);
        setOutput(payload);
      } catch (error) {
        setStatus("Stack health check failed.", true);
        setOutput(String(error));
      }
    });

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

    window.addEventListener("load", async () => {
      try {
        const payload = await call("/api/stack-health");
        if (payload.ok) {
          setStatus("Ready. Stack is healthy.");
        } else {
          setStatus("Ready. Stack has unhealthy dependencies.", true);
        }
      } catch (error) {
        setStatus("Ready. Stack health could not be verified.", true);
      }
    });
  </script>
</body>
</html>`;
}

function walletApproveHtml(session) {
  const visibleSession = sanitizeLoginSession(session);
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Wallet Approval</title>
  <style>
    body {
      font-family: "Avenir Next", "Segoe UI", sans-serif;
      margin: 2rem;
      color: #0f2642;
      background:
        radial-gradient(62rem 28rem at 10% -10%, #91f6e5 0%, transparent 60%),
        radial-gradient(62rem 28rem at 95% 10%, #b8d7ff 0%, transparent 62%),
        #f0f6ff;
    }
    .card {
      max-width: 860px;
      border: 1px solid #9dbde1;
      background: white;
      border-radius: 14px;
      padding: 1rem 1.2rem;
    }
    h1 { margin-top: 0; }
    pre {
      border: 1px solid #c7d9ed;
      background: #f8fbff;
      border-radius: 10px;
      padding: 0.8rem;
      overflow: auto;
      margin: 0.75rem 0 1rem;
      min-height: 180px;
    }
    .actions {
      display: flex;
      gap: 0.65rem;
      flex-wrap: wrap;
    }
    button, a.button {
      border: 1px solid #1f6fc5;
      background: linear-gradient(120deg, #2d87f0, #3aa6df);
      color: white;
      border-radius: 10px;
      padding: 0.55rem 0.9rem;
      font-size: 0.95rem;
      text-decoration: none;
      cursor: pointer;
    }
    #status {
      margin-top: 0.8rem;
      color: #37557a;
      min-height: 1.3rem;
    }
    code { word-break: break-all; }
  </style>
</head>
<body>
  <div class="card">
    <h1>Wallet Approval (Simulated)</h1>
    <p>This page represents the wallet consent/signature step in a DID-based login flow.</p>
    <p><strong>DID:</strong> <code>${visibleSession?.did ?? "(unknown)"}</code></p>
    <pre id="details">${JSON.stringify(visibleSession, null, 2)}</pre>
    <div class="actions">
      <button id="approve">Approve With DID Key</button>
      <a class="button" href="/">Back To RP UI</a>
    </div>
    <div id="status">Ready to approve this login request.</div>
  </div>
  <script>
    const statusEl = document.getElementById("status");
    const detailsEl = document.getElementById("details");

    function setStatus(text, isError = false) {
      statusEl.textContent = text;
      statusEl.style.color = isError ? "#b72f2f" : "#37557a";
    }

    document.getElementById("approve").addEventListener("click", async () => {
      setStatus("Signing challenge with DID private key and redirecting to RP callback...");
      try {
        const response = await fetch("/api/ux/approve-login?sessionId=${encodeURIComponent(visibleSession?.id ?? "")}", {
          method: "POST"
        });
        const payload = await response.json();
        detailsEl.textContent = JSON.stringify(payload, null, 2);
        if (!response.ok) {
          throw new Error(\`status=\${response.status}, payload=\${JSON.stringify(payload)}\`);
        }
        setStatus("Approval complete. Redirecting...");
        window.location.href = payload.redirectTo;
      } catch (error) {
        setStatus(String(error), true);
      }
    });
  </script>
</body>
</html>`;
}

function callbackHtml(url, callbackResult) {
  const code = url.searchParams.get("code");
  const state = url.searchParams.get("state");
  const tokenBlock = callbackResult?.ok
    ? JSON.stringify(
        {
          token: callbackResult.token,
          session: callbackResult.session
        },
        null,
        2
      )
    : JSON.stringify(callbackResult, null, 2);
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>DID Login Callback</title>
  <style>
    body {
      font-family: "Avenir Next", "Segoe UI", sans-serif;
      margin: 2rem;
      color: #0f2642;
      background:
        radial-gradient(62rem 28rem at 10% -10%, #91f6e5 0%, transparent 60%),
        radial-gradient(62rem 28rem at 95% 10%, #b8d7ff 0%, transparent 62%),
        #f0f6ff;
    }
    .card {
      max-width: 860px;
      border: 1px solid #9dbde1;
      background: white;
      border-radius: 14px;
      padding: 1rem 1.2rem;
    }
    h1 { margin-top: 0; }
    pre {
      border: 1px solid #c7d9ed;
      background: #f8fbff;
      border-radius: 10px;
      padding: 0.8rem;
      overflow: auto;
      margin: 0.75rem 0 1rem;
      min-height: 220px;
    }
    .ok { color: #2a8a4b; }
    .err { color: #b72f2f; }
    a.button {
      border: 1px solid #1f6fc5;
      background: linear-gradient(120deg, #2d87f0, #3aa6df);
      color: white;
      border-radius: 10px;
      padding: 0.55rem 0.9rem;
      font-size: 0.95rem;
      text-decoration: none;
      display: inline-block;
    }
    code { word-break: break-all; }
  </style>
</head>
<body>
  <div class="card">
    <h1>DID Login Callback</h1>
    <p class="${callbackResult?.ok ? "ok" : "err"}">
      ${callbackResult?.ok ? "Login complete. Token issued for DID session." : "Login callback failed."}
    </p>
    <p><strong>code:</strong> <code>${code ?? "(missing)"}</code></p>
    <p><strong>state:</strong> <code>${state ?? "(missing)"}</code></p>
    <pre>${tokenBlock}</pre>
    <a class="button" href="/">Back To RP UI</a>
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
      const callbackResult = await finalizeDidLoginCallback(requestUrl);
      htmlResponse(response, 200, callbackHtml(requestUrl, callbackResult));
      return;
    }

    if (request.method === "GET" && requestUrl.pathname === "/wallet/approve") {
      const sessionId = requestUrl.searchParams.get("sessionId") ?? "";
      const session = loginSessionStore.getById(sessionId);
      if (!session) {
        textResponse(response, 404, `login session not found or expired: ${sessionId}`);
        return;
      }
      htmlResponse(response, 200, walletApproveHtml(session));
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
        signingKeyPath: config.signingKeyPath,
        loginSessionTtlMs: config.loginSessionTtlMs
      });
      return;
    }

    if (request.method === "GET" && requestUrl.pathname === "/api/stack-health") {
      const result = await checkStackHealth();
      jsonResponse(response, 200, result);
      return;
    }

    if (request.method === "GET" && requestUrl.pathname === "/api/ux/session") {
      const sessionId = requestUrl.searchParams.get("sessionId") ?? "";
      const session = loginSessionStore.getById(sessionId);
      if (!session) {
        jsonResponse(response, 404, {
          code: "404",
          message: `login session not found or expired: ${sessionId}`
        });
        return;
      }
      jsonResponse(response, 200, {
        ok: true,
        session: sanitizeLoginSession(session)
      });
      return;
    }

    if (request.method === "POST" && requestUrl.pathname === "/api/full-demo") {
      const result = await runFullDemoFlow();
      jsonResponse(response, 200, {
        ok: true,
        mode: "full_demo",
        timestamp: new Date().toISOString(),
        ...result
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

    if (request.method === "POST" && requestUrl.pathname === "/api/ux/start-login") {
      const result = await startDidLoginExperience();
      jsonResponse(response, 200, {
        ...result,
        timestamp: new Date().toISOString(),
        mode: "did_login_user_experience"
      });
      return;
    }

    if (request.method === "POST" && requestUrl.pathname === "/api/ux/approve-login") {
      const sessionId = requestUrl.searchParams.get("sessionId") ?? "";
      const result = await approveDidLoginExperience(sessionId);
      jsonResponse(response, 200, {
        ...result,
        timestamp: new Date().toISOString(),
        mode: "did_login_user_experience"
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
