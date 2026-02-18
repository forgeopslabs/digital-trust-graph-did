import assert from "node:assert/strict";
import test from "node:test";

import { DidSdk, DidSdkError } from "../dist/index.js";

test("oidc4 sdk methods call expected endpoints and preserve legacy auth methods", async () => {
  const requests = [];
  const sdk = new DidSdk({
    baseUrl: "http://127.0.0.1:8080",
    fetchFn: async (input, init = {}) => {
      const url = new URL(String(input));
      const path = url.pathname;
      const method = init.method ?? "GET";
      const headers = new Headers(init.headers ?? {});
      const bodyText = init.body === undefined ? undefined : String(init.body);
      requests.push({
        path,
        method,
        query: Object.fromEntries(url.searchParams.entries()),
        authorization: headers.get("authorization"),
        contentType: headers.get("content-type"),
        bodyText
      });

      if (path === "/v1/auth/challenge" && method === "POST") {
        return new Response(
          JSON.stringify({
            challengeId: "challenge-1",
            nonce: "nonce-1",
            message: "did-auth",
            expiresAt: "2026-02-16T00:00:00Z"
          }),
          {
            status: 200,
            headers: { "content-type": "application/json" }
          }
        );
      }

      if (path === "/v1/auth/oidc4vp/metadata" && method === "GET") {
        return new Response(
          JSON.stringify({
            issuer: "https://issuer.wallet.example",
            response_modes_supported: ["direct_post", "direct_post.jwt"],
            authorization_encryption_alg_values_supported: [],
            authorization_encryption_enc_values_supported: [],
            direct_post_jwt_encryption_supported: false
          }),
          {
            status: 200,
            headers: { "content-type": "application/json" }
          }
        );
      }

      if (path === "/v1/auth/oidc4vci/metadata" && method === "GET") {
        return new Response(
          JSON.stringify({
            credential_issuer: "https://issuer.wallet.example",
            credential_endpoint: "https://issuer.wallet.example/oidc4vci/credentials"
          }),
          {
            status: 200,
            headers: { "content-type": "application/json" }
          }
        );
      }

      if (path === "/v1/auth/oidc4vp/request-object" && method === "POST") {
        return new Response(
          JSON.stringify({
            requestObject: "header.payload.signature",
            requestUri: "urn:request:oidc4vp:req-1",
            requestObjectId: "req-1",
            transactionId: "tx-1",
            responseUri: "http://localhost:3000/callback",
            expiresAt: "2026-02-16T00:05:00Z",
            nonce: "nonce-1",
            state: "state-1",
            sessionId: "session-1"
          }),
          {
            status: 200,
            headers: { "content-type": "application/json" }
          }
        );
      }

      if (path === "/v1/auth/oidc4vp/request-object/validate" && method === "POST") {
        return new Response(JSON.stringify({ valid: true, reason: null, claims: { nonce: "nonce-1" } }), {
          status: 200,
          headers: { "content-type": "application/json" }
        });
      }

      if (path === "/v1/auth/oidc4vp/response/direct-post" && method === "POST") {
        return new Response(
          JSON.stringify({
            accepted: true,
            mode: "direct_post",
            requestObjectId: "req-1",
            transactionId: "tx-1",
            verificationResult: "verified",
            reason: null
          }),
          {
            status: 200,
            headers: { "content-type": "application/json" }
          }
        );
      }

      if (path === "/v1/auth/oidc4vp/response/direct-post.jwt" && method === "POST") {
        return new Response(
          JSON.stringify({
            accepted: true,
            mode: "direct_post.jwt",
            requestObjectId: "req-1",
            transactionId: "tx-1",
            verificationResult: "verified",
            reason: null
          }),
          {
            status: 200,
            headers: { "content-type": "application/json" }
          }
        );
      }

      if (path === "/v1/auth/oidc4vci/credential-offers" && method === "POST") {
        return new Response(
          JSON.stringify({
            offerId: "offer-1",
            credentialOfferUri:
              "openid-credential-offer://?credential_offer_uri=https%3A%2F%2Fissuer.wallet.example%2Foidc4vci%2Fcredential-offers%2Foffer-1",
            credentialOfferEndpoint: "https://issuer.wallet.example/oidc4vci/credential-offers/offer-1",
            credentialOffer: {
              credential_issuer: "https://issuer.wallet.example",
              credential_configuration_ids: ["IdentityCredential"]
            },
            preAuthorizedCode: "pre-auth-1",
            expiresAt: "2026-02-16T00:05:00Z"
          }),
          {
            status: 200,
            headers: { "content-type": "application/json" }
          }
        );
      }

      if (path === "/v1/auth/oidc4vci/credential-offers/offer-1" && method === "GET") {
        return new Response(
          JSON.stringify({
            credential_issuer: "https://issuer.wallet.example",
            credential_configuration_ids: ["IdentityCredential"]
          }),
          {
            status: 200,
            headers: { "content-type": "application/json" }
          }
        );
      }

      if (path === "/v1/auth/oidc4vci/credentials" && method === "POST") {
        return new Response(
          JSON.stringify({
            format: "vc+sd-jwt",
            credential: "header.payload.signature",
            deferred: false,
            transactionId: null,
            acceptanceToken: null,
            cNonce: "nonce-2",
            cNonceExpiresIn: 300
          }),
          {
            status: 200,
            headers: { "content-type": "application/json" }
          }
        );
      }

      if (path === "/v1/auth/oidc4vci/deferred-credentials" && method === "POST") {
        return new Response(
          JSON.stringify({
            format: "dc+sd-jwt",
            credential: null,
            credentials: [{ format: "dc+sd-jwt", credential: "header.deferred-post.signature" }],
            deferred: false,
            transactionId: "tx-deferred-post-1",
            acceptanceToken: null,
            cNonce: "nonce-deferred-post",
            cNonceExpiresIn: 300
          }),
          {
            status: 200,
            headers: { "content-type": "application/json" }
          }
        );
      }

      if (path === "/v1/auth/oidc4vci/deferred-credentials" && method === "GET") {
        return new Response(
          JSON.stringify({
            format: "dc+sd-jwt",
            credential: null,
            credentials: [{ format: "dc+sd-jwt", credential: "header.deferred-get.signature" }],
            deferred: false,
            transactionId: "tx-deferred-get-1",
            acceptanceToken: null,
            cNonce: "nonce-deferred-get",
            cNonceExpiresIn: 300
          }),
          {
            status: 200,
            headers: { "content-type": "application/json" }
          }
        );
      }

      return new Response(JSON.stringify({ code: "404", message: `unexpected path: ${path}` }), {
        status: 404,
        headers: { "content-type": "application/json" }
      });
    }
  });

  const legacyChallenge = await sdk.requestChallenge({
    did: "did:dtg:dev:alice",
    clientId: "wallet-ui",
    domain: "wallet.local",
    audience: "wallet-ui",
    redirectUri: "http://localhost:3000/callback",
    scope: "openid did_auth",
    state: "state-1",
    nonce: "nonce-1"
  });
  assert.equal(legacyChallenge.challengeId, "challenge-1");

  const oidc4vpMetadata = await sdk.oidc4vpMetadata();
  assert.equal(oidc4vpMetadata.issuer, "https://issuer.wallet.example");
  assert.equal(oidc4vpMetadata.direct_post_jwt_encryption_supported, false);

  const oidc4vciMetadata = await sdk.oidc4vciMetadata();
  assert.equal(oidc4vciMetadata.credential_issuer, "https://issuer.wallet.example");

  const requestObject = await sdk.oidc4vpCreateRequestObject({
    clientId: "wallet-ui",
    responseUri: "http://localhost:3000/callback",
    redirectUri: "http://localhost:3000/callback",
    responseMode: "direct_post",
    nonce: "nonce-1",
    state: "state-1",
    sessionId: "session-1"
  });
  assert.equal(requestObject.requestObjectId, "req-1");

  const validation = await sdk.oidc4vpValidateRequestObject({
    requestObject: requestObject.requestObject,
    requestObjectId: requestObject.requestObjectId,
    clientId: "wallet-ui",
    responseUri: "http://localhost:3000/callback",
    redirectUri: "http://localhost:3000/callback",
    nonce: "nonce-1",
    state: "state-1",
    sessionId: "session-1"
  });
  assert.equal(validation.valid, true);

  const directPost = await sdk.oidc4vpSubmitDirectPost({
    state: "state-1",
    vpToken: "a.b.c",
    presentationSubmission: {
      id: "submission-1",
      descriptor_map: []
    }
  });
  assert.equal(directPost.mode, "direct_post");

  const directPostJwt = await sdk.oidc4vpSubmitDirectPostJwt({
    responseJwt: "header.payload.signature",
    state: "state-1"
  });
  assert.equal(directPostJwt.mode, "direct_post.jwt");

  const offer = await sdk.oidc4vciCreateCredentialOffer({
    credentialConfigurationId: "IdentityCredential",
    credentialSubjectDid: "did:dtg:dev:alice"
  });
  assert.equal(offer.offerId, "offer-1");

  const offerDocument = await sdk.oidc4vciGetCredentialOffer(offer.offerId);
  assert.equal(offerDocument.credential_issuer, "https://issuer.wallet.example");

  const credential = await sdk.oidc4vciIssueCredential(
    {
      format: "vc+sd-jwt",
      credentialConfigurationId: "IdentityCredential",
      proof: {
        proofType: "jwt",
        jwt: "proof.jwt.value"
      },
      credentialSubject: {
        id: "did:dtg:dev:alice"
      },
      deferred: false
    },
    "access-token-1"
  );
  assert.equal(credential.cNonce, "nonce-2");

  const credentialRequest = requests.find((entry) => entry.path === "/v1/auth/oidc4vci/credentials");
  assert.equal(credentialRequest.authorization, "Bearer access-token-1");

  const deferredPost = await sdk.oidc4vciCompleteDeferredCredential(
    { transactionId: "tx-deferred-post-1" },
    "access-token-1"
  );
  assert.equal(deferredPost.transactionId, "tx-deferred-post-1");
  assert.equal(deferredPost.cNonce, "nonce-deferred-post");

  const deferredGet = await sdk.oidc4vciGetDeferredCredential("tx-deferred-get-1", "access-token-1");
  assert.equal(deferredGet.transactionId, "tx-deferred-get-1");
  assert.equal(deferredGet.cNonce, "nonce-deferred-get");

  const deferredPostRequest = requests.find(
    (entry) => entry.path === "/v1/auth/oidc4vci/deferred-credentials" && entry.method === "POST"
  );
  assert.equal(deferredPostRequest.authorization, "Bearer access-token-1");
  assert.equal(JSON.parse(deferredPostRequest.bodyText).transactionId, "tx-deferred-post-1");

  const deferredGetRequest = requests.find(
    (entry) => entry.path === "/v1/auth/oidc4vci/deferred-credentials" && entry.method === "GET"
  );
  assert.equal(deferredGetRequest.authorization, "Bearer access-token-1");
  assert.equal(deferredGetRequest.query.transaction_id, "tx-deferred-get-1");

  const directPostRequest = requests.find((entry) => entry.path === "/v1/auth/oidc4vp/response/direct-post");
  assert.equal(directPostRequest.contentType, "application/x-www-form-urlencoded");
  const directPostForm = new URLSearchParams(directPostRequest.bodyText);
  assert.equal(directPostForm.get("state"), "state-1");
  assert.equal(directPostForm.get("vp_token"), "a.b.c");
  assert.equal(
    directPostForm.get("presentation_submission"),
    JSON.stringify({
      id: "submission-1",
      descriptor_map: []
    })
  );

  const directPostJwtRequest = requests.find(
    (entry) => entry.path === "/v1/auth/oidc4vp/response/direct-post.jwt"
  );
  assert.equal(directPostJwtRequest.contentType, "application/x-www-form-urlencoded");
  const directPostJwtForm = new URLSearchParams(directPostJwtRequest.bodyText);
  assert.equal(directPostJwtForm.get("response"), "header.payload.signature");
  assert.equal(directPostJwtForm.get("state"), "state-1");
});

test("oidc4vp direct-post legacy-json transport is still available", async () => {
  let capturedRequest;
  const sdk = new DidSdk({
    baseUrl: "http://127.0.0.1:8080",
    fetchFn: async (input, init = {}) => {
      const url = new URL(String(input));
      const headers = new Headers(init.headers ?? {});
      capturedRequest = {
        path: url.pathname,
        contentType: headers.get("content-type"),
        bodyText: init.body === undefined ? "" : String(init.body)
      };
      return new Response(
        JSON.stringify({
          accepted: true,
          mode: "direct_post",
          requestObjectId: "req-1",
          transactionId: "tx-1",
          verificationResult: "verified",
          reason: null
        }),
        {
          status: 200,
          headers: { "content-type": "application/json" }
        }
      );
    }
  });

  await sdk.oidc4vpSubmitDirectPost(
    {
      requestObjectId: "req-1",
      clientId: "wallet-ui",
      responseUri: "http://localhost:3000/callback",
      redirectUri: "http://localhost:3000/callback",
      nonce: "nonce-1",
      state: "state-1",
      sessionId: "session-1",
      transactionId: "tx-1",
      vpToken: "a.b.c",
      presentationSubmission: {
        id: "submission-1",
        descriptor_map: []
      }
    },
    { transport: "legacy-json" }
  );

  assert.equal(capturedRequest.path, "/v1/auth/oidc4vp/response/direct-post");
  assert.equal(capturedRequest.contentType, "application/json");
  const payload = JSON.parse(capturedRequest.bodyText);
  assert.equal(payload.requestObjectId, "req-1");
  assert.equal(payload.vpToken, "a.b.c");
});

test("oidc4vciIssueCredential rejects blank access token before request", async () => {
  const sdk = new DidSdk({
    baseUrl: "http://127.0.0.1:8080",
    fetchFn: async () => {
      throw new Error("fetch should not be called");
    }
  });

  assert.throws(
    () =>
      sdk.oidc4vciIssueCredential(
        {
          format: "vc+sd-jwt",
          credentialConfigurationId: "IdentityCredential",
          proof: {
            proofType: "jwt",
            jwt: "proof.jwt.value"
          }
        },
        "   "
      ),
    (error) => {
      assert.ok(error instanceof DidSdkError);
      assert.equal(error.code, "invalid_access_token");
      return true;
    }
  );
});

test("oidc4vci deferred methods reject invalid inputs before request", async () => {
  const sdk = new DidSdk({
    baseUrl: "http://127.0.0.1:8080",
    fetchFn: async () => {
      throw new Error("fetch should not be called");
    }
  });

  assert.throws(
    () => sdk.oidc4vciCompleteDeferredCredential({ transactionId: "   " }, "access-token-1"),
    (error) => {
      assert.ok(error instanceof DidSdkError);
      assert.equal(error.code, "invalid_transaction_id");
      return true;
    }
  );

  assert.throws(
    () => sdk.oidc4vciGetDeferredCredential("tx-1", "   "),
    (error) => {
      assert.ok(error instanceof DidSdkError);
      assert.equal(error.code, "invalid_access_token");
      return true;
    }
  );
});

test("oidc4vciIssueCredential propagates upstream errors", async () => {
  const sdk = new DidSdk({
    baseUrl: "http://127.0.0.1:8080",
    fetchFn: async (input) => {
      const url = new URL(String(input));
      if (url.pathname !== "/v1/auth/oidc4vci/credentials") {
        return new Response(JSON.stringify({ code: "404", message: "not found" }), {
          status: 404,
          headers: { "content-type": "application/json" }
        });
      }

      return new Response(
        JSON.stringify({
          error: "invalid_token",
          error_description: "invalid access token"
        }),
        {
          status: 401,
          headers: { "content-type": "application/json" }
        }
      );
    }
  });

  await assert.rejects(
    () =>
      sdk.oidc4vciIssueCredential(
        {
          format: "vc+sd-jwt",
          credentialConfigurationId: "IdentityCredential",
          proof: {
            proofType: "jwt",
            jwt: "proof.jwt.value"
          }
        },
        "bad-token"
      ),
    (error) => {
      assert.ok(error instanceof DidSdkError);
      assert.equal(error.status, 401);
      assert.equal(error.code, "invalid_token");
      return true;
    }
  );
});

test("oidc4vci deferred methods propagate upstream errors", async () => {
  const sdk = new DidSdk({
    baseUrl: "http://127.0.0.1:8080",
    fetchFn: async (input) => {
      const url = new URL(String(input));
      if (url.pathname !== "/v1/auth/oidc4vci/deferred-credentials") {
        return new Response(JSON.stringify({ code: "404", message: "not found" }), {
          status: 404,
          headers: { "content-type": "application/json" }
        });
      }
      return new Response(
        JSON.stringify({
          error: "invalid_grant",
          error_description: "deferred transaction already consumed"
        }),
        {
        status: 409,
        headers: { "content-type": "application/json" }
        }
      );
    }
  });

  await assert.rejects(
    () => sdk.oidc4vciCompleteDeferredCredential({ transactionId: "tx-1" }, "access-token-1"),
    (error) => {
      assert.ok(error instanceof DidSdkError);
      assert.equal(error.status, 409);
      assert.equal(error.code, "invalid_grant");
      return true;
    }
  );

  await assert.rejects(
    () => sdk.oidc4vciGetDeferredCredential("tx-1", "access-token-1"),
    (error) => {
      assert.ok(error instanceof DidSdkError);
      assert.equal(error.status, 409);
      assert.equal(error.code, "invalid_grant");
      return true;
    }
  );
});

test("legacy authorize/token forwards PKCE fields", async () => {
  const requests = [];
  const sdk = new DidSdk({
    baseUrl: "http://127.0.0.1:8080",
    fetchFn: async (input, init = {}) => {
      const url = new URL(String(input));
      const bodyText = init.body === undefined ? undefined : String(init.body);
      requests.push({
        path: url.pathname,
        query: Object.fromEntries(url.searchParams.entries()),
        method: init.method ?? "GET",
        bodyText
      });

      if (url.pathname === "/v1/auth/authorize") {
        return new Response(JSON.stringify({ status: "challenge_required" }), {
          status: 200,
          headers: { "content-type": "application/json" }
        });
      }
      if (url.pathname === "/v1/auth/token") {
        return new Response(
          JSON.stringify({
            accessToken: "access-1",
            idToken: "id-1",
            tokenType: "Bearer",
            expiresIn: 900
          }),
          {
            status: 200,
            headers: { "content-type": "application/json" }
          }
        );
      }

      return new Response(JSON.stringify({ code: "404", message: "not found" }), {
        status: 404,
        headers: { "content-type": "application/json" }
      });
    }
  });

  await sdk.authorize({
    clientId: "wallet-ui",
    redirectUri: "http://localhost:3000/callback",
    did: "did:dtg:dev:alice",
    domain: "wallet.local",
    scope: "openid did_auth",
    state: "state-1",
    nonce: "nonce-1",
    codeChallenge: "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
    codeChallengeMethod: "S256"
  });

  await sdk.exchangeToken({
    grantType: "authorization_code",
    code: "auth-code-1",
    clientId: "wallet-ui",
    redirectUri: "http://localhost:3000/callback",
    codeVerifier: "pkce-verifier-1234567890123456789012345678901234567890123"
  });

  const authorizeRequest = requests.find((entry) => entry.path === "/v1/auth/authorize");
  assert.equal(authorizeRequest.query.code_challenge, "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk");
  assert.equal(authorizeRequest.query.code_challenge_method, "S256");

  const tokenRequest = requests.find((entry) => entry.path === "/v1/auth/token");
  assert.ok(tokenRequest.bodyText);
  const tokenPayload = JSON.parse(tokenRequest.bodyText);
  assert.equal(
    tokenPayload.codeVerifier,
    "pkce-verifier-1234567890123456789012345678901234567890123"
  );
});
