import {
  DidSdk,
  signChallengeMessage
} from "../src/index";
import type {
  ChallengeRequest,
  DidChallengeSigner,
  TokenRequest,
  VerifyRequest
} from "../src/index";

function createPkceVerifier(): string {
  return `${crypto.randomUUID().replace(/-/g, "")}${crypto.randomUUID().replace(/-/g, "")}`;
}

async function derivePkceS256Challenge(codeVerifier: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(codeVerifier));
  const bytes = new Uint8Array(digest);
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export async function runMobileLoginFlow(params: {
  baseUrl: string;
  did: string;
  verificationMethodId: string;
  signer: DidChallengeSigner;
  clientId: string;
  domain: string;
  redirectUri: string;
}): Promise<void> {
  const sdk = new DidSdk({ baseUrl: params.baseUrl });
  const state = "mobile-state";
  const nonce = "mobile-nonce";
  const codeVerifier = createPkceVerifier();
  const codeChallenge = await derivePkceS256Challenge(codeVerifier);

  await sdk.authorize({
    responseType: "code",
    clientId: params.clientId,
    redirectUri: params.redirectUri,
    did: params.did,
    domain: params.domain,
    scope: "openid did_auth",
    state,
    nonce,
    codeChallenge,
    codeChallengeMethod: "S256"
  });

  const challengeRequest: ChallengeRequest = {
    did: params.did,
    clientId: params.clientId,
    domain: params.domain,
    audience: params.clientId,
    redirectUri: params.redirectUri,
    scope: "openid did_auth",
    state,
    nonce,
    codeChallenge,
    codeChallengeMethod: "S256"
  };
  const challenge = await sdk.requestChallenge(challengeRequest);

  const signatureBase64 = await signChallengeMessage(challenge.message, params.signer);
  const verifyRequest: VerifyRequest = {
    challengeId: challenge.challengeId,
    did: params.did,
    signatureBase64,
    verificationMethodId: params.verificationMethodId
  };
  const verifyResponse = await sdk.verifyChallenge(verifyRequest);

  if (!verifyResponse.valid || verifyResponse.authorizationCode == null) {
    throw new Error("challenge verification rejected");
  }
  const authorizationCode = verifyResponse.authorizationCode;

  const tokenRequest: TokenRequest = {
    grantType: "authorization_code",
    code: authorizationCode,
    clientId: params.clientId,
    redirectUri: params.redirectUri,
    codeVerifier
  };
  const token = await sdk.exchangeToken(tokenRequest);
  console.log("mobile token response", token);
}
