import {
  DidSdk,
  createWebCryptoEd25519Signer,
  signChallengeMessage
} from "../src/index";
import type { ChallengeRequest, TokenRequest, VerifyRequest } from "../src/index";

export async function runSpaLoginFlow(params: {
  baseUrl: string;
  did: string;
  verificationMethodId: string;
  privateKey: CryptoKey;
  clientId: string;
  domain: string;
  redirectUri: string;
}): Promise<void> {
  const sdk = new DidSdk({ baseUrl: params.baseUrl });

  await sdk.authorize({
    responseType: "code",
    clientId: params.clientId,
    redirectUri: params.redirectUri,
    did: params.did,
    domain: params.domain,
    scope: "openid did_auth",
    state: "spa-state",
    nonce: crypto.randomUUID()
  });

  const challengeRequest: ChallengeRequest = {
    did: params.did,
    clientId: params.clientId,
    domain: params.domain,
    audience: params.clientId,
    redirectUri: params.redirectUri,
    scope: "openid did_auth",
    state: "spa-state",
    nonce: crypto.randomUUID()
  };
  const challenge = await sdk.requestChallenge(challengeRequest);

  const signer = createWebCryptoEd25519Signer(params.privateKey);
  const signatureBase64 = await signChallengeMessage(challenge.message, signer);

  const verifyRequest: VerifyRequest = {
    challengeId: challenge.challengeId,
    did: params.did,
    signatureBase64,
    verificationMethodId: params.verificationMethodId
  };
  const verifyResponse = await sdk.verifyChallenge(verifyRequest);

  if (!verifyResponse.valid || verifyResponse.authorizationCode == null) {
    throw new Error("DID verification failed");
  }
  const authorizationCode = verifyResponse.authorizationCode;

  const tokenRequest: TokenRequest = {
    grantType: "authorization_code",
    code: authorizationCode,
    clientId: params.clientId,
    redirectUri: params.redirectUri
  };
  const token = await sdk.exchangeToken(tokenRequest);
  console.log("token response", token);
}
