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

  const challengeRequest: ChallengeRequest = {
    did: params.did,
    clientId: params.clientId,
    domain: params.domain,
    audience: params.clientId,
    redirectUri: params.redirectUri,
    scope: "openid did_auth",
    state: "mobile-state",
    nonce: "mobile-nonce"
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
    redirectUri: params.redirectUri
  };
  const token = await sdk.exchangeToken(tokenRequest);
  console.log("mobile token response", token);
}
