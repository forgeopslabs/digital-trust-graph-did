import { DidSdk } from "../src/index";

export async function runOidc4vciWalletFlow(params: {
  baseUrl: string;
  clientId: string;
  credentialSubjectDid: string;
  credentialConfigurationId?: string;
  proofJwt: string;
  txCode?: string;
}): Promise<void> {
  const sdk = new DidSdk({ baseUrl: params.baseUrl });
  const credentialConfigurationId = params.credentialConfigurationId ?? "IdentityCredential";

  const offer = await sdk.oidc4vciCreateCredentialOffer({
    credentialConfigurationId,
    credentialSubjectDid: params.credentialSubjectDid
  });
  console.log("created oidc4vci offer", offer);

  const offerDocument = await sdk.oidc4vciGetCredentialOffer(offer.offerId);
  console.log("fetched credential offer document", offerDocument);

  const token = await sdk.exchangeToken({
    grantType: "urn:ietf:params:oauth:grant-type:pre-authorized_code",
    preAuthorizedCode: offer.preAuthorizedCode,
    txCode: params.txCode,
    clientId: params.clientId
  });
  console.log("exchanged pre-authorized code", {
    tokenType: token.tokenType,
    expiresIn: token.expiresIn,
    cNonce: token.cNonce
  });

  const credential = await sdk.oidc4vciIssueCredential(
    {
      format: "vc+sd-jwt",
      credentialConfigurationId,
      proof: {
        proofType: "jwt",
        jwt: params.proofJwt
      },
      credentialSubject: {
        id: params.credentialSubjectDid
      },
      deferred: false
    },
    token.accessToken
  );
  console.log("issued credential", credential);
}
