import { DidSdk } from "../src/index";

export async function runOidc4vpVerifierFlow(params: {
  baseUrl: string;
  clientId: string;
  redirectUri: string;
  responseMode?: "direct_post" | "direct_post.jwt";
}): Promise<void> {
  const sdk = new DidSdk({ baseUrl: params.baseUrl });
  const responseMode = params.responseMode ?? "direct_post";
  const nonce = crypto.randomUUID();
  const state = crypto.randomUUID();
  const sessionId = crypto.randomUUID();

  const requestObject = await sdk.oidc4vpCreateRequestObject({
    clientId: params.clientId,
    responseUri: params.redirectUri,
    redirectUri: params.redirectUri,
    responseMode,
    nonce,
    state,
    sessionId,
    scope: "openid did_auth",
    audience: params.clientId,
    presentationDefinition: {
      id: "sample-presentation-definition",
      input_descriptors: []
    }
  });
  console.log("created oidc4vp request object", requestObject);

  const validation = await sdk.oidc4vpValidateRequestObject({
    requestObject: requestObject.requestObject,
    requestObjectId: requestObject.requestObjectId,
    clientId: params.clientId,
    responseUri: params.redirectUri,
    redirectUri: params.redirectUri,
    nonce,
    state,
    sessionId
  });
  console.log("validated request object", validation);

  const directPost = await sdk.oidc4vpSubmitDirectPost({
    requestObjectId: requestObject.requestObjectId,
    clientId: params.clientId,
    responseUri: params.redirectUri,
    redirectUri: params.redirectUri,
    nonce,
    state,
    sessionId,
    transactionId: requestObject.transactionId,
    vpToken: "replace-with-compact-vp-jwt",
    presentationSubmission: {
      id: "presentation-submission-1",
      descriptor_map: [
        {
          id: "descriptor-1",
          path: "$.vp_token",
          format: "jwt_vp_json"
        }
      ]
    }
  });
  console.log("direct_post result", directPost);
}
