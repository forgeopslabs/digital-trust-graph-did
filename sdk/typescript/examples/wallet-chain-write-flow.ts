import {
  DidSdk,
  JsonRpcDidChainClient,
  createPolkadotExtensionWalletAdapter
} from "../src/index";
import type { CreateDidRequest } from "../src/index";

export async function runWalletSignedCreateFlow(params: {
  gatewayBaseUrl: string;
  chainRpcUrl: string;
  walletAppName: string;
  accountAddress: string;
  did: string;
}): Promise<void> {
  const sdk = new DidSdk({ baseUrl: params.gatewayBaseUrl });
  const chainRpc = new JsonRpcDidChainClient({ rpcUrl: params.chainRpcUrl });
  const wallet = await createPolkadotExtensionWalletAdapter({
    appName: params.walletAppName,
    accountAddress: params.accountAddress
  });

  const methodId = `${params.did}#key-1`;
  const createRequest: CreateDidRequest = {
    did: params.did,
    verificationMethod: [
      {
        id: methodId,
        controller: params.did,
        keyType: "ed25519",
        publicKeyMultibase: "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
      }
    ],
    authentication: [methodId],
    assertionMethod: [methodId],
    service: [],
    actor: params.did
  };

  const result = await sdk.createDidWithWallet(createRequest, wallet, chainRpc, {
    submitRetries: 3,
    statusPollIntervalMs: 1000,
    maxStatusChecks: 30
  });

  console.log("wallet write result", result);
}
