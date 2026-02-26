import {
  compactAddLength,
  compactToU8a,
  hexToU8a,
  isHex,
  u8aConcat,
  u8aToHex
} from "@polkadot/util";
import { decodeAddress } from "@polkadot/util-crypto";

export type HttpMethod = "GET" | "POST" | "PATCH";

export interface DidSdkOptions {
  baseUrl: string;
  fetchFn?: typeof fetch;
  timeoutMs?: number;
}

export interface VerificationMethod {
  id: string;
  controller: string;
  keyType: "sr25519" | "ed25519" | "secp256k1";
  publicKeyMultibase: string;
}

export interface ServiceEndpoint {
  id: string;
  serviceType: string;
  serviceEndpoint: string;
}

export interface DidDocument {
  id: string;
  controller?: string | null;
  verificationMethod: VerificationMethod[];
  authentication: string[];
  assertionMethod: string[];
  service: ServiceEndpoint[];
  createdAt: string;
  updatedAt: string;
  version: number;
  deactivated: boolean;
  recoveryCommitment?: string | null;
}

export interface DidEvent {
  version: number;
  action: "created" | "updated" | "keyRotated" | "deactivated" | "recovered";
  actor: string;
  timestamp: string;
  details: string;
}

export interface DidResolutionMetadata {
  version: number;
  deactivated: boolean;
}

export interface DidRecordResponse {
  document: DidDocument;
  history: DidEvent[];
}

export interface DidResolutionResponse {
  document: DidDocument;
  metadata: DidResolutionMetadata;
}

export interface DidHistoryResponse {
  events: DidEvent[];
}

export interface CreateDidRequest {
  did: string;
  controller?: string | null;
  verificationMethod: VerificationMethod[];
  authentication: string[];
  assertionMethod: string[];
  service: ServiceEndpoint[];
  recoveryCommitment?: string | null;
  actor: string;
}

export interface DidPatch {
  controller?: string | null;
  addVerificationMethods?: VerificationMethod[];
  removeVerificationMethodIds?: string[];
  addServices?: ServiceEndpoint[];
  removeServiceIds?: string[];
  addAuthentication?: string[];
  removeAuthentication?: string[];
  addAssertionMethods?: string[];
  removeAssertionMethods?: string[];
}

export interface UpdateDidRequest {
  patch: DidPatch;
  prevVersion: number;
  actor: string;
}

export interface RotateKeyRequest {
  previousKeyId: string;
  replacement: VerificationMethod;
  prevVersion: number;
  actor: string;
}

export interface DeactivateDidRequest {
  prevVersion: number;
  actor: string;
}

export interface RecoverDidRequest {
  replacementMethods: VerificationMethod[];
  authentication: string[];
  assertionMethod: string[];
  prevVersion: number;
  recoveryProof: string;
  actor: string;
}

export interface TxIntent {
  operation: string;
  did: string;
  signerAccount: string;
  signerPayloadHex: string;
  callDataHex: string;
  nonce: number;
  genesisHash: string;
  specVersion: number;
  transactionVersion: number;
}

export interface TxLookupStatus {
  extrinsicHash: string;
  blockHash?: string | null;
  blockNumber?: number | null;
  included: boolean;
  finalized: boolean;
  status: string;
}

export interface ChallengeRequest {
  did: string;
  clientId: string;
  domain: string;
  audience?: string;
  redirectUri?: string;
  state?: string;
  scope?: string;
  nonce?: string;
  codeChallenge?: string;
  codeChallengeMethod?: "S256";
  authorizationDetails?: OidcAuthorizationDetail[];
}

export interface ChallengeResponse {
  challengeId: string;
  nonce: string;
  message: string;
  expiresAt: string;
}

export interface VerifyRequest {
  challengeId: string;
  did: string;
  signatureBase64: string;
  verificationMethodId: string;
}

export interface VerifyResponse {
  valid: boolean;
  authorizationCode?: string | null;
}

export interface TokenRequest {
  grantType:
    | "authorization_code"
    | "urn:ietf:params:oauth:grant-type:pre-authorized_code";
  code?: string;
  preAuthorizedCode?: string;
  txCode?: string;
  clientId: string;
  clientSecret?: string;
  redirectUri?: string;
  codeVerifier?: string;
  cNonce?: string;
}

export interface TokenResponse {
  accessToken: string;
  idToken: string;
  tokenType: string;
  expiresIn: number;
  cNonce?: string;
  cNonceExpiresIn?: number;
}

export type Oidc4VpMetadata = Record<string, unknown>;

export type Oidc4VciMetadata = Record<string, unknown>;

export interface Oidc4VpRequestObjectRequest {
  clientId: string;
  responseUri: string;
  redirectUri?: string;
  responseMode: "direct_post" | "direct_post.jwt";
  nonce: string;
  state: string;
  sessionId: string;
  scope?: string;
  audience?: string;
  presentationDefinition?: Record<string, unknown>;
  dcql?: Record<string, unknown>;
  expiresInSeconds?: number;
}

export interface Oidc4VpRequestObjectResponse {
  requestObject: string;
  requestUri: string;
  requestObjectId: string;
  transactionId: string;
  responseUri: string;
  expiresAt: string;
  nonce: string;
  state: string;
  sessionId: string;
}

export interface Oidc4VpValidateRequestObjectRequest {
  requestObject: string;
  requestObjectId: string;
  clientId: string;
  responseUri: string;
  redirectUri?: string;
  nonce: string;
  state: string;
  sessionId: string;
}

export interface Oidc4VpValidateRequestObjectResponse {
  valid: boolean;
  reason?: string | null;
  claims?: Record<string, unknown> | null;
}

export interface Oidc4VpDirectPostResponseRequest {
  state: string;
  vpToken: string;
  presentationSubmission: Record<string, unknown>;
  idToken?: string;
  requestObjectId?: string;
  clientId?: string;
  responseUri?: string;
  redirectUri?: string;
  nonce?: string;
  sessionId?: string;
  transactionId?: string;
}

export interface Oidc4VpDirectPostJwtResponseRequest {
  responseJwt: string;
  state?: string;
}

export interface Oidc4VpPolicyDecision {
  decision: string;
  roles?: string[];
  scopes?: string[];
  claimSetHash: string;
  reason?: string | null;
}

export interface Oidc4VpSessionTokenSet {
  sessionId: string;
  sessionToken: string;
  refreshToken: string;
  tokenType: string;
  expiresIn: number;
  refreshExpiresIn: number;
  expiresAt: string;
  refreshExpiresAt: string;
  subjectDid: string;
  clientId: string;
}

export interface Oidc4VpPresentationResponse {
  accepted: boolean;
  mode: string;
  requestObjectId: string;
  transactionId: string;
  verificationResult: string;
  reason?: string | null;
  policy?: Oidc4VpPolicyDecision | null;
  session?: Oidc4VpSessionTokenSet | null;
}

export interface Oidc4VpSessionRefreshRequest {
  refreshToken: string;
}

export interface Oidc4VpSessionLogoutRequest {
  sessionToken?: string;
  refreshToken?: string;
}

export interface Oidc4VpSessionLogoutResponse {
  revoked: boolean;
  sessionId?: string | null;
  revokedAt?: string | null;
  reason?: string | null;
}

export interface Oidc4VciTxCode {
  inputMode: string;
  length: number;
}

export interface Oidc4VciCreateCredentialOfferRequest {
  credentialConfigurationId: string;
  credentialSubjectDid: string;
  preAuthorizedCode?: string;
  issuerState?: string;
  txCode?: Oidc4VciTxCode;
  expiresInSeconds?: number;
}

export interface Oidc4VciCredentialOfferResponse {
  offerId: string;
  credentialOfferUri: string;
  credentialOfferEndpoint: string;
  credentialOffer: Record<string, unknown>;
  preAuthorizedCode: string;
  expiresAt: string;
}

export type Oidc4VciCredentialOfferDocument = Record<string, unknown>;

export interface Oidc4VciCredentialProof {
  proofType: "jwt";
  jwt: string;
}

export interface Oidc4VciCredentialProofSet {
  jwt: string[];
}

export interface OidcAuthorizationDetail {
  type: "openid_credential";
  format?: string;
  credentialConfigurationId?: string;
  credentialIdentifier?: string;
}

export interface Oidc4VciCredentialRequest {
  format: string;
  credentialConfigurationId?: string;
  credentialConfigurationIds?: string[];
  credentialIdentifier?: string;
  credentialIdentifiers?: string[];
  proof: Oidc4VciCredentialProof;
  proofs?: Oidc4VciCredentialProofSet;
  credentialSubject?: Record<string, unknown>;
  deferred?: boolean;
}

export interface Oidc4VciIssuedCredential {
  format: string;
  credential: string;
}

export interface Oidc4VciCredentialResponse {
  format: string;
  credential?: string | null;
  credentials?: Oidc4VciIssuedCredential[];
  deferred: boolean;
  transactionId?: string | null;
  acceptanceToken?: string | null;
  cNonce?: string;
  cNonceExpiresIn?: number;
}

export interface Oidc4VciDeferredCredentialRequest {
  transactionId: string;
}

export interface Oidc4VpSubmissionOptions {
  transport?: "final-form" | "legacy-json";
}

export interface VcIssueRequest {
  issuerDid: string;
  verificationMethodId: string;
  issuerSecretKeyMultibase: string;
  schemaId: string;
  credentialSubject: Record<string, unknown>;
  additionalContext?: string[];
  credentialId?: string;
  expiresInSeconds?: number;
}

export interface VcIssueResponse {
  jwt: string;
  credentialId: string;
  issuerDid: string;
  schemaId: string;
  issuedAt: string;
  expiresAt: string;
}

export interface VcVerifyRequest {
  jwt: string;
  checkRevocation?: boolean;
}

export interface VcVerifyResponse {
  valid: boolean;
  revoked: boolean;
  statusKnown: boolean;
  issuerDid?: string | null;
  credentialId?: string | null;
  schemaId?: string | null;
  reason?: string | null;
}

export interface VcRevokeRequest {
  credentialId: string;
  issuerDid: string;
  verificationMethodId: string;
  issuerSecretKeyMultibase: string;
  reason?: string;
}

export interface VcRevokeResponse {
  credentialId: string;
  revoked: boolean;
  revokedAt: string;
  anchorIndex: number;
  anchorHash: string;
}

export interface VcStatusResponse {
  credentialId: string;
  issuerDid?: string | null;
  schemaId?: string | null;
  issuedAt?: string | null;
  expiresAt?: string | null;
  revoked: boolean;
  revokedAt?: string | null;
  revocationReason?: string | null;
  revocationAnchorIndex?: number | null;
  revocationAnchorHash?: string | null;
  anchorHeadIndex?: number | null;
  anchorHeadHash?: string | null;
}

export interface AuthorizeRequest {
  responseType?: "code";
  clientId: string;
  redirectUri: string;
  state?: string;
  scope?: string;
  nonce?: string;
  did?: string;
  domain?: string;
  codeChallenge?: string;
  codeChallengeMethod?: "S256";
  code?: string;
}

export interface AuthorizeResponse {
  status?: string;
  responseType?: string;
  clientId?: string;
  redirectUri?: string;
  state?: string;
  scope?: string;
  nonce?: string;
  didAuthRequest?: ChallengeRequest;
  next?: Record<string, unknown>;
}

export interface ErrorResponse {
  code?: string;
  message?: string;
  error?: string;
  error_description?: string;
}

export type WalletSignatureType = "ed25519" | "sr25519" | "ecdsa";

export interface DidWalletSignRequest {
  operation: string;
  did: string;
  signerPayloadHex: string;
  callDataHex: string;
  nonce: number;
  genesisHash: string;
  specVersion: number;
  transactionVersion: number;
}

export interface DidWalletSignResult {
  signatureHex: string;
  signatureType?: WalletSignatureType;
}

export interface DidWalletAdapter {
  getSignerAccount(): Promise<string>;
  signTxPayload(request: DidWalletSignRequest): Promise<DidWalletSignResult>;
}

export interface DidChainRpcClient {
  submitExtrinsic(extrinsicHex: string): Promise<string>;
}

export interface JsonRpcDidChainClientOptions {
  rpcUrl: string;
  fetchFn?: typeof fetch;
  timeoutMs?: number;
}

export interface DidWalletWriteOptions {
  submitRetries?: number;
  retryDelayMs?: number;
  statusPollIntervalMs?: number;
  maxStatusChecks?: number;
}

export type DidTxLifecycleState = "submitted" | "inBlock" | "finalized";

export interface DidTxLifecycleResult {
  state: DidTxLifecycleState;
  status: string;
  extrinsicHash: string;
  blockHash?: string;
  blockNumber?: number;
  submitAttempts: number;
}

export interface SignedDidExtrinsicInput {
  signerAccount: string;
  signatureHex: string;
  signatureType?: WalletSignatureType;
  nonce: number;
  callDataHex: string;
}

export class DidSdkError extends Error {
  readonly status?: number;
  readonly code?: string;
  readonly details?: unknown;

  constructor(message: string, options?: { status?: number; code?: string; details?: unknown }) {
    super(message);
    this.name = "DidSdkError";
    this.status = options?.status;
    this.code = options?.code;
    this.details = options?.details;
  }
}

export interface DidChallengeSigner {
  sign(payload: Uint8Array): Promise<Uint8Array>;
}

export class JsonRpcDidChainClient implements DidChainRpcClient {
  private readonly rpcUrl: string;
  private readonly fetchFn: typeof fetch;
  private readonly timeoutMs: number;

  constructor(options: JsonRpcDidChainClientOptions) {
    this.rpcUrl = options.rpcUrl;
    this.fetchFn = options.fetchFn ?? fetch;
    this.timeoutMs = options.timeoutMs ?? 3000;
  }

  async submitExtrinsic(extrinsicHex: string): Promise<string> {
    const result = await this.rpcRequest<string>("author_submitExtrinsic", [
      normalizeHex(extrinsicHex, "extrinsicHex")
    ]);
    return normalizeHex(result, "extrinsicHash");
  }

  private async rpcRequest<T>(method: string, params: unknown[]): Promise<T> {
    const controller = new AbortController();
    const timeout = globalThis.setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const response = await this.fetchFn(this.rpcUrl, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method,
          params
        }),
        signal: controller.signal
      });

      const payload = await parseResponsePayload(response);
      if (!response.ok) {
        throw new DidSdkError(`rpc request failed (${response.status})`, {
          status: response.status,
          code: "rpc_http_error",
          details: payload
        });
      }

      if (typeof payload !== "object" || payload === null) {
        throw new DidSdkError("rpc response payload is not an object", {
          code: "rpc_invalid_response",
          details: payload
        });
      }

      const envelope = payload as {
        result?: unknown;
        error?: { code: number; message: string; data?: unknown };
      };
      if (envelope.error !== undefined) {
        throw new DidSdkError(`rpc ${method} failed: ${envelope.error.message}`, {
          code: "rpc_error",
          details: envelope.error
        });
      }
      return envelope.result as T;
    } catch (error) {
      if (error instanceof DidSdkError) {
        throw error;
      }
      if (error instanceof DOMException && error.name === "AbortError") {
        throw new DidSdkError(`rpc request timed out after ${this.timeoutMs}ms`, {
          code: "rpc_timeout"
        });
      }
      throw new DidSdkError("rpc request failed", {
        code: "rpc_request_failed",
        details: error
      });
    } finally {
      globalThis.clearTimeout(timeout);
    }
  }
}

export interface PolkadotExtensionWalletAdapterOptions {
  appName: string;
  accountAddress: string;
}

export async function createPolkadotExtensionWalletAdapter(
  options: PolkadotExtensionWalletAdapterOptions
): Promise<DidWalletAdapter> {
  const extension = await import("@polkadot/extension-dapp");
  const injected = await extension.web3Enable(options.appName);
  if (injected.length === 0) {
    throw new DidSdkError("no polkadot extension detected", {
      code: "wallet_unavailable"
    });
  }

  const accounts = await extension.web3Accounts();
  const hasAccount = accounts.some((entry: { address: string }) => entry.address === options.accountAddress);
  if (!hasAccount) {
    throw new DidSdkError(`wallet account not available: ${options.accountAddress}`, {
      code: "wallet_account_missing"
    });
  }

  return {
    async getSignerAccount(): Promise<string> {
      return options.accountAddress;
    },
    async signTxPayload(request: DidWalletSignRequest): Promise<DidWalletSignResult> {
      const injector = await extension.web3FromAddress(options.accountAddress);
      if (injector.signer.signRaw === undefined) {
        throw new DidSdkError("wallet signer does not support raw payload signing", {
          code: "wallet_signing_not_supported"
        });
      }
      const signed = await injector.signer.signRaw({
        address: options.accountAddress,
        data: request.signerPayloadHex,
        type: "bytes"
      });
      return {
        signatureHex: normalizeHex(signed.signature, "signature")
      };
    }
  };
}

export class DidSdk {
  private readonly baseUrl: string;
  private readonly fetchFn: typeof fetch;
  private readonly timeoutMs: number;

  constructor(options: string | DidSdkOptions) {
    if (typeof options === "string") {
      this.baseUrl = options.replace(/\/+$/, "");
      this.fetchFn = fetch;
      this.timeoutMs = 2000;
      return;
    }

    this.baseUrl = options.baseUrl.replace(/\/+$/, "");
    this.fetchFn = options.fetchFn ?? fetch;
    this.timeoutMs = options.timeoutMs ?? 2000;
  }

  resolveDid(did: string, atBlock?: number): Promise<DidResolutionResponse> {
    const query = atBlock === undefined ? undefined : { atBlock: String(atBlock) };
    return this.request<DidResolutionResponse>(`v1/dids/${encodeURIComponent(did)}`, "GET", {
      query
    });
  }

  didHistory(did: string, atBlock?: number): Promise<DidHistoryResponse> {
    const query = atBlock === undefined ? undefined : { atBlock: String(atBlock) };
    return this.request<DidHistoryResponse>(`v1/dids/${encodeURIComponent(did)}/history`, "GET", {
      query
    });
  }

  createDid(payload: CreateDidRequest): Promise<DidRecordResponse> {
    return this.request<DidRecordResponse>("v1/dids", "POST", { body: payload });
  }

  updateDid(did: string, payload: UpdateDidRequest): Promise<DidRecordResponse> {
    return this.request<DidRecordResponse>(`v1/dids/${encodeURIComponent(did)}`, "PATCH", {
      body: payload
    });
  }

  rotateKey(did: string, payload: RotateKeyRequest): Promise<DidRecordResponse> {
    return this.request<DidRecordResponse>(`v1/dids/${encodeURIComponent(did)}/rotate-key`, "POST", {
      body: payload
    });
  }

  deactivateDid(did: string, payload: DeactivateDidRequest): Promise<DidRecordResponse> {
    return this.request<DidRecordResponse>(`v1/dids/${encodeURIComponent(did)}/deactivate`, "POST", {
      body: payload
    });
  }

  recoverDid(did: string, payload: RecoverDidRequest): Promise<DidRecordResponse> {
    return this.request<DidRecordResponse>(`v1/dids/${encodeURIComponent(did)}/recover`, "POST", {
      body: payload
    });
  }

  createDidTxIntent(payload: CreateDidRequest, signerAccount: string): Promise<TxIntent> {
    return this.request<TxIntent>("v1/tx-intents/dids", "POST", {
      body: withSignerAccount(payload, signerAccount)
    });
  }

  updateDidTxIntent(did: string, payload: UpdateDidRequest, signerAccount: string): Promise<TxIntent> {
    return this.request<TxIntent>(`v1/tx-intents/dids/${encodeURIComponent(did)}/update`, "POST", {
      body: withSignerAccount(payload, signerAccount)
    });
  }

  rotateKeyTxIntent(did: string, payload: RotateKeyRequest, signerAccount: string): Promise<TxIntent> {
    return this.request<TxIntent>(`v1/tx-intents/dids/${encodeURIComponent(did)}/rotate-key`, "POST", {
      body: withSignerAccount(payload, signerAccount)
    });
  }

  deactivateDidTxIntent(
    did: string,
    payload: DeactivateDidRequest,
    signerAccount: string
  ): Promise<TxIntent> {
    return this.request<TxIntent>(`v1/tx-intents/dids/${encodeURIComponent(did)}/deactivate`, "POST", {
      body: withSignerAccount(payload, signerAccount)
    });
  }

  recoverDidTxIntent(did: string, payload: RecoverDidRequest, signerAccount: string): Promise<TxIntent> {
    return this.request<TxIntent>(`v1/tx-intents/dids/${encodeURIComponent(did)}/recover`, "POST", {
      body: withSignerAccount(payload, signerAccount)
    });
  }

  txStatus(extrinsicHash: string, blockHash?: string): Promise<TxLookupStatus> {
    const query = blockHash === undefined ? undefined : { blockHash };
    return this.request<TxLookupStatus>(`v1/tx-status/${encodeURIComponent(extrinsicHash)}`, "GET", {
      query
    });
  }

  async createDidWithWallet(
    payload: CreateDidRequest,
    wallet: DidWalletAdapter,
    chainRpc: DidChainRpcClient,
    options?: DidWalletWriteOptions
  ): Promise<DidTxLifecycleResult> {
    const signerAccount = await wallet.getSignerAccount();
    const intent = await this.createDidTxIntent(payload, signerAccount);
    return this.submitDidTxIntent(intent, wallet, chainRpc, options);
  }

  async updateDidWithWallet(
    did: string,
    payload: UpdateDidRequest,
    wallet: DidWalletAdapter,
    chainRpc: DidChainRpcClient,
    options?: DidWalletWriteOptions
  ): Promise<DidTxLifecycleResult> {
    const signerAccount = await wallet.getSignerAccount();
    const intent = await this.updateDidTxIntent(did, payload, signerAccount);
    return this.submitDidTxIntent(intent, wallet, chainRpc, options);
  }

  async rotateKeyWithWallet(
    did: string,
    payload: RotateKeyRequest,
    wallet: DidWalletAdapter,
    chainRpc: DidChainRpcClient,
    options?: DidWalletWriteOptions
  ): Promise<DidTxLifecycleResult> {
    const signerAccount = await wallet.getSignerAccount();
    const intent = await this.rotateKeyTxIntent(did, payload, signerAccount);
    return this.submitDidTxIntent(intent, wallet, chainRpc, options);
  }

  async deactivateDidWithWallet(
    did: string,
    payload: DeactivateDidRequest,
    wallet: DidWalletAdapter,
    chainRpc: DidChainRpcClient,
    options?: DidWalletWriteOptions
  ): Promise<DidTxLifecycleResult> {
    const signerAccount = await wallet.getSignerAccount();
    const intent = await this.deactivateDidTxIntent(did, payload, signerAccount);
    return this.submitDidTxIntent(intent, wallet, chainRpc, options);
  }

  async recoverDidWithWallet(
    did: string,
    payload: RecoverDidRequest,
    wallet: DidWalletAdapter,
    chainRpc: DidChainRpcClient,
    options?: DidWalletWriteOptions
  ): Promise<DidTxLifecycleResult> {
    const signerAccount = await wallet.getSignerAccount();
    const intent = await this.recoverDidTxIntent(did, payload, signerAccount);
    return this.submitDidTxIntent(intent, wallet, chainRpc, options);
  }

  async submitDidTxIntent(
    intent: TxIntent,
    wallet: DidWalletAdapter,
    chainRpc: DidChainRpcClient,
    options?: DidWalletWriteOptions
  ): Promise<DidTxLifecycleResult> {
    const signerAccount = await wallet.getSignerAccount();
    if (signerAccount !== intent.signerAccount) {
      throw new DidSdkError(
        `wallet account ${signerAccount} does not match tx intent signer ${intent.signerAccount}`,
        {
          code: "signer_account_mismatch",
          details: { signerAccount, intentSignerAccount: intent.signerAccount }
        }
      );
    }

    const signRequest: DidWalletSignRequest = {
      operation: intent.operation,
      did: intent.did,
      signerPayloadHex: intent.signerPayloadHex,
      callDataHex: intent.callDataHex,
      nonce: intent.nonce,
      genesisHash: intent.genesisHash,
      specVersion: intent.specVersion,
      transactionVersion: intent.transactionVersion
    };

    let signedPayload: DidWalletSignResult;
    try {
      signedPayload = await wallet.signTxPayload(signRequest);
    } catch (error) {
      if (isWalletRejectedError(error)) {
        throw new DidSdkError("wallet rejected signing request", {
          code: "wallet_rejected",
          details: error
        });
      }
      throw new DidSdkError("wallet signing failed", {
        code: "wallet_sign_failed",
        details: error
      });
    }

    const signedExtrinsicHex = buildSignedDidExtrinsicHex({
      signerAccount: intent.signerAccount,
      signatureHex: signedPayload.signatureHex,
      signatureType: signedPayload.signatureType,
      nonce: intent.nonce,
      callDataHex: intent.callDataHex
    });

    const submitRetries = Math.max(1, options?.submitRetries ?? 3);
    const retryDelayMs = Math.max(0, options?.retryDelayMs ?? 300);

    let extrinsicHash = "";
    let submitAttempts = 0;
    for (let attempt = 1; attempt <= submitRetries; attempt += 1) {
      submitAttempts = attempt;
      try {
        const submitHash = await chainRpc.submitExtrinsic(signedExtrinsicHex);
        extrinsicHash = normalizeHex(submitHash, "extrinsicHash");
        break;
      } catch (error) {
        if (attempt < submitRetries && isRetryableRpcError(error)) {
          await sleepMs(retryDelayMs);
          continue;
        }
        const code = isRetryableRpcError(error) ? "rpc_disconnected" : "rpc_submit_failed";
        throw new DidSdkError("failed to submit signed extrinsic", {
          code,
          details: error
        });
      }
    }

    const maxStatusChecks = Math.max(1, options?.maxStatusChecks ?? 20);
    const pollIntervalMs = Math.max(0, options?.statusPollIntervalMs ?? 1000);

    let lastStatus: TxLookupStatus | undefined;
    for (let check = 1; check <= maxStatusChecks; check += 1) {
      try {
        const status = await this.txStatus(extrinsicHash);
        lastStatus = status;
      } catch (error) {
        if (check < maxStatusChecks && isRetryableRpcError(error)) {
          await sleepMs(pollIntervalMs);
          continue;
        }
        throw new DidSdkError("failed while polling transaction status", {
          code: "tx_status_failed",
          details: error
        });
      }

      if (lastStatus.finalized) {
        return {
          state: "finalized",
          status: lastStatus.status,
          extrinsicHash,
          blockHash: lastStatus.blockHash ?? undefined,
          blockNumber: lastStatus.blockNumber ?? undefined,
          submitAttempts
        };
      }

      if (lastStatus.included && check === maxStatusChecks) {
        return {
          state: "inBlock",
          status: lastStatus.status,
          extrinsicHash,
          blockHash: lastStatus.blockHash ?? undefined,
          blockNumber: lastStatus.blockNumber ?? undefined,
          submitAttempts
        };
      }

      if (check < maxStatusChecks) {
        await sleepMs(pollIntervalMs);
      }
    }

    return {
      state: "submitted",
      status: lastStatus?.status ?? "submitted",
      extrinsicHash,
      blockHash: lastStatus?.blockHash ?? undefined,
      blockNumber: lastStatus?.blockNumber ?? undefined,
      submitAttempts
    };
  }

  requestChallenge(payload: ChallengeRequest): Promise<ChallengeResponse> {
    return this.request<ChallengeResponse>("v1/auth/challenge", "POST", { body: payload });
  }

  verifyChallenge(payload: VerifyRequest): Promise<VerifyResponse> {
    return this.request<VerifyResponse>("v1/auth/verify", "POST", { body: payload });
  }

  exchangeToken(payload: TokenRequest): Promise<TokenResponse> {
    return this.request<TokenResponse>("v1/auth/token", "POST", { body: payload });
  }

  oidc4vpMetadata(): Promise<Oidc4VpMetadata> {
    return this.request<Oidc4VpMetadata>("v1/auth/oidc4vp/metadata", "GET");
  }

  oidc4vciMetadata(): Promise<Oidc4VciMetadata> {
    return this.request<Oidc4VciMetadata>("v1/auth/oidc4vci/metadata", "GET");
  }

  oidc4vpCreateRequestObject(
    payload: Oidc4VpRequestObjectRequest
  ): Promise<Oidc4VpRequestObjectResponse> {
    return this.request<Oidc4VpRequestObjectResponse>("v1/auth/oidc4vp/request-object", "POST", {
      body: payload
    });
  }

  oidc4vpValidateRequestObject(
    payload: Oidc4VpValidateRequestObjectRequest
  ): Promise<Oidc4VpValidateRequestObjectResponse> {
    return this.request<Oidc4VpValidateRequestObjectResponse>(
      "v1/auth/oidc4vp/request-object/validate",
      "POST",
      { body: payload }
    );
  }

  oidc4vpSubmitDirectPost(
    payload: Oidc4VpDirectPostResponseRequest,
    options?: Oidc4VpSubmissionOptions
  ): Promise<Oidc4VpPresentationResponse> {
    if (options?.transport === "legacy-json") {
      return this.request<Oidc4VpPresentationResponse>("v1/auth/oidc4vp/response/direct-post", "POST", {
        body: payload
      });
    }

    const form = new URLSearchParams();
    form.set("state", payload.state);
    form.set("vp_token", payload.vpToken);
    form.set("presentation_submission", JSON.stringify(payload.presentationSubmission));
    if (payload.idToken !== undefined) {
      form.set("id_token", payload.idToken);
    }
    return this.request<Oidc4VpPresentationResponse>("v1/auth/oidc4vp/response/direct-post", "POST", {
      rawBody: form.toString(),
      headers: {
        "Content-Type": "application/x-www-form-urlencoded"
      }
    });
  }

  oidc4vpSubmitDirectPostJwt(
    payload: Oidc4VpDirectPostJwtResponseRequest,
    options?: Oidc4VpSubmissionOptions
  ): Promise<Oidc4VpPresentationResponse> {
    if (options?.transport === "legacy-json") {
      return this.request<Oidc4VpPresentationResponse>(
        "v1/auth/oidc4vp/response/direct-post.jwt",
        "POST",
        { body: payload }
      );
    }

    const form = new URLSearchParams();
    form.set("response", payload.responseJwt);
    if (payload.state !== undefined) {
      form.set("state", payload.state);
    }
    return this.request<Oidc4VpPresentationResponse>(
      "v1/auth/oidc4vp/response/direct-post.jwt",
      "POST",
      {
        rawBody: form.toString(),
        headers: {
          "Content-Type": "application/x-www-form-urlencoded"
        }
      }
    );
  }

  oidc4vpRefreshSession(payload: Oidc4VpSessionRefreshRequest): Promise<Oidc4VpSessionTokenSet> {
    return this.request<Oidc4VpSessionTokenSet>("v1/auth/oidc4vp/session/refresh", "POST", {
      body: payload
    });
  }

  oidc4vpLogoutSession(
    payload: Oidc4VpSessionLogoutRequest
  ): Promise<Oidc4VpSessionLogoutResponse> {
    return this.request<Oidc4VpSessionLogoutResponse>("v1/auth/oidc4vp/session/logout", "POST", {
      body: payload
    });
  }

  oidc4vciCreateCredentialOffer(
    payload: Oidc4VciCreateCredentialOfferRequest
  ): Promise<Oidc4VciCredentialOfferResponse> {
    return this.request<Oidc4VciCredentialOfferResponse>(
      "v1/auth/oidc4vci/credential-offers",
      "POST",
      { body: payload }
    );
  }

  oidc4vciGetCredentialOffer(offerId: string): Promise<Oidc4VciCredentialOfferDocument> {
    return this.request<Oidc4VciCredentialOfferDocument>(
      `v1/auth/oidc4vci/credential-offers/${encodeURIComponent(offerId)}`,
      "GET"
    );
  }

  oidc4vciIssueCredential(
    payload: Oidc4VciCredentialRequest,
    accessToken: string
  ): Promise<Oidc4VciCredentialResponse> {
    const trimmedToken = this.requireAccessToken(
      accessToken,
      "access token is required for OIDC4VCI credential issuance"
    );
    return this.request<Oidc4VciCredentialResponse>("v1/auth/oidc4vci/credentials", "POST", {
      body: payload,
      headers: {
        Authorization: `Bearer ${trimmedToken}`
      }
    });
  }

  oidc4vciCompleteDeferredCredential(
    payload: Oidc4VciDeferredCredentialRequest,
    accessToken: string
  ): Promise<Oidc4VciCredentialResponse> {
    const trimmedToken = this.requireAccessToken(
      accessToken,
      "access token is required for OIDC4VCI deferred credential completion"
    );
    const transactionId = this.requireTransactionId(payload.transactionId);
    return this.request<Oidc4VciCredentialResponse>("v1/auth/oidc4vci/deferred-credentials", "POST", {
      body: {
        transactionId
      },
      headers: {
        Authorization: `Bearer ${trimmedToken}`
      }
    });
  }

  oidc4vciGetDeferredCredential(
    transactionId: string,
    accessToken: string
  ): Promise<Oidc4VciCredentialResponse> {
    const trimmedToken = this.requireAccessToken(
      accessToken,
      "access token is required for OIDC4VCI deferred credential retrieval"
    );
    const normalizedTransactionId = this.requireTransactionId(transactionId);
    return this.request<Oidc4VciCredentialResponse>("v1/auth/oidc4vci/deferred-credentials", "GET", {
      query: {
        transaction_id: normalizedTransactionId
      },
      headers: {
        Authorization: `Bearer ${trimmedToken}`
      }
    });
  }

  issueVc(payload: VcIssueRequest): Promise<VcIssueResponse> {
    return this.request<VcIssueResponse>("v1/vc/issue", "POST", { body: payload });
  }

  verifyVc(payload: VcVerifyRequest): Promise<VcVerifyResponse> {
    return this.request<VcVerifyResponse>("v1/vc/verify", "POST", { body: payload });
  }

  revokeVc(payload: VcRevokeRequest): Promise<VcRevokeResponse> {
    return this.request<VcRevokeResponse>("v1/vc/revoke", "POST", { body: payload });
  }

  vcStatus(credentialId: string): Promise<VcStatusResponse> {
    return this.request<VcStatusResponse>(`v1/vc/status/${encodeURIComponent(credentialId)}`, "GET");
  }

  authorize(payload: AuthorizeRequest): Promise<AuthorizeResponse> {
    const query: Record<string, string> = {
      response_type: payload.responseType ?? "code",
      client_id: payload.clientId,
      redirect_uri: payload.redirectUri
    };
    if (payload.state !== undefined) {
      query.state = payload.state;
    }
    if (payload.scope !== undefined) {
      query.scope = payload.scope;
    }
    if (payload.nonce !== undefined) {
      query.nonce = payload.nonce;
    }
    if (payload.did !== undefined) {
      query.did = payload.did;
    }
    if (payload.domain !== undefined) {
      query.domain = payload.domain;
    }
    if (payload.codeChallenge !== undefined) {
      query.code_challenge = payload.codeChallenge;
    }
    if (payload.codeChallengeMethod !== undefined) {
      query.code_challenge_method = payload.codeChallengeMethod;
    }
    if (payload.code !== undefined) {
      query.code = payload.code;
    }

    return this.request<AuthorizeResponse>("v1/auth/authorize", "GET", { query });
  }

  private requireAccessToken(accessToken: string, message: string): string {
    const trimmedToken = accessToken.trim();
    if (trimmedToken.length === 0) {
      throw new DidSdkError(message, {
        code: "invalid_access_token"
      });
    }
    return trimmedToken;
  }

  private requireTransactionId(transactionId: string): string {
    const trimmedTransactionId = transactionId.trim();
    if (trimmedTransactionId.length === 0) {
      throw new DidSdkError("transactionId is required for OIDC4VCI deferred credential completion", {
        code: "invalid_transaction_id"
      });
    }
    return trimmedTransactionId;
  }

  private async request<T>(
    path: string,
    method: HttpMethod,
    options?: {
      body?: unknown;
      rawBody?: string;
      query?: Record<string, string>;
      headers?: Record<string, string>;
    }
  ): Promise<T> {
    const url = new URL(`${this.baseUrl}/${path.replace(/^\/+/, "")}`);
    if (options?.query !== undefined) {
      for (const [key, value] of Object.entries(options.query)) {
        url.searchParams.set(key, value);
      }
    }

    const controller = new AbortController();
    const timeout = globalThis.setTimeout(() => controller.abort(), this.timeoutMs);

    try {
      if (options?.body !== undefined && options?.rawBody !== undefined) {
        throw new DidSdkError("request body and rawBody cannot both be set", {
          details: { path, method }
        });
      }
      const response = await this.fetchFn(url.toString(), {
        method,
        headers: {
          ...(options?.rawBody === undefined ? { "Content-Type": "application/json" } : {}),
          ...(options?.headers ?? {})
        },
        body:
          options?.rawBody !== undefined
            ? options.rawBody
            : options?.body === undefined
              ? undefined
              : JSON.stringify(options.body),
        signal: controller.signal
      });

      const payload = await parseResponsePayload(response);
      if (!response.ok) {
        const errorBody = asErrorPayload(payload);
        const normalizedCode = errorBody?.code ?? errorBody?.error;
        const normalizedMessage = errorBody?.message ?? errorBody?.error_description;
        const message = normalizedMessage
          ? `request failed (${response.status}): ${normalizedMessage}`
          : `request failed (${response.status})`;
        throw new DidSdkError(message, {
          status: response.status,
          code: normalizedCode,
          details: payload
        });
      }

      return payload as T;
    } catch (error) {
      if (error instanceof DidSdkError) {
        throw error;
      }

      if (error instanceof DOMException && error.name === "AbortError") {
        throw new DidSdkError(`request timed out after ${this.timeoutMs}ms`, {
          details: { timeoutMs: this.timeoutMs }
        });
      }

      throw new DidSdkError("network request failed", { details: error });
    } finally {
      globalThis.clearTimeout(timeout);
    }
  }
}

export function buildSignedDidExtrinsicHex(input: SignedDidExtrinsicInput): string {
  const signatureType = input.signatureType ?? "sr25519";
  const callData = hexToU8a(normalizeHex(input.callDataHex, "callDataHex"));
  const account = decodeSs58Address(input.signerAccount);
  const signature = encodeMultiSignature(input.signatureHex, signatureType);

  const signedPayload = u8aConcat(
    new Uint8Array([0x84]),
    new Uint8Array([0x00]),
    account,
    signature,
    new Uint8Array([0x00]),
    compactToU8a(BigInt(input.nonce)),
    compactToU8a(0),
    callData
  );
  return u8aToHex(compactAddLength(signedPayload));
}

export function utf8Bytes(value: string): Uint8Array {
  return new TextEncoder().encode(value);
}

export function toBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let index = 0; index < bytes.length; index += 1) {
    binary += String.fromCharCode(bytes[index]);
  }
  return globalThis.btoa(binary);
}

export function fromBase64(value: string): Uint8Array {
  const decoded = globalThis.atob(value);
  const bytes = new Uint8Array(decoded.length);
  for (let index = 0; index < decoded.length; index += 1) {
    bytes[index] = decoded.charCodeAt(index);
  }
  return bytes;
}

export async function signChallengeMessage(
  message: string,
  signer: DidChallengeSigner | ((payload: Uint8Array) => Promise<Uint8Array>)
): Promise<string> {
  const payload = utf8Bytes(message);
  const signature = typeof signer === "function" ? await signer(payload) : await signer.sign(payload);
  return toBase64(signature);
}

export function createWebCryptoEd25519Signer(privateKey: CryptoKey): DidChallengeSigner {
  return {
    async sign(payload: Uint8Array): Promise<Uint8Array> {
      const signature = await globalThis.crypto.subtle.sign("Ed25519", privateKey, payload);
      return new Uint8Array(signature);
    }
  };
}

export function generateNonce(): string {
  return globalThis.crypto.randomUUID();
}

async function parseResponsePayload(response: Response): Promise<unknown> {
  const contentType = response.headers.get("content-type") ?? "";
  if (contentType.includes("application/json")) {
    return response.json();
  }
  return response.text();
}

function asErrorPayload(value: unknown): ErrorResponse | undefined {
  if (typeof value !== "object" || value === null) {
    return undefined;
  }

  const payload = value as Record<string, unknown>;
  const code = payload.code;
  const message = payload.message;
  const error = payload.error;
  const errorDescription = payload.error_description;
  if (
    typeof code === "string"
    || typeof message === "string"
    || typeof error === "string"
    || typeof errorDescription === "string"
  ) {
    return {
      code: typeof code === "string" ? code : undefined,
      message: typeof message === "string" ? message : undefined,
      error: typeof error === "string" ? error : undefined,
      error_description: typeof errorDescription === "string" ? errorDescription : undefined
    };
  }
  return undefined;
}

function withSignerAccount<T extends object>(
  payload: T,
  signerAccount: string
): T & { signerAccount: string } {
  return Object.assign({}, payload, { signerAccount });
}

function normalizeHex(value: string, field: string): string {
  const normalized = value.startsWith("0x") ? value : `0x${value}`;
  if (!isHex(normalized)) {
    throw new DidSdkError(`${field} must be a valid hex string`, {
      code: "invalid_hex",
      details: { field, value }
    });
  }
  return normalized.toLowerCase();
}

function decodeSs58Address(address: string): Uint8Array {
  try {
    const decoded = decodeAddress(address);
    if (decoded.length !== 32) {
      throw new DidSdkError("wallet account must decode to 32-byte AccountId", {
        code: "invalid_account",
        details: { length: decoded.length }
      });
    }
    return decoded;
  } catch (error) {
    if (error instanceof DidSdkError) {
      throw error;
    }
    throw new DidSdkError("invalid signer account address", {
      code: "invalid_account",
      details: error
    });
  }
}

function encodeMultiSignature(signatureHex: string, signatureType: WalletSignatureType): Uint8Array {
  const signature = hexToU8a(normalizeHex(signatureHex, "signatureHex"));
  const expectedLength = signatureType === "ecdsa" ? 65 : 64;
  if (signature.length !== expectedLength) {
    throw new DidSdkError("invalid signature length for signature type", {
      code: "invalid_signature",
      details: {
        signatureType,
        expectedLength,
        actualLength: signature.length
      }
    });
  }

  const prefix = signatureType === "ed25519" ? 0 : signatureType === "sr25519" ? 1 : 2;
  return u8aConcat(new Uint8Array([prefix]), signature);
}

function isWalletRejectedError(error: unknown): boolean {
  if (typeof error !== "object" || error === null) {
    return false;
  }
  const code = (error as Record<string, unknown>).code;
  if (code === 4001 || code === "4001") {
    return true;
  }

  const message = String((error as Record<string, unknown>).message ?? "").toLowerCase();
  return message.includes("reject") || message.includes("denied") || message.includes("cancel");
}

function isRetryableRpcError(error: unknown): boolean {
  const message = String(
    typeof error === "object" && error !== null
      ? (error as { message?: unknown }).message ?? ""
      : error ?? ""
  ).toLowerCase();

  return (
    message.includes("timeout") ||
    message.includes("temporarily unavailable") ||
    message.includes("connection") ||
    message.includes("disconnected") ||
    message.includes("closed") ||
    message.includes("restart required") ||
    message.includes("503")
  );
}

function sleepMs(durationMs: number): Promise<void> {
  return new Promise((resolve) => {
    globalThis.setTimeout(resolve, durationMs);
  });
}
