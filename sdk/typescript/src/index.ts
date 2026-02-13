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

export interface ChallengeRequest {
  did: string;
  clientId: string;
  domain: string;
  audience?: string;
  redirectUri?: string;
  state?: string;
  scope?: string;
  nonce?: string;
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
  grantType: "authorization_code";
  code: string;
  clientId: string;
  redirectUri?: string;
}

export interface TokenResponse {
  accessToken: string;
  idToken: string;
  tokenType: string;
  expiresIn: number;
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
  code: string;
  message: string;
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

  requestChallenge(payload: ChallengeRequest): Promise<ChallengeResponse> {
    return this.request<ChallengeResponse>("v1/auth/challenge", "POST", { body: payload });
  }

  verifyChallenge(payload: VerifyRequest): Promise<VerifyResponse> {
    return this.request<VerifyResponse>("v1/auth/verify", "POST", { body: payload });
  }

  exchangeToken(payload: TokenRequest): Promise<TokenResponse> {
    return this.request<TokenResponse>("v1/auth/token", "POST", { body: payload });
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
    if (payload.code !== undefined) {
      query.code = payload.code;
    }

    return this.request<AuthorizeResponse>("v1/auth/authorize", "GET", { query });
  }

  private async request<T>(
    path: string,
    method: HttpMethod,
    options?: { body?: unknown; query?: Record<string, string> }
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
      const response = await this.fetchFn(url.toString(), {
        method,
        headers: {
          "Content-Type": "application/json"
        },
        body: options?.body === undefined ? undefined : JSON.stringify(options.body),
        signal: controller.signal
      });

      const payload = await parseResponsePayload(response);
      if (!response.ok) {
        const errorBody = asErrorPayload(payload);
        throw new DidSdkError(`request failed (${response.status})`, {
          status: response.status,
          code: errorBody?.code,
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

  const code = (value as Record<string, unknown>).code;
  const message = (value as Record<string, unknown>).message;
  if (typeof code === "string" && typeof message === "string") {
    return { code, message };
  }
  return undefined;
}
