export type HttpMethod = "GET" | "POST" | "PATCH";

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

export interface VerifyRequest {
  challengeId: string;
  did: string;
  signatureBase64: string;
  verificationMethodId: string;
}

export class DidSdk {
  constructor(private readonly baseUrl: string) {}

  resolveDid(did: string): Promise<unknown> {
    return this.request(`v1/dids/${encodeURIComponent(did)}`, "GET");
  }

  createDid(payload: unknown): Promise<unknown> {
    return this.request("v1/dids", "POST", payload);
  }

  requestChallenge(payload: ChallengeRequest): Promise<unknown> {
    return this.request("v1/auth/challenge", "POST", payload);
  }

  verifyChallenge(payload: VerifyRequest): Promise<unknown> {
    return this.request("v1/auth/verify", "POST", payload);
  }

  private async request(path: string, method: HttpMethod, body?: unknown): Promise<unknown> {
    const response = await fetch(`${this.baseUrl}/${path}`, {
      method,
      headers: {
        "Content-Type": "application/json"
      },
      body: body === undefined ? undefined : JSON.stringify(body)
    });

    const payload = await response.json();
    if (!response.ok) {
      throw new Error(`request failed (${response.status}): ${JSON.stringify(payload)}`);
    }

    return payload;
  }
}
