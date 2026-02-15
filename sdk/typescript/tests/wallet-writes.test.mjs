import assert from "node:assert/strict";
import test from "node:test";

import {
  DidSdk,
  DidSdkError,
  buildSignedDidExtrinsicHex
} from "../dist/index.js";

const ALICE_SS58 = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY";
const TX_HASH = `0x${"11".repeat(32)}`;

function sampleIntent() {
  return {
    operation: "did.create",
    did: "did:dtg:dev:alice",
    signerAccount: ALICE_SS58,
    signerPayloadHex: `0x${"aa".repeat(128)}`,
    callDataHex: "0x01020304",
    nonce: 7,
    genesisHash: `0x${"22".repeat(32)}`,
    specVersion: 1,
    transactionVersion: 1
  };
}

test("submitDidTxIntent maps wallet signing rejection to wallet_rejected", async () => {
  const sdk = new DidSdk({
    baseUrl: "http://127.0.0.1:8080",
    fetchFn: async () => {
      throw new Error("unexpected fetch call");
    }
  });

  const wallet = {
    async getSignerAccount() {
      return ALICE_SS58;
    },
    async signTxPayload() {
      throw { code: 4001, message: "User rejected request" };
    }
  };
  const chainRpc = {
    async submitExtrinsic() {
      throw new Error("unexpected rpc call");
    }
  };

  await assert.rejects(
    () => sdk.submitDidTxIntent(sampleIntent(), wallet, chainRpc),
    (error) => {
      assert.ok(error instanceof DidSdkError);
      assert.equal(error.code, "wallet_rejected");
      return true;
    }
  );
});

test("submitDidTxIntent retries transient rpc disconnect and reaches finalized state", async () => {
  const statuses = [
    {
      extrinsicHash: TX_HASH,
      blockHash: null,
      blockNumber: null,
      included: false,
      finalized: false,
      status: "not_found"
    },
    {
      extrinsicHash: TX_HASH,
      blockHash: `0x${"33".repeat(32)}`,
      blockNumber: 12,
      included: true,
      finalized: false,
      status: "in_block"
    },
    {
      extrinsicHash: TX_HASH,
      blockHash: `0x${"33".repeat(32)}`,
      blockNumber: 12,
      included: true,
      finalized: true,
      status: "finalized"
    }
  ];

  let statusRequestCount = 0;
  const sdk = new DidSdk({
    baseUrl: "http://127.0.0.1:8080",
    timeoutMs: 1000,
    fetchFn: async (input) => {
      const url = new URL(String(input));
      if (!url.pathname.startsWith("/v1/tx-status/")) {
        return new Response(JSON.stringify({ code: "404", message: "not found" }), {
          status: 404,
          headers: { "content-type": "application/json" }
        });
      }

      const status = statuses[Math.min(statusRequestCount, statuses.length - 1)];
      statusRequestCount += 1;
      return new Response(JSON.stringify(status), {
        status: 200,
        headers: { "content-type": "application/json" }
      });
    }
  });

  const wallet = {
    async getSignerAccount() {
      return ALICE_SS58;
    },
    async signTxPayload() {
      return {
        signatureHex: `0x${"44".repeat(64)}`,
        signatureType: "sr25519"
      };
    }
  };

  let submitAttempts = 0;
  const chainRpc = {
    async submitExtrinsic() {
      submitAttempts += 1;
      if (submitAttempts === 1) {
        throw new Error("connection closed; restart required");
      }
      return TX_HASH;
    }
  };

  const result = await sdk.submitDidTxIntent(sampleIntent(), wallet, chainRpc, {
    submitRetries: 2,
    retryDelayMs: 0,
    statusPollIntervalMs: 0,
    maxStatusChecks: 4
  });

  assert.equal(submitAttempts, 2);
  assert.equal(result.submitAttempts, 2);
  assert.equal(result.state, "finalized");
  assert.equal(result.extrinsicHash, TX_HASH);
  assert.equal(result.blockNumber, 12);
  assert.ok(statusRequestCount >= 3);
});

test("buildSignedDidExtrinsicHex validates signature length", () => {
  assert.throws(
    () =>
      buildSignedDidExtrinsicHex({
        signerAccount: ALICE_SS58,
        signatureHex: `0x${"55".repeat(63)}`,
        signatureType: "sr25519",
        nonce: 1,
        callDataHex: "0x01020304"
      }),
    (error) => {
      assert.ok(error instanceof DidSdkError);
      assert.equal(error.code, "invalid_signature");
      return true;
    }
  );
});
