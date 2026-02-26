import assert from "node:assert/strict";
import test from "node:test";

import { createLoginSessionStore } from "../lib/login-session-store.mjs";

test("create/get/update login session", () => {
  const store = createLoginSessionStore({ ttlMs: 120000, now: () => 1000 });
  const created = store.create({
    state: "state-1",
    status: "challenge_ready",
    challenge: { challengeId: "ch-1" }
  });

  assert.equal(created.state, "state-1");
  assert.equal(store.getById(created.id)?.challenge?.challengeId, "ch-1");
  assert.equal(store.getByState("state-1")?.id, created.id);

  const updated = store.update(created.id, {
    status: "verified",
    authorizationCode: "code-1"
  });
  assert.equal(updated?.status, "verified");
  assert.equal(updated?.authorizationCode, "code-1");
});

test("cleanup expires old sessions and removes state index", () => {
  let currentTime = 5000;
  const store = createLoginSessionStore({
    ttlMs: 1000,
    now: () => currentTime
  });

  const created = store.create({
    state: "state-expire",
    status: "challenge_ready"
  });
  assert.equal(store.getById(created.id)?.id, created.id);

  currentTime = 7001;
  store.cleanup();
  assert.equal(store.getById(created.id), null);
  assert.equal(store.getByState("state-expire"), null);
});

test("update can move session state index", () => {
  const store = createLoginSessionStore({ ttlMs: 60000, now: () => 0 });
  const created = store.create({
    state: "state-before",
    status: "challenge_ready"
  });
  const updated = store.update(created.id, { state: "state-after" });

  assert.equal(updated?.state, "state-after");
  assert.equal(store.getByState("state-before"), null);
  assert.equal(store.getByState("state-after")?.id, created.id);
});
