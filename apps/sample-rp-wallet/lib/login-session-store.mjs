import { randomUUID } from "node:crypto";

const defaultTtlMs = 15 * 60 * 1000;

function normalizeTtlMs(value) {
  if (Number.isFinite(value) && value > 0) {
    return Math.floor(value);
  }
  return defaultTtlMs;
}

export function createLoginSessionStore({ ttlMs, now } = {}) {
  const effectiveTtlMs = normalizeTtlMs(ttlMs);
  const nowFn = typeof now === "function" ? now : () => Date.now();
  const sessionsById = new Map();
  const sessionIdByState = new Map();

  function removeSessionById(id) {
    const session = sessionsById.get(id);
    if (!session) {
      return;
    }
    sessionsById.delete(id);
    if (session.state) {
      sessionIdByState.delete(session.state);
    }
  }

  function cleanup() {
    const currentTimeMs = nowFn();
    for (const session of sessionsById.values()) {
      if (session.expiresAtMs <= currentTimeMs) {
        removeSessionById(session.id);
      }
    }
  }

  function create(sessionInput) {
    cleanup();
    const state = typeof sessionInput?.state === "string"
      ? sessionInput.state.trim()
      : "";
    if (state.length === 0) {
      throw new Error("login session state is required");
    }

    const id = typeof sessionInput?.id === "string" && sessionInput.id.trim().length > 0
      ? sessionInput.id.trim()
      : randomUUID();
    const createdAtMs = nowFn();
    const expiresAtMs = createdAtMs + effectiveTtlMs;
    const session = {
      id,
      ...sessionInput,
      state,
      createdAtMs,
      expiresAtMs,
      createdAt: new Date(createdAtMs).toISOString(),
      expiresAt: new Date(expiresAtMs).toISOString(),
      updatedAt: new Date(createdAtMs).toISOString()
    };
    sessionsById.set(id, session);
    sessionIdByState.set(state, id);
    return session;
  }

  function getById(id) {
    cleanup();
    if (typeof id !== "string" || id.trim().length === 0) {
      return null;
    }
    return sessionsById.get(id.trim()) ?? null;
  }

  function getByState(state) {
    cleanup();
    if (typeof state !== "string" || state.trim().length === 0) {
      return null;
    }
    const sessionId = sessionIdByState.get(state.trim());
    if (!sessionId) {
      return null;
    }
    return sessionsById.get(sessionId) ?? null;
  }

  function update(id, patch) {
    cleanup();
    const session = getById(id);
    if (!session) {
      return null;
    }
    const nextStateRaw = Object.prototype.hasOwnProperty.call(patch ?? {}, "state")
      ? patch.state
      : session.state;
    const nextState = typeof nextStateRaw === "string" ? nextStateRaw.trim() : "";
    if (nextState.length === 0) {
      throw new Error("login session state is required");
    }

    if (session.state !== nextState) {
      sessionIdByState.delete(session.state);
      sessionIdByState.set(nextState, session.id);
    }

    const updatedAtMs = nowFn();
    const next = {
      ...session,
      ...patch,
      state: nextState,
      updatedAt: new Date(updatedAtMs).toISOString()
    };
    sessionsById.set(session.id, next);
    return next;
  }

  return {
    create,
    getById,
    getByState,
    update,
    cleanup
  };
}
