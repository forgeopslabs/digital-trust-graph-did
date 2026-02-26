// ───────────────────────── API Client ─────────────────────────
// Unified client for all gateway endpoints at /api (proxied by Vite)

const BASE = '/api';

/** Record of all API calls for display in flow steppers */
export const apiLog = [];

function logCall(entry) {
    entry.timestamp = new Date().toISOString();
    apiLog.push(entry);
    if (apiLog.length > 200) apiLog.shift();
    window.dispatchEvent(new CustomEvent('api-call', { detail: entry }));
}

/**
 * Core fetch wrapper — returns { ok, status, headers, body, timing, request }
 */
async function apiFetch(method, path, { body, headers = {}, raw = false } = {}) {
    const url = `${BASE}${path}`;
    const reqHeaders = { ...headers };
    const reqInit = { method, headers: reqHeaders };

    let requestBody = undefined;
    if (body !== undefined) {
        if (typeof body === 'string') {
            requestBody = body;
        } else {
            reqHeaders['content-type'] = reqHeaders['content-type'] || 'application/json';
            requestBody = JSON.stringify(body);
        }
        reqInit.body = requestBody;
    }

    const entry = {
        method,
        path,
        url,
        requestHeaders: { ...reqHeaders },
        requestBody: body,
    };

    const t0 = performance.now();
    try {
        const res = await fetch(url, reqInit);
        const timing = Math.round(performance.now() - t0);
        const ct = res.headers.get('content-type') || '';
        let resBody;
        if (raw) {
            resBody = await res.text();
        } else if (ct.includes('application/json')) {
            resBody = await res.json();
        } else {
            resBody = await res.text();
        }

        const result = { ok: res.ok, status: res.status, body: resBody, timing };
        Object.assign(entry, {
            ...result,
            responseHeaders: Object.fromEntries(res.headers.entries()),
        });
        logCall(entry);
        return result;
    } catch (err) {
        const timing = Math.round(performance.now() - t0);
        const result = { ok: false, status: 0, body: { error: err.message }, timing };
        Object.assign(entry, result);
        logCall(entry);
        return result;
    }
}

// ── System ──
export const healthz = () => apiFetch('GET', '/healthz');
export const readyz = () => apiFetch('GET', '/readyz');
export const capabilities = () => apiFetch('GET', '/v1/capabilities');

/**
 * Fetch wrapper for resolver-direct calls (DID mutations).
 * The gateway only proxies reads for DIDs, so create/update/rotate/deactivate
 * go directly to the resolver service via /resolver proxy.
 */
async function resolverFetch(method, path, opts = {}) {
    const url = `/resolver${path}`;
    const reqHeaders = { ...opts.headers };
    const reqInit = { method, headers: reqHeaders };

    if (opts.body !== undefined) {
        if (typeof opts.body === 'string') {
            reqInit.body = opts.body;
        } else {
            reqHeaders['content-type'] = reqHeaders['content-type'] || 'application/json';
            reqInit.body = JSON.stringify(opts.body);
        }
    }

    const entry = { method, path, url, requestHeaders: { ...reqHeaders }, requestBody: opts.body };
    const t0 = performance.now();
    try {
        const res = await fetch(url, reqInit);
        const timing = Math.round(performance.now() - t0);
        const ct = res.headers.get('content-type') || '';
        const resBody = ct.includes('application/json') ? await res.json() : await res.text();
        const result = { ok: res.ok, status: res.status, body: resBody, timing };
        Object.assign(entry, { ...result, responseHeaders: Object.fromEntries(res.headers.entries()) });
        logCall(entry);
        return result;
    } catch (err) {
        const timing = Math.round(performance.now() - t0);
        const result = { ok: false, status: 0, body: { error: err.message }, timing };
        Object.assign(entry, result);
        logCall(entry);
        return result;
    }
}

// ── DID operations ──
// Mutations go directly to resolver (gateway doesn't proxy DID writes)
export function createDid(input) {
    return resolverFetch('POST', '/v1/dids', { body: input });
}
// Reads go through gateway
export function resolveDid(did) {
    return apiFetch('GET', `/v1/dids/${encodeURIComponent(did)}`);
}
export function resolveDidEnvelope(did) {
    return apiFetch('GET', `/v1/identifiers/${encodeURIComponent(did)}`);
}
// Mutations go directly to resolver
export function updateDid(did, patch) {
    return resolverFetch('PATCH', `/v1/dids/${encodeURIComponent(did)}`, { body: patch });
}
export function rotateKey(did, input) {
    return resolverFetch('POST', `/v1/dids/${encodeURIComponent(did)}/rotate-key`, { body: input });
}
export function deactivateDid(did, input) {
    return resolverFetch('POST', `/v1/dids/${encodeURIComponent(did)}/deactivate`, { body: input });
}
export function getHistory(did) {
    return resolverFetch('GET', `/v1/dids/${encodeURIComponent(did)}/history`);
}

// ── DID Tx-Intent operations (chain mode) ──
export function createDidTxIntent(input) {
    return resolverFetch('POST', '/v1/tx-intents/dids', { body: input });
}
export function updateDidTxIntent(did, input) {
    return resolverFetch('POST', `/v1/tx-intents/dids/${encodeURIComponent(did)}/update`, { body: input });
}
export function rotateKeyTxIntent(did, input) {
    return resolverFetch('POST', `/v1/tx-intents/dids/${encodeURIComponent(did)}/rotate-key`, { body: input });
}
export function deactivateDidTxIntent(did, input) {
    return resolverFetch('POST', `/v1/tx-intents/dids/${encodeURIComponent(did)}/deactivate`, { body: input });
}
export function getTxStatus(extrinsicHash) {
    return resolverFetch('GET', `/v1/tx-status/${encodeURIComponent(extrinsicHash)}`);
}

// ── OIDC4VCI ──
export function getVciMetadata() {
    return apiFetch('GET', '/v1/auth/oidc4vci/metadata');
}
export function createCredentialOffer(input) {
    return apiFetch('POST', '/v1/auth/oidc4vci/credential-offers', { body: input });
}
export function getCredentialOffer(offerId) {
    return apiFetch('GET', `/v1/auth/oidc4vci/credential-offers/${encodeURIComponent(offerId)}`);
}
export function exchangeToken(input) {
    // Gateway expects JSON (Axum Json<TokenRequest> extractor)
    return apiFetch('POST', '/v1/auth/token', { body: input });
}
export function requestCredential(accessToken, input) {
    return apiFetch('POST', '/v1/auth/oidc4vci/credentials', {
        body: input,
        headers: { 'authorization': `Bearer ${accessToken}` },
    });
}

// ── OIDC4VP ──
export function getVpMetadata() {
    return apiFetch('GET', '/v1/auth/oidc4vp/metadata');
}
export function createRequestObject(input) {
    return apiFetch('POST', '/v1/auth/oidc4vp/request-object', { body: input });
}
export function validateRequestObject(input) {
    return apiFetch('POST', '/v1/auth/oidc4vp/request-object/validate', { body: input });
}
export function submitDirectPost(input) {
    const params = new URLSearchParams();
    params.set('state', input.state);
    params.set('vp_token', input.vp_token);
    params.set('presentation_submission', JSON.stringify(input.presentation_submission));
    return apiFetch('POST', '/v1/auth/oidc4vp/response/direct-post', {
        body: params.toString(),
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
    });
}

// ── DID Auth (challenge/verify for login flow used by VCI) ──
export function didChallenge(input) {
    return apiFetch('POST', '/v1/auth/challenge', { body: input });
}
export function didVerify(input) {
    return apiFetch('POST', '/v1/auth/verify', { body: input });
}
