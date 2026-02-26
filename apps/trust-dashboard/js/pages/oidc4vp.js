// ───────────────────────── OIDC4VP Verifiable Presentation Page ─────────────────────────
import * as api from '../api.js';
import * as crypto from '../crypto.js';
import { renderJson } from '../components/json-viewer.js';
import { createFlowStepper } from '../components/flow-stepper.js';
import { showToast } from '../components/toast.js';
import { addActivity } from './dashboard.js';
import { getIssuedCredentials } from './oidc4vci.js';

export function init() {
    const body = document.getElementById('oidc4vp-body');
    body.innerHTML = `
    <div class="flow-page">
      <div>
        <div class="card section">
          <div class="card-header">
            <h3>🛡️ Verifiable Presentation Flow</h3>
            <span class="badge badge-violet">OIDC4VP 1.0</span>
          </div>
          <p style="font-size:var(--fs-sm);color:var(--clr-text-dim);margin-bottom:var(--sp-4);">
            Execute the complete OIDC4VP same-device flow: Verifier creates a request,
            Wallet builds and submits a Verifiable Presentation via <code>direct_post</code>.
          </p>

          <div style="display:flex;gap:var(--sp-3);margin-bottom:var(--sp-4);">
            <div class="input-group" style="flex:1;">
              <label>Query Format</label>
              <div class="toggle-group" id="vp-query-toggle">
                <button class="toggle-option active" data-value="dcql">DCQL</button>
                <button class="toggle-option" data-value="pd">Presentation Definition</button>
              </div>
            </div>
            <div class="input-group" style="flex:1;">
              <label>Response Mode</label>
              <div class="toggle-group" id="vp-mode-toggle">
                <button class="toggle-option active" data-value="direct_post">direct_post</button>
                <button class="toggle-option" data-value="direct_post.jwt">direct_post.jwt</button>
              </div>
            </div>
          </div>

          <div class="input-group" style="margin-bottom:var(--sp-3);">
            <label>Verifier Client ID</label>
            <input type="text" id="vp-client-id" value="trust-dashboard" />
          </div>
          <div class="input-group" style="margin-bottom:var(--sp-4);">
            <label>Descriptor ID</label>
            <input type="text" id="vp-descriptor-id" value="identity-credential-1" />
          </div>

          <button class="btn btn-primary" id="btn-start-vp" style="width:100%;">
            🚀 Start Presentation Flow
          </button>
        </div>

        <div class="card section" style="margin-top:var(--sp-6);">
          <div class="card-header">
            <h3>📋 Flow Steps</h3>
          </div>
          <div id="vp-flow-stepper"></div>
        </div>
      </div>

      <div>
        <div class="card" style="position:sticky;top:calc(var(--header-height) + var(--sp-8));">
          <div class="card-header">
            <h3>🏗️ Protocol Sequence</h3>
          </div>
          <div class="protocol-diagram" id="vp-protocol-diagram">
┌──────────┐           ┌──────────┐
│  Wallet  │           │ Verifier │
│  (this)  │           │ (bridge) │
└────┬─────┘           └────┬─────┘
     │                      │
     │ 1. Fetch VP Metadata │
     │ ────────────────────>│
     │                      │
     │ 2. Create Request Obj│
     │ ────────────────────>│
     │                      │
     │ 3. Validate Request  │
     │ ────────────────────>│
     │                      │
     │ 4. Build VP Token    │
     │ (client-side sign)   │
     │                      │
     │ 5. Submit direct_post│
     │ ────────────────────>│
     │                      │
     │ ← verification ✓    │
     │                      │
     │ 6. Display Result    │
     └──────────────────────┘
          </div>

          <div id="vp-issued-creds-info" style="margin-top:var(--sp-4);"></div>
        </div>
      </div>
    </div>
  `;

    // Wire up toggle buttons
    setupToggle('vp-query-toggle');
    setupToggle('vp-mode-toggle');

    document.getElementById('btn-start-vp').addEventListener('click', handleStartVpFlow);
    updateCredInfo();
}

function setupToggle(groupId) {
    const group = document.getElementById(groupId);
    group.querySelectorAll('.toggle-option').forEach(btn => {
        btn.addEventListener('click', () => {
            group.querySelectorAll('.toggle-option').forEach(b => b.classList.remove('active'));
            btn.classList.add('active');
        });
    });
}

function getToggleValue(groupId) {
    const group = document.getElementById(groupId);
    const active = group.querySelector('.toggle-option.active');
    return active?.dataset?.value || '';
}

function updateCredInfo() {
    const el = document.getElementById('vp-issued-creds-info');
    if (!el) return;
    const creds = getIssuedCredentials();
    if (creds.length > 0) {
        el.innerHTML = `
      <div style="padding:var(--sp-3);background:var(--clr-success-dim);border-radius:var(--radius-sm);font-size:var(--fs-sm);color:var(--clr-success);">
        ✅ ${creds.length} credential(s) available from OIDC4VCI issuance
      </div>
    `;
    } else {
        el.innerHTML = `
      <div style="padding:var(--sp-3);background:var(--clr-warning-dim);border-radius:var(--radius-sm);font-size:var(--fs-sm);color:var(--clr-warning);">
        ⚠️ No credentials issued yet. A demo VP token will be constructed.
      </div>
    `;
    }
}

async function handleStartVpFlow() {
    const wallet = crypto.getWallet();
    if (!wallet) {
        showToast('error', 'Create a DID first (go to DID Management)');
        return;
    }

    const queryFormat = getToggleValue('vp-query-toggle');
    const responseMode = getToggleValue('vp-mode-toggle');
    const clientId = document.getElementById('vp-client-id').value.trim() || 'trust-dashboard';
    const descriptorId = document.getElementById('vp-descriptor-id').value.trim() || 'identity-credential-1';

    const btn = document.getElementById('btn-start-vp');
    btn.disabled = true;
    btn.innerHTML = '<span class="spinner"></span> Running flow…';

    const nonce = generateId();
    const state = generateId();
    const sessionId = generateId();
    const responseUri = 'http://127.0.0.1:5173/callback';

    const stepper = createFlowStepper('vp-flow-stepper', [
        { title: 'Fetch VP Metadata', spec: 'OIDC4VP §3', description: 'Discover verifier capabilities and supported response modes' },
        { title: 'Create Request Object', spec: 'OIDC4VP §5', description: 'Verifier creates a signed authorization request' },
        { title: 'Validate Request Object', spec: 'OIDC4VP §5.3', description: 'Wallet validates the request object signature and claims' },
        { title: 'Build VP Token', spec: 'OIDC4VP §6', description: 'Construct and sign the Verifiable Presentation JWT' },
        { title: 'Submit via direct_post', spec: 'OIDC4VP §8', description: 'Post the VP token and presentation submission to the verifier' },
        { title: 'Verification Complete ✅', description: 'Display the verifier verification result' },
    ]);

    try {
        // Step 1: Fetch VP metadata
        stepper.setActive(0);
        const metaResult = await api.getVpMetadata();
        if (!metaResult.ok) throw stepErr(stepper, 0, metaResult);
        stepper.setBody(0, renderJson(metaResult.body, { label: 'VP Metadata' }));
        stepper.setComplete(0, metaResult.timing);
        highlightProtocolLine(1);

        // Step 2: Create request object
        await delay(300);
        stepper.setActive(1);
        const reqObjInput = {
            client_id: clientId,
            response_uri: responseUri,
            response_mode: responseMode,
            nonce,
            state,
            session_id: sessionId,
            scope: 'openid',
        };

        if (queryFormat === 'dcql') {
            reqObjInput.dcql = {
                credentials: [{ id: descriptorId }],
            };
        } else {
            reqObjInput.presentation_definition = {
                id: `pd-${Date.now()}`,
                input_descriptors: [{
                    id: descriptorId,
                    constraints: {},
                }],
            };
        }

        const reqObjResult = await api.createRequestObject(reqObjInput);
        if (!reqObjResult.ok) throw stepErr(stepper, 1, reqObjResult);
        stepper.setBody(1, renderJson(reqObjResult.body, { label: 'Request Object Created' }));
        stepper.setComplete(1, reqObjResult.timing);
        highlightProtocolLine(2);

        const requestObject = reqObjResult.body;

        // Step 3: Validate request object
        await delay(300);
        stepper.setActive(2);
        const validateInput = {
            request_object: requestObject.requestObject,
            request_object_id: requestObject.requestObjectId,
            client_id: clientId,
            response_uri: responseUri,
            nonce,
            state,
            session_id: sessionId,
        };
        const validateResult = await api.validateRequestObject(validateInput);
        if (!validateResult.ok) throw stepErr(stepper, 2, validateResult);
        stepper.setBody(2, renderJson(validateResult.body, { label: 'Validation Result' }));
        stepper.setComplete(2, validateResult.timing);
        highlightProtocolLine(3);

        // Step 4: Build VP token
        await delay(300);
        stepper.setActive(3);

        // Check if we have a real credential from VCI
        const creds = getIssuedCredentials();
        const transactionId = requestObject.transactionId;

        // Build the VP JWT
        const now = Math.floor(Date.now() / 1000);
        const vpPayload = {
            iss: wallet.did,
            sub: wallet.did,
            aud: clientId,
            nonce,
            iat: now,
            exp: now + 300,
            jti: `vp-${Date.now()}`,
            vp: {
                '@context': ['https://www.w3.org/2018/credentials/v1'],
                type: ['VerifiablePresentation'],
                holder: wallet.did,
                verifiableCredential: creds.length > 0 ? [creds[0].jwt] : ['demo-credential-placeholder'],
            },
        };

        if (transactionId) {
            vpPayload._vp_token = { transaction_id: transactionId };
        }

        const vpToken = crypto.signJwt({
            kid: wallet.verificationMethodId,
            typ: 'JWT',
            claims: vpPayload,
        });

        const vpDecoded = crypto.decodeJwt(vpToken);
        stepper.setBody(3, `
      ${renderJson(vpDecoded.header, { label: 'VP JWT Header' })}
      <div style="margin-top:var(--sp-3);">
        ${renderJson(vpDecoded.payload, { label: 'VP JWT Payload' })}
      </div>
      <div style="margin-top:var(--sp-2);font-size:var(--fs-xs);color:var(--clr-text-dim);font-family:var(--font-mono);word-break:break-all;">
        Compact JWT: ${vpToken.substring(0, 60)}…
      </div>
    `);
        stepper.setComplete(3);
        highlightProtocolLine(4);

        // Step 5: Submit via direct_post
        await delay(300);
        stepper.setActive(4);

        const presentationSubmission = {
            id: `submission-${Date.now()}`,
            descriptor_map: [{
                id: descriptorId,
                path: '$.vp_token',
                format: 'jwt_vp_json',
            }],
        };

        const directPostResult = await api.submitDirectPost({
            state,
            vp_token: vpToken,
            presentation_submission: presentationSubmission,
        });

        if (!directPostResult.ok) throw stepErr(stepper, 4, directPostResult);
        stepper.setBody(4, `
      ${renderJson({ state, presentation_submission: presentationSubmission }, { label: 'Submission Payload' })}
      <div style="margin-top:var(--sp-3);">
        ${renderJson(directPostResult.body, { label: 'Verifier Response' })}
      </div>
    `);
        stepper.setComplete(4, directPostResult.timing);
        highlightProtocolLine(5);

        // Step 6: Display result
        await delay(300);
        stepper.setActive(5);
        stepper.setBody(5, `
      <div style="padding:var(--sp-5);background:var(--clr-success-dim);border-radius:var(--radius-md);border:1px solid rgba(16,185,129,0.2);text-align:center;">
        <div style="font-size:var(--fs-xl);margin-bottom:var(--sp-2);">✅</div>
        <div style="font-weight:var(--fw-semibold);color:var(--clr-success);margin-bottom:var(--sp-2);">
          Verifiable Presentation Accepted
        </div>
        <div style="font-size:var(--fs-sm);color:var(--clr-text-muted);">
          Query format: <strong>${queryFormat.toUpperCase()}</strong> ·
          Response mode: <strong>${responseMode}</strong> ·
          Holder: <code>${wallet.did}</code>
        </div>
      </div>
      <div style="margin-top:var(--sp-4);">
        ${renderJson(directPostResult.body, { label: 'Full Verification Result' })}
      </div>
    `);
        stepper.setComplete(5);
        highlightProtocolLine(6);

        showToast('success', 'Verifiable Presentation accepted');
        addActivity('🛡️', `VP submitted via OIDC4VP <code>${responseMode}</code> (${queryFormat.toUpperCase()})`);

    } catch (err) {
        if (err.message !== '__step_error__') {
            showToast('error', err.message);
        }
    } finally {
        btn.disabled = false;
        btn.innerHTML = '🚀 Start Presentation Flow';
    }
}

function highlightProtocolLine(step) {
    const dia = document.getElementById('vp-protocol-diagram');
    if (!dia) return;
    const lines = dia.textContent.split('\n');
    const pattern = `${step}.`;
    dia.innerHTML = lines.map(line =>
        line.includes(pattern) ? `<span class="highlight-line">${escHtml(line)}</span>` : escHtml(line)
    ).join('\n');
}

function stepErr(stepper, idx, result) {
    const msg = typeof result.body === 'object' ? JSON.stringify(result.body) : result.body;
    stepper.setError(idx, `HTTP ${result.status}: ${msg}`);
    showToast('error', `Step failed: HTTP ${result.status}`);
    return new Error('__step_error__');
}

function generateId() {
    return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, c => {
        const r = Math.random() * 16 | 0;
        return (c === 'x' ? r : (r & 0x3 | 0x8)).toString(16);
    });
}

function delay(ms) { return new Promise(r => setTimeout(r, ms)); }
function escHtml(str) { return String(str).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;'); }
