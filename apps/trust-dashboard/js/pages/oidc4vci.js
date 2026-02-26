// ───────────────────────── OIDC4VCI Credential Issuance Page ─────────────────────────
import * as api from '../api.js';
import * as crypto from '../crypto.js';
import { renderJson } from '../components/json-viewer.js';
import { createFlowStepper } from '../components/flow-stepper.js';
import { showToast } from '../components/toast.js';
import { addActivity } from './dashboard.js';

let issuedCredentials = [];

export function init() {
  const body = document.getElementById('oidc4vci-body');
  body.innerHTML = `
    <div class="flow-page">
      <div>
        <div class="card section">
          <div class="card-header">
            <h3>🎫 Credential Issuance Flow</h3>
            <span class="badge badge-blue">OIDC4VCI 1.0</span>
          </div>
          <p style="font-size:var(--fs-sm);color:var(--clr-text-dim);margin-bottom:var(--sp-4);">
            Execute the complete OIDC4VCI Pre-Authorized Code flow to issue a verifiable credential.
            This simulates an Issuer creating an offer and a Wallet claiming the credential.
          </p>

          <div class="input-group" style="margin-bottom:var(--sp-3);">
            <label>Credential Configuration ID</label>
            <input type="text" id="vci-config-id" value="IdentityCredential" placeholder="IdentityCredential" />
          </div>
          <div class="input-group" style="margin-bottom:var(--sp-4);">
            <label>Credential Subject (JSON)</label>
            <textarea id="vci-subject" rows="3" style="font-family:var(--font-mono);font-size:var(--fs-sm);">{ "name": "Alice Johnson", "role": "Engineer" }</textarea>
          </div>

          <button class="btn btn-primary" id="btn-start-vci" style="width:100%;">
            🚀 Start Credential Issuance Flow
          </button>
        </div>

        <div class="card section" style="margin-top:var(--sp-6);">
          <div class="card-header">
            <h3>📋 Flow Steps</h3>
          </div>
          <div id="vci-flow-stepper"></div>
        </div>
      </div>

      <div>
        <div class="card" style="position:sticky;top:calc(var(--header-height) + var(--sp-8));">
          <div class="card-header">
            <h3>🏗️ Protocol Sequence</h3>
          </div>
          <div class="protocol-diagram" id="vci-protocol-diagram">
┌──────────┐           ┌──────────┐
│  Wallet  │           │  Issuer  │
│  (this)  │           │ (bridge) │
└────┬─────┘           └────┬─────┘
     │                      │
     │ 1. Fetch Metadata    │
     │ ────────────────────>│
     │                      │
     │ 2. Create Offer      │
     │ ────────────────────>│
     │                      │
     │ 3. Retrieve Offer    │
     │ ────────────────────>│
     │                      │
     │ 4. Token Exchange    │
     │ (pre-authorized)     │
     │ ────────────────────>│
     │                      │
     │ 5. Build Proof JWT   │
     │ (client-side sign)   │
     │                      │
     │ 6. Request Cred      │
     │ ────────────────────>│
     │                      │
     │ ← vc+sd-jwt cred    │
     │                      │
     │ 7. Display ✓         │
     └──────────────────────┘
          </div>
          <div id="vci-issued-creds" style="margin-top:var(--sp-4);"></div>
        </div>
      </div>
    </div>
  `;

  document.getElementById('btn-start-vci').addEventListener('click', handleStartVciFlow);
  renderIssuedCredentials();
}

async function handleStartVciFlow() {
  const wallet = crypto.getWallet();
  if (!wallet) {
    showToast('error', 'Create a DID first (go to DID Management)');
    return;
  }

  const configId = document.getElementById('vci-config-id').value.trim() || 'IdentityCredential';
  let subjectData;
  try {
    subjectData = JSON.parse(document.getElementById('vci-subject').value);
  } catch {
    subjectData = { id: wallet.did };
  }

  const btn = document.getElementById('btn-start-vci');
  btn.disabled = true;
  btn.innerHTML = '<span class="spinner"></span> Running flow…';

  const stepper = createFlowStepper('vci-flow-stepper', [
    { title: 'Fetch Issuer Metadata', spec: 'OIDC4VCI §4', description: 'Discover credential issuer configuration and capabilities' },
    { title: 'Create Credential Offer', spec: 'OIDC4VCI §5', description: 'Generate a pre-authorized credential offer' },
    { title: 'Retrieve Credential Offer', spec: 'OIDC4VCI §5.2', description: 'Wallet fetches the offer document by URI' },
    { title: 'Token Exchange', spec: 'OIDC4VCI §6', description: 'Exchange pre-authorized code for access token' },
    { title: 'Build Proof JWT', spec: 'OIDC4VCI §7.2.1', description: 'Sign a proof-of-possession JWT with the DID key' },
    { title: 'Request Credential', spec: 'OIDC4VCI §7', description: 'Submit proof JWT and request the verifiable credential' },
    { title: 'Credential Issued ✅', description: 'Decode and display the issued vc+sd-jwt credential' },
  ]);

  try {
    // Step 1: Fetch issuer metadata
    stepper.setActive(0);
    const metaResult = await api.getVciMetadata();
    if (!metaResult.ok) throw stepErr(stepper, 0, metaResult);
    stepper.setBody(0, renderJson(metaResult.body, { label: 'Issuer Metadata' }));
    stepper.setComplete(0, metaResult.timing);
    highlightProtocolLine(1);

    // Resolve proof audience from metadata
    const proofAudience = metaResult.body?.credential_issuer || 'http://127.0.0.1:8082';

    // Step 2: Create credential offer
    await delay(300);
    stepper.setActive(1);
    const offerInput = {
      credential_configuration_id: configId,
      credential_subject_did: wallet.did,
    };
    const offerResult = await api.createCredentialOffer(offerInput);
    if (!offerResult.ok) throw stepErr(stepper, 1, offerResult);
    stepper.setBody(1, renderJson(offerResult.body, { label: 'Credential Offer Created' }));
    stepper.setComplete(1, offerResult.timing);
    highlightProtocolLine(2);

    const offerId = offerResult.body?.offerId;
    const preAuthorizedCode = offerResult.body?.preAuthorizedCode;

    // Step 3: Retrieve offer
    await delay(300);
    stepper.setActive(2);
    const getOfferResult = await api.getCredentialOffer(offerId);
    if (!getOfferResult.ok) throw stepErr(stepper, 2, getOfferResult);
    stepper.setBody(2, renderJson(getOfferResult.body, { label: 'Credential Offer Document' }));
    stepper.setComplete(2, getOfferResult.timing);
    highlightProtocolLine(3);

    // Step 4: Token exchange (pre-authorized code)
    await delay(300);
    stepper.setActive(3);
    const tokenInput = {
      grant_type: 'urn:ietf:params:oauth:grant-type:pre-authorized_code',
      'pre-authorized_code': preAuthorizedCode || offerResult.body?.['pre-authorized_code'] || offerResult.body?.['preAuthorizedCode'],
      client_id: 'trust-dashboard',
    };
    const tokenResult = await api.exchangeToken(tokenInput);
    if (!tokenResult.ok) throw stepErr(stepper, 3, tokenResult);
    stepper.setBody(3, renderJson(tokenResult.body, { label: 'Token Response' }));
    stepper.setComplete(3, tokenResult.timing);
    highlightProtocolLine(4);

    const accessToken = tokenResult.body?.access_token || tokenResult.body?.accessToken;
    const cNonce = tokenResult.body?.c_nonce || tokenResult.body?.cNonce;

    // Step 5: Build proof JWT
    await delay(300);
    stepper.setActive(4);
    const now = Math.floor(Date.now() / 1000);
    const proofJwt = crypto.signJwt({
      kid: wallet.verificationMethodId,
      typ: 'openid4vci-proof+jwt',
      claims: {
        iss: wallet.did,
        sub: wallet.did,
        aud: proofAudience,
        nonce: cNonce,
        iat: now,
        exp: now + 300,
        jti: `proof-${crypto.getWallet().did}-${Date.now()}`,
      },
    });
    const decoded = crypto.decodeJwt(proofJwt);
    stepper.setBody(4, `
      ${renderJson(decoded.header, { label: 'JWT Header' })}
      <div style="margin-top:var(--sp-3);">
        ${renderJson(decoded.payload, { label: 'JWT Payload' })}
      </div>
      <div style="margin-top:var(--sp-2);font-size:var(--fs-xs);color:var(--clr-text-dim);font-family:var(--font-mono);word-break:break-all;">
        Compact JWT: ${proofJwt.substring(0, 60)}…
      </div>
    `);
    stepper.setComplete(4);
    highlightProtocolLine(5);

    // Step 6: Request credential
    await delay(300);
    stepper.setActive(5);
    const credInput = {
      format: 'vc+sd-jwt',
      credential_configuration_id: configId,
      proof: {
        proof_type: 'jwt',
        jwt: proofJwt,
      },
      credential_subject: { id: wallet.did, ...subjectData },
    };
    const credResult = await api.requestCredential(accessToken, credInput);
    if (!credResult.ok) throw stepErr(stepper, 5, credResult);
    stepper.setBody(5, renderJson(credResult.body, { label: 'Credential Response' }));
    stepper.setComplete(5, credResult.timing);
    highlightProtocolLine(6);

    // Step 7: Display credential
    await delay(300);
    stepper.setActive(6);
    const credentialJwt = credResult.body?.credential;
    let credDecoded = null;
    try { credDecoded = crypto.decodeJwt(credentialJwt); } catch (e) { /* may not be JWT */ }

    stepper.setBody(6, `
      <div class="credential-card">
        <div class="credential-card-issuer">${credDecoded?.payload?.iss || 'Issuer'}</div>
        <div class="credential-card-type">${configId}</div>
        <div class="credential-card-subject">${wallet.did}</div>
        <div style="margin-top:var(--sp-3);display:flex;gap:var(--sp-2);">
          <span class="badge badge-green">vc+sd-jwt</span>
          <span class="badge badge-blue">Ed25519</span>
          ${credDecoded?.payload?.exp ? `<span class="badge badge-yellow">exp: ${new Date(credDecoded.payload.exp * 1000).toLocaleDateString()}</span>` : ''}
        </div>
      </div>
      <div style="margin-top:var(--sp-4);">
        ${credDecoded ? renderJson(credDecoded.payload, { label: 'Decoded Credential Claims' }) : ''}
      </div>
    `);
    stepper.setComplete(6);
    highlightProtocolLine(7);

    // Store credential
    issuedCredentials.push({
      jwt: credentialJwt,
      configId,
      decoded: credDecoded,
      issuedAt: new Date().toISOString(),
    });
    renderIssuedCredentials();

    showToast('success', `Credential issued: ${configId}`);
    addActivity('📜', `Issued credential: <code>${configId}</code> via OIDC4VCI`);

  } catch (err) {
    if (err.message !== '__step_error__') {
      showToast('error', err.message);
    }
  } finally {
    btn.disabled = false;
    btn.innerHTML = '🚀 Start Credential Issuance Flow';
  }
}

function renderIssuedCredentials() {
  const el = document.getElementById('vci-issued-creds');
  if (!el) return;
  if (issuedCredentials.length === 0) return;

  el.innerHTML = `
    <div class="section-title" style="font-size:var(--fs-base);">🎫 Issued Credentials (${issuedCredentials.length})</div>
    ${issuedCredentials.map((c, i) => `
      <div class="credential-card" style="margin-bottom:var(--sp-3);">
        <div class="credential-card-issuer">${c.decoded?.payload?.iss || 'issuer'}</div>
        <div class="credential-card-type">${c.configId}</div>
        <div class="credential-card-subject" style="font-size:var(--fs-xs);">${c.issuedAt}</div>
      </div>
    `).join('')}
  `;
}

/** Get issued credentials for the VP flow */
export function getIssuedCredentials() {
  return issuedCredentials;
}

function highlightProtocolLine(step) {
  const dia = document.getElementById('vci-protocol-diagram');
  if (!dia) return;
  const lines = dia.textContent.split('\n');
  // Highlight line matching the step number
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

function delay(ms) { return new Promise(r => setTimeout(r, ms)); }
function escHtml(str) { return String(str).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;'); }
