// ───────────────────────── DID Management Page ─────────────────────────
import * as api from '../api.js';
import * as crypto from '../crypto.js';
import * as substrate from '../substrate.js';
import { renderJson } from '../components/json-viewer.js';
import { createFlowStepper } from '../components/flow-stepper.js';
import { showToast } from '../components/toast.js';
import { addActivity, updateWalletStatus } from './dashboard.js';

/** Cached capabilities — populated lazily on first DID mutation */
let _chainMode = null; // null = not yet detected

/**
 * Lazy chain mode detection — fetches capabilities on first call, caches result.
 * Checks both gateway-wrapped (body.resolver.writeFlow) and direct (body.writeFlow) shapes.
 */
async function detectChainMode() {
  if (_chainMode !== null) return _chainMode;
  try {
    const capsResult = await api.capabilities();
    if (capsResult.ok) {
      const resolver = capsResult.body?.resolver || capsResult.body;
      _chainMode = resolver?.writeFlow?.txIntentRequired === true ||
        resolver?.writeFlow?.mode === 'wallet_tx_intent_only' ||
        resolver?.backend === 'chain';
    } else {
      _chainMode = false;
    }
  } catch {
    _chainMode = false;
  }
  console.log('[did] chain mode detected:', _chainMode);
  return _chainMode;
}

export function init() {
  const body = document.getElementById('did-body');
  body.innerHTML = `
    <div class="section">
      <div class="section-title">🔐 DID Wallet Keys</div>
      <div id="chain-mode-banner"></div>
      <div class="grid-2">
        <div class="card" id="wallet-card">
          <div class="card-header"><h3>🔑 Ed25519 DID Key</h3></div>
          ${renderEdWalletSection()}
        </div>
        <div class="card" id="substrate-wallet-card">
          <div class="card-header">
            <h3>🪙 Sr25519 Substrate Account</h3>
            <span class="badge badge-yellow">Chain Signer</span>
          </div>
          ${renderSubstrateWalletSection()}
        </div>
      </div>
    </div>

    <div class="grid-2 section">
      <div class="card">
        <div class="card-header">
          <h3>✨ Create DID</h3>
          <span id="create-did-mode-badge"></span>
        </div>
        <p style="font-size:var(--fs-sm);color:var(--clr-text-dim);margin-bottom:var(--sp-4);">
          Generate an Ed25519 keypair, create a new <code>did:dtg</code> identifier, and register the public key as a verification method.
        </p>
        <div id="create-did-stepper"></div>
        <button class="btn btn-primary" id="btn-create-did" style="margin-top:var(--sp-4);">
          🚀 Create New DID
        </button>
        <div id="create-did-result" style="margin-top:var(--sp-4);"></div>
      </div>

      <div class="card">
        <div class="card-header">
          <h3>🔍 Resolve DID</h3>
        </div>
        <p style="font-size:var(--fs-sm);color:var(--clr-text-dim);margin-bottom:var(--sp-4);">
          Look up any <code>did:dtg</code> identifier and view its DID Document with metadata.
        </p>
        <div class="input-row" style="margin-bottom:var(--sp-4);">
          <div class="input-group">
            <label>DID</label>
            <input type="text" id="resolve-did-input" placeholder="did:dtg:dev:user-..." />
          </div>
          <button class="btn btn-secondary" id="btn-resolve-did">Resolve</button>
        </div>
        <div id="resolve-did-result"></div>
      </div>
    </div>

    <div class="grid-2 section">
      <div class="card">
        <div class="card-header">
          <h3>📝 Update DID</h3>
        </div>
        <p style="font-size:var(--fs-sm);color:var(--clr-text-dim);margin-bottom:var(--sp-4);">
          Add service endpoints to your DID document.
        </p>
        <div class="input-group" style="margin-bottom:var(--sp-3);">
          <label>Service ID</label>
          <input type="text" id="update-svc-id" placeholder="service-1" value="linked-domain" />
        </div>
        <div class="input-group" style="margin-bottom:var(--sp-3);">
          <label>Service Type</label>
          <input type="text" id="update-svc-type" placeholder="LinkedDomains" value="LinkedDomains" />
        </div>
        <div class="input-group" style="margin-bottom:var(--sp-4);">
          <label>Service Endpoint URL</label>
          <input type="text" id="update-svc-url" placeholder="https://example.com" value="https://identity.example.com" />
        </div>
        <button class="btn btn-secondary" id="btn-update-did">Add Service Endpoint</button>
        <div id="update-did-result" style="margin-top:var(--sp-4);"></div>
      </div>

      <div class="card">
        <div class="card-header">
          <h3>📜 DID History</h3>
        </div>
        <p style="font-size:var(--fs-sm);color:var(--clr-text-dim);margin-bottom:var(--sp-4);">
          View the event history for your DID — all state transitions.
        </p>
        <button class="btn btn-secondary" id="btn-did-history">Load History</button>
        <div id="did-history-result" style="margin-top:var(--sp-4);"></div>
      </div>
    </div>

    <div class="section">
      <div class="card">
        <div class="card-header">
          <h3>🔄 Key Rotation</h3>
          <button class="btn btn-sm btn-secondary" id="btn-rotate-key">Rotate Key</button>
        </div>
        <div id="rotate-key-result"></div>
      </div>
    </div>

    <div class="section">
      <div class="card" style="border-color: rgba(239, 68, 68, 0.2);">
        <div class="card-header">
          <h3>⛔ Deactivate DID</h3>
          <button class="btn btn-sm btn-danger" id="btn-deactivate-did">Deactivate</button>
        </div>
        <p style="font-size:var(--fs-sm);color:var(--clr-error);">
          ⚠️ This permanently deactivates your DID. The identifier cannot be reused.
        </p>
        <div id="deactivate-did-result" style="margin-top:var(--sp-4);"></div>
      </div>
    </div>
  `;

  // Wire up events
  document.getElementById('btn-create-did').addEventListener('click', handleCreateDid);
  document.getElementById('btn-resolve-did').addEventListener('click', handleResolveDid);
  document.getElementById('btn-update-did').addEventListener('click', handleUpdateDid);
  document.getElementById('btn-did-history').addEventListener('click', handleDidHistory);
  document.getElementById('btn-rotate-key').addEventListener('click', handleRotateKey);
  document.getElementById('btn-deactivate-did').addEventListener('click', handleDeactivateDid);

  // Substrate wallet buttons
  const genBtn = document.getElementById('btn-gen-substrate');
  if (genBtn) genBtn.addEventListener('click', handleGenSubstrate);
  const clearBtn = document.getElementById('btn-clear-substrate');
  if (clearBtn) clearBtn.addEventListener('click', handleClearSubstrate);

  // Auto-fill resolve input with current DID
  const wallet = crypto.getWallet();
  if (wallet) {
    document.getElementById('resolve-did-input').value = wallet.did;
  }

  // Fire-and-forget: detect chain mode and update UI indicators
  detectChainMode().then(isChain => {
    const banner = document.getElementById('chain-mode-banner');
    const badge = document.getElementById('create-did-mode-badge');
    if (isChain && banner) {
      banner.innerHTML = `
            <div style="margin-bottom:var(--sp-3);padding:var(--sp-3);background:rgba(168,85,247,0.08);border-radius:var(--radius-md);border:1px solid rgba(168,85,247,0.2);">
              <div style="display:flex;align-items:center;gap:var(--sp-2);">
                <span class="badge badge-purple">⛓️ Chain Mode</span>
                <span style="font-size:var(--fs-sm);color:var(--clr-text-dim);">DID mutations use Substrate tx-intent flow</span>
              </div>
            </div>`;
    }
    if (isChain && badge) {
      badge.innerHTML = '<span class="badge badge-purple">tx-intent</span>';
    }
  });
}

function renderEdWalletSection() {
  const wallet = crypto.getWallet();
  if (wallet) {
    return `
      <div style="display:flex;align-items:center;gap:var(--sp-4);">
        <span class="status-dot online"></span>
        <div style="flex:1;">
          <div style="font-weight:var(--fw-semibold);font-size:var(--fs-base);">${wallet.did}</div>
          <div style="font-size:var(--fs-xs);color:var(--clr-text-dim);font-family:var(--font-mono);margin-top:2px;">
            ${wallet.verificationMethodId}
          </div>
        </div>
        <span class="badge badge-green">Ed25519</span>
        <button class="btn btn-sm btn-secondary" onclick="window.__clearWallet()">Clear</button>
      </div>
      <div style="margin-top:var(--sp-3);padding:var(--sp-3);background:var(--clr-warning-dim);border-radius:var(--radius-sm);font-size:var(--fs-xs);color:var(--clr-warning);">
        ⚠️ Demo mode — Private key is stored in browser session memory.
      </div>
    `;
  }
  return `
    <div style="display:flex;align-items:center;gap:var(--sp-4);">
      <span class="status-dot offline"></span>
      <div style="flex:1;">
        <div style="color:var(--clr-text-dim);">No DID key loaded</div>
        <div style="font-size:var(--fs-xs);color:var(--clr-text-dim);margin-top:2px;">
          Create a DID to generate a new Ed25519 keypair
        </div>
      </div>
    </div>
  `;
}

function renderSubstrateWalletSection() {
  const info = substrate.getSubstrateWalletInfo();
  if (info) {
    return `
      <div style="display:flex;align-items:center;gap:var(--sp-4);">
        <span class="status-dot online"></span>
        <div style="flex:1;">
          <div style="font-weight:var(--fw-semibold);font-size:var(--fs-sm);font-family:var(--font-mono);word-break:break-all;">${info.address}</div>
          <div style="font-size:var(--fs-xs);color:var(--clr-text-dim);margin-top:2px;">
            ${info.publicKeyHex?.substring(0, 20)}…
          </div>
        </div>
        <span class="badge badge-blue">Sr25519</span>
        <button class="btn btn-sm btn-secondary" id="btn-clear-substrate">Clear</button>
      </div>
      <div style="margin-top:var(--sp-3);padding:var(--sp-3);background:var(--clr-warning-dim);border-radius:var(--radius-sm);font-size:var(--fs-xs);color:var(--clr-warning);">
        ⚠️ This account signs Substrate extrinsics. Ensure it is funded on the parachain.
      </div>
    `;
  }
  return `
    <div style="display:flex;align-items:center;gap:var(--sp-4);">
      <span class="status-dot offline"></span>
      <div style="flex:1;">
        <div style="color:var(--clr-text-dim);">No Substrate account</div>
        <div style="font-size:var(--fs-xs);color:var(--clr-text-dim);margin-top:2px;">
          Generate an Sr25519 keypair for chain extrinsic signing
        </div>
      </div>
      <button class="btn btn-sm btn-primary" id="btn-gen-substrate">Generate</button>
    </div>
  `;
}

window.__clearWallet = () => {
  crypto.clearWallet();
  showToast('info', 'DID key cleared');
  init();
  updateWalletStatus();
};

async function handleGenSubstrate() {
  try {
    const wallet = await substrate.generateKeypair();
    showToast('success', `Substrate account: ${wallet.address}`);
    addActivity('🪙', `Generated Substrate account: <code>${wallet.address}</code>`);
    init();
  } catch (err) {
    showToast('error', `Keypair generation failed: ${err.message}`);
  }
}

function handleClearSubstrate() {
  substrate.clearSubstrateWallet();
  showToast('info', 'Substrate account cleared');
  init();
}

// ────────────────────── Create DID ──────────────────────
async function handleCreateDid() {
  const isChain = await detectChainMode();
  if (isChain) {
    return handleCreateDidChainMode();
  }
  return handleCreateDidDirectMode();
}

/** Direct mode: POST /v1/dids (runtime/inmemory backends) */
async function handleCreateDidDirectMode() {
  const btn = document.getElementById('btn-create-did');
  const resultEl = document.getElementById('create-did-result');
  btn.disabled = true;
  btn.innerHTML = '<span class="spinner"></span> Creating…';

  const stepper = createFlowStepper('create-did-stepper', [
    { title: 'Generate Ed25519 Keypair', spec: 'DID Core §5.2.1', description: 'Create a new cryptographic keypair for DID authentication' },
    { title: 'Build DID Document', spec: 'DID Core §4', description: 'Construct the initial DID document with verification methods' },
    { title: 'Register on Resolver', spec: 'POST /v1/dids', description: 'Submit the DID document to the resolver service' },
  ]);

  try {
    // Step 1: Generate keypair
    stepper.setActive(0);
    await delay(400);
    const keyPair = crypto.generateKeyPair();
    stepper.setBody(0, renderJson({
      did: keyPair.did,
      verificationMethodId: keyPair.verificationMethodId,
      keyType: 'Ed25519',
      publicKeyMultibase: keyPair.publicKeyMultibase,
    }, { label: 'Generated Keypair' }));
    stepper.setComplete(0);

    // Step 2: Build DID document input
    stepper.setActive(1);
    await delay(300);
    const createInput = buildCreateDidInput(keyPair);
    stepper.setBody(1, renderJson(createInput, { label: 'CreateDidInput' }));
    stepper.setComplete(1);

    // Step 3: Submit to resolver
    stepper.setActive(2);
    const result = await api.createDid(createInput);
    if (!result.ok) {
      stepper.setError(2, `HTTP ${result.status}: ${JSON.stringify(result.body)}`);
      showToast('error', `DID creation failed: ${result.status}`);
      return;
    }
    stepper.setBody(2, renderJson(result.body, { label: 'Resolver Response' }));
    stepper.setComplete(2, result.timing);

    onDidCreated(keyPair, resultEl);
  } catch (err) {
    showToast('error', err.message);
  } finally {
    btn.disabled = false;
    btn.innerHTML = '🚀 Create New DID';
  }
}

/** Chain mode: Tx-intent → sign → submit extrinsic → poll finalization */
async function handleCreateDidChainMode() {
  const btn = document.getElementById('btn-create-did');
  const resultEl = document.getElementById('create-did-result');
  btn.disabled = true;
  btn.innerHTML = '<span class="spinner"></span> Creating (chain)…';

  // Ensure substrate keypair exists — auto-generate if needed
  let substrateWallet = await substrate.restoreKeypair();
  if (!substrateWallet) {
    substrateWallet = await substrate.generateKeypair();
    showToast('info', `Auto-generated Substrate account: ${substrateWallet.address}`);
    // Refresh the substrate wallet card
    const subCard = document.getElementById('substrate-wallet-card');
    if (subCard) {
      subCard.innerHTML = `
        <div class="card-header">
          <h3>🪙 Sr25519 Substrate Account</h3>
          <span class="badge badge-yellow">Chain Signer</span>
        </div>
        ${renderSubstrateWalletSection()}`;
    }
  }

  const stepper = createFlowStepper('create-did-stepper', [
    { title: 'Generate Ed25519 Keypair', spec: 'DID Core §5.2.1', description: 'Create a new cryptographic keypair for DID verification method' },
    { title: 'Build DID Document', spec: 'DID Core §4', description: 'Construct the initial DID document' },
    { title: 'Request Tx Intent', spec: 'POST /v1/tx-intents/dids', description: 'Get unsigned extrinsic payload from the resolver' },
    { title: 'Sign Extrinsic', spec: 'Sr25519', description: 'Sign the signer payload with the Substrate account key' },
    { title: 'Submit to Chain', spec: 'author_submitExtrinsic', description: 'Submit the signed extrinsic to the parachain node via RPC' },
    { title: 'Await Finalization', spec: 'GET /v1/tx-status', description: 'Poll until the extrinsic is included in a finalized block' },
  ]);

  try {
    // Step 1: Generate Ed25519 keypair for the DID
    stepper.setActive(0);
    await delay(400);
    const keyPair = crypto.generateKeyPair();
    stepper.setBody(0, renderJson({
      did: keyPair.did,
      keyType: 'Ed25519',
      publicKeyMultibase: keyPair.publicKeyMultibase,
      substrateAccount: substrateWallet.address,
    }, { label: 'Keypair Generated' }));
    stepper.setComplete(0);

    // Step 2: Build DID document input
    stepper.setActive(1);
    await delay(300);
    const createInput = buildCreateDidInput(keyPair);
    stepper.setBody(1, renderJson(createInput, { label: 'CreateDidInput' }));
    stepper.setComplete(1);

    // Step 3: Request tx-intent from resolver
    stepper.setActive(2);
    const intentInput = {
      signerAccount: substrateWallet.address,
      ...createInput,
    };
    const intentResult = await api.createDidTxIntent(intentInput);
    if (!intentResult.ok) {
      stepper.setError(2, `HTTP ${intentResult.status}: ${JSON.stringify(intentResult.body)}`);
      showToast('error', `Tx intent failed: ${intentResult.status}`);
      return;
    }
    const intent = intentResult.body?.intent || intentResult.body;
    stepper.setBody(2, renderJson({
      operation: intent.operation,
      did: intent.did,
      signerAccount: intent.signerAccount || intent.signer_account,
      nonce: intent.nonce,
      signerPayloadHex: (intent.signerPayloadHex || intent.signer_payload_hex || '').substring(0, 40) + '…',
      callDataHex: (intent.callDataHex || intent.call_data_hex || '').substring(0, 40) + '…',
    }, { label: 'TxIntent' }));
    stepper.setComplete(2, intentResult.timing);

    // Step 4: Sign the extrinsic locally
    stepper.setActive(3);
    await delay(300);
    const signedHex = substrate.buildSignedExtrinsic(intent, substrateWallet.keypair);
    stepper.setBody(3, renderJson({
      signatureType: 'Sr25519',
      signerAccount: substrateWallet.address,
      signedExtrinsicLength: signedHex.length / 2,
      signedExtrinsicHex: signedHex.substring(0, 60) + '…',
    }, { label: 'Signed Extrinsic' }));
    stepper.setComplete(3);

    // Step 5: Submit to chain via WebSocket RPC
    stepper.setActive(4);
    let extrinsicHash;
    try {
      extrinsicHash = await substrate.submitExtrinsic(signedHex);
    } catch (rpcErr) {
      stepper.setError(4, `RPC submission failed: ${rpcErr.message}`);
      showToast('error', `Extrinsic submission failed: ${rpcErr.message}`);
      return;
    }
    stepper.setBody(4, renderJson({
      extrinsicHash,
      status: 'submitted',
    }, { label: 'Submission Result' }));
    stepper.setComplete(4);

    // Step 6: Poll for finalization
    stepper.setActive(5);
    stepper.setBody(5, '<div style="font-size:var(--fs-sm);color:var(--clr-text-dim);">Polling tx-status…</div>');
    let finalStatus;
    try {
      finalStatus = await substrate.pollTxStatus(api.getTxStatus, extrinsicHash, 30, 2000);
    } catch (pollErr) {
      finalStatus = { state: 'poll_timeout', extrinsicHash };
    }
    stepper.setBody(5, renderJson(finalStatus, { label: 'Finalization Status' }));
    stepper.setComplete(5);

    onDidCreated(keyPair, resultEl);
  } catch (err) {
    showToast('error', err.message);
  } finally {
    btn.disabled = false;
    btn.innerHTML = '🚀 Create New DID';
  }
}

function buildCreateDidInput(keyPair) {
  return {
    did: keyPair.did,
    controller: keyPair.did,
    verificationMethod: [{
      id: keyPair.verificationMethodId,
      controller: keyPair.did,
      keyType: 'ed25519',
      publicKeyMultibase: keyPair.publicKeyMultibase,
    }],
    authentication: [keyPair.verificationMethodId],
    assertionMethod: [keyPair.verificationMethodId],
    service: [],
    actor: keyPair.did,
  };
}

function onDidCreated(keyPair, resultEl) {
  document.getElementById('wallet-card').innerHTML = `
      <div class="card-header"><h3>🔑 Ed25519 DID Key</h3></div>
      ${renderEdWalletSection()}`;
  updateWalletStatus();
  document.getElementById('resolve-did-input').value = keyPair.did;

  const modeLabel = _chainMode ? ' (on-chain)' : '';
  resultEl.innerHTML = `
      <div style="padding:var(--sp-4);background:var(--clr-success-dim);border-radius:var(--radius-md);border:1px solid rgba(16,185,129,0.2);">
        <div style="display:flex;align-items:center;gap:var(--sp-2);font-weight:var(--fw-semibold);color:var(--clr-success);margin-bottom:var(--sp-2);">
          ✅ DID Created Successfully${modeLabel}
        </div>
        <div style="font-family:var(--font-mono);font-size:var(--fs-sm);color:var(--clr-text);word-break:break-all;">${keyPair.did}</div>
      </div>
    `;
  showToast('success', `DID created: ${keyPair.did}`);
  addActivity('🔑', `Created DID: <code>${keyPair.did}</code>${_chainMode ? ' (chain)' : ''}`);
}

// ────────────────────── Resolve DID ──────────────────────
async function handleResolveDid() {
  const did = document.getElementById('resolve-did-input').value.trim();
  if (!did) { showToast('error', 'Enter a DID to resolve'); return; }

  const resultEl = document.getElementById('resolve-did-result');
  resultEl.innerHTML = '<div class="spinner"></div>';

  const [result, envelopeResult] = await Promise.all([
    api.resolveDid(did),
    api.resolveDidEnvelope(did),
  ]);

  if (result.ok) {
    resultEl.innerHTML = `
      <div class="tabs">
        <button class="tab active" onclick="this.parentElement.querySelectorAll('.tab').forEach(t=>t.classList.remove('active'));this.classList.add('active');document.getElementById('resolve-tab-doc').style.display='block';document.getElementById('resolve-tab-envelope').style.display='none';">Document</button>
        <button class="tab" onclick="this.parentElement.querySelectorAll('.tab').forEach(t=>t.classList.remove('active'));this.classList.add('active');document.getElementById('resolve-tab-doc').style.display='none';document.getElementById('resolve-tab-envelope').style.display='block';">Resolution Envelope</button>
      </div>
      <div id="resolve-tab-doc">${renderJson(result.body, { label: `GET /v1/dids/${did}` })}</div>
      <div id="resolve-tab-envelope" style="display:none;">${envelopeResult.ok ? renderJson(envelopeResult.body, { label: `GET /v1/identifiers/${did}` }) : '<div style="color:var(--clr-error);">Envelope fetch failed</div>'}</div>
    `;
    addActivity('🔍', `Resolved DID: <code>${did}</code>`);
  } else {
    resultEl.innerHTML = `<div style="color:var(--clr-error);font-size:var(--fs-sm);">Resolution failed: HTTP ${result.status}</div>` +
      renderJson(result.body, { label: 'Error Response' });
    showToast('error', `DID resolution failed: ${result.status}`);
  }
}

// ────────────────────── Update DID ──────────────────────
async function handleUpdateDid() {
  const wallet = crypto.getWallet();
  if (!wallet) { showToast('error', 'Create a DID first'); return; }

  const svcId = document.getElementById('update-svc-id').value.trim();
  const svcType = document.getElementById('update-svc-type').value.trim();
  const svcUrl = document.getElementById('update-svc-url').value.trim();
  if (!svcId || !svcType || !svcUrl) { showToast('error', 'Fill in all service fields'); return; }

  const resultEl = document.getElementById('update-did-result');
  resultEl.innerHTML = '<div class="spinner"></div>';

  const current = await api.resolveDid(wallet.did);
  if (!current.ok) {
    resultEl.innerHTML = `<div style="color:var(--clr-error);">Could not resolve current DID state</div>`;
    return;
  }
  const version = current.body?.document?.version ?? current.body?.version ?? 1;

  const patch = {
    prevVersion: version,
    actor: wallet.did,
    addServices: [{
      id: `${wallet.did}#${svcId}`,
      serviceType: svcType,
      serviceEndpoint: svcUrl,
    }],
  };

  const result = await api.updateDid(wallet.did, patch);
  if (result.ok) {
    resultEl.innerHTML = renderJson(result.body, { label: 'Updated DID Document' });
    showToast('success', 'DID updated with new service endpoint');
    addActivity('📝', `Updated DID: added service <code>${svcId}</code>`);
  } else {
    resultEl.innerHTML = renderJson(result.body, { label: `Error (${result.status})` });
    showToast('error', `Update failed: ${result.status}`);
  }
}

// ────────────────────── DID History ──────────────────────
async function handleDidHistory() {
  const wallet = crypto.getWallet();
  const did = wallet?.did || document.getElementById('resolve-did-input').value.trim();
  if (!did) { showToast('error', 'No DID available'); return; }

  const resultEl = document.getElementById('did-history-result');
  resultEl.innerHTML = '<div class="spinner"></div>';

  const result = await api.getHistory(did);
  if (result.ok) {
    const events = result.body?.events || result.body || [];
    if (Array.isArray(events) && events.length > 0) {
      resultEl.innerHTML = events.map((evt, i) => `
        <div class="activity-item" style="margin-bottom:var(--sp-2);">
          <span class="badge badge-blue">${evt.action || 'event'}</span>
          <span style="flex:1;font-size:var(--fs-sm);">v${evt.version || i + 1} — ${evt.actor || 'unknown'}</span>
          <span style="font-size:var(--fs-xs);color:var(--clr-text-dim);">${evt.timestamp || ''}</span>
        </div>
      `).join('');
    } else {
      resultEl.innerHTML = renderJson(result.body, { label: 'History' });
    }
    addActivity('📜', `Loaded history for <code>${did}</code>`);
  } else {
    resultEl.innerHTML = renderJson(result.body, { label: `Error (${result.status})` });
  }
}

// ────────────────────── Key Rotation ──────────────────────
async function handleRotateKey() {
  const wallet = crypto.getWallet();
  if (!wallet) { showToast('error', 'Create a DID first'); return; }

  const resultEl = document.getElementById('rotate-key-result');
  resultEl.innerHTML = '<div class="spinner"></div>';

  const newKeyPair = crypto.generateKeyPair(wallet.did.split(':').slice(0, -1).join(':'));
  const newWallet = crypto.getWallet();

  const current = await api.resolveDid(wallet.did);
  const version = current.body?.document?.version ?? current.body?.version ?? 1;

  const input = {
    previousKeyId: wallet.verificationMethodId,
    replacement: {
      id: newWallet.verificationMethodId,
      controller: wallet.did,
      keyType: 'ed25519',
      publicKeyMultibase: newWallet.publicKeyMultibase,
    },
    prevVersion: version,
    actor: wallet.did,
  };

  const result = await api.rotateKey(wallet.did, input);
  if (result.ok) {
    resultEl.innerHTML = renderJson(result.body, { label: 'Key Rotated' });
    showToast('success', 'Key rotated successfully');
    addActivity('🔄', `Rotated key for <code>${wallet.did}</code>`);
    document.getElementById('wallet-card').innerHTML = `
          <div class="card-header"><h3>🔑 Ed25519 DID Key</h3></div>
          ${renderEdWalletSection()}`;
    updateWalletStatus();
  } else {
    resultEl.innerHTML = renderJson(result.body, { label: `Error (${result.status})` });
    showToast('error', `Key rotation failed: ${result.status}`);
  }
}

// ────────────────────── Deactivate DID ──────────────────────
async function handleDeactivateDid() {
  const wallet = crypto.getWallet();
  if (!wallet) { showToast('error', 'No DID to deactivate'); return; }

  if (!confirm(`Are you sure you want to deactivate ${wallet.did}? This is permanent.`)) return;

  const resultEl = document.getElementById('deactivate-did-result');
  resultEl.innerHTML = '<div class="spinner"></div>';

  const current = await api.resolveDid(wallet.did);
  const version = current.body?.document?.version ?? current.body?.version ?? 1;

  const result = await api.deactivateDid(wallet.did, {
    prevVersion: version,
    actor: wallet.did,
  });

  if (result.ok) {
    resultEl.innerHTML = renderJson(result.body, { label: 'Deactivated' });
    showToast('info', 'DID has been deactivated');
    addActivity('⛔', `Deactivated DID: <code>${wallet.did}</code>`);
  } else {
    resultEl.innerHTML = renderJson(result.body, { label: `Error (${result.status})` });
    showToast('error', `Deactivation failed: ${result.status}`);
  }
}

function delay(ms) { return new Promise(r => setTimeout(r, ms)); }
