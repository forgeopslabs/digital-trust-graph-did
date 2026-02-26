// ───────────────────────── Dashboard Page ─────────────────────────
import * as api from '../api.js';
import { getWallet } from '../crypto.js';
import { renderJson } from '../components/json-viewer.js';

const activityLog = [];

export function addActivity(icon, text) {
    activityLog.unshift({
        time: new Date().toLocaleTimeString('en-US', { hour12: false }),
        icon,
        text,
    });
    if (activityLog.length > 50) activityLog.pop();
    renderActivityFeed();
}

function renderActivityFeed() {
    const el = document.getElementById('activity-feed');
    if (!el) return;
    if (activityLog.length === 0) {
        el.innerHTML = '<div class="empty-state"><p style="font-size:var(--fs-sm);">No activity yet. Start by creating a DID.</p></div>';
        return;
    }
    el.innerHTML = activityLog.map(a => `
    <div class="activity-item">
      <span class="activity-time">${a.time}</span>
      <span style="flex-shrink:0;">${a.icon}</span>
      <span class="activity-text">${a.text}</span>
    </div>
  `).join('');
}

export async function init() {
    const body = document.getElementById('dashboard-body');
    body.innerHTML = `
    <div class="grid-4 section">
      <div class="card stat-card" id="stat-gateway">
        <div style="display:flex;align-items:center;gap:8px;margin-bottom:var(--sp-2);">
          <span class="status-dot pending"></span>
          <span class="stat-label">API Gateway</span>
        </div>
        <div class="stat-value" style="font-size:var(--fs-lg);">Checking…</div>
      </div>
      <div class="card stat-card" id="stat-resolver">
        <div style="display:flex;align-items:center;gap:8px;margin-bottom:var(--sp-2);">
          <span class="status-dot pending"></span>
          <span class="stat-label">Resolver</span>
        </div>
        <div class="stat-value" style="font-size:var(--fs-lg);">Checking…</div>
      </div>
      <div class="card stat-card" id="stat-wallet">
        <div style="display:flex;align-items:center;gap:8px;margin-bottom:var(--sp-2);">
          <span class="status-dot offline"></span>
          <span class="stat-label">Wallet Key</span>
        </div>
        <div class="stat-value" style="font-size:var(--fs-lg);">No Key</div>
      </div>
      <div class="card stat-card" id="stat-did">
        <div style="display:flex;align-items:center;gap:8px;margin-bottom:var(--sp-2);">
          <span class="status-dot offline"></span>
          <span class="stat-label">Active DID</span>
        </div>
        <div class="stat-value" style="font-size:var(--fs-lg);">None</div>
      </div>
    </div>

    <div class="grid-2">
      <div class="card section">
        <div class="card-header">
          <h3>⚙️ System Capabilities</h3>
          <button class="btn btn-sm btn-secondary" onclick="window.__dashRefreshCaps()">Refresh</button>
        </div>
        <div id="capabilities-view">
          <div class="spinner"></div>
        </div>
      </div>

      <div class="card section">
        <div class="card-header">
          <h3>📋 Session Activity</h3>
        </div>
        <div class="activity-feed" id="activity-feed">
          <div class="empty-state"><p style="font-size:var(--fs-sm);">No activity yet. Start by creating a DID.</p></div>
        </div>
      </div>
    </div>

    <div class="card section" style="margin-top:var(--sp-6);">
      <div class="card-header">
        <h3>🔑 My Identity</h3>
      </div>
      <div id="identity-view">
        <div class="empty-state">
          <div class="empty-state-icon">🔑</div>
          <p>No DID created yet. Go to <strong>DID Management</strong> to create one.</p>
        </div>
      </div>
    </div>
  `;

    window.__dashRefreshCaps = refreshCapabilities;
    await checkHealth();
    await refreshCapabilities();
    updateWalletStatus();
    renderActivityFeed();
}

async function checkHealth() {
    const result = await api.healthz();
    const el = document.getElementById('stat-gateway');
    if (el) {
        const dot = el.querySelector('.status-dot');
        const val = el.querySelector('.stat-value');
        dot.className = result.ok ? 'status-dot online' : 'status-dot offline';
        val.textContent = result.ok ? 'Online' : 'Offline';
        val.style.color = result.ok ? 'var(--clr-success)' : 'var(--clr-error)';
    }

    // Also check readyz for resolver status
    const readyzResult = await api.readyz();
    const resolverEl = document.getElementById('stat-resolver');
    if (resolverEl) {
        const dot = resolverEl.querySelector('.status-dot');
        const val = resolverEl.querySelector('.stat-value');
        dot.className = readyzResult.ok ? 'status-dot online' : 'status-dot offline';
        val.textContent = readyzResult.ok ? 'Online' : 'Offline';
        val.style.color = readyzResult.ok ? 'var(--clr-success)' : 'var(--clr-error)';
    }
}

async function refreshCapabilities() {
    const view = document.getElementById('capabilities-view');
    const result = await api.capabilities();
    if (result.ok) {
        view.innerHTML = renderJson(result.body, { label: 'GET /v1/capabilities' });
    } else {
        view.innerHTML = `<div style="color:var(--clr-error);font-size:var(--fs-sm);">Failed to fetch capabilities (${result.status})</div>`;
    }
}

export function updateWalletStatus() {
    const wallet = getWallet();
    const walletEl = document.getElementById('stat-wallet');
    const didEl = document.getElementById('stat-did');
    const identityView = document.getElementById('identity-view');

    if (walletEl) {
        const dot = walletEl.querySelector('.status-dot');
        const val = walletEl.querySelector('.stat-value');
        if (wallet) {
            dot.className = 'status-dot online';
            val.textContent = 'Active';
            val.style.color = 'var(--clr-success)';
        } else {
            dot.className = 'status-dot offline';
            val.textContent = 'No Key';
            val.style.color = '';
        }
    }

    if (didEl && wallet) {
        const dot = didEl.querySelector('.status-dot');
        const val = didEl.querySelector('.stat-value');
        dot.className = 'status-dot online';
        val.textContent = wallet.did.split(':').pop();
        val.style.color = 'var(--clr-accent-light)';
        val.style.fontSize = 'var(--fs-base)';
    }

    if (identityView && wallet) {
        identityView.innerHTML = `
      <div style="display:flex;flex-direction:column;gap:var(--sp-3);">
        <div class="input-group">
          <label>DID</label>
          <input type="text" value="${wallet.did}" readonly style="font-family:var(--font-mono);font-size:var(--fs-sm);" />
        </div>
        <div class="input-group">
          <label>Verification Method</label>
          <input type="text" value="${wallet.verificationMethodId}" readonly style="font-family:var(--font-mono);font-size:var(--fs-sm);" />
        </div>
        <div class="input-group">
          <label>Public Key (multibase)</label>
          <input type="text" value="${wallet.publicKeyMultibase}" readonly style="font-family:var(--font-mono);font-size:var(--fs-sm);" />
        </div>
        <div style="font-size:var(--fs-xs);color:var(--clr-text-dim);">
          Created: ${wallet.createdAt} · Key type: Ed25519 · Method: did:dtg
        </div>
      </div>
    `;
    }

    // Update sidebar status
    const keyStatus = document.getElementById('key-status');
    if (keyStatus) {
        if (wallet) {
            keyStatus.innerHTML = `
        <span class="status-dot online"></span>
        <span style="margin-left:6px;font-size:var(--fs-xs);color:var(--clr-success);">${wallet.did.split(':').slice(-1)[0]}</span>
      `;
        } else {
            keyStatus.innerHTML = `
        <span class="status-dot offline"></span>
        <span style="margin-left:6px;font-size:var(--fs-xs);">No wallet key loaded</span>
      `;
        }
    }
}
