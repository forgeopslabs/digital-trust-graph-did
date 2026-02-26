// ───────────────────────── App Shell / Router ─────────────────────────
import { restoreWallet } from './crypto.js';
import * as dashboard from './pages/dashboard.js';
import * as didPage from './pages/did.js';
import * as oidc4vciPage from './pages/oidc4vci.js';
import * as oidc4vpPage from './pages/oidc4vp.js';

const pages = {
    dashboard: { module: dashboard, el: 'page-dashboard' },
    did: { module: didPage, el: 'page-did' },
    oidc4vci: { module: oidc4vciPage, el: 'page-oidc4vci' },
    oidc4vp: { module: oidc4vpPage, el: 'page-oidc4vp' },
};

let currentPage = 'dashboard';
let initializedPages = new Set();

function navigate(page) {
    if (!pages[page]) return;

    // Hide all pages
    Object.values(pages).forEach(p => {
        document.getElementById(p.el).style.display = 'none';
    });

    // Show selected page
    document.getElementById(pages[page].el).style.display = '';

    // Update nav
    document.querySelectorAll('.nav-item').forEach(item => {
        item.classList.toggle('active', item.dataset.page === page);
    });

    // Init page if not already done
    if (!initializedPages.has(page)) {
        initializedPages.add(page);
        const result = pages[page].module.init();
        if (result && typeof result.then === 'function') result.catch(console.error);
    } else if (page === 'dashboard') {
        // Refresh dashboard wallet status on return
        dashboard.updateWalletStatus();
    }

    currentPage = page;

    // Update URL hash
    window.location.hash = page === 'dashboard' ? '' : page;
}

// ── Event listeners ──
document.querySelectorAll('.nav-item').forEach(item => {
    item.addEventListener('click', () => navigate(item.dataset.page));
});

// Wallet status updates
window.addEventListener('wallet-changed', () => {
    if (initializedPages.has('dashboard')) {
        dashboard.updateWalletStatus();
    }
});

// Hash-based routing
function routeFromHash() {
    const hash = window.location.hash.replace('#', '');
    if (hash && pages[hash]) {
        navigate(hash);
    } else {
        navigate('dashboard');
    }
}

// ── Boot ──
document.addEventListener('DOMContentLoaded', () => {
    // Restore wallet from session
    restoreWallet();

    // Route based on hash or default to dashboard
    routeFromHash();
});

window.addEventListener('hashchange', routeFromHash);
