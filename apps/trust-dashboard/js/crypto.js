// ───────────────────────── Ed25519 Crypto Module ─────────────────────────
// Client-side key generation, signing, and JWT construction using @noble/ed25519

import * as ed from '@noble/ed25519';

// Use SHA-512 for ed25519 (required by the library)
import { sha512 } from '@noble/hashes/sha2.js';
ed.etc.sha512Sync = (...m) => sha512(ed.etc.concatBytes(...m));

/** Current in-memory wallet state */
let walletState = null;

/** Base64url encode a Uint8Array */
function base64url(bytes) {
    const b64 = btoa(String.fromCharCode(...bytes));
    return b64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/** Base64url decode to Uint8Array */
function base64urlDecode(str) {
    let b64 = str.replace(/-/g, '+').replace(/_/g, '/');
    while (b64.length % 4 !== 0) b64 += '=';
    const raw = atob(b64);
    return new Uint8Array([...raw].map(c => c.charCodeAt(0)));
}

/** Standard base64 encode */
function base64encode(bytes) {
    return btoa(String.fromCharCode(...bytes));
}

/**
 * Generate a new Ed25519 keypair.
 * Returns { privateKey, publicKey, publicKeyMultibase, did, verificationMethodId }
 */
export function generateKeyPair(didPrefix = 'did:dtg:dev') {
    const privateKey = ed.utils.randomPrivateKey();
    const publicKey = ed.getPublicKey(privateKey);
    const publicKeyMultibase = `base64:${base64encode(publicKey)}`;

    const id = `user-${Date.now().toString(36)}`;
    const did = `${didPrefix}:${id}`;
    const verificationMethodId = `${did}#key-1`;

    walletState = {
        privateKey,
        publicKey,
        publicKeyMultibase,
        did,
        verificationMethodId,
        createdAt: new Date().toISOString(),
    };

    // Persist to sessionStorage for page refreshes
    try {
        sessionStorage.setItem('dtg_wallet', JSON.stringify({
            privateKeyHex: bytesToHex(privateKey),
            publicKeyHex: bytesToHex(publicKey),
            publicKeyMultibase,
            did,
            verificationMethodId,
            createdAt: walletState.createdAt,
        }));
    } catch (e) { /* storage may be unavailable */ }

    window.dispatchEvent(new CustomEvent('wallet-changed', { detail: walletState }));
    return { ...walletState };
}

/**
 * Restore wallet from sessionStorage if available.
 */
export function restoreWallet() {
    try {
        const raw = sessionStorage.getItem('dtg_wallet');
        if (!raw) return null;
        const data = JSON.parse(raw);
        walletState = {
            privateKey: hexToBytes(data.privateKeyHex),
            publicKey: hexToBytes(data.publicKeyHex),
            publicKeyMultibase: data.publicKeyMultibase,
            did: data.did,
            verificationMethodId: data.verificationMethodId,
            createdAt: data.createdAt,
        };
        window.dispatchEvent(new CustomEvent('wallet-changed', { detail: walletState }));
        return { ...walletState };
    } catch (e) {
        return null;
    }
}

/** Get current wallet state (or null). */
export function getWallet() {
    return walletState ? { ...walletState } : null;
}

/** Clear wallet state. */
export function clearWallet() {
    walletState = null;
    try { sessionStorage.removeItem('dtg_wallet'); } catch (e) { }
    window.dispatchEvent(new CustomEvent('wallet-changed', { detail: null }));
}

/**
 * Sign a UTF-8 message and return base64 encoded signature.
 */
export function signMessage(message) {
    if (!walletState) throw new Error('No wallet key loaded');
    const msgBytes = new TextEncoder().encode(message);
    const sig = ed.sign(msgBytes, walletState.privateKey);
    return base64encode(sig);
}

/**
 * Sign and produce a compact JWT (header.payload.signature).
 * @param {object} opts - { kid, typ, claims }
 */
export function signJwt({ kid, typ = 'JWT', claims }) {
    if (!walletState) throw new Error('No wallet key loaded');

    const header = { alg: 'EdDSA', typ, kid };
    const headerB64 = base64url(new TextEncoder().encode(JSON.stringify(header)));
    const payloadB64 = base64url(new TextEncoder().encode(JSON.stringify(claims)));
    const signingInput = `${headerB64}.${payloadB64}`;
    const sigBytes = ed.sign(new TextEncoder().encode(signingInput), walletState.privateKey);
    const sigB64 = base64url(sigBytes);

    return `${headerB64}.${payloadB64}.${sigB64}`;
}

/**
 * Decode a compact JWT into { header, payload, signature }.
 */
export function decodeJwt(jwt) {
    const parts = jwt.split('.');
    if (parts.length !== 3) throw new Error('Invalid JWT format');
    return {
        header: JSON.parse(new TextDecoder().decode(base64urlDecode(parts[0]))),
        payload: JSON.parse(new TextDecoder().decode(base64urlDecode(parts[1]))),
        signatureB64: parts[2],
        raw: jwt,
    };
}

// ── Hex helpers ──
function bytesToHex(bytes) {
    return Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
}
function hexToBytes(hex) {
    const bytes = new Uint8Array(hex.length / 2);
    for (let i = 0; i < bytes.length; i++) {
        bytes[i] = parseInt(hex.substr(i * 2, 2), 16);
    }
    return bytes;
}
