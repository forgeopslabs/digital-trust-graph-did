// ───────────────────────── Substrate Wallet & Extrinsic Signing ─────────────────────────
// Sr25519 keypair management and signed extrinsic assembly for chain-mode DID operations.
// Replicates the byte layout from did-chain-client's build_signed_extrinsic_hex_from_tx_intent.

import { Keyring } from '@polkadot/keyring';
import { hexToU8a, u8aToHex, compactToU8a } from '@polkadot/util';
import { cryptoWaitReady, mnemonicGenerate, sr25519Sign, sr25519PairFromSeed, mnemonicToMiniSecret } from '@polkadot/util-crypto';

const STORAGE_PREFIX = 'dtg_substrate_';

/** Ensure WASM crypto is initialized */
let _ready = null;
export function ensureReady() {
    if (!_ready) _ready = cryptoWaitReady();
    return _ready;
}

/**
 * Generate a new Sr25519 keypair or restore from mnemonic.
 * Returns { mnemonic, address, publicKeyHex, keypair }
 */
export async function generateKeypair(mnemonic) {
    await ensureReady();
    const phrase = mnemonic || mnemonicGenerate(12);
    const keyring = new Keyring({ type: 'sr25519', ss58Format: 42 });
    const pair = keyring.addFromMnemonic(phrase);
    const wallet = {
        mnemonic: phrase,
        address: pair.address,
        publicKeyHex: u8aToHex(pair.publicKey),
        keypair: pair,
    };
    // Persist
    sessionStorage.setItem(`${STORAGE_PREFIX}mnemonic`, phrase);
    sessionStorage.setItem(`${STORAGE_PREFIX}address`, wallet.address);
    sessionStorage.setItem(`${STORAGE_PREFIX}publicKeyHex`, wallet.publicKeyHex);
    return wallet;
}

/**
 * Restore keypair from session storage.
 * Returns the wallet object or null if not found.
 */
export async function restoreKeypair() {
    const phrase = sessionStorage.getItem(`${STORAGE_PREFIX}mnemonic`);
    if (!phrase) return null;
    return generateKeypair(phrase);
}

/** Get substrate wallet info (address, publicKeyHex) without keypair */
export function getSubstrateWalletInfo() {
    const address = sessionStorage.getItem(`${STORAGE_PREFIX}address`);
    const publicKeyHex = sessionStorage.getItem(`${STORAGE_PREFIX}publicKeyHex`);
    if (!address) return null;
    return { address, publicKeyHex };
}

/** Clear substrate wallet from session storage */
export function clearSubstrateWallet() {
    sessionStorage.removeItem(`${STORAGE_PREFIX}mnemonic`);
    sessionStorage.removeItem(`${STORAGE_PREFIX}address`);
    sessionStorage.removeItem(`${STORAGE_PREFIX}publicKeyHex`);
}

/**
 * Build a signed extrinsic from a TxIntent, replicating the Rust implementation.
 *
 * Byte layout:
 *   compact(length) || 0x84 || 0x00 || signer_pub[32] || 0x01 || signature[64]
 *   || 0x00 (immortal era) || compact(nonce) || compact(0 tip) || call_data
 *
 * @param {object} intent - TxIntent from the resolver (signerPayloadHex, callDataHex, nonce, signerAccount)
 * @param {object} keypair - Polkadot Keyring pair (Sr25519)
 * @returns {string} hex-encoded signed extrinsic (0x-prefixed)
 */
export function buildSignedExtrinsic(intent, keypair) {
    const signerPayload = hexToU8a(intent.signerPayloadHex || intent.signer_payload_hex);
    const callData = hexToU8a(intent.callDataHex || intent.call_data_hex);
    const nonce = intent.nonce;

    // Sign the signer payload with Sr25519
    const signature = keypair.sign(signerPayload);

    // Assemble the signed extrinsic body
    const parts = [];

    // Version byte: 0x84 = signed extrinsic (bit 7 set) + version 4
    parts.push(new Uint8Array([0x84]));

    // MultiAddress::Id prefix (0x00) + 32-byte public key
    parts.push(new Uint8Array([0x00]));
    parts.push(keypair.publicKey);

    // MultiSignature::Sr25519 prefix (0x01) + 64-byte signature
    parts.push(new Uint8Array([0x01]));
    parts.push(signature);

    // Immortal era (0x00)
    parts.push(new Uint8Array([0x00]));

    // Compact-encoded nonce
    parts.push(compactToU8a(nonce));

    // Compact-encoded tip (always 0)
    parts.push(compactToU8a(0));

    // Call data
    parts.push(callData);

    // Calculate total length and prepend compact length
    const body = concatU8a(parts);
    const lengthPrefix = compactToU8a(body.length);
    const extrinsic = concatU8a([lengthPrefix, body]);

    return u8aToHex(extrinsic);
}

/**
 * Submit a signed extrinsic to the chain via JSON-RPC over WebSocket.
 * @param {string} extrinsicHex - 0x-prefixed hex string
 * @param {string} wsUrl - WebSocket URL (default: /ws for Vite proxy)
 * @returns {Promise<string>} extrinsic hash
 */
export function submitExtrinsic(extrinsicHex, wsUrl = '/ws') {
    return new Promise((resolve, reject) => {
        const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
        const fullUrl = wsUrl.startsWith('ws') ? wsUrl : `${protocol}//${window.location.host}${wsUrl}`;
        const ws = new WebSocket(fullUrl);
        const id = Date.now();
        let settled = false;

        const timeout = setTimeout(() => {
            if (!settled) {
                settled = true;
                ws.close();
                reject(new Error('WebSocket extrinsic submission timed out after 30s'));
            }
        }, 30_000);

        ws.onopen = () => {
            ws.send(JSON.stringify({
                jsonrpc: '2.0',
                id,
                method: 'author_submitExtrinsic',
                params: [extrinsicHex],
            }));
        };

        ws.onmessage = (event) => {
            if (settled) return;
            try {
                const response = JSON.parse(event.data);
                if (response.id !== id) return; // ignore subscription messages
                clearTimeout(timeout);
                settled = true;
                ws.close();
                if (response.error) {
                    reject(new Error(`RPC error: ${response.error.message || JSON.stringify(response.error)}`));
                } else {
                    resolve(response.result); // extrinsic hash
                }
            } catch (err) {
                // ignore parse errors from subscription frames
            }
        };

        ws.onerror = (err) => {
            if (!settled) {
                settled = true;
                clearTimeout(timeout);
                reject(new Error(`WebSocket error: ${err.message || 'connection failed'}`));
            }
        };
    });
}

/**
 * Poll tx-status until finalized or timeout.
 * @param {function} getTxStatusFn - API function (hash) => Promise<{ ok, body }>
 * @param {string} extrinsicHash
 * @param {number} maxAttempts
 * @param {number} intervalMs
 * @returns {Promise<object>} finalized status
 */
export async function pollTxStatus(getTxStatusFn, extrinsicHash, maxAttempts = 30, intervalMs = 2000) {
    for (let attempt = 0; attempt < maxAttempts; attempt++) {
        const result = await getTxStatusFn(extrinsicHash);
        if (result.ok && result.body) {
            const status = result.body;
            if (status.finalized || status.state === 'finalized' || status.state === 'in_block') {
                return status;
            }
        }
        await new Promise(r => setTimeout(r, intervalMs));
    }
    throw new Error('Transaction finalization timed out');
}

/** Helper: concatenate arrays of Uint8Arrays */
function concatU8a(arrays) {
    const flat = arrays instanceof Uint8Array ? [arrays] : arrays;
    const totalLen = flat.reduce((acc, arr) => acc + arr.length, 0);
    const result = new Uint8Array(totalLen);
    let offset = 0;
    for (const arr of flat) {
        result.set(arr, offset);
        offset += arr.length;
    }
    return result;
}
