/**
 * WebAuthn TPM Portable Credentials - Browser Extension
 * 
 * Intercepts WebAuthn API calls and routes them through the native TPM backend.
 * Supports both non-discoverable and discoverable (resident key) credentials.
 */

const NATIVE_APP = "webauthn_tpm_portable";

// Non-discoverable credential magic prefix (backend credentials)
const MAGIC_NON_DISCOVERABLE = 'WATP';
const CREDENTIAL_VERSION = 0x01;

// Discoverable handles are fully random - looked up in storage

// Native messaging port
let port = null;
let pendingRequests = new Map();
let requestId = 0;

// =============================================================================
// Discoverable Credentials Storage
// =============================================================================

/**
 * Get all stored discoverable credentials
 */
async function getStoredCredentials() {
    const result = await browser.storage.local.get('discoverable_credentials');
    return result.discoverable_credentials || {};
}

/**
 * Save a discoverable credential mapping
 */
async function saveDiscoverableCredential(handleHex, data) {
    const credentials = await getStoredCredentials();
    credentials[handleHex] = {
        backendCredentialId: data.backendCredentialId,
        rpId: data.rpId,
        rpName: data.rpName || '',
        userId: data.userId,
        userName: data.userName || '',
        userDisplayName: data.userDisplayName || '',
        createdAt: Date.now()
    };
    await browser.storage.local.set({ discoverable_credentials: credentials });
}

/**
 * Get discoverable credentials for a specific RP
 */
async function getCredentialsForRP(rpId) {
    const credentials = await getStoredCredentials();
    const matches = [];
    
    for (const [handleHex, data] of Object.entries(credentials)) {
        if (data.rpId === rpId) {
            matches.push({
                handleHex,
                ...data
            });
        }
    }
    
    // Sort by creation time, newest first
    matches.sort((a, b) => b.createdAt - a.createdAt);
    return matches;
}

/**
 * Look up a discoverable credential by handle
 */
async function lookupDiscoverableCredential(handleHex) {
    const credentials = await getStoredCredentials();
    return credentials[handleHex] || null;
}

/**
 * Delete a discoverable credential
 */
async function deleteDiscoverableCredential(handleHex) {
    const credentials = await getStoredCredentials();
    delete credentials[handleHex];
    await browser.storage.local.set({ discoverable_credentials: credentials });
}

/**
 * Generate a new discoverable credential handle (fully random)
 */
function generateDiscoverableHandle() {
    const handle = new Uint8Array(32);
    crypto.getRandomValues(handle);
    return handle;
}

// =============================================================================
// Credential Type Detection
// =============================================================================

/**
 * Check if credential is a non-discoverable credential from our backend
 */
function isBackendCredential(credentialId) {
    if (credentialId.length < 5) return false;
    const magic = String.fromCharCode(...credentialId.slice(0, 4));
    return magic === MAGIC_NON_DISCOVERABLE && credentialId[4] === CREDENTIAL_VERSION;
}

// =============================================================================
// Native Messaging
// =============================================================================

/**
 * Connect to native backend
 */
function connectNative() {
    if (port) return;
    
    try {
        port = browser.runtime.connectNative(NATIVE_APP);
        
        port.onMessage.addListener((msg) => {
            console.log("Native response:", msg);
            
            // Find and resolve pending request
            for (const [id, resolver] of pendingRequests) {
                resolver.resolve(msg);
                pendingRequests.delete(id);
                break;
            }
        });
        
        port.onDisconnect.addListener(() => {
            console.log("Native disconnected:", browser.runtime.lastError?.message);
            port = null;
            
            // Reject all pending requests
            for (const [id, resolver] of pendingRequests) {
                resolver.reject(new Error("Native backend disconnected"));
            }
            pendingRequests.clear();
        });
        
    } catch (e) {
        console.error("Failed to connect to native backend:", e);
        throw e;
    }
}

/**
 * Send message to native backend
 */
async function sendNative(message) {
    connectNative();
    
    return new Promise((resolve, reject) => {
        const id = ++requestId;
        pendingRequests.set(id, { resolve, reject });
        
        try {
            port.postMessage(message);
        } catch (e) {
            pendingRequests.delete(id);
            reject(e);
        }
        
        // Timeout after 30 seconds
        setTimeout(() => {
            if (pendingRequests.has(id)) {
                pendingRequests.delete(id);
                reject(new Error("Request timeout"));
            }
        }, 30000);
    });
}

/**
 * Check if TPM is provisioned
 */
async function checkProvisioned() {
    const result = await sendNative({ action: "check_status" });
    return result.success && result.provisioned;
}

/**
 * Get full status
 */
async function getStatus() {
    return await sendNative({ action: "check_status" });
}

/**
 * Provision TPM with seed
 */
async function provisionSeed(seedHex) {
    return await sendNative({ action: "provision_seed", seed: seedHex });
}

/**
 * Clear TPM provisioning
 */
async function clearProvisioning() {
    return await sendNative({ action: "clear_provisioning" });
}

/**
 * Create WebAuthn credential via backend
 */
async function createCredential(rpId, userId, challenge) {
    // Check provisioned
    if (!await checkProvisioned()) {
        throw new Error("TPM not provisioned. Use the CLI to provision first.");
    }
    
    const result = await sendNative({
        action: "create_credential",
        rp_id: rpId,
        user_id: userId
    });
    
    if (!result.success) {
        throw new Error(result.error);
    }
    
    return {
        credentialId: hexToBytes(result.credential_id),
        publicKey: hexToBytes(result.public_key),
        portable: result.portable
    };
}

/**
 * Sign assertion using backend credential ID
 */
async function signAssertion(credentialId, rpId, challenge) {
    const result = await sendNative({
        action: "sign_challenge",
        credential_id: bytesToHex(credentialId),
        rp_id: rpId,
        challenge: bytesToHex(challenge)
    });
    
    if (!result.success) {
        throw new Error(result.error);
    }
    
    return hexToBytes(result.signature);
}

// =============================================================================
// Utility Functions
// =============================================================================

function hexToBytes(hex) {
    const bytes = new Uint8Array(hex.length / 2);
    for (let i = 0; i < hex.length; i += 2) {
        bytes[i / 2] = parseInt(hex.substr(i, 2), 16);
    }
    return bytes;
}

function bytesToHex(bytes) {
    return Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
}

function base64UrlToBytes(b64) {
    const base64 = b64.replace(/-/g, '+').replace(/_/g, '/');
    const pad = base64.length % 4;
    const padded = pad ? base64 + '='.repeat(4 - pad) : base64;
    const binary = atob(padded);
    return Uint8Array.from(binary, c => c.charCodeAt(0));
}

function bytesToBase64Url(bytes) {
    const binary = String.fromCharCode(...bytes);
    return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

// =============================================================================
// WebAuthn Response Building
// =============================================================================

/**
 * Build authenticator data
 */
function buildAuthenticatorData(rpIdHash, flags, signCount, attestedCredData = null) {
    const parts = [rpIdHash, new Uint8Array([flags])];
    
    // Sign count (4 bytes big-endian)
    const countBuf = new ArrayBuffer(4);
    new DataView(countBuf).setUint32(0, signCount, false);
    parts.push(new Uint8Array(countBuf));
    
    if (attestedCredData) {
        parts.push(attestedCredData);
    }
    
    // Concatenate
    const total = parts.reduce((sum, p) => sum + p.length, 0);
    const result = new Uint8Array(total);
    let offset = 0;
    for (const part of parts) {
        result.set(part, offset);
        offset += part.length;
    }
    return result;
}

/**
 * Build attested credential data
 */
function buildAttestedCredentialData(aaguid, credentialId, publicKey) {
    // AAGUID (16 bytes) + credId length (2 bytes) + credId + COSE public key
    const credIdLen = new Uint8Array(2);
    new DataView(credIdLen.buffer).setUint16(0, credentialId.length, false);
    
    // Build COSE key (EC2, P-256)
    const x = publicKey.slice(1, 33);
    const y = publicKey.slice(33, 65);
    
    // CBOR encode: {1: 2, 3: -7, -1: 1, -2: x, -3: y}
    const coseKey = new Uint8Array([
        0xa5,                   // map(5)
        0x01, 0x02,             // 1: 2 (kty: EC2)
        0x03, 0x26,             // 3: -7 (alg: ES256)
        0x20, 0x01,             // -1: 1 (crv: P-256)
        0x21, 0x58, 0x20, ...x, // -2: x coordinate
        0x22, 0x58, 0x20, ...y  // -3: y coordinate
    ]);
    
    const total = 16 + 2 + credentialId.length + coseKey.length;
    const result = new Uint8Array(total);
    result.set(aaguid, 0);
    result.set(credIdLen, 16);
    result.set(credentialId, 18);
    result.set(coseKey, 18 + credentialId.length);
    
    return result;
}

/**
 * Build packed attestation object
 */
function buildPackedAttestationObject(authData, signature) {
    // Minimal CBOR encoding
    const fmt = new TextEncoder().encode("packed");
    
    // Calculate sizes
    const authDataLen = authData.length;
    const sigLen = signature.length;
    
    // Build CBOR map
    const parts = [];
    
    // Map header
    parts.push(0xa3); // map(3)
    
    // "fmt": "packed"
    parts.push(0x63); // text(3)
    parts.push(...new TextEncoder().encode("fmt"));
    parts.push(0x66); // text(6)
    parts.push(...new TextEncoder().encode("packed"));
    
    // "authData": bytes
    parts.push(0x68); // text(8)
    parts.push(...new TextEncoder().encode("authData"));
    if (authDataLen < 24) {
        parts.push(0x40 + authDataLen);
    } else if (authDataLen < 256) {
        parts.push(0x58, authDataLen);
    } else {
        parts.push(0x59, authDataLen >> 8, authDataLen & 0xff);
    }
    parts.push(...authData);
    
    // "attStmt": {"alg": -7, "sig": ...}
    parts.push(0x67); // text(7)
    parts.push(...new TextEncoder().encode("attStmt"));
    parts.push(0xa2); // map(2)
    
    // "alg": -7
    parts.push(0x63); // text(3)
    parts.push(...new TextEncoder().encode("alg"));
    parts.push(0x26); // -7
    
    // "sig": bytes
    parts.push(0x63); // text(3)
    parts.push(...new TextEncoder().encode("sig"));
    if (sigLen < 24) {
        parts.push(0x40 + sigLen);
    } else if (sigLen < 256) {
        parts.push(0x58, sigLen);
    } else {
        parts.push(0x59, sigLen >> 8, sigLen & 0xff);
    }
    parts.push(...signature);
    
    return new Uint8Array(parts);
}

// =============================================================================
// WebAuthn Create Handler
// =============================================================================

/**
 * Check if credential should be discoverable based on options
 */
function shouldBeDiscoverable(publicKey) {
    const residentKey = publicKey.authenticatorSelection?.residentKey;
    const requireResidentKey = publicKey.authenticatorSelection?.requireResidentKey;
    
    // residentKey takes precedence over requireResidentKey
    if (residentKey === 'required' || residentKey === 'preferred') {
        return true;
    }
    
    // Legacy: requireResidentKey (deprecated but still supported)
    if (requireResidentKey === true) {
        return true;
    }
    
    return false;
}

/**
 * Handle navigator.credentials.create() interception
 */
async function handleCreate(options, origin) {
    const publicKey = options.publicKey;
    if (!publicKey) {
        throw new Error("publicKey options required");
    }
    
    const rpId = publicKey.rp?.id || new URL(origin).hostname;
    const rpName = publicKey.rp?.name || "";
    const userId = publicKey.user?.id ? bytesToHex(new Uint8Array(publicKey.user.id)) : "";
    const userName = publicKey.user?.name || "";
    const userDisplayName = publicKey.user?.displayName || "";
    const challenge = new Uint8Array(publicKey.challenge);

    if (psl.get(rpId) !== psl.get(new URL(origin).hostname)) {
        throw new Error("RP ID must match origin");
    }
    
    // Create credential via TPM backend
    const { credentialId: backendCredentialId, publicKey: pubKey, portable } = await createCredential(rpId, userId, challenge);
    
    // Determine if this should be a discoverable credential
    const isDiscoverable = shouldBeDiscoverable(publicKey);
    
    let credentialIdToReturn;
    
    if (isDiscoverable) {
        // Generate a new handle and store the mapping
        const handle = generateDiscoverableHandle();
        const handleHex = bytesToHex(handle);
        
        await saveDiscoverableCredential(handleHex, {
            backendCredentialId: bytesToHex(backendCredentialId),
            rpId: rpId,
            rpName: rpName,
            userId: userId,
            userName: userName,
            userDisplayName: userDisplayName
        });
        
        credentialIdToReturn = handle;
        console.log(`Created discoverable credential (portable: ${portable}), handle: ${handleHex.slice(0, 20)}...`);
    } else {
        // Non-discoverable: return the backend credential ID directly
        credentialIdToReturn = backendCredentialId;
        console.log(`Created non-discoverable credential (portable: ${portable})`);
    }
    
    // Build response
    const rpIdHash = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(rpId)));
    
    // AAGUID for our authenticator (custom UUID)
    const aaguid = new Uint8Array([
        0x57, 0x65, 0x62, 0x41, 0x75, 0x74, 0x68, 0x6e,
        0x54, 0x50, 0x4d, 0x50, 0x6f, 0x72, 0x74, 0x21
    ]); // "WebAuthnTPMPort!"
    
    const attestedCredData = buildAttestedCredentialData(aaguid, credentialIdToReturn, pubKey);
    
    // Flags: UP (0x01) | AT (0x40) = 0x41
    const authData = buildAuthenticatorData(rpIdHash, 0x41, 0, attestedCredData); // UP+AT flags, signCount=0 (not tracked)
    
    // Client data
    const clientData = JSON.stringify({
        type: "webauthn.create",
        challenge: bytesToBase64Url(challenge),
        origin: origin,
        crossOrigin: false
    });
    const clientDataJSON = new TextEncoder().encode(clientData);
    
    // For self-attestation, sign authData || SHA-256(clientDataJSON)
    // Note: We sign using the BACKEND credential ID (for verification)
    const clientDataHash = new Uint8Array(await crypto.subtle.digest('SHA-256', clientDataJSON));
    const signedData = new Uint8Array(authData.length + clientDataHash.length);
    signedData.set(authData);
    signedData.set(clientDataHash, authData.length);
    
    const signature = await signAssertion(backendCredentialId, rpId, signedData);
    
    // Build attestation object (packed self-attestation)
    const attObj = buildPackedAttestationObject(authData, signature);
    
    return {
        id: bytesToBase64Url(credentialIdToReturn),
        rawId: credentialIdToReturn.buffer,
        type: "public-key",
        response: {
            clientDataJSON: clientDataJSON.buffer,
            attestationObject: attObj.buffer
        },
        authenticatorAttachment: "platform",
        getClientExtensionResults: {
            credProps: {
                rk: isDiscoverable
            }
        }
    };
}

// =============================================================================
// WebAuthn Get Handler
// =============================================================================

/**
 * Resolve credential ID to backend credential ID
 * Returns { backendCredentialId, handleToReturn, userHandle } or null if not our credential
 */
async function resolveCredential(credentialId, rpId) {
    // First check if it's a non-discoverable backend credential
    if (isBackendCredential(credentialId)) {
        return {
            backendCredentialId: credentialId,
            handleToReturn: credentialId,
            userHandle: null
        };
    }
    
    // Otherwise, try to look it up as a discoverable handle
    const handleHex = bytesToHex(credentialId);
    const stored = await lookupDiscoverableCredential(handleHex);
    
    if (stored) {
        if (stored.rpId !== rpId) {
            return null; // RP mismatch
        }
        
        return {
            backendCredentialId: hexToBytes(stored.backendCredentialId),
            handleToReturn: credentialId,
            userHandle: stored.userId ? hexToBytes(stored.userId) : null
        };
    }
    
    // Not our credential
    return null;
}

/**
 * Handle navigator.credentials.get() interception
 */
async function handleGet(options, origin) {
    const publicKey = options.publicKey;
    if (!publicKey) {
        throw new Error("publicKey options required");
    }
    
    const rpId = publicKey.rpId || new URL(origin).hostname;
    const challenge = new Uint8Array(publicKey.challenge);
    const allowCredentials = publicKey.allowCredentials || [];

    if (psl.get(rpId) !== psl.get(new URL(origin).hostname)) {
        throw new Error("RP ID must match origin");
    }
    
    let credentialsToTry = [];
    
    if (allowCredentials.length === 0) {
        // Discoverable credential flow - look up by RP ID
        console.log(`[WebAuthn TPM] Discoverable flow for ${rpId}`);
        
        const storedCredentials = await getCredentialsForRP(rpId);
        
        if (storedCredentials.length === 0) {
            throw new Error("No discoverable credentials found for this site");
        }
        
        // For now, use all stored credentials (could implement UI picker later)
        for (const stored of storedCredentials) {
            credentialsToTry.push({
                id: hexToBytes(stored.handleHex),
                isDiscoverable: true,
                backendCredentialId: hexToBytes(stored.backendCredentialId),
                userHandle: stored.userId ? hexToBytes(stored.userId) : null,
                userName: stored.userName,
                userDisplayName: stored.userDisplayName
            });
        }
        
        console.log(`[WebAuthn TPM] Found ${credentialsToTry.length} discoverable credential(s)`);
    } else {
        // Filter allowCredentials to only our credentials
        for (const cred of allowCredentials) {
            const credId = new Uint8Array(cred.id);
            const resolved = await resolveCredential(credId, rpId);
            
            if (resolved) {
                credentialsToTry.push({
                    id: resolved.handleToReturn,
                    backendCredentialId: resolved.backendCredentialId,
                    userHandle: resolved.userHandle
                });
            }
        }
        
        if (credentialsToTry.length === 0) {
            throw new Error("No matching credentials found");
        }
    }
    
    // Build authenticator data (same for all attempts)
    const rpIdHash = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(rpId)));
    const authData = buildAuthenticatorData(rpIdHash, 0x01, 0); // UP flag, signCount=0 (not tracked)
    
    // Client data
    const clientData = JSON.stringify({
        type: "webauthn.get",
        challenge: bytesToBase64Url(challenge),
        origin: origin,
        crossOrigin: false
    });
    const clientDataJSON = new TextEncoder().encode(clientData);
    
    // Sign authData || SHA-256(clientDataJSON)
    const clientDataHash = new Uint8Array(await crypto.subtle.digest('SHA-256', clientDataJSON));
    const signedData = new Uint8Array(authData.length + clientDataHash.length);
    signedData.set(authData);
    signedData.set(clientDataHash, authData.length);
    
    // Try each credential until one succeeds
    let lastError = null;
    for (const cred of credentialsToTry) {
        try {
            // Sign using the BACKEND credential ID
            const signature = await signAssertion(cred.backendCredentialId, rpId, signedData);
            
            // Return the handle (not the backend credential ID) to the website
            return {
                id: bytesToBase64Url(cred.id),
                rawId: cred.id.buffer,
                type: "public-key",
                response: {
                    clientDataJSON: clientDataJSON.buffer,
                    authenticatorData: authData.buffer,
                    signature: signature.buffer,
                    userHandle: cred.userHandle ? cred.userHandle.buffer : null
                },
                authenticatorAttachment: "platform",
                getClientExtensionResults: {}
            };
        } catch (e) {
            console.log(`Credential ${bytesToHex(cred.id).slice(0, 20)}... failed: ${e.message}`);
            lastError = e;
            // Continue to next credential
        }
    }
    
    // All credentials failed
    throw lastError || new Error("No matching credentials found");
}

// =============================================================================
// Message Handling
// =============================================================================

browser.runtime.onMessage.addListener((request, sender, sendResponse) => {
    if (request.type === "webauthn_create") {
        handleCreate(request.options, sender.origin || sender.url)
            .then(result => sendResponse({ success: true, result }))
            .catch(error => sendResponse({ success: false, error: error.message }));
        return true; // async response
    }
    
    if (request.type === "webauthn_get") {
        handleGet(request.options, sender.origin || sender.url)
            .then(result => sendResponse({ success: true, result }))
            .catch(error => sendResponse({ success: false, error: error.message }));
        return true;
    }
    
    if (request.type === "check_provisioned") {
        checkProvisioned()
            .then(provisioned => sendResponse({ success: true, provisioned }))
            .catch(error => sendResponse({ success: false, error: error.message }));
        return true;
    }
    
    // Popup handlers
    if (request.type === "check_status") {
        getStatus()
            .then(result => sendResponse(result))
            .catch(error => sendResponse({ success: false, error: error.message }));
        return true;
    }
    
    if (request.type === "provision_seed") {
        provisionSeed(request.seed)
            .then(result => sendResponse(result))
            .catch(error => sendResponse({ success: false, error: error.message }));
        return true;
    }
    
    if (request.type === "clear_provisioning") {
        clearProvisioning()
            .then(result => sendResponse(result))
            .catch(error => sendResponse({ success: false, error: error.message }));
        return true;
    }
    
    // Discoverable credentials management
    if (request.type === "list_discoverable_credentials") {
        getStoredCredentials()
            .then(credentials => sendResponse({ success: true, credentials }))
            .catch(error => sendResponse({ success: false, error: error.message }));
        return true;
    }
    
    if (request.type === "delete_discoverable_credential") {
        deleteDiscoverableCredential(request.handleHex)
            .then(() => sendResponse({ success: true }))
            .catch(error => sendResponse({ success: false, error: error.message }));
        return true;
    }
});

console.log("WebAuthn TPM Portable - Background script loaded");
