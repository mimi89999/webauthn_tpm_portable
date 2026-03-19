/**
 * Page injection script - Overrides navigator.credentials
 * 
 * This script runs in the page context and intercepts WebAuthn calls.
 */

(function() {
    'use strict';
    
    // Store original methods
    const originalCreate = navigator.credentials.create.bind(navigator.credentials);
    const originalGet = navigator.credentials.get.bind(navigator.credentials);
    
    // Pending requests
    const pendingRequests = new Map();
    let requestId = 0;
    
    // Listen for responses from content script
    window.addEventListener('message', (event) => {
        if (event.source !== window) return;
        
        if (event.data.type === 'WEBAUTHN_TPM_CREATE_RESPONSE' ||
            event.data.type === 'WEBAUTHN_TPM_GET_RESPONSE') {
            
            const pending = pendingRequests.get(event.data.id);
            if (pending) {
                pendingRequests.delete(event.data.id);
                
                if (event.data.response.success) {
                    pending.resolve(reconstructCredential(event.data.response.result));
                } else {
                    pending.reject(new DOMException(event.data.response.error, 'NotAllowedError'));
                }
            }
        }
    });
    
    // Reconstruct credential object from serialized response
    function reconstructCredential(data) {
        // Get client extension results from data
        const extensionResults = data.getClientExtensionResults || {};
        
        // Convert ArrayBuffer-like objects back to ArrayBuffers
        const result = {
            id: data.id,
            rawId: data.rawId instanceof ArrayBuffer ? data.rawId : new Uint8Array(Object.values(data.rawId)).buffer,
            type: data.type,
            response: {},
            authenticatorAttachment: data.authenticatorAttachment,
            getClientExtensionResults: () => extensionResults
        };
        
        if (data.response.attestationObject) {
            // Registration response
            result.response = {
                clientDataJSON: toArrayBuffer(data.response.clientDataJSON),
                attestationObject: toArrayBuffer(data.response.attestationObject),
                getTransports: () => ['internal'],
                getPublicKey: () => null,
                getPublicKeyAlgorithm: () => -7,
                getAuthenticatorData: () => null
            };
        } else {
            // Authentication response
            result.response = {
                clientDataJSON: toArrayBuffer(data.response.clientDataJSON),
                authenticatorData: toArrayBuffer(data.response.authenticatorData),
                signature: toArrayBuffer(data.response.signature),
                userHandle: data.response.userHandle ? toArrayBuffer(data.response.userHandle) : null
            };
        }
        
        return result;
    }
    
    function toArrayBuffer(obj) {
        if (obj instanceof ArrayBuffer) return obj;
        if (obj && typeof obj === 'object') {
            return new Uint8Array(Object.values(obj)).buffer;
        }
        return obj;
    }
    
    // Serialize options for message passing
    function serializeOptions(options) {
        const result = JSON.parse(JSON.stringify(options, (key, value) => {
            if (value instanceof ArrayBuffer) {
                return { __arrayBuffer: true, data: Array.from(new Uint8Array(value)) };
            }
            if (value instanceof Uint8Array) {
                return { __uint8array: true, data: Array.from(value) };
            }
            return value;
        }));
        
        // Restore typed arrays in the serialized copy
        function restore(obj) {
            if (!obj || typeof obj !== 'object') return obj;
            if (obj.__arrayBuffer) return new Uint8Array(obj.data).buffer;
            if (obj.__uint8array) return new Uint8Array(obj.data);
            for (const key in obj) {
                obj[key] = restore(obj[key]);
            }
            return obj;
        }
        
        return restore(result);
    }
    
    // Override navigator.credentials.create
    navigator.credentials.create = async function(options) {
        // Only intercept publicKey credentials
        if (!options || !options.publicKey) {
            return originalCreate(options);
        }
        
        console.log('[WebAuthn TPM] Intercepting credentials.create');
        
        return new Promise((resolve, reject) => {
            const id = ++requestId;
            pendingRequests.set(id, { resolve, reject });
            
            window.postMessage({
                type: 'WEBAUTHN_TPM_CREATE',
                id: id,
                options: serializeOptions(options)
            }, '*');
            
            // Timeout after 60 seconds
            setTimeout(() => {
                if (pendingRequests.has(id)) {
                    pendingRequests.delete(id);
                    reject(new DOMException('Request timeout', 'NotAllowedError'));
                }
            }, 60000);
        });
    };
    
    // Override navigator.credentials.get
    navigator.credentials.get = async function(options) {
        // Only intercept publicKey credentials
        if (!options || !options.publicKey) {
            return originalGet(options);
        }
        
        console.log('[WebAuthn TPM] Intercepting credentials.get');
        
        return new Promise((resolve, reject) => {
            const id = ++requestId;
            pendingRequests.set(id, { resolve, reject });
            
            window.postMessage({
                type: 'WEBAUTHN_TPM_GET',
                id: id,
                options: serializeOptions(options)
            }, '*');
            
            setTimeout(() => {
                if (pendingRequests.has(id)) {
                    pendingRequests.delete(id);
                    reject(new DOMException('Request timeout', 'NotAllowedError'));
                }
            }, 60000);
        });
    };
    
    console.log('[WebAuthn TPM] Portable credentials active');
})();
