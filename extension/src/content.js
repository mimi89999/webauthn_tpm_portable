/**
 * Content script - Intercepts WebAuthn API calls
 */

// Inject the page script that will override navigator.credentials
const script = document.createElement('script');
script.src = browser.runtime.getURL('inject.js');
script.onload = function() { this.remove(); };
(document.head || document.documentElement).appendChild(script);

// Relay messages between page and background
window.addEventListener('message', async (event) => {
    if (event.source !== window) return;
    if (!event.data || !event.data.type) return;
    
    if (event.data.type === 'WEBAUTHN_TPM_CREATE') {
        try {
            const response = await browser.runtime.sendMessage({
                type: 'webauthn_create',
                options: event.data.options
            });
            
            window.postMessage({
                type: 'WEBAUTHN_TPM_CREATE_RESPONSE',
                id: event.data.id,
                response
            }, '*');
        } catch (e) {
            window.postMessage({
                type: 'WEBAUTHN_TPM_CREATE_RESPONSE',
                id: event.data.id,
                response: { success: false, error: e.message }
            }, '*');
        }
    }
    
    if (event.data.type === 'WEBAUTHN_TPM_GET') {
        try {
            const response = await browser.runtime.sendMessage({
                type: 'webauthn_get',
                options: event.data.options
            });
            
            window.postMessage({
                type: 'WEBAUTHN_TPM_GET_RESPONSE',
                id: event.data.id,
                response
            }, '*');
        } catch (e) {
            window.postMessage({
                type: 'WEBAUTHN_TPM_GET_RESPONSE',
                id: event.data.id,
                response: { success: false, error: e.message }
            }, '*');
        }
    }
});
