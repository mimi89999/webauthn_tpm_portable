/**
 * Popup UI for WebAuthn TPM Portable
 */

const statusEl = document.getElementById('status');
const seedInput = document.getElementById('seedInput');
const provisionBtn = document.getElementById('provisionBtn');
const generateBtn = document.getElementById('generateBtn');
const seedOutput = document.getElementById('seedOutput');
const provisionMsg = document.getElementById('provisionMsg');
const clearBtn = document.getElementById('clearBtn');
const clearCredsBtn = document.getElementById('clearCredsBtn');
const clearMsg = document.getElementById('clearMsg');
const credList = document.getElementById('credList');
const credCount = document.getElementById('credCount');
const credMsg = document.getElementById('credMsg');

// Send message to background script
function sendMessage(msg) {
  return new Promise((resolve, reject) => {
    browser.runtime.sendMessage(msg, (response) => {
      if (browser.runtime.lastError) {
        reject(new Error(browser.runtime.lastError.message));
      } else {
        resolve(response);
      }
    });
  });
}

// Update status display
async function updateStatus() {
  statusEl.className = 'status loading';
  statusEl.textContent = 'Checking status...';
  
  try {
    const response = await sendMessage({ type: 'check_status' });
    
    if (response.success) {
      if (response.provisioned) {
        statusEl.className = 'status ok';
        statusEl.textContent = '✓ Provisioned' + (response.portable ? ' (portable)' : '');
      } else {
        statusEl.className = 'status';
        statusEl.textContent = '○ Not provisioned';
      }
    } else {
      statusEl.className = 'status error';
      statusEl.textContent = '✗ Error: ' + (response.error || 'Unknown');
    }
  } catch (e) {
    statusEl.className = 'status error';
    statusEl.textContent = '✗ Backend not connected';
  }
}

// Format date
function formatDate(timestamp) {
  const date = new Date(timestamp);
  return date.toLocaleDateString(undefined, { 
    month: 'short', 
    day: 'numeric',
    year: date.getFullYear() !== new Date().getFullYear() ? 'numeric' : undefined
  });
}

// Load and display discoverable credentials
async function loadCredentials() {
  try {
    const response = await sendMessage({ type: 'list_discoverable_credentials' });
    
    if (!response.success) {
      credList.innerHTML = '<div class="empty-state">Error loading credentials</div>';
      credCount.textContent = '0';
      return;
    }
    
    const credentials = response.credentials || {};
    const entries = Object.entries(credentials);
    
    credCount.textContent = entries.length.toString();
    
    if (entries.length === 0) {
      credList.innerHTML = '<div class="empty-state">No discoverable credentials stored</div>';
      return;
    }
    
    // Sort by creation date, newest first
    entries.sort((a, b) => (b[1].createdAt || 0) - (a[1].createdAt || 0));
    
    credList.innerHTML = entries.map(([handleHex, cred]) => {
      const displayName = cred.userDisplayName || cred.userName || 'Unknown user';
      const rpDisplay = cred.rpName || cred.rpId;
      const dateStr = cred.createdAt ? formatDate(cred.createdAt) : '';
      
      return `
        <div class="cred-item" data-handle="${handleHex}">
          <div class="cred-info">
            <div class="cred-rp" title="${cred.rpId}">${rpDisplay}</div>
            <div class="cred-user" title="${displayName}">${displayName}</div>
            ${dateStr ? `<div class="cred-date">${dateStr}</div>` : ''}
          </div>
          <div class="cred-actions">
            <button class="btn-danger btn-small delete-cred-btn" data-handle="${handleHex}">Delete</button>
          </div>
        </div>
      `;
    }).join('');
    
    // Add delete handlers
    document.querySelectorAll('.delete-cred-btn').forEach(btn => {
      btn.addEventListener('click', async (e) => {
        const handleHex = e.target.dataset.handle;
        const item = e.target.closest('.cred-item');
        const rpId = item.querySelector('.cred-rp').textContent;
        
        if (!confirm(`Delete passkey for ${rpId}?\n\nYou will no longer be able to sign in with this passkey.`)) {
          return;
        }
        
        try {
          const response = await sendMessage({ 
            type: 'delete_discoverable_credential', 
            handleHex 
          });
          
          if (response.success) {
            showMsg(credMsg, '✓ Passkey deleted', false);
            loadCredentials();
          } else {
            showMsg(credMsg, '✗ ' + (response.error || 'Failed'), true);
          }
        } catch (e) {
          showMsg(credMsg, '✗ ' + e.message, true);
        }
      });
    });
    
  } catch (e) {
    credList.innerHTML = '<div class="empty-state">Error loading credentials</div>';
    credCount.textContent = '0';
  }
}

// Show message
function showMsg(el, text, isError) {
  el.textContent = text;
  el.className = 'message show ' + (isError ? 'error' : 'success');
  setTimeout(() => { el.className = 'message'; }, 5000);
}

// Generate random seed
generateBtn.addEventListener('click', () => {
  const array = new Uint8Array(32);
  crypto.getRandomValues(array);
  const hex = Array.from(array).map(b => b.toString(16).padStart(2, '0')).join('');
  seedInput.value = hex;
  seedOutput.textContent = '⚠️ SAVE THIS SEED: ' + hex;
  seedOutput.className = 'seed-output show';
});

// Provision
provisionBtn.addEventListener('click', async () => {
  const seed = seedInput.value.trim();
  
  if (!seed || seed.length < 64) {
    showMsg(provisionMsg, 'Seed must be at least 64 hex characters', true);
    return;
  }
  
  if (!/^[0-9a-fA-F]+$/.test(seed)) {
    showMsg(provisionMsg, 'Seed must be valid hex', true);
    return;
  }
  
  provisionBtn.disabled = true;
  provisionBtn.textContent = 'Provisioning...';
  
  try {
    const response = await sendMessage({ type: 'provision_seed', seed: seed });
    
    if (response.success) {
      showMsg(provisionMsg, '✓ Provisioned successfully!', false);
      seedInput.value = '';
      seedOutput.className = 'seed-output';
      updateStatus();
    } else {
      showMsg(provisionMsg, '✗ ' + (response.error || 'Failed'), true);
    }
  } catch (e) {
    showMsg(provisionMsg, '✗ ' + e.message, true);
  } finally {
    provisionBtn.disabled = false;
    provisionBtn.textContent = 'Provision';
  }
});

// Clear TPM
clearBtn.addEventListener('click', async () => {
  if (!confirm('Clear TPM provisioning?\n\nExisting credentials will stop working on this device.')) {
    return;
  }
  
  clearBtn.disabled = true;
  clearBtn.textContent = 'Clearing...';
  
  try {
    const response = await sendMessage({ type: 'clear_provisioning' });
    
    if (response.success) {
      showMsg(clearMsg, '✓ TPM cleared', false);
      updateStatus();
    } else {
      showMsg(clearMsg, '✗ ' + (response.error || 'Failed'), true);
    }
  } catch (e) {
    showMsg(clearMsg, '✗ ' + e.message, true);
  } finally {
    clearBtn.disabled = false;
    clearBtn.textContent = 'Clear TPM';
  }
});

// Clear all stored passkeys
clearCredsBtn.addEventListener('click', async () => {
  const response = await sendMessage({ type: 'list_discoverable_credentials' });
  const count = Object.keys(response.credentials || {}).length;
  
  if (count === 0) {
    showMsg(clearMsg, 'No passkeys to clear', false);
    return;
  }
  
  if (!confirm(`Delete all ${count} stored passkey(s)?\n\nYou will no longer be able to sign in with these passkeys.`)) {
    return;
  }
  
  clearCredsBtn.disabled = true;
  clearCredsBtn.textContent = 'Clearing...';
  
  try {
    // Delete all credentials one by one
    const credentials = response.credentials || {};
    for (const handleHex of Object.keys(credentials)) {
      await sendMessage({ type: 'delete_discoverable_credential', handleHex });
    }
    
    showMsg(clearMsg, `✓ ${count} passkey(s) deleted`, false);
    loadCredentials();
  } catch (e) {
    showMsg(clearMsg, '✗ ' + e.message, true);
  } finally {
    clearCredsBtn.disabled = false;
    clearCredsBtn.textContent = 'Clear All Passkeys';
  }
});

// Initial load
updateStatus();
loadCredentials();
