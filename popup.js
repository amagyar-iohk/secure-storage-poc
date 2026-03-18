// --- UTILS ---
const toBase64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
const fromBase64 = (str) => Uint8Array.from(atob(str), c => c.charCodeAt(0));
const log = (msg) => document.getElementById('logs').textContent = msg;

// --- 1. WEBAUTHN PRF LOGIC (The Hard Part) ---
async function getHardwareKey(isCreation, credentialId = null, salt = null) {
    // PRF requires a fixed salt. If we don't have one, we generate it.
    if (!salt) salt = new Uint8Array(32); // Default dummy for initial check
    
    const prfInput = {
        eval: { first: salt } // Ask hardware to calculate HMAC(Secret, Salt)
    };

    let rawKey;

    if (isCreation) {
        // --- CREATE NEW KEY ---
        const publicKey = {
            challenge: crypto.getRandomValues(new Uint8Array(32)),
            rp: { name: "Identus Vault", id: chrome.runtime.id }, // Extension ID
            user: { id: crypto.getRandomValues(new Uint8Array(16)), name: "user", displayName: "User" },
            pubKeyCredParams: [{ alg: -7, type: "public-key" }],
            authenticatorSelection: { 
                authenticatorAttachment: "platform", // Force TouchID/TPM
                userVerification: "required" // Force Biometric/PIN
            },
            extensions: { prf: prfInput }
        };

        const cred = await navigator.credentials.create({ publicKey });
        
        // Extract the result
        const extResults = cred.getClientExtensionResults();
        if (!extResults.prf || !extResults.prf.results) {
            throw new Error("Your hardware does not support PRF encryption (WebAuthn).");
        }
        
        // Return both the new Credential ID and the derived Key
        return {
            key: new Uint8Array(extResults.prf.results.first),
            credentialId: toBase64(cred.rawId)
        };

    } else {
        // --- GET EXISTING KEY ---
        const publicKey = {
            challenge: crypto.getRandomValues(new Uint8Array(32)),
            allowCredentials: [{ id: fromBase64(credentialId), type: 'public-key' }],
            extensions: { prf: prfInput }
        };

        const cred = await navigator.credentials.get({ publicKey });
        const extResults = cred.getClientExtensionResults();
        
        if (!extResults.prf || !extResults.prf.results) {
            throw new Error("PRF decryption failed.");
        }
        
        return { key: new Uint8Array(extResults.prf.results.first) };
    }
}

// --- 2. AES ENCRYPTION (Standard) ---
async function encryptData(text, rawKey) {
    const key = await crypto.subtle.importKey("raw", rawKey, "AES-GCM", false, ["encrypt"]);
    const iv = crypto.getRandomValues(new Uint8Array(12)); // Random IV
    const encoded = new TextEncoder().encode(text);
    const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv: iv }, key, encoded);
    return { iv: toBase64(iv), data: toBase64(ciphertext) };
}

async function decryptData(encryptedObj, rawKey) {
    const key = await crypto.subtle.importKey("raw", rawKey, "AES-GCM", false, ["decrypt"]);
    const decrypted = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: fromBase64(encryptedObj.iv) }, 
        key, 
        fromBase64(encryptedObj.data)
    );
    return new TextDecoder().decode(decrypted);
}

// --- 3. UI HANDLERS ---

// A. Check Logic (Runs on open)
async function init() {
    const stored = await chrome.storage.local.get(['encryptedVault', 'credentialId', 'salt']);
    
    if (stored.encryptedVault) {
        // Wallet found -> Show Lock Screen
        document.getElementById('view-setup').classList.add('hidden');
        document.getElementById('view-locked').classList.remove('hidden');
        document.getElementById('blob-preview').textContent = stored.encryptedVault.data.substring(0, 25) + "...";
    }
}

// B. Create Wallet (Setup)
document.getElementById('btn-create').addEventListener('click', async () => {
    try {
        log("👆 Please scan fingerprint/face...");
        
        // 1. Generate a permanent Salt for this wallet
        const salt = crypto.getRandomValues(new Uint8Array(32));
        
        // 2. Ask Hardware for Key
        const { key, credentialId } = await getHardwareKey(true, null, salt);
        
        // 3. Encrypt a dummy seed (later this will be BIP-39)
        const mySecret = "seed_phrase_example_witch_collapse_practice";
        const vault = await encryptData(mySecret, key);
        
        // 4. Save to Disk
        await chrome.storage.local.set({ 
            encryptedVault: vault, 
            credentialId: credentialId,
            salt: toBase64(salt)
        });
        
        log("✅ Success! Wallet sealed on disk.");
        setTimeout(() => location.reload(), 1000); // Reload to show locked state

    } catch (e) {
        console.error(e);
        log("❌ Error: " + e.message);
    }
});

// C. Unlock Wallet
document.getElementById('btn-unlock').addEventListener('click', async () => {
    try {
        const stored = await chrome.storage.local.get(['encryptedVault', 'credentialId', 'salt']);
        log("👆 Authenticating...");
        
        // 1. Ask Hardware for Key (using stored Salt + Credential ID)
        const { key } = await getHardwareKey(false, stored.credentialId, fromBase64(stored.salt));
        
        // 2. Decrypt
        const secret = await decryptData(stored.encryptedVault, key);
        
        // 3. Show Secret
        document.getElementById('view-locked').classList.add('hidden');
        document.getElementById('view-secret').classList.remove('hidden');
        document.getElementById('secret-text').textContent = secret;
        log("🔓 Decrypted in memory.");

    } catch (e) {
        console.error(e);
        log("❌ Failed: " + e.message);
    }
});

// D. Reset
document.getElementById('btn-reset').addEventListener('click', () => {
    chrome.storage.local.clear(() => location.reload());
});

document.getElementById('btn-lock').addEventListener('click', () => location.reload());

init();