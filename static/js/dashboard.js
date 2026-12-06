// public/js/dashboard.js
// Sandbox (generate / encrypt / decrypt) and "copy new key" for dashboard.html
(function () {
  const $ = (id) => document.getElementById(id);
  const csrfToken = document.querySelector('meta[name="csrf-token"]')?.content || '';

  const secretInput = $('secret');
  const plainInput = $('plain');
  const cipherInput = $('cipher');
  const expiresInput = $('expires');
  const message = $('sandbox-msg');

  function show(text, ok) {
    if (!message) return;
    message.textContent = text;
    message.className = 'min-h-[1.5rem] text-sm ' + (ok ? 'text-[#85ff85]' : 'text-red-400');
  }

  // Talks to the sandbox endpoints; throws an Error with the server's message
  async function request(path, body) {
    const options = body === undefined
      ? { headers: { Accept: 'application/json' } }
      : {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Accept: 'application/json',
            'X-CSRFToken': csrfToken,
          },
          body: JSON.stringify(body),
        };
    let res;
    try {
      res = await fetch(path, { credentials: 'same-origin', ...options });
    } catch {
      throw new Error('Network error. Check your connection and try again.');
    }
    let data = {};
    try { data = await res.json(); } catch { /* non-JSON response */ }
    if (res.status === 401) {
      throw new Error(data.error || 'Your session has ended. Please log in again.');
    }
    if (!res.ok) throw new Error(data.error || `Request failed (${res.status}).`);
    return data;
  }

  // Disables the button while a request is running
  async function busy(button, task) {
    button.disabled = true;
    button.classList.add('opacity-60', 'cursor-not-allowed');
    try { await task(); }
    catch (err) { show(err.message, false); }
    finally {
      button.disabled = false;
      button.classList.remove('opacity-60', 'cursor-not-allowed');
    }
  }

  // Generate secret
  $('gen-secret')?.addEventListener('click', (e) => busy(e.currentTarget, async () => {
    const data = await request('/api/sandbox/secret');
    secretInput.value = data.secret_key;
    show('New secret key generated. Keep it safe: you need the same key to decrypt.', true);
  }));

  // Encrypt
  $('do-encrypt')?.addEventListener('click', (e) => busy(e.currentTarget, async () => {
    const secret = secretInput.value.trim();
    const text = plainInput.value;
    if (!secret) return show('Add a secret key first (click Generate).', false);
    if (!text.trim()) return show('Type a message to encrypt.', false);

    const body = { text, secret_key: secret };
    const rawExpiry = expiresInput.value.trim();
    if (rawExpiry) {
      const seconds = Number(rawExpiry);
      if (!Number.isInteger(seconds) || seconds < 1) {
        return show('Expiry must be a whole number of seconds (1 or more).', false);
      }
      body.expires_in = seconds;
    }

    const data = await request('/api/sandbox/encrypt', body);
    cipherInput.value = data.ciphertext;
    show(body.expires_in
      ? `Encrypted. It can be decrypted for the next ${body.expires_in} seconds.`
      : 'Encrypted.', true);
  }));

  // Decrypt
  $('do-decrypt')?.addEventListener('click', (e) => busy(e.currentTarget, async () => {
    const secret = secretInput.value.trim();
    const ciphertext = cipherInput.value.trim();
    if (!secret) return show('Add the secret key used to encrypt this message.', false);
    if (!ciphertext) return show('Paste some encrypted text to decrypt.', false);

    const data = await request('/api/sandbox/decrypt', { ciphertext, secret_key: secret });
    plainInput.value = data.text;
    show('Decrypted.', true);
  }));

  // Copy the freshly created API key
  const copyButton = $('copy-key');
  const keyElement = $('new-key');
  if (copyButton && keyElement) {
    copyButton.addEventListener('click', async () => {
      const key = keyElement.textContent.trim();
      try {
        await navigator.clipboard.writeText(key);
      } catch {
        // Fallback for browsers without clipboard access
        const range = document.createRange();
        range.selectNodeContents(keyElement);
        const selection = window.getSelection();
        selection.removeAllRanges();
        selection.addRange(range);
        document.execCommand('copy');
        selection.removeAllRanges();
      }
      const original = copyButton.textContent;
      copyButton.textContent = 'Copied!';
      setTimeout(() => { copyButton.textContent = original; }, 2000);
    });
  }
})();
