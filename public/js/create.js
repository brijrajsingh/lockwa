/**
 * LockWa — Create secret page logic
 */

(function () {
  "use strict";

  const secretInput = document.getElementById("secret-input");
  const charCount = document.getElementById("char-count");
  const ttlSelect = document.getElementById("ttl-select");
  const btnCreate = document.getElementById("btn-create");
  const errorMsg = document.getElementById("error-msg");
  const stepCreate = document.getElementById("step-create");
  const stepShare = document.getElementById("step-share");
  const shareLink = document.getElementById("share-link");
  const btnCopy = document.getElementById("btn-copy");
  const btnNew = document.getElementById("btn-new");

  // Character counter
  secretInput.addEventListener("input", () => {
    const len = secretInput.value.length;
    charCount.textContent = `${len.toLocaleString()} / 65,000`;
  });

  // Create secret
  btnCreate.addEventListener("click", async () => {
    const plaintext = secretInput.value.trim();
    if (!plaintext) {
      showError("Please enter a secret to share.");
      return;
    }

    btnCreate.disabled = true;
    btnCreate.textContent = "Encrypting…";
    hideError();

    try {
      // 1. Generate random key
      const key = LockwaCrypto.generateKey();

      // 2. Encrypt client-side
      const { ciphertext, iv } = await LockwaCrypto.encrypt(plaintext, key);

      // 3. Send encrypted payload to server
      const ttl = Number(ttlSelect.value);
      const res = await fetch("/api/secrets", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ciphertext, iv, ttl }),
      });

      if (!res.ok) {
        const body = await res.json().catch(() => ({}));
        throw new Error(body.error || `Server error (${res.status})`);
      }

      const { id } = await res.json();

      // 4. Build share URL — key goes in fragment (never sent to server)
      const url = `${location.origin}/view/${id}#${key}`;
      shareLink.value = url;

      // 5. Wipe plaintext from memory
      secretInput.value = "";
      charCount.textContent = "0 / 65,000";

      // 6. Show share step
      stepCreate.hidden = true;
      stepShare.hidden = false;
    } catch (err) {
      showError(err.message);
    } finally {
      btnCreate.disabled = false;
      btnCreate.textContent = "Encrypt & Create Link";
    }
  });

  // Copy link
  btnCopy.addEventListener("click", () => {
    shareLink.select();
    navigator.clipboard.writeText(shareLink.value).then(() => {
      btnCopy.textContent = "Copied!";
      setTimeout(() => (btnCopy.textContent = "Copy"), 2000);
    });
  });

  // Create another
  btnNew.addEventListener("click", () => {
    stepShare.hidden = true;
    stepCreate.hidden = false;
    shareLink.value = "";
  });

  function showError(msg) {
    errorMsg.textContent = msg;
    errorMsg.hidden = false;
  }

  function hideError() {
    errorMsg.hidden = true;
  }
})();
