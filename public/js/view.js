/**
 * LockWa — View secret page logic
 */

(function () {
  "use strict";

  const stepLoading = document.getElementById("step-loading");
  const stepConfirm = document.getElementById("step-confirm");
  const stepRevealed = document.getElementById("step-revealed");
  const stepError = document.getElementById("step-error");
  const errorText = document.getElementById("error-text");
  const btnReveal = document.getElementById("btn-reveal");
  const secretContent = document.getElementById("secret-content");
  const btnCopySecret = document.getElementById("btn-copy-secret");

  // Extract secret ID from URL path and key from fragment
  const pathParts = location.pathname.split("/");
  const secretId = pathParts[pathParts.length - 1];
  const encryptionKey = location.hash.substring(1); // remove '#'

  if (!secretId || !encryptionKey) {
    showState("error", "Invalid link. The secret ID or decryption key is missing.");
    return;
  }

  // Step 1: Check if the secret exists (HEAD request — doesn't consume it)
  (async function checkSecret() {
    try {
      const res = await fetch(`/api/secrets/${encodeURIComponent(secretId)}`, {
        method: "HEAD",
      });

      if (res.ok) {
        showState("confirm");
      } else {
        showState("error", "This secret has expired or has already been viewed.");
      }
    } catch {
      showState("error", "Unable to reach the server. Please try again.");
    }
  })();

  // Step 2: User clicks reveal — fetch and decrypt
  btnReveal.addEventListener("click", async () => {
    btnReveal.disabled = true;
    btnReveal.textContent = "Decrypting…";

    try {
      const res = await fetch(`/api/secrets/${encodeURIComponent(secretId)}`);

      if (!res.ok) {
        const body = await res.json().catch(() => ({}));
        throw new Error(
          body.error || "Secret not found. It may have already been viewed."
        );
      }

      const { ciphertext, iv } = await res.json();

      // Decrypt client-side
      const plaintext = await LockwaCrypto.decrypt(ciphertext, iv, encryptionKey);

      // Display — use textContent to prevent XSS
      secretContent.textContent = plaintext;
      showState("revealed");

      // Clear the URL fragment so the key isn't sitting in browser history
      if (history.replaceState) {
        history.replaceState(null, "", location.pathname);
      }
    } catch (err) {
      showState("error", err.message);
    }
  });

  // Copy decrypted secret
  btnCopySecret.addEventListener("click", () => {
    navigator.clipboard.writeText(secretContent.textContent).then(() => {
      btnCopySecret.textContent = "Copied!";
      setTimeout(() => (btnCopySecret.textContent = "Copy"), 2000);
    });
  });

  function showState(state, message) {
    stepLoading.hidden = true;
    stepConfirm.hidden = true;
    stepRevealed.hidden = true;
    stepError.hidden = true;

    switch (state) {
      case "confirm":
        stepConfirm.hidden = false;
        break;
      case "revealed":
        stepRevealed.hidden = false;
        break;
      case "error":
        errorText.textContent = message || "An unknown error occurred.";
        stepError.hidden = false;
        break;
    }
  }
})();
