document.addEventListener("DOMContentLoaded", () => {
  document.querySelectorAll("form[data-confirm]").forEach((form) => {
    form.addEventListener("submit", (event) => {
      const msg = form.getAttribute("data-confirm");
      if (msg && !window.confirm(msg)) {
        event.preventDefault();
      }
    });
  });

  const verifyBtn = document.getElementById("verify-chain-btn");
  const verifyResult = document.getElementById("verify-chain-result");
  const badge = document.getElementById("chain-status-badge");

  if (verifyBtn && verifyResult) {
    verifyBtn.addEventListener("click", async () => {
      verifyResult.textContent = "Verifying SHA-256 audit chain...";
      try {
        const res = await fetch("/api/audit/verify", { credentials: "same-origin" });
        const data = await res.json();
        if (data.valid) {
          verifyResult.textContent = `Verified: ${data.verified_entries} / ${data.total_entries} entries intact.`;
          if (badge) {
            badge.textContent = `Chain Integrity Verified (${data.verified_entries} entries)`;
            badge.className = "badge badge-success";
          }
        } else {
          verifyResult.textContent = `TAMPER ALERT: ${data.reason}`;
          if (badge) {
            badge.textContent = `Chain Tampering Detected at #${data.broken_seq}`;
            badge.className = "badge badge-danger";
          }
        }
      } catch (err) {
        verifyResult.textContent = "Failed to verify chain.";
      }
    });
  }
});
