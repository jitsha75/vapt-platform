// Poll a running scan and reload the page when it finishes.
document.addEventListener("DOMContentLoaded", () => {
  const el = document.querySelector("[data-poll]");
  if (!el) return;
  const url = el.getAttribute("data-poll");
  const tick = async () => {
    try {
      const r = await fetch(url, { credentials: "same-origin" });
      if (r.ok) {
        const data = await r.json();
        el.textContent = data.status;
        if (!["queued", "running"].includes(data.status)) { location.reload(); return; }
      }
    } catch (e) { /* ignore and retry */ }
    setTimeout(tick, 4000);
  };
  setTimeout(tick, 4000);
});
