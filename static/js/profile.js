// Profili: GET /api/profili per t'i lexuar te dhenat, PUT /api/profili (JSON) per t'i ruajtur.
// Forma dergon vetem name, email, phone, address.
(function () {
  const form = document.getElementById("profile-form");
  const msg = document.getElementById("profile-msg");
  const fields = ["name", "email", "phone", "address"];

  fetch("/api/profili").then(r => r.json()).then(d => {
    fields.forEach(f => { form.elements[f].value = d[f] || ""; });
  });

  form.addEventListener("submit", ev => {
    ev.preventDefault();
    const body = {};
    fields.forEach(f => { body[f] = form.elements[f].value; });
    fetch("/api/profili", {
      method: "PUT",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": csrfToken() },
      body: JSON.stringify(body)
    })
      .then(r => r.json().then(d => ({ ok: r.ok, d })))
      .then(({ ok, d }) => { msg.textContent = ok ? "✓ U ruajt" : (d.error || "Gabim"); });
  });
})();
