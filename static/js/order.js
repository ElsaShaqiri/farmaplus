// Faqja /porosite/{id} merr te dhenat nga GET /api/porosite/{id}
(function () {
  const box = document.getElementById("order");
  const eur = v => Number(v).toFixed(2) + " €";
  fetch("/api/porosite/" + encodeURIComponent(box.dataset.id))
    .then(r => r.json().then(d => ({ ok: r.ok, d })))
    .then(({ ok, d }) => {
      box.replaceChildren();
      if (!ok) { box.append(el("div", "alert", "Porosia nuk u gjet.")); return; }
      const head = el("div", "rx-head");
      const title = el("div");
      title.append(el("p", "eyebrow", "Porosia"), el("h1", null, "#" + d.id));
      head.append(el("div", "rx-tag big", "€"), title, el("span", "status", d.status));
      const grid = el("div", "rx-grid");
      grid.append(field("Klienti", d.customer), field("Telefoni", d.phone), field("Adresa", d.address),
        field("Produkti", d.product), field("Sasia", d.qty), field("Çmimi", eur(d.price)),
        field("Kuponi", d.coupon || "–"), field("Zbritja", eur(d.discount)), field("Data", d.created));
      const tot = el("div", "rx-med");
      tot.append(el("span", "muted", "Totali"), el("b", null, eur(d.total)));
      box.append(head, grid, tot);
    });
})();
