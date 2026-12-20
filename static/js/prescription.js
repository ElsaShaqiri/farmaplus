// Faqja /recetat/{id} merr te dhenat nga GET /api/recetat/{id}
(function () {
  const box = document.getElementById("rx");
  fetch("/api/recetat/" + encodeURIComponent(box.dataset.id))
    .then(r => r.json().then(d => ({ ok: r.ok, d })))
    .then(({ ok, d }) => {
      box.replaceChildren();
      if (!ok) { box.append(el("div", "alert", "Receta nuk u gjet.")); return; }
      const head = el("div", "rx-head");
      const title = el("div");
      title.append(el("p", "eyebrow", "Receta elektronike"), el("h1", null, "#" + d.id));
      head.append(el("div", "rx-tag big", "Rx"), title,
        el("span", "status" + (d.status === "aprovuar" ? "" : " status-wait"), d.status));
      const grid = el("div", "rx-grid");
      grid.append(field("Pacienti", d.patient), field("Viti i lindjes", d.birth_year),
        field("Mjeku", d.doctor), field("Institucioni", d.clinic),
        field("Diagnoza", d.diagnosis), field("Data", d.date));
      const med = el("div", "rx-med");
      med.append(el("span", "muted", "Barni i përshkruar"), el("b", null, d.medication), el("span", null, d.dosage));
      box.append(head, grid, med);
    });
})();
