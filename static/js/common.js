// Ndihmes te perbashketa. Te dhenat nga API vendosen me textContent (jo innerHTML).
function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined && text !== null) e.textContent = String(text);
  return e;
}

function field(label, value) {
  const d = el("div");
  d.append(el("span", "muted", label), el("b", null, value));
  return d;
}

function csrfToken() {
  const m = document.querySelector('meta[name="csrf-token"]');
  return m ? m.content : "";
}
