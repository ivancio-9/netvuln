// Todo el JavaScript de NetVuln está aquí (sin scripts en línea) para poder usar una CSP estricta.
(function () {
  "use strict";

  // Confirmaciones: <form data-confirm="..."> o <button data-confirm="...">
  document.addEventListener("submit", function (e) {
    const f = e.target;
    const btn = e.submitter;
    const msg = (btn && btn.dataset.confirm) || f.dataset.confirm;
    if (msg && !window.confirm(msg)) { e.preventDefault(); return; }
    // Pedir un texto antes de enviar: data-prompt="pregunta" data-prompt-field="campo"
    if (f.dataset.prompt) {
      const v = window.prompt(f.dataset.prompt, "");
      if (v === null) { e.preventDefault(); return; }
      f.elements[f.dataset.promptField].value = v;
    }
  });

  // Selects que envían su formulario al cambiar
  document.querySelectorAll("select[data-autosubmit]").forEach(function (s) {
    s.addEventListener("change", function () { s.form.submit(); });
  });

  // Descripciones plegables
  document.addEventListener("click", function (e) {
    const d = e.target.closest(".desc.clip, .desc.open");
    if (d) { d.classList.toggle("clip"); d.classList.toggle("open"); }
  });

  // Estado de la sincronización: se actualiza el texto y se recarga al terminar
  const body = document.body;
  if (body.dataset.syncRunning === "1" && body.dataset.statusUrl) {
    const iv = setInterval(async function () {
      try {
        const r = await fetch(body.dataset.statusUrl, {credentials: "same-origin"});
        const j = await r.json();
        if (!j.running) { clearInterval(iv); location.reload(); }
        else if (j.status) { const t = document.getElementById("synctxt"); if (t) t.textContent = j.status; }
      } catch (err) { /* se reintenta */ }
    }, 5000);
  }

  // Usuarios: mostrar la lista de clientes sólo si el rol no es administrador
  document.querySelectorAll(".role-form select[name=role]").forEach(function (sel) {
    const upd = function () {
      const p = sel.form.querySelector(".clients-pick");
      if (p) p.style.display = sel.value === "admin" ? "none" : "";
    };
    sel.addEventListener("change", upd); upd();
  });

  // Formulario de dispositivo: habituales y buscador de producto CPE
  const cpe = document.getElementById("cpe");
  if (cpe) {
    const preset = document.getElementById("preset");
    preset.addEventListener("change", function () { if (preset.value) cpe.value = preset.value; });
    const q = document.getElementById("cpeq"), res = document.getElementById("cperes");
    const btn = document.getElementById("cpebtn");
    q.value = [document.getElementById("vendor").value, document.getElementById("model").value].join(" ").trim();
    const el = function (tag, cls, text) {
      const e = document.createElement(tag);
      if (cls) e.className = cls;
      if (text) e.textContent = text;
      return e;
    };
    const msg = function (t, spin) {
      res.textContent = "";
      const m = el("div", "small");
      if (spin) m.appendChild(el("span", "spin"));
      m.appendChild(document.createTextNode(t));
      res.appendChild(m);
    };
    async function buscar() {
      if (q.value.trim().length < 3) return;
      res.style.display = "block";
      msg("Buscando en el NVD…", true);
      try {
        const r = await fetch(btn.dataset.url + "?q=" + encodeURIComponent(q.value), {credentials: "same-origin"});
        const j = await r.json();
        if (j.error) { msg("Error: " + j.error); return; }
        if (!j.length) { msg("Sin resultados. Prueba con menos palabras (p.ej. sólo el fabricante y la serie)."); return; }
        res.textContent = "";
        j.forEach(function (x) {
          const d = document.createElement("div");
          const tipo = {o: "SO/firmware", h: "hardware", a: "aplicación"}[x.part] || x.part || "";
          const name = el("span", "mono");
          name.appendChild(el("b", "", x.vendor + ":" + x.product));
          d.appendChild(name);
          d.appendChild(document.createTextNode(" "));
          d.appendChild(x.local ? el("span", "badge b-ok", "con CVEs") : el("span", "badge b-outline", tipo));
          d.appendChild(el("div", "small", x.example || ""));
          d.addEventListener("click", function () { cpe.value = x.vendor + ":" + x.product; res.style.display = "none"; });
          res.appendChild(d);
        });
      } catch (err) { msg("No se pudo consultar el NVD."); }
    }
    btn.addEventListener("click", buscar);
    q.addEventListener("keydown", function (e) { if (e.key === "Enter") { e.preventDefault(); buscar(); } });
  }

  // 2FA: seleccionar el código secreto al pulsar
  document.querySelectorAll("[data-select-all]").forEach(function (n) {
    n.addEventListener("click", function () {
      const r = document.createRange(); r.selectNodeContents(n);
      const s = window.getSelection(); s.removeAllRanges(); s.addRange(r);
    });
  });
})();
