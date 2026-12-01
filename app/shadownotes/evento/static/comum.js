// Utilitários das páginas do portal (sem dependências externas).
const $ = (s) => document.querySelector(s);

async function api(metodo, rota, corpo, cabecalhos = {}) {
  const r = await fetch(rota, {
    method: metodo,
    headers: { "Content-Type": "application/json", ...cabecalhos },
    body: corpo === undefined ? undefined : JSON.stringify(corpo),
    credentials: "same-origin",
  });
  let dados = null;
  try { dados = await r.json(); } catch (_) { /* sem corpo */ }
  if (!r.ok) {
    const e = new Error((dados && (dados.mensagem || dados.detail)) || `erro ${r.status}`);
    e.status = r.status; e.dados = dados;
    throw e;
  }
  return dados;
}

function esc(t) {
  return String(t ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

function aviso(el, texto, tipo = "ok") {
  el.innerHTML = texto ? `<div class="msg ${tipo}">${esc(texto)}</div>` : "";
}

function parametro(nome) {
  return new URLSearchParams(location.search).get(nome) || "";
}

function segundos(ate, agora) {
  return Math.max(0, Math.round(ate - agora));
}
