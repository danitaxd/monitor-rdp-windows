// Tablero de Monitor RDP. Sin librerias externas. Todo texto que viene de la API se inserta con textContent
// (nunca innerHTML): un nombre de cuenta o una ruta de programa los puede elegir quien ataca.
"use strict";

const ZONA = "America/Lima";
const fFecha = new Intl.DateTimeFormat("es-PE", { timeZone: ZONA, day: "2-digit", month: "2-digit", year: "numeric",
  hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });
const fHora = new Intl.DateTimeFormat("es-PE", { timeZone: ZONA, hour: "2-digit", minute: "2-digit", hour12: false });
const NOMBRES = { resumen: "Resumen", conexiones: "Conexiones", sesiones: "Sesiones", alertas: "Alertas",
  reportes: "Reportes", reglas: "Reglas", fuentes: "Fuentes", auditoria: "Auditoría" };
const ROLES = { analista: "Analista de seguridad", administrador: "Administrador de TI", responsable: "Responsable del sistema" };
const ESTADOS = ["nueva", "en revisión", "confirmada", "descartada"];
// los valores van en minúscula en la base, los filtros y el CSV; en pantalla, con mayúscula inicial
const may = (t) => (typeof t === "string" && t ? t[0].toLocaleUpperCase("es") + t.slice(1) : t);

let yo = null;
let temporizador = null;

// --- utilidades ------------------------------------------------------------

function el(etiqueta, atributos, ...hijos) {
  const e = document.createElement(etiqueta);
  for (const [k, v] of Object.entries(atributos || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") e.className = v;
    else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else e.setAttribute(k, v === true ? "" : v);
  }
  for (const h of hijos.flat()) {
    if (h === null || h === undefined || h === false) continue;
    e.append(h instanceof Node ? h : String(h));
  }
  return e;
}

const $ = (sel) => document.querySelector(sel);
const fecha = (iso) => (iso ? fFecha.format(new Date(iso)) : "—");
const sevClase = (s) => "sev sev-" + (s || "").normalize("NFD").replace(/[̀-ͯ]/g, "").toLowerCase();

// Iconos del menu, dibujados aqui (el laboratorio no tiene Internet para cargar una libreria de iconos)
const ICONOS = {
  resumen: "M4 4h7v7H4zM13 4h7v4h-7zM13 10h7v10h-7zM4 13h7v7H4z",
  conexiones: "M4 8h12M12 4l4 4-4 4M20 16H8M12 12l-4 4 4 4",
  sesiones: "M12 3a9 9 0 1 0 0 18a9 9 0 1 0 0-18M12 7v5l3 2",
  alertas: "M12 4L3 20h18zM12 10v4M12 17v.5",
  reportes: "M6 3h8l4 4v14H6zM14 3v4h4M12 11v6M9 14l3 3 3-3",
  reglas: "M5 6h14M5 12h14M5 18h14M9 4v4M15 10v4M8 16v4",
  fuentes: "M3 12h4l2-5 4 10 2-5h6",
  auditoria: "M9 6h11M9 12h11M9 18h11M4 6l1 1 2-2M4 12l1 1 2-2M4 18l1 1 2-2",
  descargar: "M12 4v11M7 10l5 5 5-5M5 20h14",
  escudo: "M12 3l7 3v6c0 4-3 7-7 9-4-2-7-5-7-9V6z",
};
function icono(nombre) {
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("aria-hidden", "true");
  const p = document.createElementNS(ns, "path");
  p.setAttribute("d", ICONOS[nombre] || "");
  svg.append(p);
  return svg;
}

// Curva de las 24 horas que terminan en la hora actual (las horas sin intentos valen 0); la hora con mas intentos lleva un punto
function curva(porHora, hasta) {
  const ns = "http://www.w3.org/2000/svg";
  const inicio = Math.floor(Date.parse(hasta) / 3600e3) - 23;   // con "desde" la hora actual quedaba fuera
  const n = Array(24).fill(0);
  for (const h of porHora) { const i = Math.floor(Date.parse(h.hora) / 3600e3) - inicio; if (i >= 0 && i < 24) n[i] += h.intentos; }
  const max = Math.max(1, ...n);
  const horas = el("div", { class: "leyenda" }, [0, 6, 12, 18, 23].map((k) => el("span", {}, fHora.format(new Date((inicio + k) * 3600e3)))));
  if (!Math.max(...n)) return el("div", {}, el("div", { class: "lienzo" }, el("p", {}, "Sin intentos en las últimas 24 h.")), horas);
  const pts = n.map((v, i) => [Math.round((i / 23) * 480), Math.round(110 - (v / max) * 96)]);
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("viewBox", "0 0 480 116");
  svg.setAttribute("class", "curva");
  svg.setAttribute("role", "img");
  svg.setAttribute("aria-label", `Intentos por hora; máximo ${Math.max(...n)}`);
  const forma = (tipo, attrs) => { const e = document.createElementNS(ns, tipo); for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v); svg.append(e); return e; };
  forma("polygon", { class: "area", points: `0,116 ${pts.map((p) => p.join(",")).join(" ")} 480,116` });
  forma("polyline", { class: "trazo", points: pts.map((p) => p.join(",")).join(" ") });
  const i = n.indexOf(Math.max(...n));
  forma("circle", { class: "pico", cx: pts[i][0], cy: pts[i][1], r: 5 });
  return el("div", {}, el("div", { class: "lienzo" }, svg), horas,
    el("p", { class: "aviso" }, `Hora con más intentos: ${fHora.format(new Date((inicio + i) * 3600e3))} (${n[i]}).`));
}

// Barra 0-100 bajo un numero (puntaje de una alerta o puntos de una regla)
function barra(valor) {
  const i = el("i");
  i.style.width = `${Math.min(100, Math.max(0, valor))}%`;
  return el("span", { class: "barra", "aria-hidden": "true" }, i);
}

// "lab-07 desde 10.20.10.10": la cuenta y la IP en letra de codigo, "N cuentas desde" en texto normal
function caso(texto) {
  const [quien, ip] = texto.split(" desde ");
  if (ip === undefined) return texto;
  return [/^\d+ cuentas$/.test(quien) ? el("b", {}, quien) : el("span", { class: "mono" }, quien), el("b", {}, " desde "), el("span", { class: "mono" }, ip)];
}

// Parametros de una regla como fichas "ventana 300 s"; las listas vacias no se muestran y el JSON completo va en el title
const NOMBRES_PARAMETRO = { ventana_s: "ventana", dias: "días", minimo_previos: "mínimo previos", ips: "IP distintas",
  por_cuenta: "horario por cuenta", excepciones: "excepciones" };
// la base guarda el JSON con las claves en otro orden; se muestran en el orden en que se leen
const ORDEN_PARAMETROS = ["fallos", "cuentas", "ips", "ventana_s", "dias", "minimo_previos", "inicio", "fin", "zona", "por_cuenta", "excepciones"];
function parametros(p) {
  const pos = (k) => (ORDEN_PARAMETROS.indexOf(k) + 1) || 99;
  const fichas = Object.entries(p || {}).sort(([a], [b]) => pos(a) - pos(b)).filter(([, v]) => !(v && typeof v === "object" && !Object.keys(v).length))
    .map(([k, v]) => el("span", { class: "ficha" }, (NOMBRES_PARAMETRO[k] || k.replaceAll("_", " ")) + " ",
      el("b", {}, k.endsWith("_s") ? `${v} s` : Array.isArray(v) ? v.length : v && typeof v === "object" ? Object.keys(v).length : String(v))));
  return fichas.length ? el("span", { class: "fichas", title: JSON.stringify(p) }, fichas) : el("span", { class: "aviso" }, "Sin parámetros");
}

// Filtro de pocas opciones como pastillas (radios): el formulario envia lo mismo que con una lista desplegable
function pastillas(etiqueta, nombre, opciones, valor, clase = "pastillas") {
  return el("fieldset", { class: clase }, el("legend", {}, etiqueta),
    el("div", {}, opciones.map(([v, t]) => el("label", {},
      el("input", { type: "radio", name: nombre, value: v, checked: v === (valor || "") }), el("span", {}, t)))));
}

// Datos de cabecera como pares etiqueta/valor (en vez de una linea con separadores)
const meta = (pares) => pares.map(([t, v]) => el("div", {}, el("dt", {}, t), el("dd", {}, v ?? "—")));

// Escala 0-100 con los tramos de prioridad (25/50/75); la marca va en el puntaje
function medidor(score) {
  const marca = el("i");
  marca.style.left = `${Math.min(100, Math.max(0, score))}%`;   // CSSOM: la CSP no deja estilos en linea en el HTML
  return el("div", { class: "escala", role: "img", "aria-label": `${score} de 100` },
    [0, 25, 50, 75].map((corte) => el("span", { class: score > corte ? "lleno" : null })), marca);
}
const puntaje = (score, sev) => el("span", { class: "puntaje " + sevClase(sev).replace("sev ", "") }, el("b", {}, score), medidor(score));

function hace(iso) {
  if (!iso) return "sin datos";
  const s = Math.max(0, Math.round((Date.now() - Date.parse(iso)) / 1000));
  if (s < 90) return `hace ${s} s`;
  if (s < 5400) return `hace ${Math.round(s / 60)} min`;
  if (s < 172800) return `hace ${Math.round(s / 3600)} h`;
  return `hace ${Math.round(s / 86400)} días`;
}

// datetime-local (hora de Peru, que no cambia de horario) <-> ISO con zona
const aIso = (valor) => (valor ? `${valor}:00-05:00` : null);
const aEntrada = (iso) => (iso ? new Date(Date.parse(iso) - 5 * 3600e3).toISOString().slice(0, 16) : "");

function mensaje(datos) {
  if (!datos) return "";
  if (typeof datos.detail === "string") return datos.detail;
  if (Array.isArray(datos.detail)) return "Datos no válidos: " + datos.detail.map((x) => x.msg).join("; ");
  return "";
}

async function api(metodo, ruta, cuerpo, { sondeo = false } = {}) {
  const cabeceras = {};
  if (cuerpo !== undefined) cabeceras["Content-Type"] = "application/json";
  if (metodo !== "GET" && yo) cabeceras["X-CSRF"] = yo.csrf;
  if (sondeo) cabeceras["X-Sondeo"] = "1";
  const r = await fetch("/api/v1" + ruta, { method: metodo, headers: cabeceras, credentials: "same-origin",
    cache: "no-store", body: cuerpo === undefined ? undefined : JSON.stringify(cuerpo) });
  let datos = null;
  try { datos = await r.json(); } catch (_) { /* sin cuerpo JSON */ }
  if (r.status === 401 && !ruta.startsWith("/auth/")) {
    mostrarAcceso("La sesión terminó: vuelve a entrar.");
    throw new Error("sin sesión");
  }
  if (!r.ok) {
    const e = new Error(mensaje(datos) || `Error ${r.status}`);
    e.estado = r.status;
    throw e;
  }
  return datos;
}

function consulta(params) {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== null && v !== undefined && v !== "") q.set(k, v);
  const s = q.toString();
  return s ? "?" + s : "";
}

function tabla(cabeceras, filas, vacio = "No hay datos en este rango.", claseFila = () => null) {
  if (!filas.length) return el("p", { class: "aviso" }, vacio);
  return el("div", { class: "tabla" }, el("table", {},
    el("thead", {}, el("tr", {}, cabeceras.map((c) => el("th", { scope: "col" }, c)))),
    el("tbody", {}, filas.map((f, i) => el("tr", { class: claseFila(i) }, f.map((c) => el("td", {}, c)))))));
}

function sondear(funcion) {
  detenerSondeo();
  temporizador = setInterval(() => { if (!document.hidden) funcion(true).catch(() => {}); }, 5000);
}
function detenerSondeo() { if (temporizador) clearInterval(temporizador); temporizador = null; }

function fallo(v, e) {
  if (e.message === "sin sesión") return;
  v.append(el("p", { class: "error", role: "alert" }, e.message));
}

function paginas(datos, ir) {
  const ultima = Math.max(1, Math.ceil(datos.total / datos.por_pagina));
  return el("div", { class: "paginas" },
    el("button", { class: "boton chico", type: "button", disabled: datos.pagina <= 1, onclick: () => ir(datos.pagina - 1) }, "Anterior"),
    `Página ${datos.pagina} de ${ultima} (${datos.total} en total)`,
    el("button", { class: "boton chico", type: "button", disabled: datos.pagina >= ultima, onclick: () => ir(datos.pagina + 1) }, "Siguiente"));
}

function campo(etiqueta, nombre, valor, extra = {}) {
  return el("label", {}, etiqueta, el("input", { name: nombre, value: valor || "", ...extra }));
}

// Formulario de filtros que se guarda en la direccion (#/vista?filtros), para volver atras sin perderlos
function filtros(ruta, params, campos) {
  // los campos y el boton en una fila; las pastillas, debajo
  const grupos = campos.filter((c) => c && c.tagName === "FIELDSET");
  const resto = campos.filter((c) => c && c.tagName !== "FIELDSET");
  const boton = el("button", { class: "boton principal", type: "submit" }, "Filtrar");
  const f = el("form", { class: "tarjeta formulario-filtros" },
    resto.length ? el("div", { class: "filtros" }, resto, boton) : null,
    grupos.length ? el("div", { class: "filtros" }, grupos, resto.length ? null : boton) : null);
  f.addEventListener("submit", (ev) => {
    ev.preventDefault();
    const datos = Object.fromEntries(new FormData(f));
    for (const k of ["desde", "hasta"]) if (k in datos) datos[k] = aIso(datos[k]);
    location.hash = ruta + consulta(datos);
  });
  return f;
}

// --- acceso ------------------------------------------------------------------

function mostrarAcceso(texto) {
  detenerSondeo();
  yo = null;
  $("#vista").replaceChildren();   // que no quede nada del usuario anterior en la pagina
  $("#app").hidden = true;
  $("#acceso").hidden = false;
  $("#form-codigo").hidden = true;
  $("#form-clave").hidden = false;
  $("#form-clave .error").textContent = texto || "";
  $("#form-clave [name=clave]").value = "";
  $("#form-clave [name=usuario]").focus();
}

$("#form-clave").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const f = ev.target;
  f.querySelector(".error").textContent = "";
  try {
    await api("POST", "/auth/login", { usuario: f.usuario.value, clave: f.clave.value });
    f.clave.value = "";
    f.hidden = true;
    $("#form-codigo").hidden = false;
    $("#form-codigo .error").textContent = "";
    $("#form-codigo [name=codigo]").value = "";
    $("#form-codigo [name=codigo]").focus();
  } catch (e) { f.querySelector(".error").textContent = e.message; }
});

$("#form-codigo").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const f = ev.target;
  try {
    yo = await api("POST", "/auth/mfa", { codigo: f.codigo.value.trim() });
    f.codigo.value = "";
    entrar();
  } catch (e) {
    f.codigo.value = "";
    f.querySelector(".error").textContent = e.message;
    if (e.message.includes("inicia sesión")) setTimeout(() => mostrarAcceso(e.message), 1500);
  }
});

$("#volver").addEventListener("click", () => mostrarAcceso(""));
$("#salir").addEventListener("click", async () => {
  try { await api("POST", "/auth/salir", {}); } catch (_) { /* igual se sale */ }
  mostrarAcceso("Sesión cerrada.");
});

function entrar() {
  $("#acceso").hidden = true;
  $("#app").hidden = false;
  $("#quien").replaceChildren(el("b", { "aria-hidden": "true" }, yo.usuario.slice(0, 2)), el("small", {}, yo.usuario), el("small", {}, ROLES[yo.rol] || yo.rol));
  $("#menu").replaceChildren(...yo.vistas.map((v) => el("li", {}, el("a", { href: "#/" + v, "data-vista": v }, icono(v), el("span", {}, NOMBRES[v])))));
  mostrar();
}

// --- navegacion --------------------------------------------------------------

const VISTAS = {};

function mostrar() {
  if (!yo) return;
  detenerSondeo();
  const [ruta, q] = location.hash.replace(/^#\/?/, "").split("?");
  const [vista, id] = ruta.split("/");
  if (!yo.vistas.includes(vista)) { location.replace("#/" + yo.vistas[0]); return; }
  for (const a of document.querySelectorAll("#menu a")) {
    if (a.dataset.vista === vista) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current");
  }
  const v = $("#vista");
  v.replaceChildren();
  document.title = `${NOMBRES[vista]} · Monitor RDP`;
  VISTAS[vista](v, id ? decodeURIComponent(id) : null, Object.fromEntries(new URLSearchParams(q || ""))).catch((e) => fallo(v, e));
  v.focus();
}
window.addEventListener("hashchange", mostrar);

// --- Resumen -----------------------------------------------------------------

VISTAS.resumen = async (v) => {
  const estado = el("span", { class: "chip" }, "…");
  const sub = el("dl", { class: "meta" }, meta([["Periodo", "Cargando…"]]));
  const cuerpo = el("div");
  v.append(el("div", { class: "cabecera" }, el("h1", {}, "Resumen"), estado), sub, cuerpo);
  const cargar = async (sondeo = false) => {
    const d = await api("GET", "/resumen", undefined, { sondeo });
    const recepcion = d.fuentes.equipos.map((e) => e.ultima_recepcion).filter(Boolean).sort().pop();
    const alDia = recepcion && Date.now() - Date.parse(recepcion) < 120e3;
    estado.className = "chip " + (alDia ? "chip-ok" : "chip-aviso");
    estado.textContent = alDia ? "Recibiendo datos" : recepcion ? `Sin datos nuevos desde ${hace(recepcion)}` : "Todavía no llegan datos";
    sub.replaceChildren(...meta([["Periodo", "últimas 24 h (hora de Perú)"], ["Último lote recibido", hace(recepcion)], ["Reglas", d.ruleset]]));
    const titulo = (texto, nota) => el("div", { class: "titulo" }, el("h2", {}, texto), nota ? el("span", {}, nota) : null);
    cuerpo.replaceChildren(
      el("div", { class: "cifras" }, [["Alertas abiertas", d.alertas_abiertas, "peligro"], ["Intentos", d.intentos], ["Exitosos", d.exitosos],
        ["Fallidos", d.fallidos, "aviso"], ["Cuentas con sesión abierta", d.cuentas_activas], ["IP únicas", d.ips_unicas]]
        .map(([t, n, tono]) => el("div", { class: "cifra" + (tono && n ? " " + tono : "") }, el("span", {}, t), el("b", {}, n)))),
      el("div", { class: "dos" },
        el("section", { class: "tarjeta" }, titulo("Intentos por hora", "últimas 24 h"), curva(d.por_hora, d.hasta),
          d.sin_asociacion ? el("p", { class: "aviso" }, `${d.sin_asociacion} intentos sin asociación con una conexión de red (se muestran aparte; no cuentan como RDP en las reglas).`) : null),
        yo.rol === "analista" ? el("section", { class: "tarjeta" },
          titulo("Por revisar", `${d.alertas_abiertas} ${d.alertas_abiertas === 1 ? "alerta" : "alertas"}`),
          d.alertas.length ? el("ul", { class: "pendientes" }, d.alertas.map((a) => el("li", { class: sevClase(a.severidad).replace("sev ", "") },
            el("a", { href: `#/alertas/${a.numero}` }, el("span", { class: "nota" }, el("b", {}, a.score), barra(a.score)),
              el("span", {}, el("small", { class: "mono" }, a.codigo), el("strong", {}, caso(a.caso)),
                el("small", {}, may(a.etiquetas.join(", ")) || "Sin patrón")),
              el("span", { class: "prioridad" }, a.severidad)))))
            : el("p", { class: "aviso" }, "No hay alertas pendientes."))
          : el("section", { class: "tarjeta" }, el("h2", {}, "Fuentes"), tablaFuentes(d.fuentes))));
  };
  await cargar();
  sondear(cargar);
};

// --- Conexiones ----------------------------------------------------------------

const RESULTADOS = [["", "Todos"], ["éxito", "Éxito"], ["fallo", "Fallo"], ["indeterminado", "Indeterminado"]];
const CALIDADES = [["", "Todas"], ["confirmado", "Confirmado"], ["pendiente", "Pendiente"], ["sin asociación", "Sin asociación"]];

function camposIntentos(p) {
  return [campo("Desde (hora de Perú)", "desde", aEntrada(p.desde), { type: "datetime-local" }),
    campo("Hasta", "hasta", aEntrada(p.hasta), { type: "datetime-local" }),
    campo("Origen", "origen", p.origen, { placeholder: "10.20.10.10" }),
    yo.rol === "administrador" ? null : campo("Cuenta", "cuenta", p.cuenta),
    campo("Equipo", "equipo", p.equipo, { placeholder: "WIN-RDP" }),
    pastillas("Resultado", "resultado", RESULTADOS, p.resultado), pastillas("Confianza", "calidad", CALIDADES, p.calidad)];
}

VISTAS.conexiones = async (v, _id, p) => {
  v.append(el("h1", {}, "Conexiones"), el("p", { class: "sub" }, "Intentos RDP con su resultado y la confianza del vínculo con la red. Por defecto, los últimos 7 días."));
  if (yo.rol === "administrador") v.append(el("p", { class: "aviso" }, "Como administrador de TI ves las cuentas con seudónimo."));
  v.append(filtros("#/conexiones", p, camposIntentos(p)));
  const d = await api("GET", "/connections" + consulta({ ...p, por_pagina: 50 }));
  v.append(el("section", { class: "tarjeta" }, tabla(["Hora", "Equipo", "Cuenta", "Origen", "Resultado", "Confianza", "Motivo", ""],
    d.filas.map((f) => [el("span", { class: "mono fecha" }, fecha(f.ts)), el("span", { class: "nowrap" }, f.equipo),
      el("span", { class: "mono" }, f.cuenta || "—"), el("span", { class: "mono" }, f.ip_origen || "—"),
      el("span", { class: f.resultado === "fallo" ? "mal" : f.resultado === "éxito" ? "ok" : "" }, may(f.resultado)), may(f.calidad), may(f.motivo),
      f.session_uuid && yo.vistas.includes("sesiones") ? el("a", { class: "boton chico", href: `#/sesiones/${f.session_uuid}` }, "Sesión") : ""])),
  paginas(d, (n) => { location.hash = "#/conexiones" + consulta({ ...p, pagina: n }); })));
};

// --- Sesiones -----------------------------------------------------------------

VISTAS.sesiones = async (v, id, p) => {
  if (id) return cronologia(v, id);
  v.append(el("h1", {}, "Sesiones"), el("p", { class: "sub" }, "Sesiones reconstruidas. Por defecto, las iniciadas en los últimos 7 días."),
    filtros("#/sesiones", p, [campo("Desde (hora de Perú)", "desde", aEntrada(p.desde), { type: "datetime-local" }),
      campo("Hasta", "hasta", aEntrada(p.hasta), { type: "datetime-local" }), campo("Cuenta", "cuenta", p.cuenta),
      pastillas("Estado", "estado", [["", "Todos"], ["activa", "Activa"], ["desconectada", "Desconectada"], ["cerrada", "Cerrada"]], p.estado)]));
  const d = await api("GET", "/sessions" + consulta({ ...p, por_pagina: 50 }));
  const activas = d.filas.filter((s) => s.estado === "activa").length;
  // el numero de activas solo es exacto si todas las sesiones caben en una pagina
  const nota = `${d.total} ${d.total === 1 ? "sesión" : "sesiones"}` + (d.total <= d.por_pagina ? `, ${activas} ${activas === 1 ? "activa" : "activas"}` : "");
  v.append(el("section", { class: "tarjeta" }, el("p", { class: "nota-tabla" }, nota),
    tabla(["Inicio", "Fin", "Equipo", "Cuenta", "Origen", "Estado", "Tiempo activo", "Tramos", ""],
    d.filas.map((s) => [el("span", { class: "mono fecha" }, fecha(s.inicio)),
      s.fin ? el("span", { class: "mono fecha" }, fecha(s.fin) + (s.fin_estimado ? " (estimado)" : "")) : el("span", { class: "aviso" }, "En curso"),
      el("span", { class: "nowrap" }, s.equipo), el("span", { class: "mono" }, s.cuenta || "—"), el("span", { class: "mono" }, s.ip_origen || "—"),
      el("span", { class: "estado estado-" + s.estado }, may(s.estado)), duracion(s.duracion_activa_s), s.tramos,
      el("a", { class: "boton chico", href: `#/sesiones/${s.session_uuid}` }, "Cronología")])),
  paginas(d, (n) => { location.hash = "#/sesiones" + consulta({ ...p, pagina: n }); })));
};

function duracion(s) {
  if (s === null || s === undefined) return "—";
  const h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60), r = s % 60;
  return h ? `${h} h ${m} min` : m ? `${m} min ${r} s` : `${r} s`;
}

function escala(inicio, fin, abierta) {
  // Si la sesion abarca mas de un dia, la escala muestra la fecha completa en los dos extremos.
  const dia = (ms) => fFecha.format(new Date(ms)).split(",")[0];
  const formato = dia(inicio) === dia(fin) ? (ms) => fHora.format(new Date(ms)) : (ms) => fFecha.format(new Date(ms));
  return [el("span", {}, formato(inicio)), el("span", {}, abierta ? `ahora (${formato(fin)})` : formato(fin))];
}

async function cronologia(v, id) {
  const d = await api("GET", `/sessions/${encodeURIComponent(id)}/timeline`);
  const s = d.sesion;
  v.append(el("h1", {}, "Sesión y cronología"),
    el("dl", { class: "meta" }, meta([["Cuenta", s.cuenta], ["Equipo", s.equipo], ["Origen", s.ip_origen], ["Id. de sesión", s.session_id]])));
  const inicio = Date.parse(s.inicio);
  const fin = s.fin ? Date.parse(s.fin) : Date.now();
  const total = Math.max(1, fin - inicio);
  const linea = el("div", { class: "linea", role: "img", "aria-label": `${s.intervalos.length} tramos activos` },
    s.intervalos.map(([a, b]) => el("i", { "data-izq": (Date.parse(a) - inicio) / total, "data-ancho": ((b ? Date.parse(b) : fin) - Date.parse(a)) / total })));
  for (const i of linea.querySelectorAll("i")) { i.style.left = `${i.dataset.izq * 100}%`; i.style.width = `${Math.max(0.5, i.dataset.ancho * 100)}%`; }
  v.append(el("div", { class: "dos" },
    el("section", { class: "tarjeta" }, el("h2", {}, "Estado"), el("dl", { class: "dl" },
      el("dt", {}, "Estado"), el("dd", {}, may(s.estado)), el("dt", {}, "Inicio"), el("dd", {}, fecha(s.inicio)),
      el("dt", {}, "Fin"), el("dd", {}, s.fin ? fecha(s.fin) + (s.fin_estimado ? " (estimado)" : "") : "Sigue abierta"),
      el("dt", {}, "Causa del fin"), el("dd", {}, s.causa_fin || "—"), el("dt", {}, "Tiempo activo"), el("dd", {}, duracion(s.duracion_activa_s))),
      el("p", { class: "aviso" }, "Tramos activos (en verde) entre el inicio y el fin:"), linea,
      el("div", { class: "leyenda" }, ...escala(inicio, fin, !s.fin))),
    el("section", { class: "tarjeta" }, el("h2", {}, "Inicio y conexión de red"), d.intento ? el("dl", { class: "dl" },
      el("dt", {}, "Resultado"), el("dd", {}, may(d.intento.resultado)), el("dt", {}, "Confianza"), el("dd", {}, may(d.intento.calidad)),
      el("dt", {}, "Motivo"), el("dd", {}, may(d.intento.motivo)),
      el("dt", {}, "Conexión"), el("dd", {}, d.intento.flujo_inicio ? `${fecha(d.intento.flujo_inicio)} desde ${d.intento.flujo_origen}:${d.intento.flujo_puerto}` : "Sin conexión asociada"))
      : el("p", { class: "aviso" }, "No hay un intento vinculado."),
    el("h2", {}, "Ejecutables permitidos"),
    d.procesos.length ? el("ul", {}, d.procesos.map((x) => el("li", {}, `${fHora.format(new Date(x.ts))} · `, el("span", { class: "mono" }, x.ejecutable))))
      : el("p", { class: "aviso" }, "Ninguno de la lista (Word, WordPad, Bloc de notas y la calculadora)."),
    el("h2", {}, "Programas a vigilar"),
    d.vigilados.length ? el("ul", {}, d.vigilados.map((x) => el("li", {}, `${fHora.format(new Date(x.ts))} · `, el("span", { class: "mono" }, x.ejecutable))))
      : el("p", { class: "aviso" }, "Ninguno (PowerShell, cmd, scripts, regedit, certutil)."))),
  el("section", { class: "tarjeta" }, el("h2", {}, "Evidencia"), tabla(["Hora", "Evento", "Detalle", "Cómo se vinculó", "Confianza"],
    d.eventos.map((e) => [fecha(e.ts), e.evento, e.detalle, may(e.metodo), may(e.confianza)]))));
}

// --- Alertas -------------------------------------------------------------------

VISTAS.alertas = async (v, id, p) => {
  if (id) return detalleAlerta(v, id);
  const lista = el("section", { class: "tarjeta" });
  const reglasVigentes = el("span", { class: "chip chip-reglas" }, "…");
  v.append(el("div", { class: "cabecera" }, el("h1", {}, "Alertas"), reglasVigentes),
    el("p", { class: "sub" }, "Calculadas con las versiones vigentes de las reglas."),
    filtros("#/alertas", p, [pastillas("Prioridad", "severidad", [["", "Todas"], ["Crítica", "Crítica"], ["Alta", "Alta"], ["Media", "Media"], ["Baja", "Baja"]], p.severidad),
      pastillas("Estado", "estado", [["", "Todos"], ...ESTADOS.map((x) => [x, may(x)])], p.estado)]), lista);
  const cargar = async (sondeo = false) => {
    const d = await api("GET", "/alerts" + consulta(p), undefined, { sondeo });
    reglasVigentes.textContent = d.ruleset;
    const abiertas = d.filas.filter((a) => a.estado === "nueva" || a.estado === "en revisión").length;
    lista.replaceChildren(el("p", { class: "nota-tabla" }, `${abiertas} ${abiertas === 1 ? "alerta abierta" : "alertas abiertas"} en esta lista`),
      tabla(["Alerta", "Hora", "Equipo", "Caso", "Puntaje", "Prioridad", "Patrón", "Estado"],
      d.filas.map((a) => [el("a", { class: "codigo", href: `#/alertas/${a.numero}` }, a.codigo), el("span", { class: "mono fecha" }, fecha(a.ocurrido)),
        el("span", { class: "nowrap" }, a.equipo), el("span", { class: "caso" }, caso(a.caso)), puntaje(a.score, a.severidad),
        el("span", { class: "prioridad " + sevClase(a.severidad).replace("sev ", "") }, a.severidad), may(a.etiquetas.join(", ")) || "—",
        el("span", { class: "etiqueta estado-alerta" }, may(a.estado))]), "No hay alertas con estos filtros.",
      (i) => "fila-" + sevClase(d.filas[i].severidad).replace("sev ", "")));
  };
  await cargar();
  sondear(cargar);
};

async function detalleAlerta(v, numero) {
  const a = await api("GET", `/alerts/${encodeURIComponent(numero)}`);
  const conjunto = a.reglas.filter((r) => r.rule_id === "R-01" || r.rule_id === "R-02");
  v.append(el("h1", {}, `Alerta ${a.codigo}`),
    el("dl", { class: "meta" }, meta([["Cuenta", a.cuenta], ["Origen", a.ip_origen], ["Equipo", a.equipo], ["Hora", fecha(a.ocurrido)], ["Estado", may(a.estado)]])),
    el("div", { class: "banda " + sevClase(a.severidad) }, el("div", { class: "nota" }, a.score, el("small", {}, " / 100")),
      el("strong", {}, `Prioridad ${a.severidad.toLowerCase()}`),
      el("p", {}, a.etiquetas.length ? a.etiquetas.join(", ").replace(/^./, (c) => c.toUpperCase()) + "." : "Sin patrón conocido."),
      medidor(a.score), el("div", { class: "marcas" }, ["Baja", "Media", "Alta", "Crítica"].map((t) => el("span", {}, t)))),
    el("section", { class: "tarjeta" }, el("h2", {}, "Motivos y evidencia"),
      tabla(["Regla", "Puntos", "Por qué", "Evidencia"], a.reglas.map((r) => [`${r.rule_id} (v${r.version})`, r.puntos, r.detalle,
        el("details", {}, el("summary", {}, `${r.evidencias.length} registro${r.evidencias.length === 1 ? "" : "s"}`),
          el("ul", {}, r.evidencias.map((e) => el("li", {}, `${fecha(e.ts)} · ${e.evento} · ${e.detalle}`))))])),
      conjunto.length === 2 ? el("p", { class: "aviso" }, `R-01 y R-02 suman como máximo 50 puntos (aquí ${conjunto[0].puntos} + ${conjunto[1].puntos}).`) : null,
      el("p", { class: "aviso" }, `Reglas: ${a.ruleset}`),
      a.session_uuid ? el("a", { class: "boton", href: `#/sesiones/${a.session_uuid}` }, "Abrir cronología") : null));
  const f = el("form", { class: "tarjeta" }, el("h2", {}, "Revisión"),
    el("div", { class: "filtros" }, pastillas("Estado", "estado", ESTADOS.map((x) => [x, may(x)]), a.estado),
      el("label", {}, "Nota", el("input", { name: "nota", value: a.nota || "", maxlength: 500, size: 50 })),
      el("button", { class: "boton principal", type: "submit" }, "Guardar")),
    el("p", { class: "aviso" }, a.revisado_por ? `Última revisión: ${a.revisado_por}, ${fecha(a.revisado_en)}.` : "Todavía sin revisar."),
    el("p", { class: "error", role: "alert" }));
  f.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    try {
      await api("POST", `/alerts/${a.numero}/estado`, { estado: f.estado.value, nota: f.nota.value || null });
      mostrar();
    } catch (e) { f.querySelector(".error").textContent = e.message; }
  });
  v.append(f);
}

// --- Reportes ------------------------------------------------------------------

VISTAS.reportes = async (v) => {
  // los filtros de origen, cuenta, resultado y confianza solo aplican a las conexiones
  const soloConexiones = el("div", {}, el("h3", {}, "Filtros"),
    el("div", { class: "filtros" }, campo("Origen", "origen", "", { placeholder: "Cualquiera" }), campo("Cuenta", "cuenta", "", { placeholder: "Cualquiera" })),
    el("div", { class: "filtros" }, pastillas("Resultado", "resultado", RESULTADOS, ""), pastillas("Confianza", "calidad", CALIDADES, "")));
  const descarga = (titulo, nota, atributos) => el("button", atributos, el("span", {}, el("b", {}, titulo), el("small", {}, nota)), icono("descargar"));
  const f = el("form", { class: "reportes" },
    el("section", { class: "tarjeta" },
      pastillas("Qué exportar", "tipo", [["conexiones", "Conexiones (intentos)"], ["alertas", "Alertas"]], "conexiones", "pastillas segmentado"),
      el("h3", {}, "Rango, hora de Perú"),
      el("div", { class: "filtros" }, campo("Desde", "desde", "", { type: "datetime-local" }), campo("Hasta", "hasta", "", { type: "datetime-local" })),
      el("p", { class: "aviso" }, "Sin fechas: conexiones de los últimos 7 días o alertas de los últimos 30."),
      soloConexiones),
    el("section", { class: "tarjeta exportar" }, el("h2", {}, "Exportar"),
      yo.rol === "analista" ? el("div", { class: "recuento" }, el("span", {}, "Filas que coinciden"), el("b", { id: "recuento" }, "—"),
        el("button", { class: "boton chico", type: "button", id: "contar" }, "Contar")) : null,
      descarga("Descargar CSV", "Hora UTC, con zona explícita", { class: "descarga principal", type: "submit" }),
      descarga("Descargar PDF", "Hora de Perú, para leer o imprimir", { class: "descarga", type: "button", id: "pdf" }),
      el("p", { class: "aviso con-icono" }, icono("escudo"), "Cada exportación queda registrada en la auditoría."),
      el("p", { class: "error", role: "alert" })));
  v.append(el("h1", {}, "Reportes"), el("p", { class: "sub" }, "Exporta conexiones o alertas con los filtros que necesites."), f);
  const datos = () => {
    const d = Object.fromEntries(new FormData(f));
    d.desde = aIso(d.desde); d.hasta = aIso(d.hasta);
    if (d.tipo === "alertas") for (const k of ["origen", "cuenta", "resultado", "calidad"]) delete d[k];
    return d;
  };
  f.addEventListener("change", (ev) => {
    if (ev.target.name !== "tipo") return;
    soloConexiones.hidden = ev.target.value === "alertas";
    if ($("#recuento")) $("#recuento").textContent = "—";
  });
  const contar = f.querySelector("#contar");
  if (contar) contar.addEventListener("click", async () => {
    const d = datos();
    try {
      // alertas: el mismo rango que usa el exporte (sin "hasta", ahora; sin "desde", 30 dias antes de "hasta")
      const hasta = d.hasta ? Date.parse(d.hasta) : Date.now();
      const desde = d.desde ? Date.parse(d.desde) : hasta - 30 * 864e5;
      const n = d.tipo === "conexiones" ? (await api("GET", "/connections" + consulta({ ...d, tipo: null, por_pagina: 1 }))).total
        : (await api("GET", "/alerts")).filas.filter((a) => Date.parse(a.ocurrido) >= desde && Date.parse(a.ocurrido) < hasta).length;
      $("#recuento").textContent = d.tipo === "alertas" ? `${n} ${n === 1 ? "vigente" : "vigentes"}` : String(n);
    } catch (e) { f.querySelector(".error").textContent = e.message; }
  });
  // la descarga es un GET normal: la cookie de sesion viaja sola y el servidor anota la exportacion
  const descargar = (formato) => {
    const a = el("a", { href: `/api/v1/export/${formato}` + consulta(datos()), download: "" });
    document.body.append(a);
    a.click();
    a.remove();
  };
  f.addEventListener("submit", (ev) => { ev.preventDefault(); descargar("csv"); });
  f.querySelector("#pdf").addEventListener("click", () => descargar("pdf"));
};

// --- Reglas --------------------------------------------------------------------

VISTAS.reglas = async (v) => {
  const d = await api("GET", "/rules");
  const puede = yo.rol === "responsable";
  const editor = el("div");
  v.append(el("div", { class: "cabecera" }, el("h1", {}, "Reglas"), el("span", { class: "chip chip-reglas" }, `${d.ruleset} vigente`)),
    el("p", { class: "sub" }, "Un cambio crea una versión nueva. Restituir vuelve a una versión anterior y reproduce su puntaje."),
    el("section", { class: "tarjeta" }, tabla(["Regla", "Descripción", "Parámetros", "Puntos", "Activa", puede ? "" : null].filter((x) => x !== null),
      d.reglas.map((r) => [el("span", { class: "regla" }, el("b", {}, r.rule_id), el("small", {}, `v${r.version_vigente}`)), r.descripcion || "",
        parametros(r.parametros),
        el("span", { class: "puntos " + (r.puntos >= 50 ? "sev-critica" : r.puntos >= 25 ? "sev-alta" : "") }, el("b", {}, r.puntos), barra(r.puntos)),
        // solo muestra el estado: se cambia con "Cambiar o restituir"
        el("span", { class: "interruptor" + (r.habilitada ? " encendido" : ""), role: "img", "aria-label": r.habilitada ? "Habilitada" : "Deshabilitada",
          title: r.habilitada ? "Habilitada" : "Deshabilitada" }),
        puede ? el("button", { class: "boton chico", type: "button", onclick: () => editar(r) }, "Cambiar o restituir") : null].filter((x) => x !== null)))),
    editor);
  if (!puede) v.append(el("p", { class: "aviso" }, "Solo el responsable del sistema puede cambiar las reglas."));

  function editar(r) {
    const f = el("form", { class: "tarjeta" }, el("h2", {}, `${r.rule_id}: versión nueva`),
      el("div", { class: "filtros" }, campo("Puntos (0 a 100)", "puntos", r.puntos, { type: "number", min: 0, max: 100, required: true }),
        el("label", {}, "Habilitada", el("input", { type: "checkbox", name: "habilitada", checked: r.habilitada })),
        el("label", {}, "Motivo del cambio", el("input", { name: "nota", maxlength: 500, size: 50, required: true }))),
      el("label", {}, "Parámetros (JSON)", el("textarea", { name: "parametros", spellcheck: "false" }, JSON.stringify(r.parametros, null, 2))),
      el("p", {}, el("button", { class: "boton principal", type: "submit" }, "Guardar versión nueva")),
      el("p", { class: "error", role: "alert" }),
      el("h2", {}, "Versiones"),
      tabla(["Versión", "Puntos", "Habilitada", "Parámetros", "Motivo", "Creada", ""], r.versiones.map((x) => [`v${x.version}`, x.puntos,
        x.habilitada ? "sí" : "no", el("span", { class: "mono" }, JSON.stringify(x.parametros)), x.nota || "—", fecha(x.creado),
        x.version === r.version_vigente ? "vigente" : el("button", { class: "boton chico", type: "button", onclick: () => restituir(r.rule_id, x.version) }, "Restituir")])));
    f.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      let parametros;
      try { parametros = JSON.parse(f.parametros.value); } catch (_) { f.querySelector(".error").textContent = "Los parámetros no son un JSON válido."; return; }
      if (!confirm(`¿Guardar la versión nueva de ${r.rule_id} y aplicarla?`)) return;
      try {
        await api("POST", `/rules/${r.rule_id}/versions`, { puntos: Number(f.puntos.value), habilitada: f.habilitada.checked, parametros, nota: f.nota.value });
        mostrar();
      } catch (e) { f.querySelector(".error").textContent = e.message; }
    });
    editor.replaceChildren(f);
    f.scrollIntoView({ behavior: "smooth" });
  }

  async function restituir(regla, version) {
    if (!confirm(`¿Volver ${regla} a la versión ${version}?`)) return;
    try { await api("POST", `/rules/${regla}/rollback`, { version }); mostrar(); } catch (e) { alert(e.message); }
  }
};

// --- Fuentes (administrador de TI) --------------------------------------------

function tablaFuentes(f) {
  const latido = (e, c) => { const x = e.componentes.find((y) => y.componente === c); return x ? hace(x.ultimo_latido) : "Sin latido"; };
  return el("div", {}, tabla(["Equipo", "Último evento", "Última recepción", "Colector", "Sensor", "Desfase de reloj"], f.equipos.map((e) => [
    e.equipo + (e.habilitado ? "" : " (deshabilitado)"), e.ultimo_evento ? `${fecha(e.ultimo_evento)} (${hace(e.ultimo_evento)})` : "Sin datos",
    hace(e.ultima_recepcion), latido(e, "colector"), latido(e, "sensor"), e.desfase_reloj_s === null ? "Sin dato" : `${e.desfase_reloj_s} s`])),
  el("p", { class: f.cola.error ? "mal" : "aviso" }, `Cola: ${f.cola.pendiente} pendientes, ${f.cola.error} con error, ${f.cola.listo} procesados.`));
}

VISTAS.fuentes = async (v) => {
  const cuerpo = el("section", { class: "tarjeta" });
  v.append(el("h1", {}, "Fuentes"), el("p", { class: "sub" }, "Frescura de cada fuente, latidos y atraso de la cola. Se actualiza cada 5 s."), cuerpo);
  const cargar = async (sondeo = false) => cuerpo.replaceChildren(tablaFuentes(await api("GET", "/sources/status", undefined, { sondeo })));
  await cargar();
  sondear(cargar);
};

// --- Auditoria (responsable) ------------------------------------------------------

VISTAS.auditoria = async (v, _id, p) => {
  v.append(el("h1", {}, "Auditoría"), el("p", { class: "sub" }, "Quién hizo qué, cuándo y con qué resultado. Por defecto, los últimos 30 días."),
    filtros("#/auditoria", p, [campo("Desde (hora de Perú)", "desde", aEntrada(p.desde), { type: "datetime-local" }),
      campo("Hasta", "hasta", aEntrada(p.hasta), { type: "datetime-local" }), campo("Usuario", "actor", p.actor),
      campo("Acción contiene", "accion", p.accion, { placeholder: "export" }),
      pastillas("Resultado", "resultado", [["", "Todos"], ["ok", "OK"], ["denegado", "Denegado"], ["fallo", "Fallo"]], p.resultado)]));
  const d = await api("GET", "/audit" + consulta({ ...p, por_pagina: 100 }));
  v.append(el("section", { class: "tarjeta" }, tabla(["Fecha", "Usuario", "Rol", "Acción", "Entidad", "Resultado", "Detalle", "IP"],
    d.filas.map((x) => [fecha(x.ts), x.actor, may(x.rol) || "—", el("span", { class: "mono" }, x.accion), x.entidad || "", el("span", { class: x.resultado === "ok" ? "ok" : "mal" }, x.resultado === "ok" ? "OK" : may(x.resultado)), x.detalle || "", x.ip || ""])),
  paginas(d, (n) => { location.hash = "#/auditoria" + consulta({ ...p, pagina: n }); })));
};

// --- arranque -------------------------------------------------------------------

api("GET", "/auth/yo").then((d) => { yo = d; entrar(); }).catch(() => mostrarAcceso(""));
