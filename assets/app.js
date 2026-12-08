/* =====================================================================
 * DARSR · Sistema de Gobernanza Activa y Cumplimiento · Empresa INKA
 * Aplicación estática (sin backend): persistencia en navegador (localStorage),
 * exportación/importación JSON y generación de PDF con jsPDF.
 * ===================================================================== */
(() => {
  'use strict';

  const KEY = 'darsr-inka-v1';
  const SEED_URL = 'data/proyecto-grupo7.json';

  /* Catálogo de pruebas del script scripts/audit_inka.py (debe mantenerse sincronizado) */
  const CHECKS = [
    ['AWS-01', 'MFA habilitado en la cuenta root', ['8.5', '5.17'], 'aws iam get-account-summary --query SummaryMap.AccountMFAEnabled'],
    ['AWS-02', 'Usuarios IAM con consola tienen MFA', ['8.5', '5.17'], 'aws iam list-mfa-devices --user-name <usuario>'],
    ['AWS-03', 'Mínimo privilegio IAM (sin AdministratorAccess directo, root sin access keys)', ['8.2', '5.15', '5.18'], 'aws iam list-attached-user-policies --user-name <usuario>'],
    ['AWS-04', 'Alerta de presupuesto AWS Budgets', ['8.6', '5.23'], 'aws budgets describe-budgets --account-id <id>'],
    ['AWS-05', 'VPC 10.{N}.0.0/16 creada', ['8.22', '8.27'], 'aws ec2 describe-vpcs --filters Name=cidr,Values=10.{N}.0.0/16'],
    ['AWS-06', 'Subred pública con IGW y privada sin ruta a Internet', ['8.22', '8.20'], 'aws ec2 describe-route-tables --filters Name=vpc-id,Values=<vpc>'],
    ['AWS-07', 'BD en subred privada sin IP pública', ['8.20', '8.22'], 'aws ec2 describe-instances --filters Name=tag:Name,Values=inka-g{N}-db --query "Reservations[].Instances[].PublicIpAddress"'],
    ['AWS-08', 'SG web: 80/443 público, 22 solo /32 admin', ['8.20', '8.21'], 'aws ec2 describe-security-groups --group-ids <sg-web>'],
    ['AWS-09', 'SG BD: 3306 exclusivamente desde SG web', ['8.20', '8.22'], 'aws ec2 describe-security-groups --group-ids <sg-db>'],
    ['AWS-10', 'Volúmenes EBS cifrados', ['8.24', '5.34'], 'aws ec2 describe-volumes --query "Volumes[].Encrypted"'],
    ['AWS-11', 'CloudTrail activo y multirregión', ['8.15', '8.16', '5.28'], 'aws cloudtrail get-trail-status --name inka-g{N}-trail'],
    ['AWS-12', 'IMDSv2 obligatorio', ['8.9'], 'aws ec2 describe-instances --query "Reservations[].Instances[].MetadataOptions.HttpTokens"'],
    ['EXT-01', 'Nmap: solo 22/80/443 expuestos', ['8.20', '8.21'], 'nmap -Pn -sT -p 21,22,23,80,443,445,3306,8080,8888 <IP_WEB>'],
    ['EXT-02', 'Acceso directo a 3306 denegado', ['8.20', '8.22'], 'nc -vz -w 4 <IP_WEB> 3306'],
    ['EXT-03', 'HTTP redirige a HTTPS', ['8.24', '5.14'], 'curl -sI http://<IP_WEB>/'],
    ['EXT-04', 'TLS 1.2/1.3 sin protocolos obsoletos', ['8.24', '5.14'], 'curl -vkI --tlsv1.2 https://<IP_WEB>/ ; openssl s_client -connect <IP_WEB>:443 -tls1_1'],
    ['EXT-05', 'Cabeceras de seguridad presentes', ['8.26', '8.28'], 'curl -skI https://<IP_WEB>/'],
    ['EXT-06', 'Sin divulgación de versión', ['8.9'], 'curl -skI https://<IP_WEB>/ | grep -i "server\\|x-powered"'],
    ['EXT-07', 'Cookie de sesión Secure/HttpOnly/SameSite', ['8.26', '8.5'], 'curl -skI https://<IP_WEB>/index.php | grep -i set-cookie'],
    ['EXT-08', 'Rutas sensibles denegadas (.bak, config, .git, .sql)', ['8.9', '8.12', '5.17'], 'curl -sk -o /dev/null -w "%{http_code}" https://<IP_WEB>/backup/config.php.bak'],
    ['EXT-09', 'admin.php exige autenticación', ['8.3', '5.15', '5.34', '8.5'], 'curl -sk -o /dev/null -w "%{http_code} %{redirect_url}" https://<IP_WEB>/admin.php'],
    ['EXT-10', 'Catálogo operativo conectado a la BD (E2E)', ['8.29'], 'curl -sk https://<IP_WEB>/index.php | grep -c "Agregar al carrito"'],
    ['EXT-11', 'Errores sin divulgación técnica', ['8.28', '8.26'], "curl -sk \"https://<IP_WEB>/index.php?q=%27%22\" | grep -i mysqli"],
    ['DB-01', 'inka_app con mínimo privilegio solo sobre inka_g{N} desde 10.{N}.1.0/24', ['8.2', '5.15', '5.18', '8.3'], "mysql -h 10.{N}.2.10 -u inka_app -p -e 'SHOW GRANTS'"],
    ['DB-02', 'Secretos fuera del webroot (inka.ini 0640)', ['5.17', '8.4'], 'stat -c %a /etc/inka/inka.ini'],
    ['DB-03', 'Credenciales heredadas eliminadas del servidor', ['5.17', '8.5'], 'sudo grep -rIl "Inka2026!\\|cisco" /var/www/'],
  ].map(([id, nombre, controles, cmd]) => ({ id, nombre, controles, cmd }));

  const VIEWS = [
    ['panel', 'Panel de resumen', '1'],
    ['alcance', 'Alcance del SGSI', '2'],
    ['inventario', 'Inventario de activos', '3'],
    ['hallazgos', 'Auditoría de brechas', '4'],
    ['responsabilidad', 'Responsabilidad compartida', '5'],
    ['soa', 'Declaración de Aplicabilidad', '6'],
    ['migracion', 'Migración a AWS', '7'],
    ['verificacion', 'Verificación automatizada', '8'],
    ['politica', 'Política de seguridad', '9'],
    ['documento', 'Documento PDF', '⎙'],
  ];

  const VECTORES = ['Identidad', 'Misconfigurations', 'Datos en Tránsito/Reposo', 'Exposición de Red'];
  const SEVERIDADES = ['Crítica', 'Alta', 'Media', 'Baja'];
  const ESTADOS_H = ['Abierto', 'En remediación', 'Remediado', 'Verificado'];
  const ESTADOS_SOA = ['Planificado', 'Implementado', 'Verificado'];
  const ESTADOS_ETAPA = ['Pendiente', 'En curso', 'Completada'];
  const CLASIF = ['Pública', 'Interna', 'Confidencial'];

  let S = null;

  /* ------------------------------------------------------------ utilidades */
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => [...r.querySelectorAll(s)];
  const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const G = () => (S && S.meta && String(S.meta.grupo || '').trim()) || 'N';
  const T = (s) => (typeof s === 'string' ? s.replaceAll('{N}', G()).replaceAll('{REGION}', (S.meta && S.meta.region) || 'us-east-1') : s);
  const TE = (s) => esc(T(s));
  const pct = (a, b) => (b ? Math.round((a / b) * 100) : 0);
  const iso = (id) => window.ISO27001.find((c) => c.id === id);
  const cmpCtrl = (a, b) => { const [x1, y1] = a.split('.').map(Number); const [x2, y2] = b.split('.').map(Number); return x1 - x2 || y1 - y2; };
  const uniq = (a) => [...new Set(a)];

  function toast(msg) {
    const t = $('#toast');
    t.textContent = msg;
    t.classList.add('show');
    clearTimeout(toast._t);
    toast._t = setTimeout(() => t.classList.remove('show'), 2200);
  }

  function save() {
    try {
      localStorage.setItem(KEY, JSON.stringify(S));
      $('#save-state').textContent = 'Guardado ' + new Date().toLocaleTimeString('es-CL');
    } catch (e) {
      $('#save-state').textContent = 'No se pudo guardar (almacenamiento lleno)';
    }
    $('#brand-group').textContent = 'Grupo ' + G();
  }

  function download(name, text, type = 'application/json') {
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([text], { type }));
    a.download = name;
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  }

  function emptyState() {
    return {
      $schema: 'darsr-inka/v1',
      meta: { grupo: 'N', integrantes: [], fecha: new Date().toISOString().slice(0, 10), region: 'us-east-1', urlSistema: 'https://darsr-grupo{N}.pages.dev', urlRepo: 'https://github.com/<usuario>/darsr-grupo{N}' },
      alcance: { sgsi: '', limites: [], exclusiones: [], objetivos: [], lineamientos: [] },
      inventario: [], hallazgos: [], responsabilidad: [], soa: {},
      migracion: { arquitectura: '', etapas: [], evidencias: [] },
      verificacion: { archivos: [], resultados: [] },
      politica: { general: { objetivo: '', alcance: '', roles: [], marco: [], lineamientos: [], sanciones: '', revision: '' }, especificas: [] },
      mfa: { documentado: false, instruccion: '', limitacion: '', requisitos: [], pasosRoot: [], pasosIAM: [], verificacion: [] },
    };
  }

  function normalize(d) {
    const base = emptyState();
    const out = Object.assign(base, d);
    out.meta = Object.assign(emptyState().meta, d.meta || {});
    out.alcance = Object.assign(emptyState().alcance, d.alcance || {});
    out.migracion = Object.assign(emptyState().migracion, d.migracion || {});
    out.verificacion = Object.assign(emptyState().verificacion, d.verificacion || {});
    out.politica = Object.assign(emptyState().politica, d.politica || {});
    out.politica.general = Object.assign(emptyState().politica.general, (d.politica || {}).general || {});
    out.mfa = Object.assign(emptyState().mfa, d.mfa || {});
    window.ISO27001.forEach((c) => {
      if (!out.soa[c.id]) out.soa[c.id] = { aplica: true, justificacion: '', estado: 'Planificado', implementacion: '', evidenciaManual: '', hallazgos: [] };
    });
    return out;
  }

  /* ------------------------------------------------------------ cálculos */
  /* Pruebas de MFA que pueden darse por cumplidas con el procedimiento documentado
   * (instrucción docente 01-12-2026: el entorno AWS de la actividad no permite activar MFA). */
  const MFA_CHECKS = ['AWS-01', 'AWS-02'];
  const mfaDoc = () => !!(S.mfa && S.mfa.documentado && (S.mfa.pasosRoot || []).length && (S.mfa.pasosIAM || []).length);
  /** Resultado efectivo: una prueba de MFA en FAIL o sin cargar se considera DOCUMENTADO si el procedimiento está registrado. */
  function effectiveResults() {
    const real = S.verificacion.resultados;
    if (!mfaDoc()) return real;
    const out = real.map((r) => (MFA_CHECKS.includes(r.id) && r.resultado !== 'PASS' ? Object.assign({}, r, { resultado: 'PASS', documentado: true, resultadoReal: r.resultado }) : r));
    MFA_CHECKS.forEach((id) => {
      if (!out.some((r) => r.id === id)) {
        const c = CHECKS.find((x) => x.id === id);
        out.push({ id, nombre: c.nombre, controles: c.controles, hallazgos: [], resultado: 'PASS', documentado: true, resultadoReal: 'SIN RESULTADO', evidencia: 'Procedimiento de activación de MFA documentado (sección 2 del documento técnico), según instrucción docente del 01-12-2026.', fuente: 'Procedimiento documentado', fecha: '' });
      }
    });
    return out;
  }
  const resLabel = (r) => (r && r.documentado ? 'DOCUMENTADO' : r ? r.resultado : '');
  function resultsFor(cid) {
    // La documentación de MFA solo reemplaza a AWS-01/AWS-02: sin ninguna otra prueba real cargada, el control queda sin evidencia.
    const realOtras = S.verificacion.resultados.filter((r) => (r.controles || []).includes(cid) && !MFA_CHECKS.includes(r.id));
    if (!realOtras.length) return S.verificacion.resultados.filter((r) => (r.controles || []).includes(cid));
    return effectiveResults().filter((r) => (r.controles || []).includes(cid));
  }
  function expectedChecks(cid) {
    return CHECKS.filter((c) => c.controles.includes(cid));
  }
  function hallazgosDeControl(cid) {
    const auto = S.hallazgos.filter((h) => (h.controles || []).includes(cid)).map((h) => h.id);
    return uniq([...(S.soa[cid] ? S.soa[cid].hallazgos || [] : []), ...auto]);
  }
  /** Estado de cumplimiento de un control de la SoA. */
  function controlStatus(cid) {
    const e = S.soa[cid];
    if (!e || !e.aplica) return { st: 'NO APLICA', modo: '—', rs: [] };
    const rs = resultsFor(cid);
    if (rs.length) {
      const fail = rs.filter((r) => r.resultado !== 'PASS');
      return { st: fail.length ? 'NO CUMPLE' : 'CUMPLE', modo: rs.some((r) => r.documentado) ? 'Automática + documentada' : 'Automática', rs, fail };
    }
    if (expectedChecks(cid).length) return { st: 'NO CUMPLE', modo: 'Automática', rs: [], sinEvidencia: true };
    if (e.estado === 'Verificado' && (e.evidenciaManual || '').trim()) return { st: 'CUMPLE', modo: 'Manual', rs: [] };
    if (e.estado === 'Implementado' && (e.evidenciaManual || '').trim()) return { st: 'POR VERIFICAR', modo: 'Manual', rs: [] };
    return { st: 'PLANIFICADO', modo: '—', rs: [] };
  }
  function isVerifiable(cid) {
    const s = controlStatus(cid);
    return s.modo.startsWith('Automática') || s.modo === 'Manual';
  }
  function hallazgoEstado(h) {
    const ids = h.verificacion || [];
    const eff = effectiveResults();
    const rs = ids.map((id) => eff.find((r) => r.id === id)).filter(Boolean);
    if (ids.length && rs.length === ids.length && rs.every((r) => r.resultado === 'PASS')) return 'Verificado';
    if (rs.some((r) => r.resultado !== 'PASS') && h.estado !== 'Abierto') return 'Falla verificación';
    return h.estado;
  }
  function metrics() {
    const aplicables = window.ISO27001.filter((c) => S.soa[c.id] && S.soa[c.id].aplica);
    const sts = aplicables.map((c) => ({ id: c.id, ...controlStatus(c.id) }));
    const cumple = sts.filter((s) => s.st === 'CUMPLE').length;
    const nocumple = sts.filter((s) => s.st === 'NO CUMPLE').length;
    const verificables = sts.filter((s) => isVerifiable(s.id));
    const verifOk = verificables.filter((s) => s.st === 'CUMPLE').length;
    const est = (e) => aplicables.filter((c) => S.soa[c.id].estado === e).length;
    const hEst = S.hallazgos.map(hallazgoEstado);
    const remediados = hEst.filter((e) => e === 'Remediado' || e === 'Verificado').length;
    const etapas = S.migracion.etapas || [];
    const avance = etapas.length ? Math.round(etapas.reduce((a, e) => a + Number(e.avance || 0), 0) / etapas.length) : 0;
    return {
      activos: S.inventario.length,
      activosOnPrem: S.inventario.filter((a) => /premise/i.test(a.ambito) && !/AWS/.test(a.ambito)).length,
      activosCloud: S.inventario.filter((a) => /AWS|Cloudflare/i.test(a.ambito)).length,
      hallazgos: S.hallazgos.length,
      remediados,
      verificados: hEst.filter((e) => e === 'Verificado').length,
      abiertos: hEst.filter((e) => e === 'Abierto' || e === 'Falla verificación').length,
      aplicables: aplicables.length,
      noAplica: window.ISO27001.length - aplicables.length,
      cumple, nocumple,
      cumplimiento: pct(cumple, aplicables.length),
      verificables: verificables.length,
      verifOk,
      cumplimientoVerif: pct(verifOk, verificables.length),
      planificado: est('Planificado'), implementado: est('Implementado'), verificado: est('Verificado'),
      avance,
      porSeveridad: SEVERIDADES.map((s) => [s, S.hallazgos.filter((h) => h.severidad === s).length, S.hallazgos.filter((h, i) => h.severidad === s && ['Remediado', 'Verificado'].includes(hEst[i])).length]),
      porVector: VECTORES.map((v) => [v, S.hallazgos.filter((h) => h.vector === v).length, S.hallazgos.filter((h, i) => h.vector === v && ['Remediado', 'Verificado'].includes(hEst[i])).length]),
      tests: S.verificacion.resultados.length,
      testsOk: S.verificacion.resultados.filter((r) => r.resultado === 'PASS').length,
      mfaDocumentado: mfaDoc(),
    };
  }

  /* ------------------------------------------------------------ badges */
  function badge(v) {
    const map = {
      'CUMPLE': 'b-ok', 'NO CUMPLE': 'b-bad', 'POR VERIFICAR': 'b-warn', 'PLANIFICADO': 'b-mute', 'NO APLICA': 'b-mute',
      'PASS': 'b-ok', 'FAIL': 'b-bad', 'DOCUMENTADO': 'b-info',
      'Crítica': 'b-crit', 'Alta': 'b-bad', 'Media': 'b-warn', 'Baja': 'b-info',
      'Abierto': 'b-bad', 'En remediación': 'b-warn', 'Remediado': 'b-info', 'Verificado': 'b-ok', 'Falla verificación': 'b-bad',
      'Planificado': 'b-mute', 'Implementado': 'b-info', 'No aplica': 'b-mute',
      'Pendiente': 'b-mute', 'En curso': 'b-warn', 'Completada': 'b-ok',
      'Pública': 'b-ok', 'Interna': 'b-info', 'Confidencial': 'b-bad',
      'AWS': 'b-warn', 'INKA': 'b-info', 'Compartida': 'b-ok',
    };
    return `<span class="badge ${map[v] || 'b-mute'}">${esc(v)}</span>`;
  }
  const chipsH = (ids) => (ids || []).map((id) => `<a class="chip" href="#hallazgos/${encodeURIComponent(id)}">${TE(id)}</a>`).join('');
  const chipsC = (ids) => (ids || []).slice().sort(cmpCtrl).map((id) => `<a class="chip" title="${esc((iso(id) || {}).nombre || '')}" href="#soa/${id}">${esc(id)}</a>`).join('');
  const chipsT = (ids) => (ids || []).map((id) => `<a class="chip" href="#verificacion/${id}">${esc(id)}</a>`).join('');

  /* ------------------------------------------------------------ formulario modal genérico */
  function openForm(title, fields, values, onSave, onDelete) {
    $('#modal-title').textContent = title;
    const f = $('#modal-form');
    f.innerHTML = `<div class="form-grid">${fields.map((fd) => {
      const v = values[fd.k];
      const cls = fd.full || ['textarea', 'list'].includes(fd.type) ? 'f full' : 'f';
      let input;
      if (fd.type === 'textarea') input = `<textarea name="${fd.k}" rows="${fd.rows || 3}">${esc(v)}</textarea>`;
      else if (fd.type === 'select') input = `<select name="${fd.k}">${fd.options.map((o) => `<option ${o === v ? 'selected' : ''}>${esc(o)}</option>`).join('')}</select>`;
      else if (fd.type === 'list') input = `<input type="text" name="${fd.k}" value="${esc((v || []).join(', '))}" placeholder="separados por coma">`;
      else if (fd.type === 'lines') input = `<textarea name="${fd.k}" rows="${fd.rows || 4}" placeholder="uno por línea">${esc((v || []).join('\n'))}</textarea>`;
      else if (fd.type === 'number') input = `<input type="number" name="${fd.k}" value="${esc(v)}" min="${fd.min ?? ''}" max="${fd.max ?? ''}">`;
      else if (fd.type === 'checkbox') input = `<span><input type="checkbox" name="${fd.k}" ${v ? 'checked' : ''}> Sí</span>`;
      else if (fd.type === 'image') input = `<input type="file" name="${fd.k}" accept="image/*"><span class="small muted">${v ? 'Captura adjunta (subir otra la reemplaza)' : 'Opcional: captura de pantalla'}</span>`;
      else input = `<input type="text" name="${fd.k}" value="${esc(v)}">`;
      return `<label class="${fd.type === 'lines' ? 'f full' : cls}">${esc(fd.label)}${input}${fd.help ? `<span class="small muted">${esc(fd.help)}</span>` : ''}</label>`;
    }).join('')}</div>
    <div class="foot">${onDelete ? '<button type="button" class="btn danger" data-del>Eliminar</button><span style="flex:1"></span>' : ''}
      <button type="button" class="btn ghost" data-cancel>Cancelar</button><button type="submit" class="btn">Guardar</button></div>`;
    $('#modal').hidden = false;
    setTimeout(() => { const first = f.querySelector('input,textarea,select'); if (first) first.focus(); }, 30);
    f.onsubmit = async (ev) => {
      ev.preventDefault();
      const out = Object.assign({}, values);
      for (const fd of fields) {
        const el = f.elements[fd.k];
        if (fd.type === 'list') out[fd.k] = el.value.split(',').map((s) => s.trim()).filter(Boolean);
        else if (fd.type === 'lines') out[fd.k] = el.value.split('\n').map((s) => s.trim()).filter(Boolean);
        else if (fd.type === 'number') out[fd.k] = Number(el.value || 0);
        else if (fd.type === 'checkbox') out[fd.k] = el.checked;
        else if (fd.type === 'image') { if (el.files[0]) out[fd.k] = await resizeImage(el.files[0]); }
        else out[fd.k] = el.value;
      }
      closeModal();
      onSave(out);
      save();
      render();
      toast('Cambios guardados');
    };
    $('[data-cancel]', f).onclick = closeModal;
    const del = $('[data-del]', f);
    if (del) del.onclick = () => { if (confirm('¿Eliminar este registro?')) { closeModal(); onDelete(); save(); render(); toast('Registro eliminado'); } };
  }
  function closeModal() { $('#modal').hidden = true; }

  function resizeImage(file, max = 1100) {
    return new Promise((resolve) => {
      const img = new Image();
      const rd = new FileReader();
      rd.onload = () => { img.src = rd.result; };
      img.onload = () => {
        const k = Math.min(1, max / Math.max(img.width, img.height));
        const c = document.createElement('canvas');
        c.width = Math.round(img.width * k); c.height = Math.round(img.height * k);
        c.getContext('2d').drawImage(img, 0, 0, c.width, c.height);
        resolve(c.toDataURL('image/jpeg', 0.78));
      };
      rd.readAsDataURL(file);
    });
  }

  /** Tabla CRUD genérica */
  function crudTable({ rows, cols, fields, title, onAdd, keyLabel }) {
    const id = 't' + Math.random().toString(36).slice(2, 8);
    setTimeout(() => {
      const root = document.getElementById(id);
      if (!root) return;
      $$('[data-edit]', root).forEach((b) => b.onclick = () => {
        const i = Number(b.dataset.edit);
        openForm(`Editar ${title}`, fields, rows[i], (v) => { rows[i] = v; }, () => rows.splice(i, 1));
      });
      const add = $('[data-add]', root);
      if (add) add.onclick = () => openForm(`Nuevo ${title}`, fields, onAdd ? onAdd() : {}, (v) => rows.push(v));
    });
    return `<div id="${id}"><div class="table-wrap"><table><thead><tr>${cols.map((c) => `<th>${esc(c.label)}</th>`).join('')}<th></th></tr></thead>
      <tbody>${rows.map((r, i) => `<tr>${cols.map((c) => `<td class="${c.wrap ? 'wrap' : ''}">${c.render ? c.render(r) : TE(r[c.k])}</td>`).join('')}
      <td><button class="btn ghost sm" data-edit="${i}" title="Editar ${esc(keyLabel ? r[keyLabel] : '')}">Editar</button></td></tr>`).join('') ||
      `<tr><td colspan="${cols.length + 1}" class="muted">Sin registros.</td></tr>`}</tbody></table></div>
      <div style="margin-top:10px"><button class="btn sm" data-add>+ Agregar ${esc(title)}</button></div></div>`;
  }

  function head(title, desc, actions = '') {
    return `<div class="page-head"><div><h1>${esc(title)}</h1>${desc ? `<p>${desc}</p>` : ''}</div><div class="actions">${actions}</div></div>`;
  }

  /* ============================================================ VISTAS */
  const views = {};

  /* ---------- 1. Panel ---------- */
  views.panel = () => {
    const m = metrics();
    const etapas = S.migracion.etapas || [];
    return head('Panel de resumen', `Migración segura de Empresa INKA a AWS · VPC <span class="mono">10.${esc(G())}.0.0/16</span> · indicadores calculados automáticamente a partir de los datos registrados.`,
      `<a class="btn ghost" href="#documento">Generar PDF</a>`) +
    (G() === 'N' ? `<div class="callout warn">Defina el <strong>número de grupo</strong> en <a href="#documento">Documento → Datos del proyecto</a>: el direccionamiento (10.N.0.0/16), los códigos H-GN-XX y los nombres de recursos se recalculan automáticamente.</div>` : '') +
    `<div class="grid g4">
      <div class="kpi"><div class="label">Activos inventariados</div><div class="value">${m.activos}</div><div class="sub">${m.activosOnPrem} on premise · ${m.activosCloud} cloud/híbridos</div></div>
      <div class="kpi"><div class="label">Hallazgos remediados</div><div class="value">${m.remediados}<span class="muted" style="font-size:16px"> / ${m.hallazgos}</span></div><div class="bar ok" style="margin-top:8px"><span style="width:${pct(m.remediados, m.hallazgos)}%"></span></div><div class="sub">${m.verificados} verificados · ${m.abiertos} abiertos</div></div>
      <div class="kpi"><div class="label">Cumplimiento SoA</div><div class="value">${m.cumplimiento}%</div><div class="bar ${m.nocumple ? 'bad' : 'ok'}" style="margin-top:8px"><span style="width:${m.cumplimiento}%"></span></div><div class="sub">${m.cumple} CUMPLE / ${m.aplicables} aplicables · ${m.nocumple} NO CUMPLE</div></div>
      <div class="kpi"><div class="label">Avance migración</div><div class="value">${m.avance}%</div><div class="bar" style="margin-top:8px"><span style="width:${m.avance}%"></span></div><div class="sub">${etapas.filter((e) => e.estado === 'Completada').length} de ${etapas.length} etapas completadas</div></div>
    </div>
    <div class="grid g2" style="margin-top:16px">
      <div class="card"><h2>Avance por etapa de migración</h2>
        ${etapas.map((e) => `<div class="stage"><span class="mono">${esc(e.id)}</span><span>${TE(e.nombre)}</span><span>${badge(e.estado)}</span><span class="mono" style="text-align:right">${Number(e.avance || 0)}%</span></div><div class="bar ${e.estado === 'Completada' ? 'ok' : ''}"><span style="width:${Number(e.avance || 0)}%"></span></div>`).join('') || '<p class="muted">Sin etapas.</p>'}
      </div>
      <div>
        <div class="card"><h2>Hallazgos por vector de riesgo</h2>
          <table><thead><tr><th>Vector</th><th>Detectados</th><th>Remediados</th><th style="width:35%"></th></tr></thead><tbody>
          ${m.porVector.map(([v, n, r]) => `<tr><td>${esc(v)}</td><td>${n}</td><td>${r}</td><td><div class="bar ok"><span style="width:${pct(r, n)}%"></span></div></td></tr>`).join('')}
          </tbody></table></div>
        <div class="card"><h2>Hallazgos por severidad</h2>
          <table><thead><tr><th>Severidad</th><th>Detectados</th><th>Remediados</th></tr></thead><tbody>
          ${m.porSeveridad.map(([s, n, r]) => `<tr><td>${badge(s)}</td><td>${n}</td><td>${r}</td></tr>`).join('')}
          </tbody></table></div>
      </div>
    </div>
    <div class="grid g3">
      <div class="kpi"><div class="label">Controles SoA (ISO/IEC 27001:2022)</div><div class="value">${m.aplicables}<span class="muted" style="font-size:16px"> / 93</span></div><div class="sub">${m.noAplica} excluidos con justificación</div></div>
      <div class="kpi"><div class="label">Estado de implementación</div><div class="sub" style="margin-top:8px">${badge('Planificado')} ${m.planificado} &nbsp; ${badge('Implementado')} ${m.implementado} &nbsp; ${badge('Verificado')} ${m.verificado}</div></div>
      <div class="kpi"><div class="label">Pruebas técnicas cargadas</div><div class="value">${m.testsOk}<span class="muted" style="font-size:16px"> / ${m.tests}</span></div><div class="sub">${m.verifOk}/${m.verificables} controles verificables en CUMPLE (${m.cumplimientoVerif}%)</div></div>
    </div>`;
  };

  /* ---------- 2. Alcance ---------- */
  views.alcance = () => {
    const a = S.alcance;
    setTimeout(() => {
      $$('[data-bind]').forEach((el) => el.onchange = () => {
        const k = el.dataset.bind;
        if (el.dataset.lines !== undefined) a[k] = el.value.split('\n').map((s) => s.trim()).filter(Boolean);
        else a[k] = el.value;
        save(); toast('Alcance actualizado');
      });
    });
    return head('Alcance del SGSI', 'Alcance, límites, objetivos de seguridad de la migración y lineamientos de control de acceso (IAM, mínimo privilegio, MFA obligatorio y criptografía).') +
      `<div class="card"><h2>Declaración de alcance</h2><textarea data-bind="sgsi" rows="7">${esc(a.sgsi)}</textarea>
       <p class="small muted">Vista con grupo aplicado: ${TE(a.sgsi).slice(0, 220)}…</p></div>
       <div class="grid g2"><div class="card"><h2>Límites</h2><textarea data-bind="limites" data-lines rows="7">${esc(a.limites.join('\n'))}</textarea></div>
       <div class="card"><h2>Exclusiones justificadas</h2><textarea data-bind="exclusiones" data-lines rows="7">${esc(a.exclusiones.join('\n'))}</textarea></div></div>
       <div class="card"><h2>Objetivos de seguridad de la migración</h2>${crudTable({
        rows: a.objetivos, title: 'objetivo', keyLabel: 'id',
        cols: [{ k: 'id', label: 'ID' }, { k: 'objetivo', label: 'Objetivo', wrap: true }, { k: 'indicador', label: 'Indicador / meta', wrap: true }],
        fields: [{ k: 'id', label: 'ID' }, { k: 'objetivo', label: 'Objetivo', type: 'textarea' }, { k: 'indicador', label: 'Indicador', type: 'textarea' }],
        onAdd: () => ({ id: 'OS-' + String(a.objetivos.length + 1).padStart(2, '0') }),
      })}</div>
       <div class="card"><h2>Lineamientos de control de acceso y criptografía</h2>${crudTable({
        rows: a.lineamientos, title: 'lineamiento', keyLabel: 'tema',
        cols: [{ k: 'tema', label: 'Tema' }, { k: 'texto', label: 'Lineamiento', wrap: true }],
        fields: [{ k: 'tema', label: 'Tema' }, { k: 'texto', label: 'Lineamiento', type: 'textarea', rows: 4 }],
      })}</div>` + mfaCard();
  };

  /** Procedimiento de activación de MFA (cuenta root y usuarios IAM), documentado por instrucción docente. */
  function mfaCard() {
    const f = S.mfa;
    setTimeout(() => {
      $$('[data-mfa]').forEach((el) => el.onchange = () => {
        const k = el.dataset.mfa;
        if (el.type === 'checkbox') f[k] = el.checked;
        else if (el.dataset.lines !== undefined) f[k] = el.value.split('\n').map((x) => x.trim()).filter(Boolean);
        else f[k] = el.value;
        save(); render(); toast('Procedimiento MFA actualizado');
      });
    });
    const ok = mfaDoc();
    const ol = (arr) => `<ol class="steps">${(arr || []).map((t) => `<li>${TE(t)}</li>`).join('')}</ol>`;
    return `<div class="card" id="mfa"><h2>Procedimiento de activación de MFA (cuenta root y usuarios IAM)</h2>
      <div class="callout ${ok ? '' : 'warn'}">${ok
        ? `Procedimiento documentado: las pruebas <span class="mono">AWS-01</span> y <span class="mono">AWS-02</span> se consideran <strong>DOCUMENTADO</strong> en la verificación si no pueden ejecutarse o fallan en el entorno de la actividad.`
        : 'Complete los pasos y marque «Procedimiento documentado» para que AWS-01 y AWS-02 se den por cumplidas según la instrucción docente.'}</div>
      <label class="f"><span><input type="checkbox" data-mfa="documentado" ${f.documentado ? 'checked' : ''}> Procedimiento documentado en reemplazo de la activación (entorno AWS sin soporte de MFA)</span></label>
      <div class="form-grid" style="margin-top:10px">
        <label class="f full">Instrucción docente<textarea data-mfa="instruccion" rows="3">${esc(f.instruccion)}</textarea></label>
        <label class="f full">Limitación del entorno<textarea data-mfa="limitacion" rows="3">${esc(f.limitacion)}</textarea></label>
        <label class="f full">Requisitos (uno por línea)<textarea data-mfa="requisitos" data-lines rows="4">${esc((f.requisitos || []).join('\n'))}</textarea></label>
        <label class="f full">A. Activar MFA en el usuario raíz (un paso por línea)<textarea data-mfa="pasosRoot" data-lines rows="8">${esc((f.pasosRoot || []).join('\n'))}</textarea></label>
        <label class="f full">B. Activar MFA en los usuarios IAM (un paso por línea)<textarea data-mfa="pasosIAM" data-lines rows="8">${esc((f.pasosIAM || []).join('\n'))}</textarea></label>
        <label class="f full">C. Verificación (un comando por línea)<textarea data-mfa="verificacion" data-lines rows="4" class="mono">${esc((f.verificacion || []).join('\n'))}</textarea></label>
      </div>
      <details style="margin-top:10px"><summary class="small">Vista previa con el grupo aplicado</summary>
        <h3>A. Usuario raíz</h3>${ol(f.pasosRoot)}<h3>B. Usuarios IAM</h3>${ol(f.pasosIAM)}<h3>C. Verificación</h3><pre>${(f.verificacion || []).map(TE).join('\n')}</pre></details></div>`;
  }

  /* ---------- 3. Inventario ---------- */
  views.inventario = () => {
    const fields = [
      { k: 'id', label: 'ID' }, { k: 'nombre', label: 'Nombre' }, { k: 'tipo', label: 'Tipo' },
      { k: 'ambito', label: 'Ámbito', type: 'select', options: ['On premise', 'AWS', 'On premise → AWS', 'Cloudflare Pages / GitHub'] },
      { k: 'zona', label: 'Zona' }, { k: 'ip', label: 'Dirección IP' }, { k: 'servicio', label: 'Servicio', full: true },
      { k: 'clasificacion', label: 'Clasificación', type: 'select', options: CLASIF }, { k: 'responsable', label: 'Responsable' },
    ];
    const c = (k) => S.inventario.filter((a) => a.clasificacion === k).length;
    return head('Inventario de activos críticos', 'Activos on premise y on cloud con tipo, zona, dirección IP, servicio, clasificación de la información y responsable.') +
      `<div class="grid g3" style="margin-bottom:16px">${CLASIF.map((k) => `<div class="kpi"><div class="label">${esc(k)}</div><div class="value">${c(k)}</div></div>`).join('')}</div>
      <div class="card">${crudTable({
        rows: S.inventario, title: 'activo', keyLabel: 'id', fields,
        cols: [{ k: 'id', label: 'ID' }, { k: 'nombre', label: 'Activo' }, { k: 'tipo', label: 'Tipo' }, { k: 'ambito', label: 'Ámbito' }, { k: 'zona', label: 'Zona' },
          { k: 'ip', label: 'IP', render: (r) => `<span class="mono">${TE(r.ip)}</span>` }, { k: 'servicio', label: 'Servicio', wrap: true },
          { k: 'clasificacion', label: 'Clasificación', render: (r) => badge(r.clasificacion) }, { k: 'responsable', label: 'Responsable' },
          { k: 'h', label: 'Hallazgos', render: (r) => chipsH(S.hallazgos.filter((h) => h.activo === r.id).map((h) => h.id)) }],
        onAdd: () => ({ id: 'A-' + String(S.inventario.length + 1).padStart(2, '0'), clasificacion: 'Interna', ambito: 'AWS' }),
      })}</div>`;
  };

  /* ---------- 4. Hallazgos ---------- */
  views.hallazgos = (focus) => {
    const fl = views.hallazgos.filter || (views.hallazgos.filter = { vector: '', sev: '', est: '' });
    const rows = S.hallazgos.filter((h) => (!fl.vector || h.vector === fl.vector) && (!fl.sev || h.severidad === fl.sev) && (!fl.est || hallazgoEstado(h) === fl.est));
    const fields = [
      { k: 'id', label: 'Código (H-G{N}-XX)', help: 'Use {N} para el número de grupo' }, { k: 'activo', label: 'Activo (ID inventario)' },
      { k: 'titulo', label: 'Título', full: true },
      { k: 'vector', label: 'Vector de riesgo', type: 'select', options: VECTORES }, { k: 'categoria', label: 'Categoría' },
      { k: 'tipo', label: 'Tipo', type: 'select', options: ['Vulnerabilidad', 'Mala configuración', 'Amenaza'] }, { k: 'severidad', label: 'Severidad', type: 'select', options: SEVERIDADES },
      { k: 'descripcion', label: 'Descripción', type: 'textarea' }, { k: 'evidencia', label: 'Evidencia técnica', type: 'textarea' },
      { k: 'comando', label: 'Comando de reproducción', type: 'textarea' }, { k: 'remediacion', label: 'Remediación', type: 'textarea' },
      { k: 'controles', label: 'Controles SoA (ISO 27001:2022)', type: 'list' }, { k: 'verificacion', label: 'Pruebas de verificación (IDs)', type: 'list' },
      { k: 'estado', label: 'Estado', type: 'select', options: ESTADOS_H },
    ];
    setTimeout(() => {
      $$('[data-flt]').forEach((s) => s.onchange = () => { fl[s.dataset.flt] = s.value; render(); });
      $$('[data-edit-h]').forEach((b) => b.onclick = () => {
        const i = S.hallazgos.findIndex((h) => h.id === b.dataset.editH);
        openForm('Editar hallazgo', fields, S.hallazgos[i], (v) => { S.hallazgos[i] = v; }, () => S.hallazgos.splice(i, 1));
      });
      const add = $('[data-add-h]');
      if (add) add.onclick = () => openForm('Nuevo hallazgo', fields, { id: 'H-G{N}-' + String(S.hallazgos.length + 1).padStart(2, '0'), estado: 'Abierto', controles: [], verificacion: [] }, (v) => S.hallazgos.push(v));
      if (focus) { const el = document.getElementById('h-' + focus); if (el) { el.open = true; el.scrollIntoView({ behavior: 'smooth', block: 'start' }); el.classList.add('hl'); } }
    });
    const sel = (k, opts, lab) => `<select data-flt="${k}"><option value="">${lab}: todos</option>${opts.map((o) => `<option ${fl[k] === o ? 'selected' : ''}>${esc(o)}</option>`).join('')}</select>`;
    return head('Auditoría técnica de brechas', 'Amenazas, vulnerabilidades y malas configuraciones por activo, clasificadas según los vectores de riesgo de Empresa INKA, con evidencia técnica reproducible y vínculo a controles de la SoA.',
      `<button class="btn" data-add-h>+ Nuevo hallazgo</button>`) +
      `<div class="filters">${sel('vector', VECTORES, 'Vector')}${sel('sev', SEVERIDADES, 'Severidad')}${sel('est', [...ESTADOS_H, 'Falla verificación'], 'Estado')}<span class="muted" style="align-self:center">${rows.length} de ${S.hallazgos.length}</span></div>
      <div class="card"><div class="table-wrap"><table><thead><tr><th>Código</th><th>Activo</th><th>Vector</th><th>Severidad</th><th>Hallazgo</th><th>Controles SoA</th><th>Estado</th></tr></thead><tbody>
      ${rows.map((h) => `<tr><td><a class="chip" href="#hallazgos/${encodeURIComponent(h.id)}">${TE(h.id)}</a></td><td class="mono">${esc(h.activo)}</td><td>${esc(h.vector)}</td><td>${badge(h.severidad)}</td><td class="wrap">${TE(h.titulo)}</td><td>${chipsC(h.controles)}</td><td>${badge(hallazgoEstado(h))}</td></tr>`).join('')}
      </tbody></table></div></div>
      ${rows.map((h) => {
        const a = S.inventario.find((x) => x.id === h.activo);
        return `<details class="card" id="h-${esc(h.id)}"><summary style="cursor:pointer"><strong>${TE(h.id)}</strong> · ${TE(h.titulo)} &nbsp;${badge(h.severidad)} ${badge(hallazgoEstado(h))}</summary>
        <div style="margin-top:12px"><dl class="meta">
          <dt>Activo</dt><dd>${esc(h.activo)} — ${TE(a ? a.nombre : '')} ${a ? `<span class="mono muted">${TE(a.ip)}</span>` : ''}</dd>
          <dt>Vector / categoría</dt><dd>${esc(h.vector)} · ${esc(h.categoria)} · ${esc(h.tipo)}</dd>
          <dt>Descripción</dt><dd>${TE(h.descripcion)}</dd>
          <dt>Evidencia técnica</dt><dd>${TE(h.evidencia)}</dd>
          <dt>Reproducción</dt><dd><pre>${TE(h.comando)}</pre></dd>
          <dt>Remediación</dt><dd>${TE(h.remediacion)}</dd>
          <dt>Controles SoA</dt><dd>${chipsC(h.controles)}</dd>
          <dt>Verificación</dt><dd>${chipsT(h.verificacion) || '<span class="muted">Verificación manual</span>'} ${(h.verificacion || []).map((id) => { const r = effectiveResults().find((x) => x.id === id); return r ? badge(resLabel(r)) : ''; }).join(' ')}</dd>
        </dl><div style="margin-top:10px"><button class="btn ghost sm" data-edit-h="${esc(h.id)}">Editar</button></div></div></details>`;
      }).join('')}`;
  };

  /* ---------- 5. Responsabilidad compartida ---------- */
  views.responsabilidad = () => {
    const n = (r) => S.responsabilidad.filter((x) => x.responsable === r).length;
    return head('Matriz de Responsabilidad Compartida', 'Delimitación explícita entre los controles operados por AWS ("seguridad DE la nube") y los controles bajo responsabilidad de Empresa INKA ("seguridad EN la nube").') +
      `<div class="grid g3" style="margin-bottom:16px">
        <div class="kpi"><div class="label">Operados por AWS</div><div class="value">${n('AWS')}</div><div class="sub">Seguridad física, hipervisor, infraestructura global</div></div>
        <div class="kpi"><div class="label">Responsabilidad de INKA</div><div class="value">${n('INKA')}</div><div class="sub">IAM, SG, SO, BD, aplicación, datos</div></div>
        <div class="kpi"><div class="label">Compartidos</div><div class="value">${n('Compartida')}</div><div class="sub">Cifrado EBS/KMS, registro de eventos</div></div></div>
      <div class="card">${crudTable({
        rows: S.responsabilidad, title: 'control', keyLabel: 'control',
        cols: [{ k: 'capa', label: 'Capa' }, { k: 'control', label: 'Control', wrap: true }, { k: 'responsable', label: 'Responsable', render: (r) => badge(r.responsable) },
          { k: 'aws', label: 'AWS', wrap: true }, { k: 'inka', label: 'Empresa INKA', wrap: true }, { k: 'controles', label: 'ISO 27001', render: (r) => chipsC(r.controles) }],
        fields: [{ k: 'capa', label: 'Capa' }, { k: 'responsable', label: 'Responsable', type: 'select', options: ['AWS', 'INKA', 'Compartida'] },
          { k: 'control', label: 'Control', full: true }, { k: 'aws', label: 'Qué hace AWS', type: 'textarea' }, { k: 'inka', label: 'Qué hace INKA', type: 'textarea' },
          { k: 'controles', label: 'Controles ISO 27001:2022', type: 'list' }],
        onAdd: () => ({ responsable: 'INKA', controles: [] }),
      })}</div>`;
  };

  /* ---------- 6. SoA ---------- */
  views.soa = (focus) => {
    const fl = views.soa.filter || (views.soa.filter = { tema: '', aplica: '', estado: '', q: '' });
    const rows = window.ISO27001.filter((c) => {
      const e = S.soa[c.id];
      return (!fl.tema || c.tema === fl.tema) && (!fl.aplica || String(e.aplica) === fl.aplica) && (!fl.estado || e.estado === fl.estado) &&
        (!fl.q || (c.id + ' ' + c.nombre + ' ' + e.justificacion).toLowerCase().includes(fl.q.toLowerCase()));
    });
    const m = metrics();
    setTimeout(() => {
      $$('[data-flt]').forEach((s) => s.onchange = () => { fl[s.dataset.flt] = s.value; render(); });
      const q = $('[data-q]'); if (q) q.onchange = () => { fl.q = q.value; render(); };
      $$('[data-aplica]').forEach((cb) => cb.onchange = () => {
        const e = S.soa[cb.dataset.aplica]; e.aplica = cb.checked;
        if (!cb.checked) e.estado = 'No aplica'; else if (e.estado === 'No aplica') e.estado = 'Planificado';
        save(); render();
      });
      $$('[data-estado]').forEach((s) => s.onchange = () => { S.soa[s.dataset.estado].estado = s.value; save(); render(); });
      $$('[data-edit-c]').forEach((b) => b.onclick = () => {
        const cid = b.dataset.editC; const c = iso(cid);
        openForm(`${cid} · ${c.nombre}`, [
          { k: 'aplica', label: 'Aplica', type: 'checkbox' }, { k: 'estado', label: 'Estado', type: 'select', options: [...ESTADOS_SOA, 'No aplica'] },
          { k: 'justificacion', label: 'Justificación (inclusión / exclusión)', type: 'textarea' },
          { k: 'implementacion', label: 'Implementación', type: 'textarea' },
          { k: 'evidenciaManual', label: 'Evidencia (verificación manual)', type: 'textarea', help: 'Requerida para controles sin prueba automatizada' },
          { k: 'hallazgos', label: 'Hallazgos vinculados manualmente', type: 'list', help: 'Los hallazgos que referencian este control se vinculan automáticamente' },
        ], S.soa[cid], (v) => { if (!v.aplica) v.estado = 'No aplica'; S.soa[cid] = v; });
      });
      if (focus) { const el = document.getElementById('c-' + focus.replace('.', '-')); if (el) { el.scrollIntoView({ behavior: 'smooth', block: 'center' }); el.classList.add('hl'); } }
    });
    const sel = (k, opts, lab) => `<select data-flt="${k}"><option value="">${lab}: todos</option>${opts.map((o) => `<option value="${esc(o[0] ?? o)}" ${fl[k] === String(o[0] ?? o) ? 'selected' : ''}>${esc(o[1] ?? o)}</option>`).join('')}</select>`;
    return head('Declaración de Aplicabilidad (SoA)', 'Catálogo completo de los 93 controles del Anexo A de ISO/IEC 27001:2022. El grupo selecciona y justifica los controles aplicables, registra su estado y los vincula con los hallazgos H-GN-XX. Reemplaza a la matriz de riesgos tradicional.') +
      `<div class="grid g4" style="margin-bottom:16px">
        <div class="kpi"><div class="label">Aplicables</div><div class="value">${m.aplicables}</div><div class="sub">${m.noAplica} no aplican</div></div>
        <div class="kpi"><div class="label">Planificado</div><div class="value">${m.planificado}</div></div>
        <div class="kpi"><div class="label">Implementado</div><div class="value">${m.implementado}</div></div>
        <div class="kpi"><div class="label">Verificado</div><div class="value">${m.verificado}</div></div></div>
      <div class="filters">${sel('tema', ['Organizacional', 'Personas', 'Físico', 'Tecnológico'], 'Tema')}${sel('aplica', [['true', 'Aplica'], ['false', 'No aplica']], 'Aplicabilidad')}${sel('estado', [...ESTADOS_SOA, 'No aplica'], 'Estado')}
        <input type="text" data-q placeholder="Buscar control…" value="${esc(fl.q)}"><span class="muted" style="align-self:center">${rows.length} controles</span></div>
      <div class="card"><div class="table-wrap"><table><thead><tr><th>Control</th><th>Nombre</th><th>Aplica</th><th>Estado</th><th>Justificación / implementación</th><th>Hallazgos</th><th>Verificación</th><th></th></tr></thead><tbody>
      ${rows.map((c) => {
        const e = S.soa[c.id]; const st = controlStatus(c.id);
        return `<tr id="c-${c.id.replace('.', '-')}"><td class="mono"><strong>${c.id}</strong><div class="small muted">${c.tema}</div></td><td>${esc(c.nombre)}</td>
          <td><input type="checkbox" data-aplica="${c.id}" ${e.aplica ? 'checked' : ''} aria-label="Aplica ${c.id}"></td>
          <td>${e.aplica ? `<select data-estado="${c.id}">${ESTADOS_SOA.map((o) => `<option ${o === e.estado ? 'selected' : ''}>${o}</option>`).join('')}</select>` : badge('No aplica')}</td>
          <td class="wrap">${TE(e.justificacion)}${e.implementacion ? `<div class="small muted" style="margin-top:4px">↳ ${TE(e.implementacion)}</div>` : ''}</td>
          <td>${chipsH(hallazgosDeControl(c.id))}</td>
          <td>${badge(st.st)}<div class="small muted">${st.modo !== '—' ? st.modo : ''}</div></td>
          <td><button class="btn ghost sm" data-edit-c="${c.id}">Editar</button></td></tr>`;
      }).join('')}</tbody></table></div></div>`;
  };

  /* ---------- 7. Migración ---------- */
  function archSVG() {
    const n = G();
    return `<svg class="arch" viewBox="0 0 900 330" xmlns="http://www.w3.org/2000/svg" font-family="system-ui,sans-serif" font-size="12">
      <defs><marker id="ar" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0 0L10 5L0 10z" fill="#475569"/></marker></defs>
      <rect x="10" y="125" width="110" height="60" rx="8" fill="#f1f5f9" stroke="#94a3b8"/><text x="65" y="150" text-anchor="middle" font-weight="700">Internet</text><text x="65" y="168" text-anchor="middle" fill="#64748b">clientes / admin</text>
      <rect x="150" y="10" width="740" height="310" rx="12" fill="#fff7ed" stroke="#f59e0b" stroke-dasharray="6 4"/><text x="165" y="32" font-weight="700" fill="#b45309">AWS · ${esc(S.meta.region || 'us-east-1')} · CloudTrail · Budgets · IAM+MFA</text>
      <rect x="175" y="45" width="700" height="260" rx="10" fill="#f8fafc" stroke="#0f766e"/><text x="190" y="66" font-weight="700" fill="#0f766e">VPC inka-g${esc(n)}-vpc · 10.${esc(n)}.0.0/16</text>
      <rect x="190" y="130" width="70" height="50" rx="6" fill="#0f766e"/><text x="225" y="160" text-anchor="middle" fill="#fff" font-weight="700">IGW</text>
      <rect x="290" y="80" width="260" height="205" rx="8" fill="#ecfdf5" stroke="#10b981"/><text x="305" y="100" font-weight="700" fill="#047857">Subred pública 10.${esc(n)}.1.0/24</text>
      <rect x="310" y="115" width="220" height="90" rx="8" fill="#fff" stroke="#10b981"/><text x="420" y="138" text-anchor="middle" font-weight="700">EC2 inka-g${esc(n)}-web</text><text x="420" y="156" text-anchor="middle">10.${esc(n)}.1.10 · Apache+PHP</text><text x="420" y="174" text-anchor="middle" fill="#64748b">HTTPS TLS1.2/1.3 · EBS cifrado</text><text x="420" y="192" text-anchor="middle" fill="#64748b">IMDSv2</text>
      <rect x="310" y="220" width="220" height="50" rx="6" fill="#d1fae5" stroke="#10b981"/><text x="420" y="240" text-anchor="middle" font-weight="600">sg-web</text><text x="420" y="258" text-anchor="middle" font-size="11">80/443 ← 0.0.0.0/0 · 22 ← IP admin/32</text>
      <rect x="590" y="80" width="270" height="205" rx="8" fill="#eff6ff" stroke="#3b82f6"/><text x="605" y="100" font-weight="700" fill="#1d4ed8">Subred privada 10.${esc(n)}.2.0/24</text>
      <rect x="615" y="115" width="220" height="90" rx="8" fill="#fff" stroke="#3b82f6"/><text x="725" y="138" text-anchor="middle" font-weight="700">EC2 inka-g${esc(n)}-db</text><text x="725" y="156" text-anchor="middle">10.${esc(n)}.2.10 · MariaDB</text><text x="725" y="174" text-anchor="middle" fill="#64748b">inka_g${esc(n)} · sin IP pública</text><text x="725" y="192" text-anchor="middle" fill="#64748b">EBS cifrado · sin ruta a Internet</text>
      <rect x="615" y="220" width="220" height="50" rx="6" fill="#dbeafe" stroke="#3b82f6"/><text x="725" y="240" text-anchor="middle" font-weight="600">sg-db</text><text x="725" y="258" text-anchor="middle" font-size="11">3306 ← sg-web únicamente</text>
      <line x1="120" y1="155" x2="188" y2="155" stroke="#475569" stroke-width="2" marker-end="url(#ar)"/>
      <line x1="260" y1="155" x2="308" y2="155" stroke="#475569" stroke-width="2" marker-end="url(#ar)"/>
      <line x1="530" y1="160" x2="613" y2="160" stroke="#475569" stroke-width="2" marker-end="url(#ar)"/><text x="571" y="152" text-anchor="middle" font-size="11">3306</text>
    </svg>`;
  }

  views.migracion = () => {
    const mg = S.migracion;
    setTimeout(() => {
      const ta = $('[data-arch]'); if (ta) ta.onchange = () => { mg.arquitectura = ta.value; save(); toast('Arquitectura actualizada'); };
      $$('[data-et-estado]').forEach((s) => s.onchange = () => { const e = mg.etapas[s.dataset.etEstado]; e.estado = s.value; if (s.value === 'Completada') e.avance = 100; if (s.value === 'Pendiente') e.avance = 0; save(); render(); });
      $$('[data-et-avance]').forEach((s) => s.onchange = () => { const e = mg.etapas[s.dataset.etAvance]; e.avance = Math.max(0, Math.min(100, Number(s.value))); e.estado = e.avance >= 100 ? 'Completada' : e.avance > 0 ? 'En curso' : 'Pendiente'; save(); render(); });
    });
    return head('Plan de migración a AWS', 'Plan por etapas con estado de avance, arquitectura destino y registro de evidencias de implementación (identificadores de recursos, reglas configuradas y capturas).') +
      `<div class="card"><h2>Arquitectura destino</h2>${archSVG()}<textarea data-arch rows="4" style="margin-top:10px">${esc(mg.arquitectura)}</textarea></div>
      <div class="card"><h2>Etapas</h2><div class="table-wrap"><table><thead><tr><th>ID</th><th>Etapa</th><th>Descripción</th><th>Estado</th><th>Avance %</th></tr></thead><tbody>
      ${mg.etapas.map((e, i) => `<tr><td class="mono">${esc(e.id)}</td><td><strong>${TE(e.nombre)}</strong></td><td class="wrap">${TE(e.descripcion)}</td>
        <td><select data-et-estado="${i}">${ESTADOS_ETAPA.map((o) => `<option ${o === e.estado ? 'selected' : ''}>${o}</option>`).join('')}</select></td>
        <td><input type="number" min="0" max="100" step="10" value="${Number(e.avance || 0)}" data-et-avance="${i}" style="width:80px"></td></tr>`).join('')}
      </tbody></table></div>
      <details style="margin-top:10px"><summary class="small">Editar lista de etapas</summary>${crudTable({
        rows: mg.etapas, title: 'etapa', keyLabel: 'id',
        cols: [{ k: 'id', label: 'ID' }, { k: 'nombre', label: 'Nombre' }],
        fields: [{ k: 'id', label: 'ID' }, { k: 'nombre', label: 'Nombre' }, { k: 'descripcion', label: 'Descripción', type: 'textarea' },
          { k: 'estado', label: 'Estado', type: 'select', options: ESTADOS_ETAPA }, { k: 'avance', label: 'Avance %', type: 'number', min: 0, max: 100 }],
        onAdd: () => ({ id: 'E' + mg.etapas.length, estado: 'Pendiente', avance: 0 }),
      })}</details></div>
      <div class="card"><h2>Evidencias de implementación</h2>
      <p class="small muted">Registre los identificadores reales (vpc-…, sg-…, i-…, vol-…) desde <span class="mono">infra/.state-g${esc(G())}</span> y adjunte capturas; se incluyen en el PDF.</p>
      ${crudTable({
        rows: mg.evidencias, title: 'evidencia', keyLabel: 'recurso',
        cols: [{ k: 'etapa', label: 'Etapa' }, { k: 'tipo', label: 'Tipo' }, { k: 'recurso', label: 'Recurso' }, { k: 'valor', label: 'Identificador / valor', render: (r) => `<span class="mono">${TE(r.valor)}</span>` },
          { k: 'detalle', label: 'Detalle', wrap: true }, { k: 'imagen', label: 'Captura', render: (r) => (r.imagen ? `<img src="${r.imagen}" alt="captura" style="max-width:120px;border-radius:4px;border:1px solid #e2e8f0">` : '') }],
        fields: [{ k: 'etapa', label: 'Etapa', type: 'select', options: mg.etapas.map((e) => e.id) }, { k: 'tipo', label: 'Tipo', type: 'select', options: ['Recurso AWS', 'Regla configurada', 'Captura', 'Código', 'Prueba local', 'Comando'] },
          { k: 'recurso', label: 'Recurso' }, { k: 'valor', label: 'Identificador / valor' }, { k: 'detalle', label: 'Detalle', type: 'textarea' }, { k: 'imagen', label: 'Captura', type: 'image' }],
        onAdd: () => ({ etapa: 'E2', tipo: 'Recurso AWS' }),
      })}</div>`;
  };

  /* ---------- 8. Verificación ---------- */
  function ingest(text, name) {
    let d;
    try { d = JSON.parse(text); } catch (e) { toast(`${name}: JSON inválido`); return 0; }
    const list = Array.isArray(d) ? d : d.resultados;
    if (!Array.isArray(list)) { toast(`${name}: no contiene "resultados"`); return 0; }
    let n = 0;
    list.forEach((r) => {
      if (!r || !r.id || !r.resultado) return;
      const res = String(r.resultado).toUpperCase();
      const norm = { id: String(r.id), nombre: r.nombre || r.id, controles: (r.controles || []).map(String), hallazgos: r.hallazgos || [],
        resultado: ['PASS', 'CUMPLE', 'OK', 'TRUE'].includes(res) ? 'PASS' : 'FAIL', evidencia: typeof r.evidencia === 'string' ? r.evidencia : JSON.stringify(r.evidencia), fuente: name, fecha: d.generado || new Date().toISOString() };
      const i = S.verificacion.resultados.findIndex((x) => x.id === norm.id);
      if (i >= 0) S.verificacion.resultados[i] = norm; else S.verificacion.resultados.push(norm);
      n++;
    });
    S.verificacion.archivos.push({ nombre: name, generado: d.generado || '', modo: d.modo || '', objetivo: d.objetivo || '', grupo: d.grupo ?? '', resumen: d.resumen || { total: n }, cargado: new Date().toISOString() });
    if (d.grupo !== undefined && G() !== 'N' && String(d.grupo) !== G()) toast(`Advertencia: el archivo es del grupo ${d.grupo}`);
    return n;
  }

  views.verificacion = (focus) => {
    const V = S.verificacion;
    const aplicables = window.ISO27001.filter((c) => S.soa[c.id].aplica && isVerifiable(c.id));
    const m = metrics();
    setTimeout(() => {
      const fi = $('#vf-file'); const drop = $('#vf-drop');
      const handle = async (files) => {
        let tot = 0;
        for (const f of files) tot += ingest(await f.text(), f.name);
        V.resultados.sort((a, b) => a.id.localeCompare(b.id));
        save(); render(); toast(`${tot} resultados cargados`);
      };
      if (fi) fi.onchange = () => handle([...fi.files]);
      if (drop) {
        drop.ondragover = (e) => { e.preventDefault(); drop.classList.add('over'); };
        drop.ondragleave = () => drop.classList.remove('over');
        drop.ondrop = (e) => { e.preventDefault(); drop.classList.remove('over'); handle([...e.dataTransfer.files]); };
      }
      const pb = $('#vf-paste-btn'); if (pb) pb.onclick = () => { const n = ingest($('#vf-paste').value, 'pegado-' + new Date().toISOString().slice(0, 16)); save(); render(); toast(`${n} resultados cargados`); };
      const ap = $('#vf-apply'); if (ap) ap.onclick = () => {
        let n = 0;
        window.ISO27001.forEach((c) => { const st = controlStatus(c.id); if (st.st === 'CUMPLE' && st.modo.startsWith('Automática') && S.soa[c.id].estado !== 'Verificado') { S.soa[c.id].estado = 'Verificado'; n++; } });
        save(); render(); toast(`${n} controles marcados como Verificado`);
      };
      const cl = $('#vf-clear'); if (cl) cl.onclick = () => { if (confirm('¿Borrar todos los resultados de verificación cargados?')) { V.resultados = []; V.archivos = []; save(); render(); } };
      if (focus) { const el = document.getElementById('t-' + focus); if (el) { el.scrollIntoView({ behavior: 'smooth', block: 'center' }); el.classList.add('hl'); } }
    });
    return head('Verificación automatizada (Compliance Check)', 'Ingesta los resultados JSON de <span class="mono">scripts/audit_inka.py</span> (AWS CLI, Nmap, Curl, 3306) y contrasta el estado real de la infraestructura con los controles comprometidos en la SoA, marcando cada control como CUMPLE o NO CUMPLE.',
      `<button class="btn" id="vf-apply">Marcar CUMPLE como Verificado en SoA</button><button class="btn ghost" id="vf-clear">Limpiar resultados</button>`) +
      `<div class="grid g3" style="margin-bottom:16px">
        <div class="kpi"><div class="label">Pruebas cargadas</div><div class="value">${m.testsOk}/${m.tests}</div><div class="sub">PASS / total</div></div>
        <div class="kpi"><div class="label">Controles verificables</div><div class="value">${m.verifOk}/${m.verificables}</div><div class="sub">${m.cumplimientoVerif}% CUMPLE</div></div>
        <div class="kpi"><div class="label">Controles NO CUMPLE</div><div class="value" style="color:${m.nocumple ? 'var(--bad)' : 'var(--ok)'}">${m.nocumple}</div><div class="sub">deben remediarse y re-verificarse antes de la entrega</div></div></div>
      ${mfaDoc() ? `<div class="callout">MFA: procedimiento de activación documentado (<a href="#alcance">Alcance → Procedimiento de activación de MFA</a>). Según la instrucción docente del 01-12-2026, las pruebas AWS-01 y AWS-02 se marcan como <strong>DOCUMENTADO</strong> y cuentan como cumplidas cuando el entorno AWS no permite activar MFA.</div>` : ''}
      <div class="card"><h2>Cargar resultados</h2>
        <div class="drop" id="vf-drop">Arrastre aquí uno o más archivos JSON generados por <span class="mono">audit_inka.py</span> o <label class="btn sm">seleccione archivos<input type="file" id="vf-file" accept="application/json,.json" multiple hidden></label></div>
        <details style="margin-top:10px"><summary class="small">Pegar JSON manualmente</summary><textarea id="vf-paste" rows="6" placeholder='{"resultados":[{"id":"EXT-02","resultado":"PASS","controles":["8.20"],"evidencia":"..."}]}'></textarea><button class="btn sm" id="vf-paste-btn" style="margin-top:6px">Cargar</button></details>
        ${V.archivos.length ? `<h3>Archivos ingeridos</h3><table><thead><tr><th>Archivo</th><th>Modo</th><th>Objetivo</th><th>Generado</th><th>Resumen</th></tr></thead><tbody>${V.archivos.map((a) => `<tr><td class="mono">${esc(a.nombre)}</td><td>${esc(a.modo)}</td><td class="mono">${esc(a.objetivo || '')}</td><td class="small">${esc(a.generado)}</td><td>${a.resumen.pass ?? '?'} PASS / ${a.resumen.total ?? '?'}</td></tr>`).join('')}</tbody></table>` : ''}
      </div>
      <div class="card"><h2>Cumplimiento de la SoA</h2><div class="table-wrap"><table><thead><tr><th>Control</th><th>Nombre</th><th>Estado SoA</th><th>Verificación</th><th>Pruebas / evidencia</th><th>Resultado</th></tr></thead><tbody>
      ${aplicables.map((c) => { const st = controlStatus(c.id); const e = S.soa[c.id];
        return `<tr><td class="mono"><a href="#soa/${c.id}">${c.id}</a></td><td>${esc(c.nombre)}</td><td>${badge(e.estado)}</td><td>${st.modo}</td>
        <td>${st.modo.startsWith('Automática') ? chipsT(expectedChecks(c.id).map((x) => x.id)) + (st.sinEvidencia ? '<div class="small" style="color:var(--bad)">Sin resultados cargados</div>' : '') : `<span class="small">${TE(e.evidenciaManual)}</span>`}</td>
        <td>${badge(st.st)}</td></tr>`; }).join('')}
      </tbody></table></div></div>
      <div class="card"><h2>Resultados de pruebas técnicas</h2><div class="table-wrap"><table><thead><tr><th>ID</th><th>Prueba</th><th>Controles</th><th>Hallazgos</th><th>Resultado</th><th>Evidencia</th></tr></thead><tbody>
      ${effectiveResults().slice().sort((a, b) => a.id.localeCompare(b.id)).map((r) => `<tr id="t-${esc(r.id)}"><td class="mono">${esc(r.id)}</td><td>${esc(r.nombre)}</td><td>${chipsC(r.controles)}</td><td>${chipsH(r.hallazgos)}</td><td>${badge(resLabel(r))}${r.documentado ? `<div class="small muted">real: ${esc(r.resultadoReal)}</div>` : ''}</td>
        <td class="wrap"><details><summary class="small">ver</summary><pre>${esc(prettyEv(r.evidencia))}</pre><div class="small muted">${esc(r.fuente || '')} · ${esc(r.fecha || '')}</div></details></td></tr>`).join('') || '<tr><td colspan="6" class="muted">Aún no se cargan resultados. Ejecute el script de auditoría.</td></tr>'}
      </tbody></table></div></div>
      <div class="card"><h2>Plan de pruebas técnicas (defensa en vivo)</h2>
        <pre>python3 scripts/audit_inka.py todo --grupo ${esc(G())} --target &lt;IP_WEB&gt; -o resultados-g${esc(G())}.json\n# en la instancia web:\nsudo python3 audit_inka.py db --grupo ${esc(G())} -o resultados-db-g${esc(G())}.json</pre>
        <div class="table-wrap"><table><thead><tr><th>ID</th><th>Prueba</th><th>Controles</th><th>Comando manual equivalente</th></tr></thead><tbody>
        ${CHECKS.map((c) => `<tr id="t-${c.id}"><td class="mono">${c.id}</td><td>${TE(c.nombre)}</td><td>${chipsC(c.controles)}</td><td><code>${TE(c.cmd)}</code></td></tr>`).join('')}
        </tbody></table></div></div>`;
  };
  function prettyEv(ev) { try { return JSON.stringify(JSON.parse(ev), null, 2); } catch (e) { return ev; } }

  /* ---------- 9. Política ---------- */
  views.politica = () => {
    const P = S.politica; const g = P.general;
    setTimeout(() => {
      $$('[data-pg]').forEach((el) => el.onchange = () => {
        const k = el.dataset.pg;
        g[k] = el.dataset.lines !== undefined ? el.value.split('\n').map((s) => s.trim()).filter(Boolean) : el.value;
        save(); toast('Política actualizada');
      });
      $$('[data-pe]').forEach((el) => el.onchange = () => { const [i, k] = el.dataset.pe.split('|'); P.especificas[i][k] = el.value; save(); toast('Política actualizada'); });
    });
    const libFields = [{ k: 'texto', label: 'Lineamiento', type: 'textarea', rows: 4 }, { k: 'hallazgos', label: 'Hallazgos que respalda (H-G{N}-XX)', type: 'list' }, { k: 'controles', label: 'Controles SoA', type: 'list' }];
    return head('Política de seguridad de la información', 'Estructura de la política general y políticas específicas on premise / on cloud, trazables a los hallazgos y controles de la SoA. Fundamentada en ISO/IEC 27001:2022, ISO/IEC 27002:2022, NIST CSF 2.0, Ley 21.663 y Ley 21.719.') +
      `<div class="card"><h2>Política general</h2>
        <div class="form-grid">
          <label class="f full">1. Objetivo<textarea data-pg="objetivo" rows="3">${esc(g.objetivo)}</textarea></label>
          <label class="f full">2. Alcance<textarea data-pg="alcance" rows="3">${esc(g.alcance)}</textarea></label>
        </div>
        <h3>3. Roles y responsabilidades</h3>${crudTable({ rows: g.roles, title: 'rol', keyLabel: 'rol', cols: [{ k: 'rol', label: 'Rol' }, { k: 'responsabilidad', label: 'Responsabilidad', wrap: true }], fields: [{ k: 'rol', label: 'Rol' }, { k: 'responsabilidad', label: 'Responsabilidad', type: 'textarea' }] })}
        <div class="form-grid" style="margin-top:14px">
          <label class="f full">4. Marco normativo (uno por línea)<textarea data-pg="marco" data-lines rows="6">${esc(g.marco.join('\n'))}</textarea></label>
          <label class="f full">5. Lineamientos generales (uno por línea)<textarea data-pg="lineamientos" data-lines rows="8">${esc(g.lineamientos.join('\n'))}</textarea></label>
          <label class="f full">6. Sanciones<textarea data-pg="sanciones" rows="3">${esc(g.sanciones)}</textarea></label>
          <label class="f full">7. Ciclo de revisión<textarea data-pg="revision" rows="3">${esc(g.revision)}</textarea></label>
        </div></div>
      ${P.especificas.map((pe, i) => `<div class="card"><h2>${esc(pe.id)} · ${esc(pe.nombre)} ${badge(pe.ambito)}</h2>
        <label class="f">Objetivo<textarea data-pe="${i}|objetivo" rows="2">${esc(pe.objetivo)}</textarea></label>
        <h3>Lineamientos</h3>${crudTable({ rows: pe.lineamientos, title: 'lineamiento', fields: libFields,
          cols: [{ k: 'texto', label: 'Lineamiento', wrap: true, render: (r) => TE(r.texto) }, { k: 'hallazgos', label: 'Hallazgos', render: (r) => chipsH(r.hallazgos) }, { k: 'controles', label: 'Controles SoA', render: (r) => chipsC(r.controles) }],
          onAdd: () => ({ hallazgos: [], controles: [] }) })}</div>`).join('')}`;
  };

  /* ---------- Documento ---------- */
  views.documento = () => {
    const M = S.meta;
    setTimeout(() => {
      $$('[data-meta]').forEach((el) => el.onchange = () => {
        const k = el.dataset.meta;
        M[k] = el.dataset.lines !== undefined ? el.value.split('\n').map((s) => s.trim()).filter(Boolean) : el.value.trim();
        save(); render(); toast('Datos del proyecto actualizados');
      });
      $('#btn-export2').onclick = () => $('#btn-export').click();
      $('#btn-pdf').onclick = () => { try { buildPDF(); } catch (e) { console.error(e); alert('Error al generar PDF: ' + e.message); } };
      $('#btn-reset').onclick = async () => {
        if (!confirm('Se reemplazarán los datos del navegador por los del repositorio (data/proyecto-grupo7.json). ¿Continuar? Exporte antes si tiene cambios.')) return;
        try { const r = await fetch(SEED_URL, { cache: 'no-store' }); S = normalize(await r.json()); save(); render(); toast('Datos recargados desde el repositorio'); } catch (e) { alert('No se pudo leer ' + SEED_URL); }
      };
    });
    const sec = ['0. Portada', '1. Panel de resumen de cumplimiento', '2. Alcance del SGSI y objetivos', '3. Inventario de activos', '4. Auditoría técnica (H-GN-XX)', '5. Matriz de Responsabilidad Compartida', '6. Declaración de Aplicabilidad (SoA)', '7. Plan de migración, arquitectura y evidencias', '8. Verificación activa (Compliance-as-Code)', '9. Política de seguridad (general y específicas)'];
    return head('Documento técnico y datos del proyecto', 'El documento técnico se genera automáticamente en PDF a partir de los datos registrados en el sistema.',
      `<button class="btn" id="btn-pdf">⎙ Generar PDF</button>`) +
      `<div class="grid g2"><div class="card"><h2>Datos del proyecto (portada)</h2><div class="form-grid">
        <label class="f">Número de grupo (N)<input type="text" data-meta="grupo" value="${esc(M.grupo)}"></label>
        <label class="f">Fecha<input type="date" data-meta="fecha" value="${esc(M.fecha)}"></label>
        <label class="f full">Integrantes (uno por línea)<textarea data-meta="integrantes" data-lines rows="4">${esc((M.integrantes || []).join('\n'))}</textarea></label>
        <label class="f full">URL del sistema<input type="text" data-meta="urlSistema" value="${esc(M.urlSistema)}"></label>
        <label class="f full">URL del repositorio<input type="text" data-meta="urlRepo" value="${esc(M.urlRepo)}"></label>
        <label class="f">Región AWS<input type="text" data-meta="region" value="${esc(M.region)}"></label>
        <label class="f">Docente<input type="text" data-meta="docente" value="${esc(M.docente)}"></label>
      </div><p class="small muted">Vista previa: ${TE(M.urlSistema)} · ${TE(M.urlRepo)}</p></div>
      <div class="card"><h2>Secciones del documento</h2><ol style="margin:0;padding-left:0;list-style:none">${sec.map((s) => `<li style="padding:5px 0;border-bottom:1px solid var(--line)">${esc(s)}</li>`).join('')}</ol>
      <h3>Persistencia</h3><p class="small muted">Los datos se guardan automáticamente en este navegador. Exporte el JSON y súbalo al repositorio como <span class="mono">data/proyecto-grupo${esc(G())}.json</span> para versionarlo.</p>
      <div class="actions"><button class="btn ghost" id="btn-export2">Exportar JSON</button><button class="btn ghost" id="btn-reset">Recargar desde repositorio</button></div></div></div>`;
  };

  /* ============================================================ PDF */
  const PDF_MAP = { '→': '->', '←': '<-', '≥': '>=', '≤': '<=', '↳': '>', '✓': 'OK', '✕': 'x', '⎙': '', ' ': ' ', ' ': ' ', '≈': '~', '×': 'x' };
  const P = (s) => String(T(s ?? '')).replace(/[→←≥≤↳✓✕⎙  ≈]/g, (c) => PDF_MAP[c] ?? '').replace(/[^\x00-\xff•–—…“”‘’€]/g, '');

  function buildPDF() {
    const { jsPDF } = window.jspdf;
    const doc = new jsPDF({ unit: 'mm', format: 'a4', compress: true });
    const W = doc.internal.pageSize.getWidth(); const H = doc.internal.pageSize.getHeight();
    const L = 16, R = W - 16, CW = R - L;
    const TEAL = [15, 118, 110];
    let y = 20;
    const m = metrics();
    const meta = S.meta;

    const ensure = (h) => { if (y + h > H - 18) { doc.addPage(); y = 22; } };
    const h1 = (t) => { doc.addPage(); y = 22; doc.setFillColor(...TEAL); doc.rect(L, y - 6, 3, 9, 'F'); doc.setFont('helvetica', 'bold'); doc.setFontSize(16); doc.setTextColor(15, 23, 42); doc.text(P(t), L + 6, y + 1); y += 11; doc.setFont('helvetica', 'normal'); };
    const h2 = (t) => { ensure(14); doc.setFont('helvetica', 'bold'); doc.setFontSize(11.5); doc.setTextColor(...TEAL); doc.text(P(t), L, y); y += 6; doc.setTextColor(15, 23, 42); doc.setFont('helvetica', 'normal'); };
    const para = (t, size = 9.5, opts = {}) => {
      doc.setFontSize(size); doc.setFont('helvetica', opts.bold ? 'bold' : 'normal');
      const lines = doc.splitTextToSize(P(t), opts.w || CW);
      lines.forEach((ln) => { ensure(size * 0.45); doc.text(ln, opts.x || L, y); y += size * 0.43; });
      y += 2; doc.setFont('helvetica', 'normal');
    };
    const bullets = (arr) => arr.forEach((t) => { doc.setFontSize(9.5); const lines = doc.splitTextToSize(P(t), CW - 5); lines.forEach((ln, i) => { ensure(4.5); if (i === 0) doc.text('•', L + 1, y); doc.text(ln, L + 5, y); y += 4.1; }); y += 0.8; });
    const table = (head, body, opts = {}) => {
      doc.autoTable(Object.assign({
        startY: y, head: [head.map(P)], body: body.map((r) => r.map((c) => P(c))), margin: { left: L, right: 16, top: 20, bottom: 18 },
        styles: { font: 'helvetica', fontSize: 8, cellPadding: 1.6, overflow: 'linebreak', valign: 'top', lineColor: [226, 232, 240], lineWidth: 0.1 },
        headStyles: { fillColor: TEAL, textColor: 255, fontStyle: 'bold' }, alternateRowStyles: { fillColor: [248, 250, 252] },
      }, opts));
      y = doc.lastAutoTable.finalY + 6;
    };
    const statusColor = (txt) => ({ 'CUMPLE': [21, 128, 61], 'PASS': [21, 128, 61], 'NO CUMPLE': [185, 28, 28], 'FAIL': [185, 28, 28], 'Crítica': [127, 29, 29], 'Alta': [185, 28, 28], 'Verificado': [21, 128, 61], 'DOCUMENTADO': [29, 78, 216] }[txt]);
    const colorize = (cols) => ({ didParseCell: (d) => { if (d.section === 'body' && cols.includes(d.column.index)) { const c = statusColor(d.cell.raw); if (c) { d.cell.styles.textColor = c; d.cell.styles.fontStyle = 'bold'; } } } });
    const bar = (x, yy, w, p, color = TEAL) => { doc.setFillColor(226, 232, 240); doc.roundedRect(x, yy, w, 3, 1.5, 1.5, 'F'); if (p > 0) { doc.setFillColor(...color); doc.roundedRect(x, yy, Math.max(3, (w * p) / 100), 3, 1.5, 1.5, 'F'); } };

    /* 0. Portada */
    doc.setFillColor(11, 31, 36); doc.rect(0, 0, W, 95, 'F');
    doc.setFillColor(...TEAL); doc.rect(0, 95, W, 3, 'F');
    doc.setTextColor(125, 211, 200); doc.setFontSize(10); doc.setFont('helvetica', 'bold');
    doc.text(P((meta.institucion || 'INACAP') + ' · ' + (meta.asignatura || '')), L, 24);
    doc.setTextColor(255, 255, 255); doc.setFontSize(22);
    doc.text(doc.splitTextToSize('Migración Segura de Infraestructura On Premise a AWS', CW), L, 42);
    doc.setFontSize(13); doc.setFont('helvetica', 'normal');
    doc.text(P('Gobernanza Activa y Cumplimiento (Compliance-as-Code) — Caso Empresa INKA'), L, 66);
    doc.setFontSize(10); doc.setTextColor(203, 213, 225); doc.text(P(meta.unidad || ''), L, 76);
    doc.setFontSize(28); doc.setFont('helvetica', 'bold'); doc.setTextColor(255, 255, 255); doc.text(P('Grupo ' + G()), R, 88, { align: 'right' });
    doc.setTextColor(15, 23, 42); y = 112;
    const kv = [['Grupo', G()], ['Integrantes', (meta.integrantes || []).join('\n')], ['Fecha', meta.fecha || ''], ['Docente', meta.docente || ''], ['Sede', meta.institucion || ''],
      ['URL del sistema', T(meta.urlSistema)], ['URL del repositorio', T(meta.urlRepo)], ['VPC destino', `10.${G()}.0.0/16 (${meta.region || 'us-east-1'})`], ['Documento generado', new Date().toLocaleString('es-CL')]];
    doc.autoTable({ startY: y, body: kv.map(([k, v]) => [P(k), P(v)]), theme: 'plain', margin: { left: L, right: 16 }, styles: { fontSize: 10.5, cellPadding: 2.2 }, columnStyles: { 0: { fontStyle: 'bold', cellWidth: 48, textColor: [100, 116, 139] } },
      didDrawCell: (d) => { if (d.column.index === 1 && d.row.index >= 5 && d.row.index <= 6) doc.link(d.cell.x, d.cell.y, d.cell.width, d.cell.height, { url: String(d.cell.raw) }); } });
    y = doc.lastAutoTable.finalY + 10;
    doc.setFontSize(9); doc.setTextColor(100, 116, 139);
    doc.text(doc.splitTextToSize(P('Documento técnico generado automáticamente por el Sistema de Gobernanza Activa y Cumplimiento a partir de los datos registrados (alcance, inventario, hallazgos, SoA, migración, verificación y políticas). Normas de referencia: ISO/IEC 27001:2022, ISO/IEC 27002:2022, NIST CSF 2.0, Ley 21.663 y Ley 21.719.'), CW), L, y);
    doc.setTextColor(15, 23, 42);

    /* 1. Panel */
    h1('1. Panel de resumen de cumplimiento');
    const kpis = [['Activos inventariados', `${m.activos}`, `${m.activosOnPrem} on premise · ${m.activosCloud} cloud/híbridos`, null],
      ['Hallazgos remediados', `${m.remediados} / ${m.hallazgos}`, `${m.verificados} verificados · ${m.abiertos} abiertos`, pct(m.remediados, m.hallazgos)],
      ['Cumplimiento SoA', `${m.cumplimiento}%`, `${m.cumple} CUMPLE de ${m.aplicables} aplicables · ${m.nocumple} NO CUMPLE`, m.cumplimiento],
      ['Avance de migración', `${m.avance}%`, `${(S.migracion.etapas || []).filter((e) => e.estado === 'Completada').length} de ${(S.migracion.etapas || []).length} etapas`, m.avance]];
    const bw = (CW - 6) / 2;
    kpis.forEach((k, i) => {
      const x = L + (i % 2) * (bw + 6); const yy = y + Math.floor(i / 2) * 30;
      doc.setDrawColor(226, 232, 240); doc.setFillColor(255, 255, 255); doc.roundedRect(x, yy, bw, 26, 2, 2, 'FD');
      doc.setFontSize(8); doc.setTextColor(100, 116, 139); doc.text(P(k[0].toUpperCase()), x + 4, yy + 6);
      doc.setFontSize(17); doc.setFont('helvetica', 'bold'); doc.setTextColor(15, 23, 42); doc.text(P(k[1]), x + 4, yy + 14); doc.setFont('helvetica', 'normal');
      doc.setFontSize(8); doc.setTextColor(100, 116, 139); doc.text(P(k[2]), x + 4, yy + 19.5);
      if (k[3] !== null) bar(x + 4, yy + 21.5, bw - 8, k[3], k[0].startsWith('Cumpl') && m.nocumple ? [185, 28, 28] : [21, 128, 61]);
    });
    doc.setTextColor(15, 23, 42); y += 64;
    h2('Avance por etapa de migración');
    table(['Etapa', 'Nombre', 'Estado', 'Avance'], (S.migracion.etapas || []).map((e) => [e.id, e.nombre, e.estado, (e.avance || 0) + '%']), { columnStyles: { 0: { cellWidth: 14 }, 2: { cellWidth: 26 }, 3: { cellWidth: 18 } } });
    h2('Hallazgos por vector de riesgo y severidad');
    table(['Vector de riesgo', 'Detectados', 'Remediados', '% remediado'], m.porVector.map(([v, n, r]) => [v, n, r, pct(r, n) + '%']));
    table(['Severidad', 'Detectados', 'Remediados'], m.porSeveridad.map(([s, n, r]) => [s, n, r]), colorize([0]));
    h2('Controles de la SoA');
    table(['Indicador', 'Valor'], [['Controles del Anexo A', '93'], ['Aplicables / excluidos', `${m.aplicables} / ${m.noAplica}`], ['Planificado / Implementado / Verificado', `${m.planificado} / ${m.implementado} / ${m.verificado}`],
      ['Controles CUMPLE / NO CUMPLE', `${m.cumple} / ${m.nocumple}`], ['Pruebas técnicas PASS / total', `${m.testsOk} / ${m.tests}`], ['Controles verificables en CUMPLE', `${m.verifOk} / ${m.verificables} (${m.cumplimientoVerif}%)`]], { columnStyles: { 0: { cellWidth: 90 } } });

    /* 2. Alcance */
    h1('2. Alcance del SGSI y objetivos de seguridad');
    h2('Declaración de alcance'); para(S.alcance.sgsi);
    h2('Límites'); bullets(S.alcance.limites);
    h2('Exclusiones'); bullets(S.alcance.exclusiones);
    h2('Objetivos de seguridad de la migración');
    table(['ID', 'Objetivo', 'Indicador / meta'], S.alcance.objetivos.map((o) => [o.id, o.objetivo, o.indicador]), { columnStyles: { 0: { cellWidth: 16 } } });
    h2('Lineamientos de control de acceso (IAM, mínimo privilegio, MFA) y criptografía');
    table(['Tema', 'Lineamiento'], S.alcance.lineamientos.map((l) => [l.tema, l.texto]), { columnStyles: { 0: { cellWidth: 40, fontStyle: 'bold' } } });
    if ((S.mfa.pasosRoot || []).length || (S.mfa.pasosIAM || []).length) {
      h2('Procedimiento de activación de MFA (cuenta root y usuarios IAM)');
      if (S.mfa.instruccion) para('Instrucción docente: ' + S.mfa.instruccion, 9, { bold: false });
      if (S.mfa.limitacion) para('Limitación del entorno: ' + S.mfa.limitacion, 9);
      if ((S.mfa.requisitos || []).length) { para('Requisitos previos', 9.5, { bold: true }); bullets(S.mfa.requisitos); }
      const steps = (arr) => table(['Paso', 'Acción'], arr.map((t, i) => [String(i + 1), t]), { columnStyles: { 0: { cellWidth: 12, halign: 'center', fontStyle: 'bold' } }, styles: { fontSize: 8.3, cellPadding: 1.6, overflow: 'linebreak' } });
      if ((S.mfa.pasosRoot || []).length) { para('A. Activar MFA en el usuario raíz', 9.5, { bold: true }); steps(S.mfa.pasosRoot); }
      if ((S.mfa.pasosIAM || []).length) { para('B. Activar MFA en los usuarios IAM (grupo inka-g' + G() + '-operadores)', 9.5, { bold: true }); steps(S.mfa.pasosIAM); }
      if ((S.mfa.verificacion || []).length) {
        para('C. Verificación de la configuración', 9.5, { bold: true });
        table(['Comando de verificación'], S.mfa.verificacion.map((c) => [c]), { styles: { font: 'courier', fontSize: 7.4, cellPadding: 1.5 } });
      }
      if (mfaDoc()) para('Con esta documentación se da por cumplido el requisito de MFA de la cuenta AWS (pruebas AWS-01 y AWS-02 registradas como DOCUMENTADO en la sección 8).', 8.5, { bold: true });
    }

    /* 3. Inventario */
    h1('3. Inventario de activos on premise y on cloud');
    table(['ID', 'Activo', 'Tipo', 'Ámbito', 'Zona', 'IP', 'Servicio', 'Clasif.', 'Responsable'],
      S.inventario.map((a) => [a.id, a.nombre, a.tipo, a.ambito, a.zona, a.ip, a.servicio, a.clasificacion, a.responsable]),
      { styles: { fontSize: 7, cellPadding: 1.3 }, columnStyles: { 0: { cellWidth: 10 }, 5: { cellWidth: 26 } } });

    /* 4. Auditoría */
    h1('4. Auditoría técnica: hallazgos, vulnerabilidades y evidencias');
    para('Hallazgos identificados mediante inspección autónoma de las especificaciones de red, el código fuente de la plataforma web y el script SQL entregados. Cada hallazgo se clasifica según los vectores de riesgo de Empresa INKA y se vincula a los controles de la SoA que lo remedian.');
    table(['Código', 'Activo', 'Vector', 'Sev.', 'Hallazgo', 'Controles', 'Estado'],
      S.hallazgos.map((h) => [h.id, h.activo, h.vector, h.severidad, h.titulo, (h.controles || []).join(', '), hallazgoEstado(h)]),
      Object.assign({ styles: { fontSize: 7.3, cellPadding: 1.3 }, columnStyles: { 0: { cellWidth: 17 }, 1: { cellWidth: 11 }, 3: { cellWidth: 13 }, 5: { cellWidth: 20 }, 6: { cellWidth: 20 } } }, colorize([3, 6])));
    S.hallazgos.forEach((h) => {
      ensure(30);
      doc.autoTable({
        startY: y, margin: { left: L, right: 16, top: 20, bottom: 18 },
        head: [[{ content: P(`${h.id} · ${h.titulo}`), colSpan: 2 }]],
        body: [['Activo', `${h.activo} — ${(S.inventario.find((a) => a.id === h.activo) || {}).nombre || ''}`], ['Vector / categoría', `${h.vector} · ${h.categoria} · ${h.tipo} · Severidad ${h.severidad}`],
          ['Descripción', h.descripcion], ['Evidencia técnica', h.evidencia], ['Reproducción', h.comando], ['Remediación', h.remediacion],
          ['Controles SoA', (h.controles || []).map((c) => `${c} ${(iso(c) || {}).nombre || ''}`).join('\n')], ['Verificación', ((h.verificacion || []).map((id) => { const r = effectiveResults().find((x) => x.id === id); return id + (r ? ` (${resLabel(r)})` : ''); }).join(', ')) || 'Manual'], ['Estado', hallazgoEstado(h)]].map(([a, b]) => [P(a), P(b)]),
        styles: { fontSize: 8, cellPadding: 1.6, overflow: 'linebreak' }, headStyles: { fillColor: [30, 41, 59], textColor: 255 },
        columnStyles: { 0: { cellWidth: 32, fontStyle: 'bold', textColor: [71, 85, 105] } },
        didParseCell: (d) => { if (d.section === 'body' && d.row.index === 4 && d.column.index === 1) { d.cell.styles.font = 'courier'; d.cell.styles.fontSize = 7.5; } },
      });
      y = doc.lastAutoTable.finalY + 5;
    });

    /* 5. Responsabilidad */
    h1('5. Matriz de Responsabilidad Compartida (AWS vs. Empresa INKA)');
    para('AWS es responsable de la seguridad DE la nube (infraestructura física, hipervisor e infraestructura global); Empresa INKA es responsable de la seguridad EN la nube (identidades IAM, Security Groups, sistema operativo, base de datos, cifrado, aplicación y datos).');
    table(['Capa', 'Control', 'Resp.', 'AWS', 'Empresa INKA', 'ISO 27001'], S.responsabilidad.map((r) => [r.capa, r.control, r.responsable, r.aws, r.inka, (r.controles || []).join(', ')]),
      { styles: { fontSize: 7.3, cellPadding: 1.3 }, columnStyles: { 0: { cellWidth: 22 }, 2: { cellWidth: 17, fontStyle: 'bold' }, 5: { cellWidth: 18 } } });

    /* 6. SoA */
    h1('6. Declaración de Aplicabilidad (SoA – ISO/IEC 27001:2022)');
    para(`La SoA reemplaza la matriz clásica de riesgos: de los 93 controles del Anexo A, ${m.aplicables} se declaran aplicables y ${m.noAplica} se excluyen con justificación. Cada control aplicable registra su estado y los hallazgos H-G${G()}-XX que remedia.`);
    table(['Control', 'Nombre', 'Aplica', 'Estado', 'Justificación / implementación', 'Hallazgos', 'Verif.'],
      window.ISO27001.map((c) => { const e = S.soa[c.id]; const st = controlStatus(c.id); return [c.id, c.nombre, e.aplica ? 'Sí' : 'No', e.estado, e.justificacion + (e.implementacion ? '\nImpl.: ' + e.implementacion : ''), hallazgosDeControl(c.id).map((x) => T(x).replace('H-G' + G() + '-', '')).join(', '), st.st]; }),
      Object.assign({ styles: { fontSize: 6.8, cellPadding: 1.1 }, columnStyles: { 0: { cellWidth: 11 }, 1: { cellWidth: 34 }, 2: { cellWidth: 10 }, 3: { cellWidth: 19 }, 5: { cellWidth: 17 }, 6: { cellWidth: 18 } } }, colorize([6])));
    para(`Columna Hallazgos: número correlativo de H-G${G()}-XX.`, 7.5);

    /* 7. Migración */
    h1('7. Plan de migración, arquitectura AWS y evidencias');
    h2('Arquitectura destino'); para(S.migracion.arquitectura);
    drawArch(doc, L, y, CW); y += 74;
    h2('Etapas de migración');
    table(['ID', 'Etapa', 'Descripción', 'Estado', 'Avance'], S.migracion.etapas.map((e) => [e.id, e.nombre, e.descripcion, e.estado, (e.avance || 0) + '%']), { columnStyles: { 0: { cellWidth: 11 }, 1: { cellWidth: 40 }, 3: { cellWidth: 22 }, 4: { cellWidth: 15 } } });
    h2('Evidencias de implementación');
    table(['Etapa', 'Tipo', 'Recurso', 'Identificador / valor', 'Detalle'], S.migracion.evidencias.map((e) => [e.etapa, e.tipo, e.recurso, e.valor, e.detalle]), { columnStyles: { 0: { cellWidth: 12 } } });
    S.migracion.evidencias.filter((e) => e.imagen).forEach((e) => {
      try {
        const p = doc.getImageProperties(e.imagen); const w = CW; const hh = Math.min(120, (p.height * w) / p.width);
        ensure(hh + 10); para(`Captura · ${e.etapa} · ${e.recurso}: ${e.valor}`, 8.5, { bold: true });
        doc.addImage(e.imagen, 'JPEG', L, y, (p.width * hh) / p.height, hh); y += hh + 6;
      } catch (err) { /* imagen inválida */ }
    });

    /* 8. Verificación */
    h1('8. Verificación activa (Compliance-as-Code)');
    para(`Resultados de las pruebas técnicas (AWS CLI, Nmap, Curl, acceso directo a 3306 y privilegios de BD) ejecutadas con scripts/audit_inka.py e ingeridas por el sistema. ${m.testsOk} de ${m.tests} pruebas en PASS; ${m.verifOk} de ${m.verificables} controles verificables en CUMPLE.`);
    if (S.verificacion.archivos.length) table(['Archivo', 'Modo', 'Objetivo', 'Generado', 'PASS / total'], S.verificacion.archivos.map((a) => [a.nombre, a.modo, a.objetivo || '', a.generado, `${a.resumen.pass ?? '?'} / ${a.resumen.total ?? '?'}`]));
    if (mfaDoc()) para('MFA de la cuenta AWS: el entorno de la actividad no permite activarlo; por instrucción docente (01-12-2026) se documentó el procedimiento de activación (sección 2) y las pruebas AWS-01 y AWS-02 se registran como DOCUMENTADO, contando como cumplidas.', 8.5);
    h2('Resultados de pruebas técnicas');
    const effR = effectiveResults().slice().sort((a, b) => a.id.localeCompare(b.id));
    if (effR.length) {
      table(['ID', 'Prueba', 'Controles', 'Resultado', 'Evidencia'], effR.map((r) => [r.id, r.nombre, (r.controles || []).join(', '), resLabel(r), String(r.evidencia || '').slice(0, 420)]),
        Object.assign({ styles: { fontSize: 7, cellPadding: 1.2 }, columnStyles: { 0: { cellWidth: 14 }, 1: { cellWidth: 48 }, 2: { cellWidth: 20 }, 3: { cellWidth: 16 } } }, colorize([3])));
    } else para('Aún no se han cargado resultados de verificación.', 9, { bold: true });
    h2('Cumplimiento de controles de la SoA');
    table(['Control', 'Nombre', 'Verificación', 'Pruebas / evidencia', 'Resultado'],
      window.ISO27001.filter((c) => S.soa[c.id].aplica && isVerifiable(c.id)).map((c) => { const st = controlStatus(c.id); return [c.id, c.nombre, st.modo, st.modo.startsWith('Automática') ? expectedChecks(c.id).map((x) => x.id + (MFA_CHECKS.includes(x.id) && mfaDoc() ? ' (doc.)' : '')).join(', ') + (st.sinEvidencia ? ' (sin resultados)' : '') : S.soa[c.id].evidenciaManual, st.st]; }),
      Object.assign({ styles: { fontSize: 7.3, cellPadding: 1.3 }, columnStyles: { 0: { cellWidth: 13 }, 2: { cellWidth: 22 }, 4: { cellWidth: 24 } } }, colorize([4])));

    /* 9. Política */
    const g = S.politica.general;
    h1('9. Política de seguridad de la información');
    h2('9.1 Política general · Objetivo'); para(g.objetivo);
    h2('Alcance'); para(g.alcance);
    h2('Roles y responsabilidades'); table(['Rol', 'Responsabilidad'], g.roles.map((r) => [r.rol, r.responsabilidad]), { columnStyles: { 0: { cellWidth: 55, fontStyle: 'bold' } } });
    h2('Marco normativo'); bullets(g.marco);
    h2('Lineamientos'); bullets(g.lineamientos);
    h2('Sanciones'); para(g.sanciones);
    h2('Ciclo de revisión'); para(g.revision);
    S.politica.especificas.forEach((pe, i) => {
      h2(`9.${i + 2} ${pe.id} · ${pe.nombre}`); para('Objetivo: ' + pe.objetivo);
      table(['#', 'Lineamiento', 'Hallazgos', 'Controles SoA'], pe.lineamientos.map((l, j) => [j + 1, l.texto, (l.hallazgos || []).map(T).join(', '), (l.controles || []).join(', ')]), { columnStyles: { 0: { cellWidth: 7 }, 2: { cellWidth: 32 }, 3: { cellWidth: 26 } } });
    });

    /* encabezado y pie */
    const pages = doc.internal.getNumberOfPages();
    for (let i = 2; i <= pages; i++) {
      doc.setPage(i);
      doc.setFontSize(7.5); doc.setTextColor(100, 116, 139);
      doc.text(P(`Empresa INKA · Migración segura a AWS · DARSR Grupo ${G()}`), L, 11);
      doc.text(P(T(meta.urlSistema)), R, 11, { align: 'right' });
      doc.setDrawColor(226, 232, 240); doc.line(L, 13, R, 13);
      doc.text(`Página ${i} de ${pages}`, R, H - 8, { align: 'right' });
      doc.text(P('ISO/IEC 27001:2022 · NIST CSF 2.0 · Ley 21.663 · Ley 21.719'), L, H - 8);
    }
    doc.save(`documento-tecnico-darsr-grupo${G()}.pdf`);
    toast('PDF generado');
  }

  function drawArch(doc, x, y, w) {
    const n = G(); const k = w / 180;
    const box = (bx, by, bw, bh, fill, stroke, lines, bold) => {
      doc.setFillColor(...fill); doc.setDrawColor(...stroke); doc.roundedRect(x + bx * k, y + by, bw * k, bh, 1.5, 1.5, 'FD');
      lines.forEach((t, i) => { doc.setFont('helvetica', i === 0 && bold ? 'bold' : 'normal'); doc.setFontSize(i === 0 ? 7.5 : 6.6); doc.setTextColor(15, 23, 42); doc.text(P(t), x + (bx + bw / 2) * k, y + by + 4.5 + i * 3.4, { align: 'center' }); });
    };
    box(0, 28, 22, 14, [241, 245, 249], [148, 163, 184], ['Internet', 'clientes/admin'], true);
    doc.setLineDashPattern([1.5, 1], 0); box(27, 0, 153, 70, [255, 247, 237], [245, 158, 11], [], false); doc.setLineDashPattern([], 0);
    doc.setFontSize(7); doc.setFont('helvetica', 'bold'); doc.setTextColor(180, 83, 9); doc.text(P(`AWS ${S.meta.region || 'us-east-1'} · IAM+MFA · CloudTrail · Budgets`), x + 30 * k, y + 4.5);
    box(31, 7, 146, 60, [248, 250, 252], [15, 118, 110], [], false);
    doc.setTextColor(15, 118, 110); doc.text(P(`VPC 10.${n}.0.0/16`), x + 34 * k, y + 11.5);
    box(34, 28, 14, 14, [15, 118, 110], [15, 118, 110], [], false); doc.setTextColor(255, 255, 255); doc.text('IGW', x + 41 * k, y + 36, { align: 'center' });
    box(53, 14, 58, 50, [236, 253, 245], [16, 185, 129], [`Subred pública 10.${n}.1.0/24`], true);
    box(57, 24, 50, 22, [255, 255, 255], [16, 185, 129], [`EC2 inka-g${n}-web`, `10.${n}.1.10 · Apache+PHP`, 'HTTPS · EBS cifrado · IMDSv2'], true);
    box(57, 50, 50, 11, [209, 250, 229], [16, 185, 129], ['sg-web: 80/443 público', '22 solo IP admin/32'], true);
    box(116, 14, 58, 50, [239, 246, 255], [59, 130, 246], [`Subred privada 10.${n}.2.0/24`], true);
    box(120, 24, 50, 22, [255, 255, 255], [59, 130, 246], [`EC2 inka-g${n}-db`, `10.${n}.2.10 · MariaDB`, 'sin IP pública · EBS cifrado'], true);
    box(120, 50, 50, 11, [219, 234, 254], [59, 130, 246], ['sg-db: 3306', 'solo desde sg-web'], true);
    doc.setDrawColor(71, 85, 105); doc.setLineWidth(0.5);
    [[22, 35, 34], [48, 35, 57], [107, 35, 120]].forEach(([a, yy, b]) => { doc.line(x + a * k, y + yy, x + b * k - 1.5, y + yy); doc.triangle(x + b * k, y + yy, x + b * k - 2, y + yy - 1.2, x + b * k - 2, y + yy + 1.2, 'F'); });
    doc.setLineWidth(0.2); doc.setTextColor(15, 23, 42); doc.setFont('helvetica', 'normal');
  }

  /* ============================================================ router y arranque */
  function render() {
    const [view, arg] = (location.hash.slice(1) || 'panel').split('/');
    const v = views[view] ? view : 'panel';
    $('#nav').innerHTML = VIEWS.map(([id, label, n]) => `<a href="#${id}" class="${id === v ? 'active' : ''}"><span class="n">${n}</span>${esc(label)}</a>`).join('');
    const y = window.scrollY;
    $('#main').innerHTML = views[v](arg ? decodeURIComponent(arg) : undefined);
    if (render._last === v && !arg) window.scrollTo(0, y); else window.scrollTo(0, 0);
    render._last = v;
    $('#brand-group').textContent = 'Grupo ' + G();
    document.title = `DARSR Grupo ${G()} · ${VIEWS.find((x) => x[0] === v)[1]}`;
  }

  async function init() {
    const stored = localStorage.getItem(KEY);
    if (stored) {
      try { S = normalize(JSON.parse(stored)); } catch (e) { S = null; }
    }
    if (!S) {
      try {
        const r = await fetch(SEED_URL, { cache: 'no-store' });
        if (!r.ok) throw new Error(r.status);
        S = normalize(await r.json());
      } catch (e) {
        S = normalize(emptyState());
        setTimeout(() => toast('No se encontró data/proyecto-grupo7.json: importe un JSON'), 300);
      }
      save();
    }
    $('#btn-export').onclick = () => { download(`proyecto-grupo${G()}.json`, JSON.stringify(S, null, 2)); toast('JSON exportado'); };
    $('#file-import').onchange = async (e) => {
      const f = e.target.files[0]; if (!f) return;
      try {
        const d = JSON.parse(await f.text());
        if (d.tipo === 'inka-compliance-results') { ingest(JSON.stringify(d), f.name); save(); location.hash = 'verificacion'; render(); toast('Resultados de verificación cargados'); return; }
        S = normalize(d); save(); render(); toast('Proyecto importado');
      } catch (err) { alert('Archivo JSON inválido'); }
      e.target.value = '';
    };
    $('#modal-close').onclick = closeModal;
    $('#modal').onclick = (e) => { if (e.target.id === 'modal') closeModal(); };
    document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeModal(); });
    window.addEventListener('hashchange', render);
    render();
    $('#save-state').textContent = 'Datos en este navegador';
  }

  window.INKA = { get state() { return S; }, metrics, controlStatus, buildPDF, ingest, CHECKS, effectiveResults };
  init();
})();
