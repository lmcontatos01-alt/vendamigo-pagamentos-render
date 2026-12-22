// Vendamigo — backend Pix Efí em Node puro para Render (DESLIGADO por padrão).
// Sem dependências. Segredos só por variáveis de ambiente / Secret Files do Render:
// EFI_CLIENT_ID, EFI_CLIENT_SECRET, EFI_PIX_KEY, WEBHOOK_SECRET, ADMIN_TOKEN,
// FIREBASE_SERVICE_ACCOUNT_JSON e arquivos /etc/secrets/cert.pem + /etc/secrets/key.pem.
// Nenhum segredo fica no navegador, no código ou em log. PAYMENTS_ENABLED=false é o padrão.

import http from 'node:http';
import https from 'node:https';
import fs from 'node:fs';
import crypto from 'node:crypto';
import { pathToFileURL } from 'node:url';

const EFI_BASE = {
  homologacao: 'https://pix-h.api.efipay.com.br',
  producao: 'https://pix.api.efipay.com.br',
};
const ALLOWED_ORIGINS = [
  'https://agua-e-gas-pedidos.firebaseapp.com',
  'https://agua-e-gas-pedidos.web.app',
];
const MAX_BODY_BYTES = 256 * 1024;

export function centsToAmount(cents) {
  if (!Number.isInteger(cents) || cents <= 0) throw new Error('valor invalido');
  return (cents / 100).toFixed(2);
}
export function amountToCents(amount) {
  const m = /^(\d+)\.(\d{2})$/.exec(String(amount || ''));
  return m ? Number(m[1]) * 100 + Number(m[2]) : null;
}
export function txidForOrder(orderId) {
  const hex = crypto.createHash('sha256').update('vendamigo:' + orderId).digest('hex');
  return ('VM' + hex).slice(0, 32); // 32 chars alfanumericos (Efí aceita 26-35)
}
export function timingSafeEqual(a, b) {
  const ea = Buffer.from(String(a || ''));
  const eb = Buffer.from(String(b || ''));
  if (ea.length !== eb.length || ea.length === 0) return false;
  return crypto.timingSafeEqual(ea, eb);
}
// Extrai só o primeiro bloco PEM (o cert.pem pode vir com a cadeia junto;
// para o mTLS de saída da Efí interessa o certificado folha / a chave).
export function firstPemBlock(text) {
  const m = /-----BEGIN [^-]+-----[\s\S]*?-----END [^-]+-----/.exec(String(text || ''));
  if (!m) throw new Error('PEM invalido');
  return m[0] + '\n';
}
// HMAC que vai na URL do webhook: /webhook?hmac=<hmac>&ignorar=
// A Efí acrescenta "/pix" ao fim da URL cadastrada; com "&ignorar=" esse
// sufixo vira valor do parâmetro ignorar e a rota continua sendo /webhook.
export function webhookHmac(secret) {
  return crypto.createHmac('sha256', String(secret || '')).update('vendamigo-webhook').digest('hex');
}

// ---------- Firestore REST (service account, só no servidor) ----------
export function toFsValue(v) {
  if (v === null || v === undefined) return { nullValue: null };
  if (typeof v === 'boolean') return { booleanValue: v };
  if (typeof v === 'number') return Number.isInteger(v) ? { integerValue: String(v) } : { doubleValue: v };
  if (typeof v === 'string') return { stringValue: v };
  if (v instanceof Date) return { timestampValue: v.toISOString() };
  if (Array.isArray(v)) return { arrayValue: { values: v.map(toFsValue) } };
  return { mapValue: { fields: Object.fromEntries(Object.entries(v).map(([k, x]) => [k, toFsValue(x)])) } };
}
export function fromFsValue(v) {
  if (!v || typeof v !== 'object') return null;
  if ('nullValue' in v) return null;
  if ('booleanValue' in v) return v.booleanValue;
  if ('integerValue' in v) return Number(v.integerValue);
  if ('doubleValue' in v) return v.doubleValue;
  if ('stringValue' in v) return v.stringValue;
  if ('timestampValue' in v) return v.timestampValue;
  if ('arrayValue' in v) return (v.arrayValue.values || []).map(fromFsValue);
  if ('mapValue' in v) return Object.fromEntries(Object.entries(v.mapValue.fields || {}).map(([k, x]) => [k, fromFsValue(x)]));
  return null;
}
const docToObject = doc => doc ? Object.fromEntries(Object.entries(doc.fields || {}).map(([k, v]) => [k, fromFsValue(v)])) : null;
const b64url = input => Buffer.from(input).toString('base64url');

// Conta de serviço do Firebase: aceita o nome certo da variável e, se ele
// não parsear (ex.: nome digitado errado no painel), procura nas outras
// variáveis um JSON de conta de serviço válido DESTE projeto. Nunca aceita
// outro projeto e nunca expõe nome/valor/id/e-mail: diagnóstico é só sim/não.
const present = v => typeof v === 'string' && v.trim().length > 0;
function parseServiceAccountValue(value, project) {
  try {
    const sa = JSON.parse(value || '');
    if (!sa || sa.type !== 'service_account' || sa.project_id !== project) return null;
    if (!present(sa.client_email) || !sa.client_email.endsWith('.iam.gserviceaccount.com')) return null;
    if (!present(sa.private_key_id) || !present(sa.private_key)) return null;
    crypto.createPrivateKey(sa.private_key); // lança se a chave não parsear
    return sa;
  } catch { return null; }
}
function parseServiceAccount(env) {
  const project = env.FIREBASE_PROJECT_ID || 'agua-e-gas-pedidos';
  const direct = parseServiceAccountValue(env.FIREBASE_SERVICE_ACCOUNT_JSON, project);
  if (direct) return direct;
  for (const value of Object.values(env)) {
    if (typeof value !== 'string') continue;
    const text = value.trim();
    if (!text.startsWith('{') || !text.includes('service_account')) continue;
    const sa = parseServiceAccountValue(text, project);
    if (sa) return sa;
  }
  return null;
}

let googleTokenCache = { token: '', exp: 0 };
async function googleAccessToken(env) {
  if (googleTokenCache.token && googleTokenCache.exp > Date.now() + 60000) return googleTokenCache.token;
  const sa = parseServiceAccount(env);
  if (!sa) throw new Error('conta de servico do Firebase invalida');
  const now = Math.floor(Date.now() / 1000);
  const header = b64url(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
  const claims = b64url(JSON.stringify({
    iss: sa.client_email, scope: 'https://www.googleapis.com/auth/datastore',
    aud: 'https://oauth2.googleapis.com/token', iat: now, exp: now + 3600,
  }));
  const signer = crypto.createSign('RSA-SHA256');
  signer.update(header + '.' + claims);
  const assertion = header + '.' + claims + '.' + signer.sign(sa.private_key).toString('base64url');
  const res = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer', assertion }),
    signal: AbortSignal.timeout(5000),
  });
  if (!res.ok) throw new Error('google auth ' + res.status);
  const data = await res.json();
  if (!data.access_token) throw new Error('google auth sem token');
  googleTokenCache = { token: data.access_token, exp: Date.now() + (data.expires_in || 3600) * 1000 };
  return data.access_token;
}
function fsBase(env) {
  const project = env.FIREBASE_PROJECT_ID || 'agua-e-gas-pedidos';
  return `https://firestore.googleapis.com/v1/projects/${project}/databases/(default)/documents`;
}
async function fsFetch(env, path, init = {}) {
  const token = await googleAccessToken(env);
  const res = await fetch(fsBase(env) + path, {
    ...init, headers: { authorization: 'Bearer ' + token, 'content-type': 'application/json', ...(init.headers || {}) },
  });
  if (res.status === 404) return null;
  if (!res.ok) throw new Error('firestore ' + res.status);
  return res.json();
}
const fsGet = async (env, coll, id) => docToObject(await fsFetch(env, `/${coll}/${encodeURIComponent(id)}`));
async function fsQueryEquals(env, coll, field, value) {
  const out = await fsFetch(env, ':runQuery', {
    method: 'POST',
    body: JSON.stringify({ structuredQuery: { from: [{ collectionId: coll }], where: { fieldFilter: { field: { fieldPath: field }, op: 'EQUAL', value: toFsValue(value) } }, limit: 20 } }),
  });
  return (out || []).filter(r => r.document).map(r => ({ id: r.document.name.split('/').pop(), ...docToObject(r.document) }));
}
async function fsCommit(env, writes) {
  const project = env.FIREBASE_PROJECT_ID || 'agua-e-gas-pedidos';
  const prefix = `projects/${project}/databases/(default)/documents`;
  await fsFetch(env, ':commit', {
    method: 'POST',
    body: JSON.stringify({
      writes: writes.map(w => ({
        update: { name: `${prefix}/${w.coll}/${w.id}`, fields: Object.fromEntries(Object.entries(w.fields).map(([k, v]) => [k, toFsValue(v)])) },
        updateMask: { fieldPaths: Object.keys(w.fields) },
        currentDocument: w.createOnly ? { exists: false } : { exists: true },
      })),
    }),
  });
}

// ---------- Diagnóstico seguro das chaves ----------
// Nunca devolve valor, trecho, id ou e-mail: só sim/não por item, para dar
// para conferir o cadastro no Render sem expor segredo e sem mexer em
// dinheiro. efiToken tenta obter o token OAuth da Efí no ambiente
// configurado (POST /oauth/token com mTLS): não cria cobrança, não cadastra
// webhook e não movimenta dinheiro; só diz se a Efí aceitou as credenciais
// nesse ambiente. efiTokenStatus/efiTokenErrorKind trazem apenas o código
// HTTP e uma categoria genérica do erro, sem corpo da resposta nem mensagem
// da Efí. Resultado fica em cache curto para o /health não bater na Efí a
// cada leitura.
export function classifyEfiTokenError(err) {
  const status = Number.isInteger(err?.status) ? err.status : 0;
  if (status === 400) return { status, kind: 'bad_request' };
  if (status === 401) return { status, kind: 'unauthorized' };
  if (status === 403) return { status, kind: 'forbidden' };
  if (status === 404) return { status, kind: 'not_found' };
  if (status === 429) return { status, kind: 'rate_limited' };
  if (status >= 500 && status <= 599) return { status, kind: 'server_error' };
  if (status > 0) return { status, kind: 'http_error' };
  const code = String(err?.code || '');
  if (/CERT|TLS|SSL|UNABLE_TO_VERIFY|DEPTH_ZERO|SELF_SIGNED/.test(code)) return { status: 0, kind: 'tls' };
  if (code === 'ETIMEDOUT' || /timeout/i.test(String(err?.message || ''))) return { status: 0, kind: 'timeout' };
  if (['ECONNRESET', 'ECONNREFUSED', 'ENOTFOUND', 'EAI_AGAIN', 'EPIPE', 'ENETUNREACH', 'EHOSTUNREACH'].includes(code))
    return { status: 0, kind: 'network' };
  return { status: 0, kind: 'unknown' };
}
let diagEfiTokenCache = { value: null, exp: 0 };
export async function configDiagnostics(env = process.env, deps = {}) {
  const out = {
    efiClientId: present(env.EFI_CLIENT_ID),
    efiClientSecret: present(env.EFI_CLIENT_SECRET),
    efiPixKey: present(env.EFI_PIX_KEY) && !/\s/.test(env.EFI_PIX_KEY.trim()),
    webhookSecret: present(env.WEBHOOK_SECRET),
    adminToken: present(env.ADMIN_TOKEN),
    publicBaseUrl: false,
    firebaseServiceAccount: false,
    firebaseToken: false,
    efiCert: false,
    efiKey: false,
    efiCertKeyMatch: false,
    efiCertValidNow: false,
    efiToken: false,
    efiTokenStatus: 0,
    efiTokenErrorKind: 'not_checked',
    webhookRegistered: false,
    webhookErrorKind: 'not_checked',
  };
  Object.assign(out, webhookDiagnostics(env, deps));
  try {
    const u = new URL(env.PUBLIC_BASE_URL || '');
    out.publicBaseUrl = u.protocol === 'https:' && !!u.hostname;
  } catch { /* segue falso */ }
  const sa = parseServiceAccount(env);
  out.firebaseServiceAccount = !!sa;
  if (sa) {
    try {
      const token = deps.googleTokenCheck ? await deps.googleTokenCheck() : await googleAccessToken(env);
      out.firebaseToken = !!token;
    } catch { out.firebaseToken = false; }
  }
  let cert = null, key = null;
  try {
    cert = new crypto.X509Certificate(firstPemBlock(fs.readFileSync(env.EFI_CERT_PATH || '/etc/secrets/cert.pem', 'utf8')));
    out.efiCert = true;
    const now = Date.now();
    out.efiCertValidNow = Date.parse(cert.validFrom) <= now && now <= Date.parse(cert.validTo);
  } catch { /* segue falso */ }
  try {
    key = crypto.createPrivateKey(firstPemBlock(fs.readFileSync(env.EFI_KEY_PATH || '/etc/secrets/key.pem', 'utf8')));
    out.efiKey = true;
  } catch { /* segue falso */ }
  try { out.efiCertKeyMatch = !!(cert && key && cert.checkPrivateKey(key)); } catch { out.efiCertKeyMatch = false; }
  if (out.efiClientId && out.efiClientSecret && (deps.efiTokenCheck || (out.efiCert && out.efiKey && out.efiCertKeyMatch))) {
    if (deps.efiTokenCheck) {
      try {
        out.efiToken = !!(await deps.efiTokenCheck());
        out.efiTokenStatus = out.efiToken ? 200 : 0;
        out.efiTokenErrorKind = out.efiToken ? 'none' : 'unknown';
      } catch (err) {
        out.efiToken = false;
        ({ status: out.efiTokenStatus, kind: out.efiTokenErrorKind } = classifyEfiTokenError(err));
      }
    } else if (diagEfiTokenCache.value !== null && diagEfiTokenCache.exp > Date.now()) {
      ({ efiToken: out.efiToken, efiTokenStatus: out.efiTokenStatus, efiTokenErrorKind: out.efiTokenErrorKind } = diagEfiTokenCache.value);
    } else {
      try {
        out.efiToken = !!(await efiToken(env, 8000));
        out.efiTokenStatus = out.efiToken ? 200 : 0;
        out.efiTokenErrorKind = out.efiToken ? 'none' : 'unknown';
      } catch (err) {
        out.efiToken = false;
        ({ status: out.efiTokenStatus, kind: out.efiTokenErrorKind } = classifyEfiTokenError(err));
      }
      diagEfiTokenCache = {
        value: { efiToken: out.efiToken, efiTokenStatus: out.efiTokenStatus, efiTokenErrorKind: out.efiTokenErrorKind },
        exp: Date.now() + (out.efiToken ? 5 * 60 * 1000 : 60 * 1000),
      };
    }
  }
  return out;
}

// ---------- Efí (mTLS de saída com https.Agent) ----------
let efiAgent = null;
export function loadEfiAgent(env = process.env) {
  if (efiAgent) return efiAgent;
  const certPath = env.EFI_CERT_PATH || '/etc/secrets/cert.pem';
  const keyPath = env.EFI_KEY_PATH || '/etc/secrets/key.pem';
  const cert = firstPemBlock(fs.readFileSync(certPath, 'utf8'));
  const key = firstPemBlock(fs.readFileSync(keyPath, 'utf8'));
  efiAgent = new https.Agent({ cert, key, keepAlive: true });
  return efiAgent;
}
function efiRequest(env, path, init = {}) {
  const base = EFI_BASE[env.EFI_ENV || 'homologacao'];
  if (!base) return Promise.reject(new Error('EFI_ENV invalido'));
  const url = new URL(base + path);
  const body = init.body || null;
  return new Promise((resolve, reject) => {
    const req = https.request({
      hostname: url.hostname, port: 443, path: url.pathname + url.search,
      method: init.method || 'GET', agent: loadEfiAgent(env),
      headers: { ...(init.headers || {}), ...(body ? { 'content-length': Buffer.byteLength(body) } : {}) },
    }, res => {
      const chunks = [];
      res.on('data', c => chunks.push(c));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let data = {};
        try { data = text ? JSON.parse(text) : {}; } catch { data = {}; }
        resolve({ ok: res.statusCode >= 200 && res.statusCode < 300, status: res.statusCode, data });
      });
    });
    req.on('error', reject);
    req.setTimeout(init.timeoutMs || 30000, () => {
      const err = new Error('efi timeout');
      err.code = 'ETIMEDOUT';
      req.destroy(err);
    });
    if (body) req.write(body);
    req.end();
  });
}
let efiTokenCache = { token: '', exp: 0 };
async function efiToken(env, timeoutMs) {
  if (efiTokenCache.token && efiTokenCache.exp > Date.now() + 60000) return efiTokenCache.token;
  const basic = Buffer.from(env.EFI_CLIENT_ID + ':' + env.EFI_CLIENT_SECRET).toString('base64');
  const res = await efiRequest(env, '/oauth/token', {
    method: 'POST', timeoutMs,
    headers: { authorization: 'Basic ' + basic, 'content-type': 'application/json' },
    body: JSON.stringify({ grant_type: 'client_credentials' }),
  });
  if (!res.ok || !res.data.access_token) {
    const err = new Error('efi auth');
    err.status = res.status;
    throw err;
  }
  efiTokenCache = { token: res.data.access_token, exp: Date.now() + (res.data.expires_in || 3600) * 1000 };
  return res.data.access_token;
}
async function efiJson(env, path, init = {}) {
  const token = await efiToken(env);
  const res = await efiRequest(env, path, {
    ...init, headers: { authorization: 'Bearer ' + token, 'content-type': 'application/json', ...(init.headers || {}) },
  });
  if (!res.ok) {
    const err = new Error('efi ' + res.status);
    err.status = res.status;
    throw err;
  }
  return res.data;
}

// ---------- Regras de negócio (mesmas do cloudflare-worker) ----------
async function createCharge(env, orderId) {
  const order = await fsGet(env, 'orders', orderId);
  if (!order) return { status: 404, body: { error: 'pedido nao encontrado' } };
  if (order.paymentChannel !== 'aplicativo' || order.payment !== 'Pix pelo aplicativo (QR Code)')
    return { status: 409, body: { error: 'pedido nao e Pix pelo aplicativo' } };
  if (order.status === 'cancelado') return { status: 409, body: { error: 'pedido cancelado' } };
  if (order.paymentStatus === 'pago') return { status: 200, body: { paymentStatus: 'pago' } };
  const cents = order.paymentAmountCents || order.totalCents;
  if (cents !== order.totalCents) return { status: 409, body: { error: 'valor divergente' } };
  if (order.paymentCopyPaste && order.paymentStatus === 'aguardando-pagamento' &&
      order.paymentExpiresAt && new Date(order.paymentExpiresAt) > new Date())
    return { status: 200, body: { paymentStatus: 'aguardando-pagamento', copyPaste: order.paymentCopyPaste } };

  const txid = txidForOrder(orderId);
  const cob = await efiJson(env, '/v2/cob/' + txid, {
    method: 'PUT',
    body: JSON.stringify({
      calendario: { expiracao: 3600 },
      valor: { original: centsToAmount(cents) },
      chave: env.EFI_PIX_KEY,
      solicitacaoPagador: 'Pedido Vendamigo ' + orderId.slice(0, 6).toUpperCase(),
    }),
  });
  const qr = await efiJson(env, `/v2/loc/${cob.loc.id}/qrcode`);
  const fields = {
    paymentStatus: 'aguardando-pagamento', paymentChargeId: txid,
    paymentQrCode: qr.imagemQrcode || '', paymentCopyPaste: qr.qrcode || '',
    paymentExpiresAt: new Date(Date.now() + 3600 * 1000), paymentUpdatedAt: new Date(), updatedAt: new Date(),
  };
  await fsCommit(env, [
    { coll: 'orders', id: orderId, fields },
    { coll: 'orderTracking', id: orderId, fields },
  ]);
  return { status: 200, body: { paymentStatus: 'aguardando-pagamento', copyPaste: fields.paymentCopyPaste } };
}

export async function getStatus(env, orderId, deps = {}) {
  const read = deps.fsGet || ((coll, id) => fsGet(env, coll, id));
  const readOrder = async () => (await read('orderTracking', orderId)) || (await read('orders', orderId));
  let order = await readOrder();
  if (!order) return { status: 404, body: { error: 'pedido nao encontrado' } };
  // Não depender só do webhook (o Render gratuito dorme e o aviso pode
  // atrasar): aguardando pagamento, reconsulta a cobrança na Efí via
  // markPaid, que só marca pago com CONCLUIDA + chave + valor exatos e
  // aplica liberação digital/fila de 48h pelas regras já existentes.
  // Falha temporária da Efí não derruba a consulta: devolve o estado atual
  // e o aplicativo pergunta de novo.
  if (order.paymentStatus === 'aguardando-pagamento') {
    const txid = order.paymentChargeId || txidForOrder(orderId);
    let result = null;
    try {
      result = await (deps.markPaid ? deps.markPaid(txid) : markPaid(env, txid));
    } catch { result = null; }
    const updated = await readOrder();
    if (updated) order = updated;
    const removed = typeof result?.cobStatus === 'string' && result.cobStatus.startsWith('REMOVIDA');
    const expiredAt = order.paymentExpiresAt && new Date(order.paymentExpiresAt) <= new Date();
    if (order.paymentStatus === 'aguardando-pagamento' && (removed || expiredAt)) {
      const now = new Date();
      const fields = { paymentStatus: 'expirado', paymentUpdatedAt: now, updatedAt: now };
      try {
        await (deps.fsCommit ? deps.fsCommit([
          { coll: 'orders', id: orderId, fields },
          { coll: 'orderTracking', id: orderId, fields },
        ]) : fsCommit(env, [
          { coll: 'orders', id: orderId, fields },
          { coll: 'orderTracking', id: orderId, fields },
        ]));
        order = { ...order, ...fields };
      } catch { /* mantém aguardando; próxima consulta tenta de novo */ }
    }
  }
  return {
    status: 200,
    body: {
      paymentStatus: order.paymentStatus || 'aguardando-provedor',
      copyPaste: order.paymentStatus === 'aguardando-pagamento' ? (order.paymentCopyPaste || '') : '',
      paymentExpiresAt: order.paymentExpiresAt || null,
    },
  };
}

async function markPaid(env, txid) {
  // Reconsulta na Efí: nunca confiar só no corpo do webhook.
  const cob = await efiJson(env, '/v2/cob/' + encodeURIComponent(txid));
  if (cob.status !== 'CONCLUIDA') return { ignored: 'status ' + cob.status, cobStatus: cob.status || '' };
  if (cob.chave !== env.EFI_PIX_KEY) return { ignored: 'chave divergente' };
  const orders = await fsQueryEquals(env, 'orders', 'paymentChargeId', txid);
  if (!orders.length) return { ignored: 'pedido nao encontrado' };
  const order = orders[0];
  if (amountToCents(cob.valor?.original) !== (order.paymentAmountCents || order.totalCents))
    return { ignored: 'valor divergente' };
  if (order.paymentStatus === 'pago') return { ok: true, duplicate: true };
  if (order.status === 'cancelado') return { ignored: 'pedido cancelado' };

  const now = new Date();
  const fields = { paymentStatus: 'pago', paymentUpdatedAt: now, updatedAt: now };
  const writes = [];
  if (order.hasDigital) {
    const delivered = [];
    for (const item of (order.items || []).filter(i => i.productType === 'digital')) {
      const priv = await fsGet(env, 'productDigitalPrivate', item.productId);
      if (!priv || priv.companyId !== order.companyId || (!priv.contentUrl && !priv.accessInstructions))
        return { ignored: 'conteudo digital incompleto' };
      delivered.push({ productId: item.productId, name: item.name, digitalKind: item.digitalKind || priv.digitalKind || 'ebook', contentUrl: priv.contentUrl || '', accessInstructions: priv.accessInstructions || '' });
    }
    const allDigital = !order.hasPhysical;
    fields.digitalStatus = 'liberado'; fields.digitalReleasedAt = now;
    fields.status = allDigital ? 'entregue' : (order.status === 'novo' ? 'confirmado' : order.status);
    if (allDigital) fields.deliveredAt = now;
    writes.push({ coll: 'digitalDeliveries', id: order.id, fields: { companyId: order.companyId, orderId: order.id, status: 'liberado', items: delivered, paymentConfirmedAt: now, releasedAt: now, updatedAt: now } });
    if (order.status === 'novo') {
      const shares = await fsQueryEquals(env, 'commissionShares', 'orderId', order.id);
      for (const s of shares) writes.push({ coll: 'commissionShares', id: s.id, fields: { payoutStatus: 'pendente', dueAt: new Date(now.getTime() + 48 * 3600 * 1000), payoutStartedAt: now, updatedAt: now } });
    }
  }
  writes.push({ coll: 'orders', id: order.id, fields }, { coll: 'orderTracking', id: order.id, fields });
  await fsCommit(env, writes);
  return { ok: true };
}

async function registerWebhook(env, baseUrl) {
  const webhookUrl = baseUrl + '/webhook?hmac=' + webhookHmac(env.WEBHOOK_SECRET) + '&ignorar=';
  await efiJson(env, '/v2/webhook/' + encodeURIComponent(env.EFI_PIX_KEY), {
    method: 'PUT', headers: { 'x-skip-mtls-checking': 'true' }, body: JSON.stringify({ webhookUrl }),
  });
  return { ok: true };
}

// Cadastro automático do webhook ao subir, só com pagamentos ligados: o
// ADMIN_TOKEN nunca precisa sair do Render nem passar por chat. O PUT na
// Efí é idempotente (mesma chave, mesma URL HMAC); aqui ainda garantimos
// uma tentativa por vez e sucesso uma vez por configuração. Falha não
// derruba o servidor nem o /health: fica só a categoria genérica do erro
// e uma nova tentativa pode acontecer depois de 60s (ex.: próximo /health).
// Com pagamentos desligados, não cadastra nada.
let webhookState = { key: '', registered: false, errorKind: 'not_checked', promise: null, lastAttemptAt: 0 };
function webhookStateKey(env) {
  const fingerprint = crypto.createHash('sha256')
    .update(String(env.WEBHOOK_SECRET || '') + '\n' + String(env.EFI_PIX_KEY || '')).digest('hex');
  return [env.EFI_ENV || 'homologacao', env.PUBLIC_BASE_URL || '', fingerprint].join('|');
}
export function webhookDiagnostics(env = process.env, deps = {}) {
  if (deps.webhookState) {
    return {
      webhookRegistered: !!deps.webhookState.registered,
      webhookErrorKind: String(deps.webhookState.errorKind || 'not_checked'),
    };
  }
  if (env.PAYMENTS_ENABLED !== 'true')
    return { webhookRegistered: false, webhookErrorKind: 'payments_disabled' };
  if (webhookState.key !== webhookStateKey(env))
    return { webhookRegistered: false, webhookErrorKind: 'not_checked' };
  return { webhookRegistered: webhookState.registered, webhookErrorKind: webhookState.errorKind };
}
export async function ensureWebhookRegistered(env = process.env, deps = {}) {
  if (env.PAYMENTS_ENABLED !== 'true') return webhookDiagnostics(env, deps);
  const key = webhookStateKey(env);
  if (webhookState.key !== key)
    webhookState = { key, registered: false, errorKind: 'not_checked', promise: null, lastAttemptAt: 0 };
  if (webhookState.registered) return webhookDiagnostics(env, deps);
  if (webhookState.promise) return webhookState.promise;
  if (webhookState.lastAttemptAt && Date.now() - webhookState.lastAttemptAt < 60 * 1000)
    return webhookDiagnostics(env, deps);
  let baseUrl = '';
  try {
    const u = new URL(env.PUBLIC_BASE_URL || '');
    if (u.protocol === 'https:' && u.hostname) baseUrl = env.PUBLIC_BASE_URL.replace(/\/$/, '');
  } catch { /* segue sem base */ }
  if (!baseUrl || !present(env.WEBHOOK_SECRET) || !present(env.EFI_PIX_KEY) || /\s/.test(env.EFI_PIX_KEY.trim())) {
    webhookState.errorKind = 'config_missing';
    webhookState.lastAttemptAt = Date.now();
    return webhookDiagnostics(env, deps);
  }
  webhookState.errorKind = 'pending';
  webhookState.lastAttemptAt = Date.now();
  webhookState.promise = (async () => {
    try {
      await (deps.registerWebhook ? deps.registerWebhook(baseUrl) : registerWebhook(env, baseUrl));
      webhookState.registered = true;
      webhookState.errorKind = 'none';
    } catch (err) {
      webhookState.registered = false;
      webhookState.errorKind = classifyEfiTokenError(err).kind;
    } finally {
      webhookState.promise = null;
    }
    return webhookDiagnostics(env, deps);
  })();
  return webhookState.promise;
}

// ---------- HTTP ----------
function corsHeaders(req) {
  const origin = req.headers.origin || '';
  return ALLOWED_ORIGINS.includes(origin)
    ? { 'access-control-allow-origin': origin, 'access-control-allow-methods': 'POST,GET,OPTIONS', 'access-control-allow-headers': 'content-type' }
    : {};
}
function sendJson(req, res, status, body) {
  res.writeHead(status, { 'content-type': 'application/json', ...corsHeaders(req) });
  res.end(JSON.stringify(body));
}
function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', c => {
      size += c.length;
      if (size > MAX_BODY_BYTES) { reject(new Error('corpo grande demais')); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', () => {
      try { resolve(chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {}); }
      catch { resolve({}); }
    });
    req.on('error', reject);
  });
}

export function createHandler(env = process.env, deps = {}) {
  const doCreateCharge = deps.createCharge || (orderId => createCharge(env, orderId));
  const doGetStatus = deps.getStatus || (orderId => getStatus(env, orderId));
  const doMarkPaid = deps.markPaid || (txid => markPaid(env, txid));
  const doRegisterWebhook = deps.registerWebhook || (baseUrl => registerWebhook(env, baseUrl));

  return async (req, res) => {
    const url = new URL(req.url || '/', 'http://localhost');
    try {
      if (req.method === 'OPTIONS') { res.writeHead(204, corsHeaders(req)); res.end(); return; }
      if (url.pathname === '/health') {
        // Ligado e ainda sem webhook: dispara o cadastro sem esperar por
        // ele; falha vira só categoria no diagnóstico, health segue 200.
        if (env.PAYMENTS_ENABLED === 'true') void ensureWebhookRegistered(env, deps);
        const config = deps.configDiagnostics ? await deps.configDiagnostics() : await configDiagnostics(env, deps);
        return sendJson(req, res, 200, { ok: true, env: env.EFI_ENV || 'homologacao', paymentsEnabled: env.PAYMENTS_ENABLED === 'true', config });
      }
      if (env.PAYMENTS_ENABLED !== 'true') return sendJson(req, res, 503, { error: 'pagamentos desligados' });

      if (req.method === 'POST' && url.pathname === '/charges') {
        const { orderId } = await readJsonBody(req);
        if (!orderId || typeof orderId !== 'string' || orderId.length > 100) return sendJson(req, res, 400, { error: 'orderId invalido' });
        const r = await doCreateCharge(orderId);
        return sendJson(req, res, r.status, r.body);
      }
      if (req.method === 'GET' && url.pathname === '/status') {
        const orderId = url.searchParams.get('orderId') || '';
        if (!orderId || orderId.length > 100) return sendJson(req, res, 400, { error: 'orderId invalido' });
        const r = await doGetStatus(orderId);
        return sendJson(req, res, r.status, r.body);
      }
      if (req.method === 'POST' && url.pathname === '/webhook') {
        // URL cadastrada: /webhook?hmac=<hmac>&ignorar=  (a Efí chama ...&ignorar=/pix)
        if (!env.WEBHOOK_SECRET || !timingSafeEqual(url.searchParams.get('hmac') || '', webhookHmac(env.WEBHOOK_SECRET)))
          return sendJson(req, res, 404, { error: 'nao encontrado' });
        const payload = await readJsonBody(req);
        const results = [];
        for (const pix of payload.pix || []) if (pix.txid) results.push(await doMarkPaid(pix.txid));
        return sendJson(req, res, 200, { ok: true, results: results.length });
      }
      if (req.method === 'POST' && url.pathname === '/admin/webhook') {
        if (!env.ADMIN_TOKEN || !timingSafeEqual(req.headers.authorization || '', 'Bearer ' + env.ADMIN_TOKEN))
          return sendJson(req, res, 401, { error: 'nao autorizado' });
        const proto = req.headers['x-forwarded-proto'] || 'https';
        const baseUrl = env.PUBLIC_BASE_URL || (proto + '://' + req.headers.host);
        await doRegisterWebhook(baseUrl.replace(/\/$/, ''));
        webhookState = { key: webhookStateKey(env), registered: true, errorKind: 'none', promise: null, lastAttemptAt: Date.now() };
        return sendJson(req, res, 200, { ok: true });
      }
      return sendJson(req, res, 404, { error: 'nao encontrado' });
    } catch (err) {
      console.error('erro', String(err.message || err).slice(0, 200));
      if (!res.headersSent) sendJson(req, res, 502, { error: 'falha temporaria' });
    }
  };
}

export function createServer(env = process.env, deps = {}) {
  const server = http.createServer(createHandler(env, deps));
  // Ao subir com pagamentos ligados, cadastra o webhook na Efí sozinho
  // (idempotente, sem esperar e sem derrubar o servidor se falhar).
  if (env.PAYMENTS_ENABLED === 'true') void ensureWebhookRegistered(env, deps);
  return server;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const port = Number(process.env.PORT || 10000);
  createServer().listen(port, () => {
    console.log('vendamigo-pagamentos ouvindo na porta ' + port +
      ' (pagamentos ' + (process.env.PAYMENTS_ENABLED === 'true' ? 'LIGADOS' : 'desligados') + ')');
  });
}
